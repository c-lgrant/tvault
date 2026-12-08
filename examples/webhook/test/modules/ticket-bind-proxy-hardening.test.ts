// Hardening of ticket, bind and proxy checks:
// - purpose and service are checked before the ticket nonce is used (2.12.1),
// - a non-integer ticket exp is refused,
// - ${TOKEN} substitution keeps "$" sequences in the credential,
// - a public upstream must use https,
// - a GCP service account key cannot send its assertion to a non-Google URL,
// - a bind code and the first bind are each claimed by one request only.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { FsStorageAdapter } from "../../src/adapters/storage/fs.ts";
import { createApp } from "../../src/core/app.ts";
import { credentialModule } from "../../src/modules/credential.ts";
import { exchangeModule } from "../../src/modules/exchange.ts";
import { proxyModule } from "../../src/modules/proxy.ts";
import { mintGcpAccessToken } from "../../src/modules/interceptors/gcpSa.ts";
import { signTicket, verifyTicketSignature } from "../../src/core/protocol/tickets.ts";
import { computeRequestSignature } from "../../src/core/protocol/hmac.ts";
import { utf8 } from "../../src/core/crypto/encoding.ts";
import type { TicketPayload } from "../../src/core/protocol/types.ts";
import { makeContext, TEST_BIND_TOKEN } from "../conformance/_harness.ts";

const secret = crypto.getRandomValues(new Uint8Array(32)) as Uint8Array<ArrayBuffer>;

afterEach(() => vi.unstubAllGlobals());

function ticketPayload(overrides: Partial<TicketPayload> = {}): TicketPayload {
  return {
    sub: "u",
    svc: "github",
    pur: "agent_credential",
    iat: 1700000000,
    exp: 9999999999,
    nonce: crypto.randomUUID().replace(/-/g, ""),
    ...overrides,
  };
}

async function signedPost(app: ReturnType<typeof createApp>, path: string, payload: Record<string, unknown>) {
  const requestId = crypto.randomUUID();
  const body = JSON.stringify({ ...payload, attemptId: requestId });
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = await computeRequestSignature(secret, ts, utf8(body));
  return app.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "X-TokenVault-Signature": `sha256=${sig}`,
      "X-TokenVault-Timestamp": ts,
      "X-TokenVault-Request-Id": requestId,
    },
    body,
  });
}

describe("ticket checks before the nonce", () => {
  it("a wrong-purpose ticket at /v1/credential is refused and its nonce stays unused", async () => {
    const ctx = makeContext({ hmacSecret: secret });
    await ctx.storage.set("tokens", "github", { accessToken: "CRED" });
    const app = createApp(ctx, [credentialModule()]);
    const p = ticketPayload({ pur: "store" });
    const ticket = await signTicket(secret, p);
    const res = await app.request(`/v1/credential?ticket=${encodeURIComponent(ticket)}&service=github`);
    expect(res.status).toBe(401);
    expect(await res.text()).not.toContain("CRED");
    // checkNonce returns true only for a nonce it has seen before.
    expect(await ctx.replay.checkNonce(p.nonce as string)).toBe(false);
  });

  it("a ticket for another service is refused and its nonce stays unused", async () => {
    const ctx = makeContext({ hmacSecret: secret });
    await ctx.storage.set("tokens", "github", { accessToken: "CRED" });
    const app = createApp(ctx, [credentialModule()]);
    const p = ticketPayload({ svc: "gitlab" });
    const ticket = await signTicket(secret, p);
    const res = await app.request(`/v1/credential?ticket=${encodeURIComponent(ticket)}&service=github`);
    expect(res.status).toBe(401);
    expect(await ctx.replay.checkNonce(p.nonce as string)).toBe(false);
  });

  it("a credential response is not cacheable", async () => {
    const ctx = makeContext({ hmacSecret: secret });
    await ctx.storage.set("tokens", "github", { accessToken: "CRED" });
    const app = createApp(ctx, [credentialModule()]);
    const ticket = await signTicket(secret, ticketPayload());
    const res = await app.request(`/v1/credential?ticket=${encodeURIComponent(ticket)}&service=github`);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
  });
});

describe("ticket exp", () => {
  it("refuses a non-integer exp", async () => {
    for (const exp of ["9999999999", "never", 1.5]) {
      const ticket = await signTicket(secret, ticketPayload({ exp: exp as unknown as number }));
      await expect(verifyTicketSignature(ticket, secret)).rejects.toMatchObject({ code: "ticket_invalid" });
    }
  });
});

describe("proxy", () => {
  async function proxy(url: string, credential: string) {
    const ctx = makeContext({ hmacSecret: secret });
    ctx.resolveHost = async () => ["93.184.216.34"];
    await ctx.storage.set("tokens", "github", { accessToken: credential });
    const fetchMock = vi.fn(async (_url: unknown, _init?: RequestInit) => new Response("ok"));
    vi.stubGlobal("fetch", fetchMock);
    const res = await signedPost(createApp(ctx, [proxyModule()]), "/v1/proxy", {
      ticket: await signTicket(secret, ticketPayload({ pur: "proxy" })),
      service: "github",
      upstream: { url, method: "GET" },
      headerTemplates: { Authorization: "Bearer ${TOKEN}" },
    });
    return { res, fetchMock };
  }

  it("keeps $ sequences in the credential when it fills ${TOKEN}", async () => {
    const credential = "ab$$cd$&ef$'gh$`ij";
    const { res, fetchMock } = await proxy("https://api.example.com/x", credential);
    expect(res.status).toBe(200);
    const init = fetchMock.mock.calls[0]![1] as RequestInit;
    expect(new Headers(init.headers).get("authorization")).toBe(`Bearer ${credential}`);
  });

  it("refuses a public http upstream before the credential is used", async () => {
    const { res, fetchMock } = await proxy("http://api.example.com/x", "CRED");
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toBe("upstream_not_allowed");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("GCP service account token_uri", () => {
  it("refuses a token_uri that is not a Google token endpoint", async () => {
    const fetchMock = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", fetchMock);
    for (const tokenUri of ["https://evil.example/token", "http://oauth2.googleapis.com/token", "https://oauth2.googleapis.com:8443/token"]) {
      const key = JSON.stringify({
        type: "service_account",
        client_email: "sa@p.iam.gserviceaccount.com",
        private_key: "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n",
        token_uri: tokenUri,
      });
      await expect(mintGcpAccessToken(key, `svc-${tokenUri}`)).rejects.toThrow(/not a Google token endpoint/);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("bind races", () => {
  const HOST = { "x-forwarded-host": "wh.example", "x-tv-bind-token": TEST_BIND_TOKEN };

  async function issueCode(app: ReturnType<typeof createApp>): Promise<string> {
    const res = await app.request("https://wh.example/v1/register-url", { headers: HOST });
    expect(res.status).toBe(200);
    return ((await res.json()) as { code: string }).code;
  }

  function exchange(app: ReturnType<typeof createApp>, code: string) {
    return app.request("https://wh.example/v1/exchange", {
      method: "POST",
      headers: { "content-type": "application/json", ...HOST },
      body: JSON.stringify({ code }),
    });
  }

  // The shipped adapters (D1, fs) have the atomic operations; the in-memory
  // test store does not, so these tests run on the fs adapter.
  let dir = "";
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "wh-bindrace-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  async function fsContext() {
    const ctx = makeContext({ hmacSecret: secret });
    ctx.storage = await FsStorageAdapter.create(join(dir, "kv.json"));
    return ctx;
  }

  it("one code is claimed once when two exchanges race", async () => {
    const app = createApp(await fsContext(), [exchangeModule()]);
    const code = await issueCode(app);
    const statuses = (await Promise.all([exchange(app, code), exchange(app, code)])).map((r) => r.status);
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 410)).toHaveLength(1);
  });

  it("an exchange let in while unbound gets 403 if another exchange bound first", async () => {
    const ctx = await fsContext();
    const app = createApp(ctx, [exchangeModule()]);
    const code = await issueCode(app);
    // Another exchange binds after this request's access check: the first
    // read of bind_state sees nothing, but the stored flag is already set.
    await ctx.storage.set("meta", "bind_state", { bound: true, boundAt: 1 });
    const realGet = ctx.storage.get.bind(ctx.storage);
    let firstRead = true;
    ctx.storage.get = async (collection, key) => {
      if (collection === "meta" && key === "bind_state" && firstRead) {
        firstRead = false;
        return null;
      }
      return realGet(collection, key);
    };
    const res = await exchange(app, code);
    expect(res.status).toBe(403);
    expect(await res.text()).not.toContain("hmacSecret");
  });

  it("two codes cannot both complete the first bind", async () => {
    const app = createApp(await fsContext(), [exchangeModule()]);
    const [a, b] = [await issueCode(app), await issueCode(app)];
    const statuses = (await Promise.all([exchange(app, a), exchange(app, b)])).map((r) => r.status);
    expect(statuses.filter((s) => s === 200)).toHaveLength(1);
    expect(statuses.filter((s) => s === 403)).toHaveLength(1);
  });
});
