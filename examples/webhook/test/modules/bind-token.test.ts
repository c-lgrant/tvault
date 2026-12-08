// Bind token: before the first bind, /bind and /v1/register-url issue a code
// only to a caller who presents the bind token (bindToken.ts).

import { afterEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../../src/core/app.ts";
import { exchangeModule } from "../../src/modules/exchange.ts";
import { markBound } from "../../src/modules/bindState.ts";
import { bindToken, resetBindLogThrottle } from "../../src/modules/bindToken.ts";
import { seedDerivedSecrets } from "../../src/adapters/secrets/seedDerived.ts";
import { BIND_CODES_COLLECTION } from "../../src/runtime/context.ts";
import { configFromEnv } from "../../src/runtime/config.ts";
import { makeContext, TEST_BIND_TOKEN } from "../conformance/_harness.ts";

const secret = crypto.getRandomValues(new Uint8Array(32)) as Uint8Array<ArrayBuffer>;
const HOST = { "x-forwarded-host": "wh.example" };

afterEach(() => {
  vi.restoreAllMocks();
  resetBindLogThrottle();
});

function logLines(log: { mock: { calls: unknown[][] } }): string[] {
  return log.mock.calls.map((c) => String(c[0])).filter((l) => l.startsWith("[bind]"));
}

function setup(bindTokenValue?: string) {
  const ctx = makeContext({ hmacSecret: secret, ...(bindTokenValue !== undefined ? { bindToken: bindTokenValue } : {}) });
  return { ctx, app: createApp(ctx, [exchangeModule()]) };
}

async function codeCount(ctx: ReturnType<typeof makeContext>): Promise<number> {
  return (await ctx.storage.entries(BIND_CODES_COLLECTION)).length;
}

describe("/bind before the first bind", () => {
  it("without the token: 401 page, no code, no cache, no referrer, and the derived token is logged", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const { ctx, app } = setup("");
    const token = await bindToken(ctx);
    const res = await app.request("https://wh.example/bind?tv=https://tokenvault.test", { headers: HOST });
    expect(res.status).toBe(401);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    const html = await res.text();
    expect(html).toContain("Prove that you own this webhook");
    expect(html).not.toContain("/vault/webhook-bind");
    expect(html).not.toContain(token);
    expect(await codeCount(ctx)).toBe(0);
    const [line] = logLines(log);
    expect(line).toContain(`Bind token: ${token} `);
    expect(line).toContain(`/bind?token=${token} on your webhook's URL`);
  });

  it("never logs an operator-set TV_BIND_TOKEN", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const { app } = setup();
    await app.request("https://wh.example/bind", { headers: HOST });
    const [line] = logLines(log);
    expect(line).toContain("paste your TV_BIND_TOKEN");
    expect(line).not.toContain(TEST_BIND_TOKEN);
  });

  it("writes at most one line per 10 s", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const { app } = setup("");
    for (let i = 0; i < 5; i++) await app.request("https://wh.example/bind", { headers: HOST });
    expect(logLines(log)).toHaveLength(1);
  });

  it("builds the log line from trusted values only, never the request's host or tv", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const { app } = setup("");
    await app.request("https://wh.example/bind?tv=https://evil.example", {
      headers: { "x-forwarded-host": "evil.example", host: "evil.example" },
    });
    let [line] = logLines(log);
    expect(line).toBeDefined();
    expect(line).not.toContain("evil");
    // With EXTERNAL_URL configured, the line carries the full link on that URL.
    log.mockClear();
    resetBindLogThrottle();
    const withUrl = makeContext({ hmacSecret: secret, bindToken: "" });
    withUrl.config.externalUrl = "https://wh.real";
    await createApp(withUrl, [exchangeModule()]).request("https://wh.example/bind", {
      headers: { "x-forwarded-host": "evil.example" },
    });
    [line] = logLines(log);
    expect(line).toContain(`open https://wh.real/bind?token=${await bindToken(withUrl)}`);
    expect(line).not.toContain("evil");
  });

  it("accepts the token in the header even when the query holds another value", async () => {
    const { app } = setup();
    const res = await app.request("https://wh.example/bind?token=", {
      headers: { ...HOST, "x-tv-bind-token": TEST_BIND_TOKEN },
    });
    expect(res.status).toBe(200);
  });

  it("does not let a quote in tv break out of the Connect link", async () => {
    const { app } = setup();
    const res = await app.request(
      `https://wh.example/bind?token=${TEST_BIND_TOKEN}&tv=${encodeURIComponent('https://a"onmouseover="x.example')}`,
      { headers: HOST },
    );
    const html = await res.text();
    expect(html).not.toContain('"onmouseover');
    expect(html).toContain("Binding to: <code>https://tokenvault.test</code>");
  });

  it("keeps the request's tv in the token form, so the paste flow binds to it", async () => {
    vi.spyOn(console, "log").mockImplementation(() => {});
    const { app } = setup();
    const html = await (await app.request("https://wh.example/bind?tv=https://tokenvault.test", { headers: HOST })).text();
    expect(html).toContain('<input type="hidden" name="tv" value="https://tokenvault.test">');
  });

  it("with a wrong token: 401 and no code", async () => {
    vi.spyOn(console, "log").mockImplementation(() => {});
    const { ctx, app } = setup();
    const res = await app.request("https://wh.example/bind?token=wrong", { headers: HOST });
    expect(res.status).toBe(401);
    expect(await codeCount(ctx)).toBe(0);
  });

  it("with the token in the query: the bind page with a code", async () => {
    const { ctx, app } = setup();
    const res = await app.request(`https://wh.example/bind?token=${TEST_BIND_TOKEN}`, { headers: HOST });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("/vault/webhook-bind?code=");
    expect(await codeCount(ctx)).toBe(1);
  });

  it("escapes the tv value in the token form", async () => {
    vi.spyOn(console, "log").mockImplementation(() => {});
    const { app } = setup();
    const res = await app.request('https://wh.example/bind?tv="><script>x</script>', { headers: HOST });
    const html = await res.text();
    expect(html).not.toContain("<script>x</script>");
  });
});

describe("/v1/register-url before the first bind", () => {
  it("refuses a request without the token, or with a wrong one", async () => {
    const { ctx, app } = setup();
    expect((await app.request("https://wh.example/v1/register-url", { headers: HOST })).status).toBe(403);
    expect(
      (await app.request("https://wh.example/v1/register-url", { headers: { ...HOST, "x-tv-bind-token": "wrong" } })).status,
    ).toBe(403);
    expect(await codeCount(ctx)).toBe(0);
  });

  it("issues a code for the token in the header or the query", async () => {
    const { app } = setup();
    const viaHeader = await app.request("https://wh.example/v1/register-url", {
      headers: { ...HOST, "x-tv-bind-token": TEST_BIND_TOKEN },
    });
    expect(viaHeader.status).toBe(200);
    const viaQuery = await app.request(`https://wh.example/v1/register-url?token=${TEST_BIND_TOKEN}`, { headers: HOST });
    expect(viaQuery.status).toBe(200);
    expect(viaQuery.headers.get("cache-control")).toBe("no-store");
  });

  it("sends no-store and no-referrer on the setup page too, before a seed exists", async () => {
    const ctx = makeContext({ hmacSecret: secret });
    ctx.secrets.isConfigured = async () => false;
    const app = createApp(ctx, [exchangeModule()]);
    const res = await app.request(`https://wh.example/bind?token=${TEST_BIND_TOKEN}`, { headers: HOST });
    expect(res.status).toBe(503);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  });
});

describe("after the first bind", () => {
  it("the bind token no longer opens /bind or /v1/register-url", async () => {
    const { ctx, app } = setup();
    await markBound(ctx.storage);
    expect((await app.request(`https://wh.example/bind?token=${TEST_BIND_TOKEN}`, { headers: HOST })).status).toBe(403);
    expect(
      (await app.request("https://wh.example/v1/register-url", { headers: { ...HOST, "x-tv-bind-token": TEST_BIND_TOKEN } }))
        .status,
    ).toBe(403);
  });
});

describe("TV_BIND_TOKEN", () => {
  const env = (token: string | undefined) => (key: string) =>
    key === "TOKENVAULT_FRONTEND_URL" ? "https://tokenvault.test" : key === "TV_BIND_TOKEN" ? token : undefined;

  it("is used when set", () => {
    expect(configFromEnv(env("0123456789abcdef")).bindToken).toBe("0123456789abcdef");
  });

  it("stops the webhook at start when shorter than 16 characters", () => {
    expect(() => configFromEnv(env("short"))).toThrow("at least 16 characters");
  });

  it("stops the webhook at start when it holds a character that is not URL-safe", () => {
    expect(() => configFromEnv(env("abcdefghijklmnop+/="))).toThrow("A-Z, a-z, 0-9");
  });

  it("counts an empty value as unset", () => {
    expect(configFromEnv(env("")).bindToken).toBeUndefined();
  });
});

describe("derived bind token", () => {
  it("comes from the seed when TV_BIND_TOKEN is not set: stable per seed, different across seeds", async () => {
    const ctx = makeContext({ hmacSecret: secret, bindToken: "" });
    ctx.secrets = seedDerivedSecrets("a".repeat(64));
    const first = await bindToken(ctx);
    expect(first).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect(await bindToken(ctx)).toBe(first);
    ctx.secrets = seedDerivedSecrets("b".repeat(64));
    expect(await bindToken(ctx)).not.toBe(first);
  });

  it("is not the HMAC secret that Token Vault receives at the exchange", async () => {
    const ctx = makeContext({ hmacSecret: secret, bindToken: "" });
    ctx.secrets = seedDerivedSecrets("c".repeat(64));
    const token = await bindToken(ctx);
    const hmac = Buffer.from(await ctx.secrets.hmacSecret()).toString("base64url");
    expect(hmac.startsWith(token)).toBe(false);
  });
});
