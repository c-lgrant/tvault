// Registration / bind flow (registration.py). Generates one-time codes, serves
// a minimal bind page, and exchanges a code for the HMAC secret.
//
// /v1/exchange returns { hmacSecret(b64), webhookId, version, capabilities }.
// TV then verifies sha256(decoded hmacSecret) against the hmac_hash carried in
// the register URL (vault.py:257-263), so the secret + its published hash must
// be consistent — both come from the SecretProvider here.
//
// One-time codes are persisted via ctx.storage (D1 on Workers, fs on Node) —
// NOT an in-memory map. The bind→exchange pair is human-in-the-loop:
// the operator opens /bind on one request and TV calls /v1/exchange on a later,
// separate request. On Workers those land on different isolates, so an in-memory
// code is invisible to the exchange and TV reports "code expired or already
// used". A durable store fixes that — any isolate can consume the code.

import { base64Encode, constantTimeEqual, sha256Hex, utf8 } from "../core/crypto/encoding.ts";
import { forbidden, invalidRequest } from "../core/protocol/errors.ts";
import { WEBHOOK_VERSION } from "../core/protocol/types.ts";
import { readJsonBody } from "../core/middleware/body.ts";
import { sendError } from "../core/middleware/respond.ts";
import { claimFirstBind, isBound, markBound } from "./bindState.ts";
import { bindLogLine, bindTokenMatches } from "./bindToken.ts";
import { pageHead, escapeHtml } from "./pageChrome.ts";
import { resolveExternalUrl, resolveFrontend, seedFix } from "./webhookLinks.ts";
import { BIND_CODES_COLLECTION } from "../runtime/context.ts";
import type { RuntimeContext, StorageAdapter } from "../runtime/context.ts";
import type { FeatureModule } from "../core/registry.ts";
import type { Context } from "hono";
import type { AppEnv } from "../core/app.ts";

const CODE_TTL_MS = 300_000;

// Guard: once a webhook is bound, setup endpoints require the admin secret.
// If TV_ADMIN_SECRET is unset, the webhook is fully sealed after first bind —
// that is the intended safe default. Returns a 403 Response on failure, or why
// the caller may proceed: the webhook was unbound when checked, or the caller
// gave the admin secret. Before the first bind, /bind and /v1/register-url
// also need the bind token (bindToken.ts). /v1/exchange needs the reason,
// because a second read of the bind state can change between the check and
// the write.
async function bindAccess(
  c: Context<AppEnv>,
  ctx: RuntimeContext,
): Promise<Response | "unbound" | "admin"> {
  if (await isBound(ctx.storage)) {
    const provided = c.req.header("x-tv-admin-secret") ?? "";
    const expected = ctx.config.adminSecret ?? "";
    // If no admin secret is configured, deny outright (fully sealed). Otherwise
    // compare SHA-256 digests rather than the raw strings: constantTimeEqual
    // short-circuits on a length mismatch, which would leak the admin secret's
    // length for an arbitrary-length TV_ADMIN_SECRET. Hashing both sides first
    // makes every comparison operate on fixed-length (64-char) digests.
    const matches = !!expected
      && constantTimeEqual(await sha256Hex(provided), await sha256Hex(expected));
    if (!matches) {
      // Distinguish the two sealed states so the message isn't misleading: with
      // no TV_ADMIN_SECRET configured the webhook is permanently sealed (no
      // header can re-open it) and the operator must set the secret and redeploy.
      const message = expected
        ? "Webhook already bound. Provide a valid x-tv-admin-secret header to re-bind."
        : "Webhook already bound and no admin secret is configured, so it is permanently sealed. Set TV_ADMIN_SECRET and redeploy to re-bind.";
      return sendError(c, forbidden(message));
    }
    return "admin";
  }
  return "unbound";
}
// Internal collection for one-time bind codes. Underscore-prefixed so it never
// collides with a real credential collection; TV never lists it. The name lives
// in context.ts and is registered in INTERNAL_COLLECTIONS so every storage
// adapter provisions it (the FS adapter rejects unprovisioned collections).
const CODE_COLLECTION = BIND_CODES_COLLECTION;

// Issue a one-time code into durable storage. (KV set has no native TTL, so the
// expiry is stored in the doc and enforced on consume; an abandoned code lingers
// harmlessly until consumed — negligible — and is ignored once expired.)
async function issueCode(storage: StorageAdapter): Promise<string> {
  const code = crypto.randomUUID();
  await storage.set(CODE_COLLECTION, code, { exp: Date.now() + CODE_TTL_MS });
  return code;
}

// Consume a code exactly once. Deletes on any hit (used OR expired) so stale
// entries are cleaned on access; returns true only if it existed and is unexpired.
//
// Two concurrent requests with one code must not both pass. Where the adapter
// has setIfUnchanged, a conditional write marks the code used, and only the
// request that wins that write continues.
async function consumeCode(storage: StorageAdapter, code: string): Promise<boolean> {
  const doc = await storage.get(CODE_COLLECTION, code);
  if (!doc || doc.used === true) return false;
  if (storage.setIfUnchanged) {
    const won = await storage.setIfUnchanged(CODE_COLLECTION, code, doc, { ...doc, used: true });
    if (!won) return false;
  }
  await storage.delete(CODE_COLLECTION, code);
  return typeof doc.exp === "number" && doc.exp >= Date.now();
}

function buildRegUrl(frontend: string, code: string, externalUrl: string, hmacHash: string): string {
  const webhookUrlB64 = base64Encode(utf8(externalUrl));
  const qs = new URLSearchParams({ code, webhook_url: webhookUrlB64, hmac_hash: hmacHash });
  return `${frontend.replace(/\/$/, "")}/vault/webhook-bind?${qs.toString()}`;
}

const BIND_PAGE = (regUrl: string, externalUrl: string, frontend: string) => `<!doctype html>
<html lang="en"><head>${pageHead()}</head><body>
<h1>Connect this webhook to Token Vault</h1>
<p>This webhook holds your credentials. Click below to complete the secure key
exchange — your encryption key never leaves this server.</p>
<p>Webhook URL: <code>${escapeHtml(externalUrl)}</code></p>
<p class="dest">Binding to: <code>${escapeHtml(frontend)}</code><br>
Only continue if this is your own Token Vault instance — the site you continue to
receives a one-time code that completes the key exchange.</p>
<p class="muted">Seed source: Workers Secret (hardened) — HKDF-derived in memory, never persisted.</p>
<a class="btn" href="${escapeHtml(regUrl)}">Connect to Token Vault</a>
</body></html>`;

// Shown before the first bind when /bind has no valid bind token. The webhook
// has just logged the bind link; the operator opens it, or pastes the token.
const BIND_TOKEN_PAGE = (externalUrl: string, tv: string | undefined) => `<!doctype html>
<html lang="en"><head>${pageHead()}</head><body>
<h1>Prove that you own this webhook</h1>
<p>This webhook (<code>${escapeHtml(externalUrl)}</code>) is not connected yet. Before
the first connection, it asks for its bind token, so that only you can connect it.</p>
<p>The webhook writes its bind token to its logs when this page opens, at most
once every 10 seconds. Copy the token from that line and paste it below. If you
see no line, wait 10 seconds and reload this page.</p>
<ul>
<li><strong>Cloudflare Workers:</strong> open the dashboard, then <strong>Workers &amp; Pages</strong>,
this worker, <strong>Logs</strong>. Or run <code>npx wrangler tail</code> and reload this page.</li>
<li><strong>Docker:</strong> run <code>docker logs</code> for the webhook container.</li>
<li><strong>Your own token:</strong> if you set <code>TV_BIND_TOKEN</code>, paste that value.</li>
</ul>
<p>Look for the line that starts with <code>[bind]</code>.</p>
<form method="get" action="/bind">
<label>Bind token <input name="token" autocomplete="off" spellcheck="false" required></label>
${tv ? `<input type="hidden" name="tv" value="${escapeHtml(tv)}">` : ""}
<button class="btn" type="submit">Continue</button>
</form>
</body></html>`;

// Shown when no seed exists yet: the webhook can't derive its HMAC secret, so it
// can't bind. The seed is set as a Workers Secret (the deploy script auto-
// provisions it when the build token allows; otherwise set it by hand). The
// dashboard deep link + `--name` are derived from the worker's *.workers.dev
// host so the operator needn't know the worker name or be in the project dir.
const SETUP_PAGE = (externalUrl: string) => {
  const { settingsUrl, workerName, command } = seedFix(externalUrl);
  return `<!doctype html>
<html lang="en"><head>${pageHead()}</head><body>
<h1>Setup required — set the seed</h1>
<p>This webhook (<code>${escapeHtml(externalUrl)}</code>) can't bind yet. It needs a single
root secret — <code>TV_WEBHOOK_SEED</code> — before it can derive its encryption
key and HMAC secret. Set it as a Workers Secret, then reload and the
<strong>Connect</strong> button appears.</p>
<div class="tip">The deploy script (<code>npm run deploy</code>) auto-provisions
this Secret on the first deploy when the build token has <strong>Workers Scripts:
Edit</strong> — so usually there's nothing to do here. Set it manually only if
that step was skipped.</div>
<h2>Set it as a Workers Secret</h2>
<p>An encrypted, write-only Secret — not readable at rest, not in your repo.</p>
<a class="btn secondary" href="${settingsUrl}" target="_blank" rel="noopener">Open this Worker's Settings →</a>
<ol>
<li>The button opens the dashboard${workerName ? " on this worker's <strong>Settings</strong>" : " — open <strong>Workers &amp; Pages</strong>, pick this worker, then <strong>Settings</strong>"} → <strong>Variables and Secrets</strong>.</li>
<li><strong>Add variable</strong>, type <strong>Secret</strong>, name <code>TV_WEBHOOK_SEED</code>.</li>
<li>Value: a fresh 32-byte hex (generate with <code>openssl rand -hex 32</code>). Save.</li>
</ol>
<p class="muted">Or via the CLI:</p>
<pre>${command}</pre>
${workerName ? "" : `<p class="muted">Run from your project directory (where <code>wrangler.toml</code> lives), or add <code>--name &lt;worker-name&gt;</code>.</p>\n`}<div class="warn"><strong>Choose before you bind.</strong> The seed is the root
key: if you change it <em>after</em> binding, the HMAC secret changes, Token
Vault's pinned hash no longer matches, and every call fails until you re-bind.</div>
<p><a href="">Reload this page</a> once a seed is set.</p>
</body></html>`;
};

export function exchangeModule(): FeatureModule {
  return {
    name: "exchange",
    register(app, ctx, registry) {
      app.get("/v1/register-url", async (c) => {
        // Seal check FIRST: a bound webhook must return 403 before any config
        // resolution, so an unauthenticated caller can't probe config state
        // (e.g. a misconfig 400) through a sealed endpoint.
        const access = await bindAccess(c, ctx);
        if (access instanceof Response) return access;
        const externalUrl = resolveExternalUrl(c, ctx.config);
        if (!externalUrl) {
          return sendError(
            c,
            invalidRequest("Could not determine external URL. Set EXTERNAL_URL."),
          );
        }
        // Before the first bind, only the operator gets a code (bindToken.ts).
        if (access === "unbound") {
          const provided = c.req.header("x-tv-bind-token") ?? c.req.query("token");
          if (!(await bindTokenMatches(ctx, provided))) {
            return sendError(
              c,
              forbidden(
                "Before the first bind, send the bind token in the x-tv-bind-token header. Open /bind to log the bind link, or set TV_BIND_TOKEN.",
              ),
            );
          }
        }
        const code = await issueCode(ctx.storage);
        const hash = await ctx.secrets.hmacSecretHash();
        // The request URL can hold the bind token, and the answer holds a
        // one-time code: never cache it.
        return c.json(
          {
            registrationUrl: buildRegUrl(resolveFrontend(c, ctx.config), code, externalUrl, hash),
            code,
            expiresIn: 300,
            webhookUrl: externalUrl,
          },
          200,
          { "Cache-Control": "no-store" },
        );
      });

      app.post("/v1/exchange", async (c) => {
        const access = await bindAccess(c, ctx);
        if (access instanceof Response) return access;
        const body = readJsonBody(c);
        const code = typeof body.code === "string" ? body.code : "";
        if (!code) return sendError(c, invalidRequest("Missing 'code'"));
        if (!(await consumeCode(ctx.storage, code))) {
          return c.json(
            { error: "code_expired", message: "Registration code expired or not found" },
            410,
          );
        }
        // Resolve secrets BEFORE persisting bind-state: if the secrets provider
        // throws (missing seed / misconfigured), a failed exchange must not
        // permanently seal the setup endpoints. Bind only on a fully successful
        // exchange.
        const secret = await ctx.secrets.hmacSecret();
        const webhookId = await ctx.secrets.webhookId();
        // Use the reason from the access check, not a second read of the bind
        // state: another exchange can bind between the two. A caller with the
        // admin secret rebinds. A caller let in because the webhook was
        // unbound must win the atomic first-bind insert.
        if (access === "admin") {
          await markBound(ctx.storage);
        } else if (!(await claimFirstBind(ctx.storage))) {
          return sendError(c, forbidden("Webhook already bound by another exchange."));
        }
        return c.json(
          {
            hmacSecret: base64Encode(secret),
            webhookId,
            version: WEBHOOK_VERSION,
            capabilities: registry.capabilities,
          },
          200,
          { "Cache-Control": "no-store" },
        );
      });

      app.get("/bind", async (c) => {
        // Seal check FIRST: a bound webhook stays sealed even if it later loses
        // its seed (misconfigured). Checking config before the seal would serve
        // the setup page to unauthenticated callers on a bound-but-broken webhook.
        const access = await bindAccess(c, ctx);
        if (access instanceof Response) return access;
        // The URL of every /bind page can hold the bind token, and the bind
        // page holds a one-time code: never cache them, never send them in a
        // Referer. Set before any page, the setup pages included.
        c.header("Cache-Control", "no-store");
        c.header("Referrer-Policy", "no-referrer");
        c.header(
          "Content-Security-Policy",
          "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        );
        const externalUrl = resolveExternalUrl(c, ctx.config);
        if (!externalUrl) {
          return c.html("<h1>Webhook misconfigured</h1><p>EXTERNAL_URL is not set.</p>", 500);
        }
        // No seed yet → explain how to set the TV_WEBHOOK_SEED Secret instead of
        // failing opaquely.
        if (!(await ctx.secrets.isConfigured())) {
          return c.html(SETUP_PAGE(externalUrl), 503);
        }
        // Before the first bind, only the operator gets a code. Without the
        // token, log it (operator-only logs) and ask for it.
        if (
          access === "unbound" &&
          !(await bindTokenMatches(ctx, c.req.query("token"))) &&
          !(await bindTokenMatches(ctx, c.req.header("x-tv-bind-token")))
        ) {
          // The log line is built from trusted values only. The request's Host,
          // x-forwarded-host and tv are the caller's: in a logged link they
          // would send the operator, and the token, to the caller's host.
          const line = await bindLogLine(ctx);
          if (line) console.log(line);
          return c.html(BIND_TOKEN_PAGE(externalUrl, c.req.query("tv")), 401);
        }
        const frontend = resolveFrontend(c, ctx.config);
        const code = await issueCode(ctx.storage);
        const hash = await ctx.secrets.hmacSecretHash();
        const regUrl = buildRegUrl(frontend, code, externalUrl, hash);
        return c.html(BIND_PAGE(regUrl, externalUrl, frontend));
      });
    },
  };
}
