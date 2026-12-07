// Bind token: proof that the caller owns this webhook, required before the
// first bind.
//
// Before the first bind, anyone who can reach the webhook could otherwise mint a
// bind code and exchange it for the HMAC secret. With a bind token, /bind and
// /v1/register-url issue a code only to a caller who presents the token. Only
// the operator can read it:
//   - TV_BIND_TOKEN, if the operator sets one, or
//   - a value derived from the encryption key, which only this webhook holds.
//     The webhook logs a bind link with this value when someone opens /bind
//     without it, and the Node runtime logs it at start. Logs are visible to
//     the operator only.
// After the first bind the token has no use: the setup endpoints then need the
// admin secret (see exchange.ts).

import { base64UrlEncodeNoPad, constantTimeEqual, sha256Hex } from "../core/crypto/encoding.ts";
import { hkdfDerive } from "../core/crypto/hkdf.ts";
import type { RuntimeContext } from "../runtime/context.ts";

const INFO_BIND_TOKEN = "tv-webhook:bind-token:v1";

/** The token that a caller must present before the first bind. */
export async function bindToken(ctx: Pick<RuntimeContext, "config" | "secrets">): Promise<string> {
  if (ctx.config.bindToken) return ctx.config.bindToken;
  const key = await ctx.secrets.encryptionKey();
  return base64UrlEncodeNoPad(await hkdfDerive(key, INFO_BIND_TOKEN, 18));
}

/**
 * Compare in constant time. Hash both sides first, because constantTimeEqual
 * returns early on a length mismatch.
 */
export async function bindTokenMatches(
  ctx: Pick<RuntimeContext, "config" | "secrets">,
  provided: string | undefined,
): Promise<boolean> {
  if (!provided) return false;
  const expected = await bindToken(ctx);
  return constantTimeEqual(await sha256Hex(provided), await sha256Hex(expected));
}

// At most one "[bind]" line per isolate per interval: any caller can open /bind.
const LOG_INTERVAL_MS = 10_000;
let lastLogAt = Number.NEGATIVE_INFINITY;

/** Tests only: let the next bindLogLine call write a line again. */
export function resetBindLogThrottle(): void {
  lastLogAt = Number.NEGATIVE_INFINITY;
}

/**
 * The "[bind]" log line for the operator, or null when a line was written in
 * the last 10 s. Built from trusted values only: the token, and the configured
 * EXTERNAL_URL when set. Never from request headers or query parameters, which
 * the caller controls. An operator-set TV_BIND_TOKEN is never logged: the
 * operator already holds it.
 */
export async function bindLogLine(ctx: Pick<RuntimeContext, "config" | "secrets">): Promise<string | null> {
  const now = Date.now();
  if (now - lastLogAt < LOG_INTERVAL_MS) return null;
  lastLogAt = now;
  if (ctx.config.bindToken) {
    return "[bind] This webhook is not bound yet. To connect it, paste your TV_BIND_TOKEN on the /bind page.";
  }
  const token = await bindToken(ctx);
  const path = `/bind?${new URLSearchParams({ token }).toString()}`;
  const open = ctx.config.externalUrl
    ? `open ${ctx.config.externalUrl.replace(/\/$/, "")}${path}`
    : `open ${path} on your webhook's URL`;
  return `[bind] This webhook is not bound yet. Bind token: ${token} . To connect it, paste the token on the /bind page, or ${open}`;
}
