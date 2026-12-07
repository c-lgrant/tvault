// Browser-direct token storage (direct_access.py:20-136). The browser posts a
// TV-signed store ticket plus plaintext token data; the webhook verifies the
// ticket, encrypts with its own key, and persists. TV never sees the plaintext.
// Ticket is the auth; the IP/origin denylist runs first.

import { corsHeaders, preflightResponse } from "../core/middleware/cors.ts";
import { denylist } from "../core/middleware/denylist.ts";
import { readJsonBody } from "../core/middleware/body.ts";
import { sendError } from "../core/middleware/respond.ts";
import { alreadyExists, invalidRequest, setupRequired, ticketInvalid } from "../core/protocol/errors.ts";
import { consumeTicketNonce, verifyTicketSignature } from "../core/protocol/tickets.ts";
import { buildEncryptedTokenDocument, EXTRA_SENSITIVE_FIELDS } from "../core/protocol/tokendoc.ts";
import { SENSITIVE_FIELDS } from "../core/protocol/types.ts";
import { parseTotpUri, totpDescriptors } from "../core/protocol/totpUri.ts";
import { assertStoreConstraints } from "../core/protocol/constraints.ts";
import type { FeatureModule } from "../core/registry.ts";

function nowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function storeModule(): FeatureModule {
  return {
    name: "store",
    capability: "store",
    register(app, ctx) {
      app.options("/v1/store", (c) => preflightResponse(c));

      app.post("/v1/store", denylist(ctx.config), async (c) => {
        const cors = corsHeaders(c.req.header("origin"));
        try {
          if (!(await ctx.secrets.isConfigured())) return sendError(c, setupRequired(), cors);

          const body = readJsonBody(c);
          const ticket = typeof body.ticket === "string" ? body.ticket : "";
          const service = typeof body.service === "string" ? body.service : "";
          const tokenData =
            body.tokenData && typeof body.tokenData === "object"
              ? (body.tokenData as Record<string, unknown>)
              : null;

          if (!ticket) return sendError(c, invalidRequest("Missing 'ticket'"), cors);
          if (!service) return sendError(c, invalidRequest("Missing 'service'"), cors);
          if (!tokenData) return sendError(c, invalidRequest("Missing 'tokenData'"), cors);

          const secret = await ctx.secrets.hmacSecret();
          const payload = await verifyTicketSignature(ticket, secret);

          // Purpose and service before the nonce (spec 2.12.1).
          if (payload.pur !== "store") {
            return sendError(c, ticketInvalid("Ticket purpose must be 'store'"), cors);
          }
          if (payload.svc !== service) {
            return sendError(c, ticketInvalid(`Ticket is for service '${payload.svc}', not '${service}'`), cors);
          }
          await consumeTicketNonce(payload, ctx.replay);

          // Existing doc (create-only conflict, createdAt preservation).
          const existing = await ctx.storage.get("tokens", service);
          assertStoreConstraints(payload, existing);

          // A TOTP link embeds the seed: parse it into an encrypted totpSecret
          // plus meta descriptors; the URI itself is never stored. Explicit
          // tokenData fields win over URI-derived ones. Malformed -> 400.
          const uriDerived: Record<string, unknown> = {};
          if (tokenData.totpUri != null && tokenData.totpUri !== "") {
            if (typeof tokenData.totpUri !== "string") {
              return sendError(c, invalidRequest("totpUri must be a string"), cors);
            }
            const parsed = parseTotpUri(tokenData.totpUri);
            Object.assign(uriDerived, totpDescriptors(parsed), { totpSecret: parsed.secret });
          }

          const accessToken = tokenData.accessToken != null ? String(tokenData.accessToken) : null;
          const refreshToken = tokenData.refreshToken != null ? String(tokenData.refreshToken) : null;

          // Meta = every non-sensitive tokenData field, plus required fields.
          const meta: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(tokenData)) {
            if (!SENSITIVE_FIELDS.has(k) && v != null) meta[k] = v;
          }
          for (const [k, v] of Object.entries(uriDerived)) {
            if (k !== "totpSecret" && !(k in meta)) meta[k] = v;
          }
          meta.serviceName = service;
          if (!("tokenType" in meta)) meta.tokenType = uriDerived.totpSecret ? "TOTP" : "oauth";
          if (payload.cid) meta.creationId = payload.cid;
          // Re-storing an existing service keeps its original createdAt (TV
          // sorts tokens newest-first on it) and stamps updatedAt instead.
          const existingMeta =
            existing?.meta && typeof existing.meta === "object"
              ? (existing.meta as Record<string, unknown>)
              : {};
          const now = nowIso();
          if (typeof existingMeta.createdAt === "string") {
            meta.createdAt = existingMeta.createdAt;
            meta.updatedAt = now;
          } else {
            meta.createdAt = now;
          }
          meta.hasRefreshToken = refreshToken != null && refreshToken.length > 0;
          if (!meta.expiryTime && typeof tokenData.expiresAt === "string") {
            const t = Date.parse(tokenData.expiresAt);
            if (!Number.isNaN(t)) meta.expiryTime = t;
          }

          const extraSensitive: Record<string, unknown> = {};
          if (uriDerived.totpSecret && !tokenData.totpSecret) extraSensitive.totpSecret = uriDerived.totpSecret;
          for (const sf of EXTRA_SENSITIVE_FIELDS) {
            const val = tokenData[sf];
            if (val) extraSensitive[sf] = val;
          }

          const key = await ctx.secrets.encryptionKey();
          const doc = await buildEncryptedTokenDocument(
            key,
            accessToken,
            refreshToken,
            meta,
            extraSensitive,
          );
          if (payload.mode === "create" && ctx.storage.setIfAbsent) {
            // Create-only: the read above can race a concurrent store, so the
            // write itself refuses an existing service.
            if (!(await ctx.storage.setIfAbsent("tokens", service, doc))) {
              throw alreadyExists("A token already exists for this service");
            }
          } else {
            await ctx.storage.set("tokens", service, doc);
          }

          return c.json({ status: "stored", service, meta }, 200, cors);
        } catch (e) {
          return sendError(c, e, cors);
        }
      });
    },
  };
}
