// Credential-ticket verification (credential_tickets.py + auth.py:109-162).
//
// Ticket format:  `${base64url(compact_json)}.${hex_hmac}`
// The signature is HMAC-SHA256 over the base64url payload STRING (not the
// decoded bytes). Verification recomputes over that same string, constant-time
// compares, then re-pads + decodes the payload, checks expiry, and guards the
// nonce against replay.

import {
  base64UrlDecode,
  base64UrlEncodeNoPad,
  type Bytes,
  constantTimeEqual,
  fromUtf8,
  utf8,
} from "../crypto/encoding.ts";
import { hmacSha256Hex } from "./hmac.ts";
import { ticketExpired, ticketInvalid } from "./errors.ts";
import type { TicketPayload } from "./types.ts";
import type { ReplayGuard } from "../../runtime/context.ts";

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * Sign a ticket. The webhook only ever *verifies* TV-issued tickets in
 * production; this exists for tests and to keep the sign/verify pair colocated.
 * `JSON.stringify` emits compact JSON (no spaces), matching TV's
 * `separators=(",",":")`.
 */
export async function signTicket(secret: Bytes, payload: TicketPayload): Promise<string> {
  const payloadB64 = base64UrlEncodeNoPad(utf8(JSON.stringify(payload)));
  const sig = await hmacSha256Hex(secret, utf8(payloadB64));
  return `${payloadB64}.${sig}`;
}

/**
 * Verify a ticket's signature, expiry, and nonce. Throws a WebhookError on any
 * failure; returns the decoded payload on success.
 */
export async function verifyTicket(
  ticket: string,
  secret: Bytes,
  replay: ReplayGuard,
  nonceTtlSeconds?: number,
): Promise<TicketPayload> {
  const payload = await verifyTicketSignature(ticket, secret);
  await consumeTicketNonce(payload, replay, nonceTtlSeconds);
  return payload;
}

/**
 * CPU-only half of `verifyTicket`: signature, decode, expiry and nonce shape.
 * No I/O, so callers can run the nonce check (`consumeTicketNonce`) alongside
 * other reads once every signature has verified. The payload it returns is NOT
 * yet replay-checked and must not be acted on until `consumeTicketNonce` passes.
 */
export async function verifyTicketSignature(ticket: string, secret: Bytes): Promise<TicketPayload> {
  const parts = ticket.split(".");
  if (parts.length !== 2) throw ticketInvalid("Malformed ticket");
  const payloadB64 = parts[0]!;
  const providedSig = parts[1]!;

  const expected = await hmacSha256Hex(secret, utf8(payloadB64));
  if (!constantTimeEqual(expected, providedSig)) {
    throw ticketInvalid("HMAC signature verification failed");
  }

  let payload: TicketPayload;
  try {
    payload = JSON.parse(fromUtf8(base64UrlDecode(payloadB64))) as TicketPayload;
  } catch {
    throw ticketInvalid("Failed to decode ticket payload");
  }

  // A missing exp counts as expired. A non-numeric exp compares as NaN, and
  // NaN < now is false, so refuse it outright.
  if (payload.exp !== undefined && !Number.isInteger(payload.exp)) {
    throw ticketInvalid("Ticket exp must be an integer");
  }
  if ((payload.exp ?? 0) < nowSeconds()) {
    throw ticketExpired("Ticket has expired");
  }

  // Absent, empty, or non-string nonce is rejected — TV always sends a string
  // nonce, and a nonce-less ticket cannot be replay-guarded. A tampered payload
  // with a non-string nonce must yield a controlled ticket_invalid (401), not a
  // runtime throw downstream in checkNonce (500).
  const nonce = payload.nonce;
  if (typeof nonce !== "string" || !nonce) {
    throw ticketInvalid("Ticket is missing required nonce");
  }
  return payload;
}

/**
 * Record the ticket's nonce; throws if it was already used. Tickets that live
 * longer than the default 2-minute nonce window (the OAuth state ticket lives
 * 10 minutes) pass a TTL that covers their whole life.
 */
export async function consumeTicketNonce(
  payload: TicketPayload,
  replay: ReplayGuard,
  nonceTtlSeconds?: number,
): Promise<void> {
  if (await replay.checkNonce(payload.nonce as string, nonceTtlSeconds)) {
    throw ticketInvalid("Ticket nonce already used (replay)");
  }
}
