// Runtime context: the per-runtime bundle of adapters + config that the
// runtime-neutral core and feature modules are built against. `node.ts` and
// `worker.ts` each construct one of these from their own adapters and hand it
// to `createApp()`.

import type { Bytes } from "../core/crypto/encoding.ts";

/** Fixed set of storage collections the TV control plane reads/writes. */
export const KNOWN_COLLECTIONS = [
  "tokens",
  "proxy_configs",
  "audit",
  "vault_config",
] as const;

export type Collection = (typeof KNOWN_COLLECTIONS)[number];

/**
 * Internal collection holding one-time bind codes (see the exchange module).
 * Defined here — not just as a literal in exchange.ts — so it is registered in
 * `INTERNAL_COLLECTIONS` and every storage adapter provisions it. The FS adapter
 * rejects writes to collections it didn't provision, so an omission here breaks
 * the bind flow on the Node runtime (D1 accepts arbitrary collections and hid it).
 */
export const BIND_CODES_COLLECTION = "_bind_codes";

/**
 * Internal collections the webhook persists for its own bookkeeping (the durable
 * bind-state flag, schema version, and one-time bind codes). These are
 * deliberately NOT part of `KNOWN_COLLECTIONS`, so the agent-facing `/v1/storage`
 * endpoint — which gates on `isKnownCollection` — never exposes them. Storage
 * adapters must still initialize them so internal reads/writes work on every
 * runtime.
 */
export const INTERNAL_COLLECTIONS = ["meta", BIND_CODES_COLLECTION, "_nonces"] as const;

/** Internal collection of used ticket nonces (see adapters/replay/stored.ts). */
export const NONCE_COLLECTION: (typeof INTERNAL_COLLECTIONS)[number] = "_nonces";

/** Every collection an adapter must provision: agent-facing plus internal. */
export const ALL_COLLECTIONS = [
  ...KNOWN_COLLECTIONS,
  ...INTERNAL_COLLECTIONS,
] as const;

/** A stored document is an opaque JSON object keyed by string. */
export type StoredDocument = Record<string, unknown>;

/** Static configuration, identical shape across runtimes. */
export interface WebhookConfig {
  /** Protocol version advertised at /v1/exchange and /v1/health. */
  version: string;
  /** Max clock skew (seconds) tolerated on request timestamps. */
  timestampTolerance: number;
  /** Token Vault frontend origin, used to build the bind/register URL. */
  tokenvaultFrontendUrl: string;
  /** This webhook's own public URL (for the register-URL flow). */
  externalUrl?: string;
  /**
   * Admin secret that gates re-binding after the first successful exchange.
   * Set via TV_ADMIN_SECRET. When absent, a bound webhook is fully sealed —
   * no re-bind is possible until the secret is configured.
   */
  adminSecret?: string;
  /**
   * Token that /bind and /v1/register-url require before the first bind. Set
   * via TV_BIND_TOKEN. When absent, the webhook derives one from its
   * encryption key (bindToken.ts) and logs the bind link for the operator.
   */
  bindToken?: string;
  /**
   * Register the legacy `tv-refresh` module (and advertise the capability).
   * Set via TV_REFRESH_ENABLED=true; absent/anything else leaves it off.
   */
  tvRefreshEnabled?: boolean;
  /**
   * Client IPs that must be rejected on the credential + store endpoints.
   * Token Vault's own server egress IP belongs here: a real ticket replayed
   * from TV's IP must NOT yield a credential (TV stays zero-knowledge).
   */
  denyIps: string[];
  /** Origins rejected on the credential + store endpoints. */
  denyOrigins: string[];
  /**
   * Best-effort per-isolate token bucket over all endpoints, keyed by client
   * IP. Set via TV_RATE_LIMIT_PER_MINUTE; absent/0 disables. This bounds
   * damage from a runaway client between CF rate-limiting-rule evaluations
   * (and is the only limiter on Node) — the durable defense on Workers is a
   * Cloudflare rate-limiting rule, see wrangler.toml.
   */
  rateLimit?: { maxPerMinute: number };
  /**
   * OAuth client credentials the webhook owns, keyed by lower-cased provider
   * name (e.g. "github", "google"). The refresh-notify path reads the
   * `clientSecret` from HERE and NEVER from the request's refresh hint — the
   * Python reference's bug (refresh.py:246 trusts the hint) is fixed by this.
   */
  oauthProviders?: Record<string, OAuthProviderConfig>;
  /**
   * The scheduled refresh renews an own-app OAuth token once it expires
   * within this many seconds (OAUTH_REFRESH_WINDOW_SECONDS; default 1200).
   */
  refreshWindowSeconds?: number;
  /**
   * Delete audit events older than this many days (AUDIT_RETENTION_DAYS).
   * Absent or 0 keeps every event.
   */
  auditRetentionDays?: number;
  /** Request-body cap in bytes before authentication (TV_MAX_BODY_BYTES; default 1 MiB). */
  maxBodyBytes?: number;
  /** Cap for /v1/proxy (TV_MAX_PROXY_BODY_BYTES; default 16 MiB). */
  maxProxyBodyBytes?: number;
  /**
   * Origins /v1/proxy may send a credential to, by service name ("*" = every
   * service). Set via TV_PROXY_ALLOWED_ORIGINS; absent = no allowlist.
   */
  proxyAllowedOrigins?: Readonly<Record<string, readonly string[]>>;
  /** Let /v1/proxy call private addresses (TV_PROXY_ALLOW_PRIVATE=true; default off). */
  proxyAllowPrivate?: boolean;
}

/** Locally-provisioned OAuth client credentials for autonomous refresh. */
export interface OAuthProviderConfig {
  /** OAuth client secret — sourced locally, never from the TV-supplied hint. */
  clientSecret: string;
  /** Client ID; falls back to the refresh hint when omitted. */
  clientId?: string;
  /**
   * Token endpoint. Optional for google/github/spotify (built in). For any
   * other provider it is required: the client secret is only ever sent to this
   * URL or a built-in one, never to a URL a request or hint names.
   */
  tokenUrl?: string;
  /** Authorize endpoint, for a provider outside the built-in table (oauth-callback). */
  authorizeUrl?: string;
  /**
   * Extra authorize-URL parameters (e.g. `{"audience": "…", "prompt": "consent"}`),
   * added to the built-in ones. They never replace the parameters the webhook
   * sets itself (response_type, client_id, redirect_uri, state, PKCE).
   */
  authorizeParams?: Record<string, string>;
  /**
   * How to send the client secret to the token endpoint: in the form body
   * (`client_secret_post`, the default) or as HTTP Basic (`client_secret_basic`,
   * the built-in default for spotify).
   */
  tokenAuthMethod?: "client_secret_post" | "client_secret_basic";
}

/**
 * Owns the webhook's key material. The control plane never sees any of it.
 *
 * - `fileSecret` (Node): generates + persists keys to disk on first run.
 * - `seedDerived` (Worker): HKDF-derives keys in memory from `TV_WEBHOOK_SEED`,
 *   stable across redeploys, never persisted.
 */
export interface SecretProvider {
  /** True once key material exists (always true for seed-derived). */
  isConfigured(): Promise<boolean>;
  /** Shared HMAC secret (raw bytes) used for request + ticket signatures. */
  hmacSecret(): Promise<Bytes>;
  /** AES-256 key (raw bytes) used to encrypt credentials at rest. */
  encryptionKey(): Promise<Bytes>;
  /** Stable opaque webhook identifier. */
  webhookId(): Promise<string>;
  /** Hex SHA-256 of the HMAC secret — published in the register URL, verified by TV. */
  hmacSecretHash(): Promise<string>;
  /**
   * Where the active key material comes from, for the bind-page security UX:
   * `secret` (hardened, write-only Secret), `stored` (convenience, seed in a
   * runtime-writable store), or `none` (not configured yet). Optional.
   */
  source?(): Promise<"secret" | "stored" | "none">;
  /**
   * Generate + persist key material if none exists, for one-click setup. Returns
   * whether it created any (false if already configured — existing material is
   * never overwritten, since rotating it would break an existing bind). Optional:
   * providers that require out-of-band provisioning (e.g. a Workers Secret) omit
   * it, and callers must feature-detect before offering a "generate" action.
   */
  provision?(): Promise<{ created: boolean }>;
}

export interface ListOptions {
  limit?: number;
  after?: string;
  since?: string;
  filters?: Record<string, unknown>;
}

/**
 * Low-level key-value storage, swapped per runtime (fs on Node / D1 on Workers). It is
 * deliberately dumb: list-response *shaping* (meta-only projection, sensitive
 * field stripping, audit handling, pagination) lives in the storage module so
 * the security-critical filter cannot diverge between adapters.
 */
export interface StorageAdapter {
  get(collection: string, key: string): Promise<StoredDocument | null>;
  set(collection: string, key: string, data: StoredDocument): Promise<void>;
  delete(collection: string, key: string): Promise<void>;
  /**
   * Atomic insert-if-absent: true if written, false if the key already existed.
   * Optional: callers fall back to read-then-set.
   */
  setIfAbsent?(collection: string, key: string, data: StoredDocument): Promise<boolean>;
  /**
   * Conditional write: replace the document only if the stored one is still
   * `expected` (the object this process read). False, with nothing written, if
   * it was deleted or replaced since: a refresh must not resurrect or overwrite
   * it. Optional: callers fall back to an unconditional `set`.
   */
  setIfUnchanged?(collection: string, key: string, expected: StoredDocument, data: StoredDocument): Promise<boolean>;
  /** All [key, document] pairs in a collection (unshaped). */
  entries(collection: string): Promise<Array<[string, StoredDocument]>>;
  /**
   * Number of documents in a collection, without loading them. With `since`,
   * only documents whose timestamp field is >= it (see `TimeQuery`).
   */
  count(collection: string, opts?: Pick<TimeQuery, "since" | "timestampField">): Promise<number>;
  /**
   * Newest-first window of a collection, ordered and limited by the store
   * (no full load). Optional: callers fall back to `entries` when absent.
   */
  list?(collection: string, opts: TimeQuery): Promise<Array<[string, StoredDocument]>>;
  /**
   * Delete documents whose timestamp field is a string older than `olderThan`
   * (documents without one are kept). Returns the number deleted. Optional.
   */
  prune?(collection: string, olderThan: string, timestampField: string): Promise<number>;
}

/** Newest-first query over a collection's documents, ordered by a string timestamp field. */
export interface TimeQuery {
  /** Max documents to return. */
  limit?: number;
  /** Only documents with timestamp strictly older than this. */
  before?: string;
  /**
   * Tie-break for `before`: also return documents whose timestamp equals
   * `before` and whose key sorts below this one. Ignored without `before`.
   */
  beforeKey?: string;
  /** Only documents with timestamp >= this. */
  since?: string;
  /** JSON field holding the ISO timestamp (letters/underscore only). Default "timestamp". */
  timestampField?: string;
}

/**
 * Replay protection for request IDs and ticket nonces. Each call records the
 * value and reports whether it had already been seen (within its TTL window).
 */
export interface ReplayGuard {
  /** TTL ~10 min. Returns true if this request ID was already used. */
  checkRequestId(id: string): Promise<boolean>;
  /**
   * TTL ~2 min by default, or `ttlSeconds` for tickets that live longer (the
   * OAuth state ticket). Returns true if this ticket nonce was already used.
   */
  checkNonce(nonce: string, ttlSeconds?: number): Promise<boolean>;
}

/** Everything a module needs at request time. */
export interface RuntimeContext {
  config: WebhookConfig;
  secrets: SecretProvider;
  storage: StorageAdapter;
  replay: ReplayGuard;
  /** Set by createApp: the un-wrapped adapter beneath the legacy-TOTP healing layer in `storage`. */
  rawStorage?: StorageAdapter;
  /**
   * Addresses a host name resolves to, on runtimes that can ask (Node). Used to
   * refuse a /v1/proxy upstream whose name points at a private address.
   */
  resolveHost?: (hostname: string) => Promise<string[]>;
}
