#!/usr/bin/env node
// Print the bind link for a seed-derived (Workers) webhook.
//
// Usage: printf "%s" "$SEED" | node scripts/bind-link.mjs https://<worker>.workers.dev
//
// The seed comes on stdin, never as an argument, so it does not appear in the
// process list. ensure-seed.sh calls this right after it creates a seed, so the
// first deploy prints the link. The derivation must match bindToken.ts and
// seedDerived.ts; test/scripts/bind-link.test.ts checks that.

import { realpathSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

const INFO_ENCRYPTION_KEY = "tv-webhook:encryption-key:v1";
const INFO_BIND_TOKEN = "tv-webhook:bind-token:v1";

async function hkdf(input, info, length) {
  const key = await crypto.subtle.importKey("raw", input, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(info) },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}

/** The bind token that a webhook with this seed expects (no TV_BIND_TOKEN). */
export async function bindTokenFromSeed(seed) {
  const encryptionKey = await hkdf(new TextEncoder().encode(seed), INFO_ENCRYPTION_KEY, 32);
  return Buffer.from(await hkdf(encryptionKey, INFO_BIND_TOKEN, 18)).toString("base64url");
}

async function main() {
  const base = process.argv[2];
  if (!base) {
    console.error("usage: printf '%s' \"$SEED\" | node scripts/bind-link.mjs <webhook-url>");
    process.exit(2);
  }
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const seed = Buffer.concat(chunks).toString("utf8").trim();
  if (!seed) {
    console.error("bind-link: no seed on stdin");
    process.exit(2);
  }
  const qs = new URLSearchParams({ token: await bindTokenFromSeed(seed) });
  console.log(`${base.replace(/\/$/, "")}/bind?${qs.toString()}`);
}

// Run main() only when node runs this file, not when a test imports it. Compare
// real paths as file URLs, so a path with a space, a non-ASCII character or a
// symlink still matches.
const invoked = process.argv[1] ? pathToFileURL(realpathSync(process.argv[1])).href : "";
if (invoked === pathToFileURL(realpathSync(fileURLToPath(import.meta.url))).href) await main();
