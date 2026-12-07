#!/bin/sh
# Ensure TV_WEBHOOK_SEED exists as a Worker Secret.
#
# Idempotent: it generates a fresh 32-byte seed ONLY when none is set. Re-running
# it (Workers Builds runs on every push) therefore never rotates an existing seed
# — rotating would change the derived HMAC secret and break the Token Vault bind.
#
# Requires wrangler to be authenticated with permission to read + set Worker
# secrets (Workers Scripts: Edit):
#   - Workers Builds / CI: set a CLOUDFLARE_API_TOKEN build variable with that scope.
#   - Locally: `wrangler login` is enough.
# Targets the script named in wrangler.toml; override with WORKER_NAME.
#
# Note: `wrangler secret put` targets an EXISTING script, so run this AFTER a
# `wrangler deploy` (see deploy.sh). Setting the secret rolls a new version that
# includes it.
set -eu

# Create a seed, store it as the Secret, and print the bind link. Before the
# first bind, /bind asks for the bind token, which is derived from the seed
# (src/modules/bindToken.ts), so the first deploy log carries the link. The
# seed stays in this shell and goes to wrangler and node on stdin only.
# The link works until the first bind. If other people can read your build
# log, set TV_BIND_PRINT_LINK=false and take the token from the worker's logs.
put_new_seed() {
  seed=$(openssl rand -hex 32)
  printf "%s" "$seed" | wrangler secret put TV_WEBHOOK_SEED $name_arg
  if [ "${TV_BIND_PRINT_LINK:-true}" != "false" ] && [ -n "${WEBHOOK_URL:-}" ] && command -v node >/dev/null 2>&1; then
    link=$(printf "%s" "$seed" | node "$(dirname "$0")/bind-link.mjs" "$WEBHOOK_URL" || true)
    if [ -n "$link" ]; then
      echo "ensure-seed: bind link (open it to connect this webhook; it works until the first bind): $link"
    else
      echo "ensure-seed: could not make the bind link. Open /bind and take the token from the worker's logs."
    fi
  fi
  seed=""
}

name_arg=""
[ -n "${WORKER_NAME:-}" ] && name_arg="--name ${WORKER_NAME}"

# `secret list` prints a JSON array of {name,type}. If our key is already there,
# leave it untouched.
if wrangler secret list $name_arg 2>/dev/null | grep -q '"TV_WEBHOOK_SEED"'; then
  # The name existing is not proof of a value: the Deploy-to-Cloudflare
  # dashboard can create it EMPTY. Ask the live worker (its landing page
  # emits <!-- tv-seed:unset --> when the seed is missing or empty). Only an
  # unset seed is ever overwritten; a real one is never rotated.
  if [ -n "${WEBHOOK_URL:-}" ]; then
    i=0
    while [ $i -lt 6 ]; do
      body=$(curl -fsS -A "tv-ensure-seed/1.0" "$WEBHOOK_URL/" 2>/dev/null || true)
      if [ -n "$body" ]; then break; fi
      i=$((i+1)); sleep 3
    done
    if printf "%s" "$body" | grep -q "tv-seed:unset"; then
      echo "ensure-seed: TV_WEBHOOK_SEED exists but is EMPTY — replacing with a fresh 32-byte seed."
      put_new_seed
      echo "ensure-seed: done."
      exit 0
    fi
  fi
  echo "ensure-seed: TV_WEBHOOK_SEED already set — leaving as-is."
  exit 0
fi

echo "ensure-seed: TV_WEBHOOK_SEED not set — generating a 32-byte seed and storing it as a Secret."
put_new_seed
echo "ensure-seed: done."
