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
# The link works until the first bind. By default it is printed only on Workers
# Builds (WORKERS_CI=1, a log only the account can read) or to a terminal, never
# to another CI's log, which other people may read. TV_BIND_PRINT_LINK=true or
# =false overrides that. With TV_BIND_TOKEN set on the worker, the derived link
# would not work, so the script prints no link.
bind_link_wanted() {
  case "${TV_BIND_PRINT_LINK:-}" in
    true) return 0 ;;
    false) return 1 ;;
  esac
  [ "${WORKERS_CI:-}" = "1" ] || [ -t 1 ]
}

put_new_seed() {
  seed=$(openssl rand -hex 32)
  printf "%s" "$seed" | wrangler secret put TV_WEBHOOK_SEED $name_arg
  if printf "%s" "$secrets" | grep -q '"TV_BIND_TOKEN"' || grep -q '^[[:space:]]*TV_BIND_TOKEN[[:space:]]*=' wrangler.toml 2>/dev/null; then
    echo "ensure-seed: TV_BIND_TOKEN is set on the worker. Use that value as the bind token."
  elif ! bind_link_wanted; then
    echo "ensure-seed: bind link not printed (not Workers Builds or a terminal). Open /bind and take the token from the worker's logs, or set TV_BIND_PRINT_LINK=true."
  elif [ -n "${WEBHOOK_URL:-}" ] && command -v node >/dev/null 2>&1; then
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
secrets=$(wrangler secret list $name_arg 2>/dev/null || true)
if printf "%s" "$secrets" | grep -q '"TV_WEBHOOK_SEED"'; then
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
