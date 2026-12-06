#!/usr/bin/env bash
# Regression pin: cloning a site must not send a document root the agent refuses,
# and the agent must validate the root before it writes anything.
#   run: bash tests/site-clone-root-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SITES="$REPO/panel/backend/src/routes/sites.rs"
NGINX="$REPO/panel/agent/src/routes/nginx.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

body=$(awk '/fn clone_site/{f=1} f' "$SITES" | awk '/let mut nginx_body = serde_json::json!\(\{/{g=1} g{print} /\}\);/{if(g)exit}')
[ -n "$body" ] && ok "found the clone nginx body" || bad "clone nginx body not found"
if printf '%s' "$body" | grep -q '"root"'; then bad "clone sends a root (agent refuses a bare /var/www)"; else ok "clone sends no root"; fi

put=$(awk '/^async fn put_site/{f=1} f' "$NGINX")
v=$(printf '%s\n' "$put" | grep -n 'document_root_is_allowed' | head -1 | cut -d: -f1)
w=$(printf '%s\n' "$put" | grep -n 'std::fs::write(&tmp_path' | head -1 | cut -d: -f1)
a=$(printf '%s\n' "$put" | grep -n 'create_app_service' | head -1 | cut -d: -f1)
[ -n "$v" ] && [ -n "$w" ] && [ -n "$a" ] && [ "$v" -lt "$a" ] && [ "$v" -lt "$w" ] \
  && ok "root is validated before the app unit and the vhost are written" \
  || bad "root validation is not ahead of the writes (v=$v a=$a w=$w)"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
