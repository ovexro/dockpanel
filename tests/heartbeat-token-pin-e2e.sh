#!/usr/bin/env bash
# Regression pin (audit zone 6): every write path of a heartbeat monitor stores a ping secret.
# create/update/import left heartbeat_token NULL (only a one-off 2026-03 migration filled it) and the
# UI showed the literal "ping" as the token, so every heartbeat monitor made since answered 401
# to its cron job and alerted "down" for good. Measured on a live backend before the fix.
#   run: bash tests/heartbeat-token-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
M="$REPO/panel/backend/src/routes/monitors.rs"
S="$REPO/panel/backend/src/routes/settings.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
fn() { awk -v n="$2" 'index($0,n){g=1} g{print} g&&/^}/{exit}' "$1"; }

body=$(fn "$M" "pub async fn create("); grep -q "new_heartbeat_token" <<<"$body" && ok "create sets the token" || bad "create leaves heartbeat_token NULL"
body=$(fn "$M" "pub async fn update("); grep -q "COALESCE(heartbeat_token, \$14)" <<<"$body" && ok "update gives a switched monitor a token and keeps an existing one" || bad "update does not set a token"
grep -q "new_heartbeat_token" "$S" && ok "import sets the token" || bad "import leaves heartbeat_token NULL"
body=$(fn "$M" "pub async fn heartbeat("); grep -q "ct_eq" <<<"$body" && ok "the ping compares the token in constant time" || bad "the ping compares with !="
grep -q "heartbeat/{m.id}/{m.heartbeat_token}" "$REPO/panel/frontend/src/pages/Monitors.tsx" && ok "the UI shows the real token" || bad "the UI shows a placeholder token"
ls "$REPO"/panel/backend/migrations/*heartbeat_token_backfill.sql >/dev/null 2>&1 && ok "migration backfills the NULL tokens" || bad "no backfill migration"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
