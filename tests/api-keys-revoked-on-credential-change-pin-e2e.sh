#!/usr/bin/env bash
# Regression pin (audit zone 7): a dp_ API key is authorized from `api_keys`, not from the JWT session
# blacklist, so a password reset / change or a 2FA reset left every key (10-year lifetime) alive: an
# intruder who minted a key with a stolen password kept access after the owner cut them off.
# Measured live (probe: ~/work/tools/dockpanel-audit/apikey_reset.py): all three left the key at 200 before.
#   run: bash tests/api-keys-revoked-on-credential-change-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
R="$REPO/panel/backend/src/routes"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
has() { grep -q -- "$1" "$2" && ok "$3" || bad "$3"; }
count() { local n; n=$(grep -c -- "$1" "$2"); [ "$n" -ge "$3" ] && ok "$4" || bad "$4 (found $n, want >= $3)"; }

has "pub async fn revoke_user_api_keys" "$R/auth.rs" "helper deletes a user's keys, sparing the one in use"
has "revoke_user_api_keys(&state, user.id, None)" "$R/auth.rs" "self-service password reset deletes every key"
has "revoke_user_api_keys(&state, claims.sub, claims.key_id)" "$R/auth.rs" "change-password deletes the other keys"
count "revoke_user_api_keys(&state, id, None)" "$R/users.rs" 3 "admin update(password) / reset-password / reset-2fa delete keys"
has "revoke_user_api_keys(&state, id, None)" "$R/reseller_dashboard.rs" "reseller password reset deletes keys"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
