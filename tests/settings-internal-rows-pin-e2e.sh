#!/usr/bin/env bash
# Regression pin (audit zone 4): the settings list and the config export do not return the
# panel's own `terminal_share_*` rows (up to 500 KB of one admin's terminal output each).
# Measured with two admins before the fix: admin A read admin B's share through both routes.
#   run: bash tests/settings-internal-rows-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/routes/settings.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

grep -q "NOT_INTERNAL_ROW: &str = \"key NOT LIKE 'terminal" "$F" && ok "one predicate names the terminal_share rows" || bad "NOT_INTERNAL_ROW is missing"
for fn in list export_config; do
  body=$(awk -v f="pub async fn $fn(" 'index($0,f){g=1} g{print} g&&/^}/{exit}' "$F")
  grep -q 'FROM settings WHERE {NOT_INTERNAL_ROW}' <<<"$body" && ok "$fn leaves the internal rows out" || bad "$fn reads the whole settings table"
done
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
