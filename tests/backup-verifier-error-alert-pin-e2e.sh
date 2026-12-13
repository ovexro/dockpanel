#!/usr/bin/env bash
# Regression pin: a backup verification that ERRORS (agent timeout, restore refused) must alert
# like one whose checks failed.
#
# BUG: verify_one recorded status 'failed' for an errored run but only logged it. The driving
# queries skip any backup that already has a verification row, so the backup was never retried and
# nobody was told: the one case where the verifier could not read the backup was the silent one.
#
# SOURCE pin, no running panel needed.   run: bash tests/backup-verifier-error-alert-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/services/backup_verifier.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
[ -f "$F" ] || { bad "missing $F"; exit 1; }

n=$(grep -c 'backup_verification_failed' "$F")
[ "$n" -eq 1 ] && ok "one alert site (the shared helper)" || bad "expected the alert type once, found $n"
n=$(grep -c 'notify_verification_failed(' "$F")
[ "$n" -eq 3 ] && ok "helper defined once and called from the failed-check and the error arm" || bad "expected 1 definition + 2 calls, found $n"
err=$(awk '/let err_msg = e.to_string\(\)/{g=1} g{print} g&&/^        }/{exit}' "$F")
grep -q 'notify_verification_failed' <<<"$err" && ok "the error arm alerts" || bad "the error arm does not alert"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
