#!/usr/bin/env bash
# Regression pins (GH #192): the scheduled backup verifier must drain its backlog.
#
# BUG: every 6 h the verifier took a FIXED 3 site + 3 database + 2 volume backups
# (newest first). A policy that writes more than that per 6 h grew an unverified
# backlog without bound; the older rows aged out of the 7-day window never checked.
#
# SOURCE pins, no running panel needed.   run: bash tests/backup-verifier-drain-pin-e2e.sh
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/services/backup_verifier.rs"

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

[ -f "$F" ] || { bad "missing $F"; exit 1; }

echo "── 1. no fixed per-tick row cap ──"
if grep -nE 'ORDER BY .* LIMIT [0-9]+"' "$F" >/dev/null; then
  bad "a driving query still has a literal LIMIT: $(grep -nE 'ORDER BY .* LIMIT [0-9]+"' "$F")"
else
  ok "no literal LIMIT in a driving query"
fi

echo "── 2. each type drains in bounded batches ──"
for t in site db vol; do
  if grep -q "${t}_seen" "$F" && [ "$(grep -c "${t}_seen" "$F")" -ge 3 ]; then
    ok "$t backups: batch loop with an exclusion list"
  else
    bad "$t backups: no batch loop with an exclusion list"
  fi
done
n=$(grep -c 'LIMIT \$2' "$F")
[ "$n" -eq 3 ] && ok "3 driving queries bind LIMIT \$2" || bad "expected 3 queries with LIMIT \$2, found $n"
n=$(grep -c '<> ALL(\$1)' "$F")
[ "$n" -eq 3 ] && ok "3 driving queries exclude ids already tried this tick" || bad "expected 3 exclusions, found $n"
grep -q 'for _ in 0..MAX_BATCHES_PER_TICK' "$F" && ok "the drain is bounded per tick" || bad "no per-tick bound"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
