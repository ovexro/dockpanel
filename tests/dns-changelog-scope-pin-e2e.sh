#!/usr/bin/env bash
# Regression pin (audit zone 5): the DNS changelog of a zone only returns the caller's own
# activity rows. Two admins may hold a zone with the same domain (unique per domain+server), and
# the query matched on domain alone: admin B read admin A's email + record details. Measured
# with two admins before the fix.
#   run: bash tests/dns-changelog-scope-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/routes/dns.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

body=$(awk 'index($0,"pub async fn dns_changelog("){g=1} g{print} g&&/^}/{exit}' "$F")
grep -q "target_name = \$1 AND user_id = \$2" <<<"$body" && ok "the changelog query is scoped to the caller's user_id" || bad "the changelog query matches on the domain alone"
grep -q "\.bind(claims\.sub)" <<<"$body" && ok "the caller id is bound" || bad "the caller id is not bound"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
