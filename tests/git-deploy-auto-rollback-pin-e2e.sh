#!/usr/bin/env bash
# Regression pin: the auto-rollback monitor of a Git deploy must pick a target the agent can
# redeploy, and must tell somebody when it cannot roll back.
#
# BUG: the monitor took the newest successful history row with a different tag, so a compose row
# ('compose') or an untagged one became the target (the agent accepts only dockpanel-git-* tags) and
# hid an older usable image. A failed rollback deploy, or no target at all, ended the monitor with
# no notification: the container was down and nobody was told.
#
# SOURCE pin, no running panel needed.   run: bash tests/git-deploy-auto-rollback-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/routes/git_deploys.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
[ -f "$F" ] || { bad "missing $F"; exit 1; }

grep -q 'let prev = auto_rollback_target(candidates);' "$F" && ok "the monitor picks its target through auto_rollback_target" || bad "the monitor no longer uses auto_rollback_target"
body=$(grep -A4 'fn auto_rollback_target' "$F")
grep -q 'rollback_refusal("success"' <<<"$body" && ok "the target filter is the manual rollback's own refusal rule" || bad "the target filter drifted from rollback_refusal"
grep -q 'Auto-rollback failed:' "$F" && ok "a failed rollback deploy raises a notification" || bad "a failed rollback deploy is silent again"
grep -q 'no earlier image to roll back to' "$F" && ok "a crash with no earlier image raises a notification" || bad "a crash with no earlier image is silent again"

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
