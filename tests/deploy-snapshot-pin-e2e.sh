#!/usr/bin/env bash
# Regression pins: a failed site deploy puts back the copy taken just before it.
#
# BUG (reproduced 2027-01-01 with a real panel and agent): the pre-deploy archive got no
# row in `backups`, and the auto-rollback restored the newest ROW, so a failed deploy
# overwrote the site with whatever was backed up last, however long ago. The archives
# were never listed or deleted. Git Deploy asked for the same archive of a domain that
# has no site folder, was refused every time, and showed the step as done.
#
# SOURCE pins, no running panel needed.   run: bash tests/deploy-snapshot-pin-e2e.sh

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

SRC=${DEPLOY_SRC:-panel/backend/src/routes/deploy.rs}
GIT_SRC=${GIT_DEPLOY_SRC:-panel/backend/src/routes/git_deploys.rs}
[ -f "$SRC" ] && [ -f "$GIT_SRC" ] || { echo "missing $SRC or $GIT_SRC"; exit 1; }

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}
CODE=$(code_of "$SRC")
GIT_CODE=$(code_of "$GIT_SRC")
EXEC=$(awk '/^async fn execute_deploy/,/^}/' <<<"$CODE")
SETTLE=$(awk '/^async fn settle_snapshot/,/^}/' <<<"$CODE")

if [ -n "$EXEC" ] && [ -n "$SETTLE" ]; then ok "execute_deploy and settle_snapshot are found"
else bad "execute_deploy or settle_snapshot is gone: re-scope this pin"; fi

if [ -n "$EXEC" ] && ! grep -q 'FROM backups' <<<"$EXEC"; then
  ok "a deploy does not pick its rollback archive from the backup records"
else bad "execute_deploy reads the backups table again: a failed deploy may restore an old backup"; fi

if grep -Eq 'if config\.atomic_deploy \{ *None' <<<"$(tr -s ' \n' ' ' <<<"$EXEC")"; then
  ok "an atomic deploy takes no copy and restores nothing"
else bad "an atomic deploy takes a copy: a failed one would write over the live site"; fi

if grep -q 'matches!(e, AgentError::Status(..))' <<<"$EXEC"; then
  ok "nothing is restored unless the agent answered"
else bad "a deploy without an answer may be restored over while the agent still writes"; fi

guard=$(grep -n 'FROM backups WHERE site_id = \$1 AND filename = \$2' <<<"$SETTLE" | cut -d: -f1 | head -1)
remove=$(grep -n 'agent\.delete(' <<<"$SETTLE" | cut -d: -f1 | head -1)
if [ -n "$guard" ] && [ -n "$remove" ] && [ "$guard" -lt "$remove" ]; then
  ok "the copy is deleted only after checking that no backup record points to it"
else bad "the pre-deploy copy is deleted without checking the backup records"; fi

if [ -n "$GIT_CODE" ] && ! grep -q '"/backups/' <<<"$GIT_CODE"; then
  ok "Git Deploy asks for no site backup (its domain has no site folder)"
else bad "Git Deploy asks the agent for a site backup that is always refused"; fi

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
