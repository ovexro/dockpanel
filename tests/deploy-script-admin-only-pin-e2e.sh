#!/usr/bin/env bash
#
# Regression pin: a deploy script only runs for a site an administrator owns.
# The agent runs the script as root, and any panel account can own a site, so a
# regular account that could set one was root on the server.
#
#   1. the helper answers from the site OWNER's role and fails closed
#   2. saving a deploy script is refused unless the owner is an administrator
#   3. the refusal comes before the script is validated or stored
#   4. a deployment never forwards the stored script without the same check
#      (covers the manual trigger and the webhook, which share execute_deploy)
#   5. the agent body is built from the checked value, not from the config
#   6. negative control: the detector fails on the real defect
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

SRC=${DEPLOY_SRC:-panel/backend/src/routes/deploy.rs}
[ -f "$SRC" ] || { echo "missing $SRC"; exit 1; }

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}
has() { grep -qE -- "$2" <<<"$1"; }
line() { grep -nE -- "$2" <<<"$1" | head -1 | cut -d: -f1; }

CODE=$(code_of "$SRC")
HELPER=$(awk '/^pub\(crate\) async fn site_owner_is_admin/,/^}/' <<<"$CODE")
SET=$(awk '/^pub async fn set_config/,/^}/' <<<"$CODE")
EXEC=$(awk '/^async fn execute_deploy/,/^}/' <<<"$CODE")

# A request body forwards the raw stored script to the agent.
forwards_raw_script() { grep -qE '"deploy_script": *if config\.deploy_script' <<<"$1"; }

echo "1. the owner check"
if has "$HELPER" "u\.role = 'admin'" && has "$HELPER" 'JOIN users u ON u\.id = s\.user_id' \
   && has "$HELPER" 'unwrap_or\(false\)'; then
  ok "answers from the owner's role; an error or a missing row is 'not admin'"
else bad "the owner check is missing or does not fail closed"; fi

echo "2. saving a script"
if has "$SET" 'site_owner_is_admin\(&state\.db, id\)' && has "$SET" 'StatusCode::FORBIDDEN'; then
  ok "set_config refuses a script for a non-admin-owned site"
else bad "set_config does not gate the script on the owner"; fi

echo "3. refused before validation and storage"
if [ -n "$(line "$SET" 'site_owner_is_admin')" ] \
   && [ "$(line "$SET" 'site_owner_is_admin')" -lt "$(line "$SET" 'is_safe_shell_command')" ] \
   && [ "$(line "$SET" 'site_owner_is_admin')" -lt "$(line "$SET" 'INSERT INTO deploy_configs')" ]; then
  ok "the gate runs before the word filter and the INSERT"
else bad "the gate does not come first"; fi

echo "4. running a deployment"
if has "$EXEC" 'site_owner_is_admin\(db, site_id\)' && has "$EXEC" 'script_blocked'; then
  ok "execute_deploy re-checks the owner (a script saved earlier is not trusted)"
else bad "execute_deploy trusts the stored script"; fi

echo "5. the agent body"
if forwards_raw_script "$EXEC"; then bad "an agent body still forwards config.deploy_script directly"
else ok "both agent bodies use the checked value"; fi

echo "6. negative control"
OLD='"deploy_script": if config.deploy_script.is_empty() { None } else { Some(&config.deploy_script) },'
if forwards_raw_script "$OLD"; then ok "the detector flags the old raw forward"
else bad "the detector missed the defect it exists for"; fi

echo
echo "deploy-script-admin-only: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
