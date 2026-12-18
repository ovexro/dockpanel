#!/usr/bin/env bash
#
# Regression pin: the OWASP rule set of an installed WAF can be upgraded, but only by
# an explicit admin action and never without a way back.
#
# Before, `waf_rules::ensure` returned any rule set it found, so a box that installed the
# WAF on an older release kept its old rules for good (CRS 4.25.0 in the old download
# location while fresh installs got 4.25.2) and nothing showed the version.
#
#   1. the version is read from the rules themselves (the SecComponentSignature line)
#   2. upgrade() swaps only after a staged, checksummed download and has nginx parse AND
#      reload the new rules before it deletes the old ones; a refusal puts them back
#   3. nothing upgrades behind the admin's back: the only caller is the agent route that
#      the admin-only backend route proxies, and the UI offers it only when an upgrade exists
#   4. install-status carries the installed and the bundled version
#   5. the weekly check that watches upstream exists and reads the same pin
#   6. negative control: the ordering detector fails on a function that deletes first
#
# Pure source analysis: no box, no network, no build. The swap, the rollback and the
# legacy-directory move were run for real on throwaway VPS when this was written.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

RULES=${WAFUP_RULES_SRC:-panel/agent/src/services/waf_rules.rs}
AGENT_RT=${WAFUP_AGENT_ROUTE_SRC:-panel/agent/src/routes/service_installer.rs}
BACK_SYS=${WAFUP_BACKEND_SRC:-panel/backend/src/routes/system.rs}
BACK_MOD=${WAFUP_BACKEND_MOD_SRC:-panel/backend/src/routes/mod.rs}
UI=${WAFUP_UI_SRC:-panel/frontend/src/pages/Settings.tsx}
for f in "$RULES" "$AGENT_RT" "$BACK_SYS" "$BACK_MOD" "$UI" scripts/check-crs-pin.sh .github/workflows/crs-pin.yml; do
  [ -f "$f" ] || { echo "missing $f"; exit 1; }
done

# Text of one fn, comments stripped, from its signature to the next top-level item.
fn_body() { # file name
  awk -v n="$2" '
    $0 ~ "^(pub )?(async )?fn "n"\\(" { on=1 }
    on { sub(/\/\/.*$/, ""); print }
    on && /^}/ { exit }' "$1"
}
has() { grep -qE -- "$2" <<<"$1"; }
# The line number of the first/last line of $1 matching $2.
first_at() { grep -nE -- "$2" <<<"$1" | head -1 | cut -d: -f1; }
last_at()  { grep -nE -- "$2" <<<"$1" | tail -1 | cut -d: -f1; }

# An upgrade that deletes the old rules before nginx has accepted the new ones.
deletes_before_verdict() { # body of upgrade()
  local verdict final
  verdict=$(first_at "$1" 'nginx_accepts\(\)\.await')
  final=$(last_at "$1" 'remove_dir_all\(PREV_DIR\)')
  [ -z "$verdict" ] && return 0          # no nginx check at all
  [ -z "$final" ] && return 1            # nothing to delete: cannot be early
  [ "$final" -lt "$verdict" ]
}

UP=$(fn_body "$RULES" upgrade)

echo "1. the version comes from the rules themselves"
if has "$(cat "$RULES")" 'starts_with\("SecComponentSignature"\)' && has "$(cat "$RULES")" 'OWASP_CRS/'; then
  ok "version_in reads the SecComponentSignature directive"
else bad "the version is not read from SecComponentSignature"; fi

echo "2. the swap is staged, checked by nginx, and reversible"
[ -n "$UP" ] || bad "upgrade() not found in $RULES"
has "$UP" 'fetch_into\(staging\)' && ok "the new rules are downloaded into a staging directory (checksummed by fetch_into)" || bad "upgrade() does not stage through fetch_into"
has "$UP" 'installed_version\(&staging\.join\("tree"\)\)' && ok "the staged tree must report the bundled version before it is used" || bad "the staged tree's version is not checked"
has "$UP" 'nginx_accepts\(\)\.await' && ok "nginx parses and reloads the new rules (nginx_accepts)" || bad "upgrade() never asks nginx"
has "$UP" 'rename\(PREV_DIR, OWN_DIR\)' && ok "a refusal moves the old rules back into place" || bad "no way back for the in-place swap"
has "$UP" 'write_atomic\(path, body\)' && ok "a refusal restores the original site configs of a moved rule set" || bad "no way back for the moved rule set"
deletes_before_verdict "$UP" && bad "the old rules are deleted before nginx has accepted the new ones" || ok "the old rules are deleted only after nginx accepted the new ones"
has "$(fn_body "$RULES" nginx_accepts)" 'test_config\(\)' && has "$(fn_body "$RULES" nginx_accepts)" 'reload\(\)' && ok "nginx_accepts runs nginx -t and then the reload" || bad "nginx_accepts does not run both nginx -t and the reload"

echo "3. only an explicit admin action upgrades"
callers=$(grep -rn 'waf_rules::upgrade()' panel/agent/src --include=*.rs | grep -v '^panel/agent/src/services/waf_rules.rs' | wc -l)
[ "$callers" = 1 ] && ok "waf_rules::upgrade() has exactly one caller (the agent route)" || bad "waf_rules::upgrade() has $callers callers, expected 1"
has "$(grep -n 'services/upgrade/waf-rules' "$AGENT_RT")" 'post\(upgrade_waf_rules\)' && ok "the agent exposes POST /services/upgrade/waf-rules" || bad "agent route missing"
BH=$(fn_body "$BACK_SYS" upgrade_waf_rules)
has "$BH" 'AdminUser\(' && has "$BH" '"/services/upgrade/waf-rules"' && ok "the backend handler is admin-only and proxies to that agent route" || bad "the backend handler is not an AdminUser proxy of the agent route"
has "$(cat "$BACK_MOD")" '"/api/services/upgrade/waf-rules", post\(system::upgrade_waf_rules\)' && ok "POST /api/services/upgrade/waf-rules is registered" || bad "backend route not registered"
has "$(cat "$UI")" 'crs\?\.upgrade_available' && has "$(cat "$UI")" '"/services/upgrade/waf-rules"' && ok "the Services card offers Update rules only when an upgrade exists" || bad "the UI does not gate the button on upgrade_available"

echo "4. install-status carries the versions"
has "$(cat "$AGENT_RT")" '"crs": if waf_installed \{ Some\(crate::services::waf_rules::status\(\)\)' && ok "waf.crs = status() once the WAF is installed" || bad "install-status has no waf.crs"
ST=$(fn_body "$RULES" status)
has "$ST" 'needs_upgrade' && has "$UP" 'needs_upgrade' && ok "status() and upgrade() share one needs_upgrade rule" || bad "status() and upgrade() decide separately"

echo "5. something watches upstream"
has "$(cat scripts/check-crs-pin.sh)" 'CRS_VERSION' && has "$(cat .github/workflows/crs-pin.yml)" 'schedule:' && has "$(cat .github/workflows/crs-pin.yml)" 'check-crs-pin\.sh' && ok "a weekly workflow runs scripts/check-crs-pin.sh against the pin" || bad "no scheduled check of the pin"

echo "6. negative control"
EARLY=$'async fn x() {\n    std::fs::remove_dir_all(PREV_DIR);\n    nginx_accepts().await;\n}'
deletes_before_verdict "$EARLY" && ok "the detector flags a function that deletes first" || bad "the detector missed a delete-before-verdict function"

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
