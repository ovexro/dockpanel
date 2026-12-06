#!/usr/bin/env bash
# Regression pin (audit zone 6): status-page links only name the caller's own rows. An incident
# linked any component id (ids are public on the status page) and a component any monitor id;
# resolving the incident then cleared status_override on every linked component, whoever owned it.
# Measured with two admins before the fix (probe: ~/work/tools/dockpanel-audit/statuslink.py).
#   run: bash tests/status-page-links-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$REPO/panel/backend/src/routes/incidents.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }
fn() { awk -v n="$1" 'index($0,n){g=1} g{print} g&&/^}/{exit}' "$F"; }

body=$(fn "pub async fn create("); grep -q "FROM status_page_components WHERE id = \$2 AND user_id = \$3" <<<"$body" && ok "an incident links only the caller's components" || bad "incident create links any component id"
body=$(fn "pub async fn create_component("); grep -q "FROM monitors WHERE id = \$2 AND user_id = \$3" <<<"$body" && ok "a component links only the caller's monitors" || bad "component create links any monitor id"
body=$(fn "pub async fn post_update("); grep -q "WHERE user_id = \$2" <<<"$body" && ok "clearing status_override is scoped to the owner" || bad "status_override cleared on any owner's component"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
