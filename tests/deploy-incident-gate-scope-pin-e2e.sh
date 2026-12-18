#!/usr/bin/env bash
#
# Regression pin: the "no deploy during an outage" gate is scoped to the thing
# being deployed, not to the whole panel.
#
# The gate used to run `SELECT COUNT(*) FROM managed_incidents WHERE status NOT IN
# (...) AND severity IN ('critical','major')` with no user or site in it, and a
# monitor that goes down opens a 'major' incident by itself. So one tenant's site
# going down stopped every other tenant's deploys (manual, webhook and scheduled).
#
#   1. no deploy route reads managed_incidents itself (the unscoped count is gone)
#   2. the site deploy (manual + webhook + upload) asks site_has_open_incident for ITS site
#   3. the git deploy (manual + webhook + scheduled) asks git_deploy_has_open_incident
#   4. the site helper only joins the monitors of that site
#   5. the git helper only joins monitors of the deploy's OWNER, matched on domain
#   6. negative control: the detector fails on the old unscoped query
#
# Pure source analysis: no box, no network, no build. The queries themselves were
# run against a real Postgres with the real migrations when this was written.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

DEPLOY=${GATE_DEPLOY_SRC:-panel/backend/src/routes/deploy.rs}
GIT=${GATE_GIT_SRC:-panel/backend/src/routes/git_deploys.rs}
HELP=${GATE_HELPERS_SRC:-panel/backend/src/helpers.rs}
for f in "$DEPLOY" "$GIT" "$HELP"; do [ -f "$f" ] || { echo "missing $f"; exit 1; }; done

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}
count() { { grep -cE -- "$2" <<<"$1" || true; } | head -1; }

# An unscoped gate: a route that counts managed_incidents itself.
reads_incidents_directly() { grep -qE 'FROM managed_incidents' <<<"$1"; }

D=$(code_of "$DEPLOY")
G=$(code_of "$GIT")
# Raw, not comment-stripped: the git query contains '://' inside a string, which a
# `//` comment stripper would cut the line at.
H=$(cat "$HELP")

echo "1. no route reads managed_incidents itself"
reads_incidents_directly "$D" && bad "deploy.rs counts managed_incidents directly" || ok "deploy.rs has no direct managed_incidents read"
reads_incidents_directly "$G" && bad "git_deploys.rs counts managed_incidents directly" || ok "git_deploys.rs has no direct managed_incidents read"

echo "2. site deploy asks about its own site"
n=$(count "$D" 'site_has_open_incident\(&state\.db, (id|site_id)\)')
UPLOAD=$(awk '/^pub async fn upload_release\(/,/^}/' <<<"$D")
if [ "$n" = 3 ] && grep -qF 'site_has_open_incident(&state.db, id)' <<<"$UPLOAD"; then
  ok "deploy.rs: manual trigger, webhook and release upload all check their site (3)"
else bad "deploy.rs: expected 3 scoped calls including release upload, found $n"; fi

echo "3. git deploy asks about its own deploy"
n=$(count "$G" 'git_deploy_has_open_incident\(&(state\.)?db, (id|git_deploy_id)\)')
[ "$n" = 3 ] && ok "git_deploys.rs: trigger, webhook and scheduled all call git_deploy_has_open_incident (3)" || bad "git_deploys.rs: expected 3 scoped calls, found $n"

echo "4. site helper is limited to that site's monitors"
SITEQ=$(awk '/^pub async fn site_has_open_incident/,/^}/' <<<"$H")
if grep -q 'm\.site_id = \$1' <<<"$SITEQ" && grep -q 'JOIN monitors m ON m\.id = i\.monitor_id' <<<"$SITEQ"; then
  ok "site_has_open_incident joins monitors and filters on m.site_id = \$1"
else bad "site_has_open_incident is not scoped to the site's monitors"; fi

echo "5. git helper is limited to the owner's monitors on the deploy's domain"
GITQ=$(awk '/^pub async fn git_deploy_has_open_incident/,/^}/' <<<"$H")
if grep -q 'm\.user_id = d\.user_id' <<<"$GITQ" && grep -q 'lower(d\.domain)' <<<"$GITQ" && grep -q 'd\.id = \$1' <<<"$GITQ"; then
  ok "git_deploy_has_open_incident filters on the owner and the deploy's domain"
else bad "git_deploy_has_open_incident is not scoped to owner + domain"; fi

echo "6. negative control"
OLD='let active_incidents: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM managed_incidents WHERE status NOT IN ('"'"'resolved'"'"') AND severity IN ('"'"'major'"'"')")'
reads_incidents_directly "$OLD" && ok "detector flags the old unscoped query" || bad "detector missed the old unscoped query"

echo
echo "deploy incident gate scope: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]