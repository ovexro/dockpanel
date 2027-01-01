#!/usr/bin/env bash
# Regression pins for site analytics.
#
# What the unit tests cannot see: that both routes ask who owns the site, that
# rows and checkpoint share one transaction, that analytics never touch the
# checkpoint bandwidth quotas depend on, and that the snippet's log follows a
# rename and goes with a delete.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

API=panel/backend/src/routes/site_analytics.rs
COLLECTOR=panel/backend/src/services/analytics_collector.rs
AGENT_ROUTES=panel/agent/src/routes/nginx.rs
AGENT_NGINX=panel/agent/src/services/nginx.rs
UI=panel/frontend/src/components/SiteAnalytics.tsx
PAGE=panel/frontend/src/pages/SiteDetail.tsx
for f in "$API" "$COLLECTOR" "$AGENT_ROUTES" "$AGENT_NGINX" "$UI" "$PAGE"; do
  [ -f "$f" ] || { echo "missing file: $f"; exit 1; }
done

# The body of a top-level function, comments stripped.
fn_body() { awk -v p="fn $2(" 'index($0,p) && !f {f=1} f{print} f && /^}/{exit}' "$1" | sed 's,//.*,,'; }
has() { case "$1" in *"$2"*) ok "$3" ;; *) bad "$3" ;; esac; }
lacks() { case "$1" in *"$2"*) bad "$3" ;; *) ok "$3" ;; esac; }

echo "── A: both routes check whose site it is ──"
GET_BODY=$(fn_body "$API" get_analytics)
PUT_BODY=$(fn_body "$API" set_script)
has "$GET_BODY" "site_domain_for_caller(&state, id, &claims).await?" "reading analytics is scoped to the caller"
has "$PUT_BODY" "site_domain_for_caller(&state, id, &claims).await?" "changing the snippet is scoped to the caller"
first_query=$(grep -n "sqlx::" <<<"$GET_BODY" | head -1 | cut -d: -f1)
check=$(grep -n "site_domain_for_caller" <<<"$GET_BODY" | head -1 | cut -d: -f1)
if [ -n "$first_query" ] && [ -n "$check" ] && [ "$check" -lt "$first_query" ]; then
  ok "the check comes before the first query"
else
  bad "a query runs before the ownership check"
fi

SWITCH=$(fn_body "$API" set_enabled)
has "$SWITCH" "AdminUser(claims)" "only an administrator switches collection on or off"
has "$SWITCH" "site_domain_for_caller(&state, id, &claims).await?" "and only for a site they may manage"

echo "── A2: off unless switched on ──"
MIGRATION_SQL=$(sed 's,--.*,,' panel/backend/migrations/*_site_analytics.sql)
if grep -qE "analytics_enabled_at TIMESTAMPTZ;" <<<"$MIGRATION_SQL"; then ok "a site starts with analytics off"; else bad "analytics_enabled_at has a default"; fi
has "$(fn_body "$COLLECTOR" collect_all)" "WHERE analytics_enabled_at IS NOT NULL" "only sites that are on are collected"
has "$(fn_body "$COLLECTOR" store)" "analytics_enabled_at = \$2 FOR SHARE" "a chunk read before the switch went off is not stored"
n=$(grep -rlE "geoip::ensure_fresh" panel/agent/src | wc -l)
[ "$n" -eq 1 ] && has "$(fn_body "$AGENT_ROUTES" site_analytics_delta)" "geoip::ensure_fresh" "the country database is fetched only by a collection" || bad "something else downloads the country database"

echo "── B: a chunk is stored whole or not at all ──"
STORE=$(fn_body "$COLLECTOR" store)
has "$STORE" "pool.begin()" "store() opens a transaction"
has "$STORE" "INSERT INTO site_analytics_offsets" "the checkpoint is written there"
has "$STORE" "rollup_from = LEAST(t.rollup_from" "days whose sums fall behind are marked there"
NEXT_DAY=$(fn_body "$COLLECTOR" roll_up_next_day)
has "$NEXT_DAY" "rollup_from < \$3" "a day is summed only once it is over"
has "$NEXT_DAY" "day + Days::new(1)" "each transaction sums one day, so a backlog moves forward"
has "$NEXT_DAY" "SET LOCAL statement_timeout" "a busy day is not cut off by the pool's limit"
lacks "$STORE" ".execute(pool)" "nothing in store() bypasses the transaction"

echo "── C: bandwidth quotas do not depend on analytics ──"
CODE=$(sed 's,//.*,,' "$COLLECTOR")
lacks "$CODE" "site_traffic_offsets" "the collector leaves the quota checkpoint alone"
lacks "$CODE" "site_traffic_usage" "the collector leaves the quota totals alone"

echo "── D: the snippet's log and locations follow the site ──"
n=$(grep -c '\["access.log", "error.log", "events.log"\]' "$AGENT_ROUTES")
[ "$n" -eq 2 ] && ok "rename and delete both handle events.log" || bad "expected events.log in rename and delete, found $n"
has "$(fn_body "$AGENT_NGINX" render_site_config)" "has_analytics_block(&current)" "a re-render keeps the snippet"

echo "── E: addresses are not stored, and the data source is credited ──"
MIGRATION=$(sed 's,--.*,,' panel/backend/migrations/*_site_analytics.sql)
if grep -qiwE "ip|ip_address|client_ip|INET" <<<"$MIGRATION"; then bad "a column looks like an address"; else ok "no table has an address column"; fi
has "$(cat "$UI")" 'href="https://db-ip.com"' "the Countries card links to DB-IP (CC BY 4.0)"
has "$(cat "$PAGE")" '<SiteAnalytics' "the site page renders analytics"

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
