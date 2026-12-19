#!/usr/bin/env bash
# Regression pins: per-user DNS management (Cloudflare + PowerDNS) and
# self-service Native MySQL database provisioning for site owners.
#
# Pure source analysis: no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       /^[[:space:]]*\/\// { next }
       { print }' "$1"
}
fnbody() {
  awk -v sig="$2" '
    index($0, sig) { inside = 1 }
    inside { print }
    inside && /^}$/ { exit }
  ' <<<"$1"
}
hasF() { grep -qF -- "$2" <<<"$1"; }

DNS=panel/backend/src/routes/dns.rs
DBS=panel/backend/src/routes/databases.rs
EDS=panel/backend/src/routes/external_db_servers.rs
SITES=panel/backend/src/routes/sites.rs
MOD=panel/backend/src/routes/mod.rs
NAV=panel/frontend/src/data/navItems.ts
DNS_UI=panel/frontend/src/pages/Dns.tsx
DBS_UI=panel/frontend/src/pages/Databases.tsx
EDS_UI=panel/frontend/src/components/ExternalDbServers.tsx

C_DNS=$(code_of "$DNS")
C_DBS=$(code_of "$DBS")
C_EDS=$(code_of "$EDS")
C_SITES=$(code_of "$SITES")
C_MOD=$(awk '/^[[:space:]]*\/\// { next } { print }' "$MOD")
C_NAV=$(awk '/^[[:space:]]*\/\// { next } { print }' "$NAV")
C_DNS_UI=$(cat "$DNS_UI")
C_DBS_UI=$(cat "$DBS_UI")
C_EDS_UI=$(cat "$EDS_UI")

echo "1. per-user DNS routes & tenant isolation"
if hasF "$C_MOD" '"/api/admin/dns/zones", get(dns::list_zones_for_admin)' \
   && hasF "$C_MOD" '"/api/dns/providers", get(dns::list_providers)' \
   && hasF "$C_MOD" '"/api/dns/zones/{id}/credentials", put(dns::update_zone_credentials)' \
   && hasF "$C_MOD" '"/api/dns/zones/{id}/transfer", post(dns::transfer_zone)'; then
  ok "mod.rs mounts admin DNS list, providers, credential rotation, and zone transfer"
else
  bad "mod.rs missing one or more per-user DNS routes"
fi

F_LIST=$(fnbody "$C_DNS" 'pub async fn list_zones(')
F_CREATE=$(fnbody "$C_DNS" 'pub async fn create_zone(')
F_RECORDS=$(fnbody "$C_DNS" 'pub async fn list_records(')
if ! hasF "$F_LIST" 'require_admin' \
   && ! hasF "$F_CREATE" 'require_admin' \
   && ! hasF "$F_RECORDS" 'require_admin'; then
  ok "list_zones, create_zone, and list_records allow non-admin accounts across Cloudflare and PowerDNS"
else
  bad "list_zones, create_zone, or list_records still hard-blocks non-admins with require_admin"
fi

if hasF "$C_DNS" 'fn can_create_zone(' \
   && hasF "$F_CREATE" 'can_create_zone(&claims.role, provider)' \
   && hasF "$F_CREATE" 'MAX_ZONES_PER_USER'; then
  ok "create_zone blocks client role and enforces non-admin zone cap"
else
  bad "create_zone missing client-role gate or zone cap"
fi

if hasF "$F_CREATE" "provider = 'powerdns'" \
   && hasF "$F_CREATE" 'PowerDNS zone already exists on the nameserver' \
   && hasF "$F_CREATE" 'Domain is already managed by another account'; then
  ok "PowerDNS zone creation blocks cross-tenant domain hijacking and untracked 409 adoption"
else
  bad "PowerDNS zone creation missing cross-tenant ownership or 409 anti-adoption guard"
fi

F_XFER=$(fnbody "$C_DNS" 'pub async fn transfer_zone(')
F_ADMIN_LIST=$(fnbody "$C_DNS" 'pub async fn list_zones_for_admin(')
if hasF "$F_XFER" 'require_admin(&claims.role)?' \
   && hasF "$F_XFER" 'can_admin_transfer_zone(' \
   && hasF "$F_ADMIN_LIST" 'require_admin(&claims.role)?' \
   && hasF "$F_ADMIN_LIST" "WHERE z.user_id = \$1 OR u.role <> 'admin'"; then
  ok "admin zone listing and transfer enforce cross-admin isolation"
else
  bad "admin zone listing or transfer missing admin gate or cross-admin isolation"
fi

F_CREC=$(fnbody "$C_DNS" 'pub async fn create_record(')
F_UPD=$(fnbody "$C_DNS" 'pub async fn update_record(')
F_DEL=$(fnbody "$C_DNS" 'pub async fn delete_record(')
if hasF "$F_UPD" 'is_record_in_zone(&old_name, &zone_fqdn)' \
   && hasF "$F_DEL" 'is_record_in_zone(&rec_name, &zone_fqdn)'; then
  ok "PowerDNS record update and delete verify record FQDNs stay within the owned zone"
else
  bad "PowerDNS record update/delete missing zone boundary check"
fi

if hasF "$F_CREC" 'pdns_fetch_zone_rrsets(' \
   && hasF "$F_UPD" 'pdns_fetch_zone_rrsets(' \
   && hasF "$F_DEL" 'pdns_fetch_zone_rrsets('; then
  ok "PowerDNS record create/update/delete fail closed on zone read errors before patching"
else
  bad "PowerDNS record mutations missing checked pdns_fetch_zone_rrsets read-before-write"
fi

F_CRED=$(fnbody "$C_DNS" 'pub async fn update_zone_credentials(')
if hasF "$F_CREATE" 'SELECT id FROM dns_zones WHERE lower(domain) = lower($1) LIMIT 1' \
   && hasF "$F_CREATE" 'server_id' \
   && hasF "$F_XFER" 'AND user_id = $5' \
   && hasF "$F_XFER" 'AND user_id = $3' \
   && hasF "$F_XFER" 'res.rows_affected() == 0' \
   && hasF "$F_CRED" 'res.rows_affected() == 0'; then
  ok "DNS zone creation blocks duplicates (including NULL server_id) and zone transfer/credential updates use atomic CAS"
else
  bad "DNS zone creation missing duplicate guard or transfer/credential update missing atomic CAS"
fi

DNS_ROW=$(grep -F -- '{ to: "/dns",' <<<"$C_NAV" | head -1)
if [ -n "$DNS_ROW" ] && ! hasF "$DNS_ROW" 'adminOnly'; then
  ok "navItems.ts exposes /dns to non-admin roles"
else
  bad "navItems.ts still marks /dns adminOnly"
fi

if hasF "$C_DNS_UI" '/dns/providers' \
   && hasF "$C_DNS_UI" '/admin/dns/zones' \
   && hasF "$C_DNS_UI" '/transfer' \
   && hasF "$C_DNS_UI" '/credentials' \
   && hasF "$C_DNS_UI" 'isAdmin && !isCloudflare'; then
  ok "Dns.tsx wires provider check, admin all-users toggle, transfer, token rotation, and admin-only AXFR"
else
  bad "Dns.tsx missing per-user DNS or transfer UI wiring"
fi

if hasF "$C_DNS_UI" 'const clearZoneDrafts' \
   && hasF "$C_DNS_UI" 'clearZoneDrafts(zone.provider)' \
   && hasF "$C_DNS_UI" 'setTransferEmail("")' \
   && hasF "$C_DNS_UI" 'setTransferToken("")' \
   && hasF "$C_DNS_UI" 'setShowRecordForm(false)'; then
  ok "Dns.tsx clears record, transfer, and credential drafts whenever switching zones"
else
  bad "Dns.tsx missing zone-switch draft clearing"
fi

echo "2. self-service Native MySQL for site owners"
if hasF "$C_MOD" '"/api/databases/local-servers", get(databases::list_local_servers)' \
   && hasF "$C_MOD" '"/api/databases/sites", get(databases::list_sites)'; then
  ok "mod.rs mounts GET /api/databases/local-servers and GET /api/databases/sites"
else
  bad "mod.rs missing GET /api/databases/local-servers or GET /api/databases/sites"
fi

F_LOCAL=$(fnbody "$C_DBS" 'pub async fn list_local_servers(')
S_LOCAL=$(fnbody "$C_DBS" 'pub struct LocalDbServer {')
F_EXT=$(fnbody "$C_DBS" 'async fn create_external(')
F_REM=$(fnbody "$C_DBS" 'pub async fn remove(')
F_EDS_UPD=$(fnbody "$C_EDS" 'pub async fn update(')
F_SITE_REM=$(fnbody "$C_SITES" 'pub async fn remove(')
if hasF "$C_DBS" 'const TRACKED_LOCAL_MYSQL_PREDICATE' \
   && hasF "$C_DBS" "lower(eds.host) IN ('127.0.0.1', 'localhost', '::1')" \
   && hasF "$F_LOCAL" '{TRACKED_LOCAL_MYSQL_PREDICATE}' \
   && ! hasF "$S_LOCAL" 'password' \
   && hasF "$F_EXT" 'can_non_admin_use_external_server(' \
   && hasF "$F_EXT" '{TRACKED_LOCAL_MYSQL_PREDICATE}' \
   && hasF "$F_EXT" 'can_provision == Some(false)'; then
  ok "non-admin external DB access is strictly scoped by shared loopback/can_provision Local MySQL predicate"
else
  bad "local_servers or create_external missing shared TRACKED_LOCAL_MYSQL_PREDICATE or can_provision check"
fi

if hasF "$F_EDS_UPD" 'current.is_local_mysql' \
   && hasF "$C_EDS_UI" 'editing.is_local_mysql' \
   && hasF "$C_EDS_UI" 'id="eds-uhost" disabled={addressLocked}'; then
  ok "tracked Local MySQL registrations lock host, port, and login host in backend and UI"
else
  bad "tracked Local MySQL registration can still be repointed in backend or UI"
fi

if hasF "$F_REM" 'COALESCE(s.user_id, st.user_id)' \
   && hasF "$F_REM" 'let quota_user_id = owner_user_id.unwrap_or(claims.sub);' \
   && hasF "$F_REM" 'if deleted_row {' \
   && hasF "$F_SITE_REM" 'if site_del.rows_affected() > 0 {' \
   && hasF "$F_SITE_REM" 'DELETE FROM databases WHERE site_id = $1' \
   && hasF "$F_SITE_REM" 'used_databases = GREATEST(used_databases - $2, 0)' \
   && hasF "$F_SITE_REM" '.bind(site.user_id)'; then
  ok "admin DB deletion and site cascade release reseller DB quota atomically against the charged owner once"
else
  bad "reseller DB quota release missing owner_user_id targeting or atomic site cascade decrement"
fi

if hasF "$C_DBS_UI" '/databases/local-servers' \
   && hasF "$C_DBS_UI" '/databases/sites' \
   && hasF "$C_DBS_UI" 'value="local-mysql"' \
   && hasF "$C_DBS_UI" 'localMysqlLabel' \
   && hasF "$C_DBS_UI" 'ownerType === "site" && selectedSite?.server_id'; then
  ok "Databases.tsx lists Native MySQL for resolved sites across owned hosts and suppresses it for stacks"
else
  bad "Databases.tsx missing site-resolved Native MySQL picker or /databases/sites wiring"
fi

RAW_DNS=$(cat "$DNS")
RAW_DBS=$(cat "$DBS")
if hasF "$RAW_DNS" 'fn zone_creation_allows_users_for_all_providers_and_blocks_clients()' \
   && hasF "$RAW_DNS" 'fn admin_transfer_enforces_cross_admin_isolation()' \
   && hasF "$RAW_DNS" 'fn parse_pdns_zone_rrsets_fails_closed_when_missing_or_invalid()' \
   && hasF "$RAW_DBS" 'fn non_admin_external_db_is_restricted_to_tracked_local_mysql_provisioned()'; then
  ok "Rust unit tests pin DNS role/transfer/fail-closed read and non-admin Local MySQL policy"
else
  bad "missing Rust unit tests for DNS or Local MySQL authorization helpers"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
