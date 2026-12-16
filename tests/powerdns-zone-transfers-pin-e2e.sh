#!/usr/bin/env bash
# Regression pin for PowerDNS per-zone AXFR / Secondary NS transfer management
# (GET/PUT /api/dns/zones/{id}/pdns/transfers, POST /api/dns/zones/{id}/pdns/notify).
#
# Pure source analysis: no box, no network, no build.
#
# NO PIPES INTO `grep -q` — under `set -o pipefail` grep -q closes the pipe on
# its first match and the arm goes red on correct code. Every arm uses a
# here-string.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

MOD=panel/backend/src/routes/mod.rs
DNS=panel/backend/src/routes/dns.rs
UI=panel/frontend/src/pages/Dns.tsx

for f in "$MOD" "$DNS" "$UI"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

code_of() {
  awk '
    /^[[:space:]]*#\[cfg\(test\)\]/ { exit }
    /^[[:space:]]*\/\// { next }
    { print }
  ' "$1"
}

tests_of() {
  awk '
    /^[[:space:]]*#\[cfg\(test\)\]/ { in_tests=1 }
    in_tests { print }
  ' "$1"
}

fn_body_of() {
  awk -v name="$2" '
    /^(pub(\(crate\))? )?(async )?fn / {
      if ($0 ~ "^(pub(\\(crate\\))? )?(async )?fn " name "[(<]") { inside=1; print; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has() { grep -qF -- "$2" <<<"$1"; }

# mod.rs defines a #[cfg(test)] module before the router table, so strip only comments.
C_MOD=$(awk '/^[[:space:]]*\/\// { next } { print }' "$MOD")
C_DNS=$(code_of "$DNS")
T_DNS=$(tests_of "$DNS")
C_UI=$(awk '/^[[:space:]]*\/\// { next } { print }' "$UI")

detect_routes() {
  has "$1" '"/api/dns/zones/{id}/pdns/transfers"' \
    && has "$1" 'get(dns::pdns_get_transfers).put(dns::pdns_update_transfers)' \
    && has "$1" '"/api/dns/zones/{id}/pdns/notify"' \
    && has "$1" 'post(dns::pdns_notify)'
}

detect_owner_scope() {
  has "$1" 'require_admin(&claims.role)?;' \
    && has "$1" 'get_zone(&state, id, claims.sub).await?;' \
    && has "$1" 'zone.provider != "powerdns"'
}

detect_validation() {
  local dns_code="$1"
  local update_fn axfr_fn notify_fn
  update_fn=$(fn_body_of "$dns_code" pdns_update_transfers)
  axfr_fn=$(fn_body_of "$dns_code" validate_axfr_entry)
  notify_fn=$(fn_body_of "$dns_code" validate_notify_target)
  has "$axfr_fn" 'valid_panel_ip_entry' \
    && has "$axfr_fn" '"AUTO-NS"' \
    && has "$notify_fn" 'std::net::IpAddr' \
    && has "$notify_fn" 'std::net::SocketAddr' \
    && has "$notify_fn" 'addr.port() != 0' \
    && has "$update_fn" 'normalize_transfer_list' \
    && has "$update_fn" '"ALLOW-AXFR-FROM"' \
    && has "$update_fn" '"ALSO-NOTIFY"' \
    && has "$dns_code" 'MAX_PDNS_TRANSFER_ENTRIES'
}

detect_audit_logging() {
  has "$1" '"dns.pdns.transfers.update"' \
    && has "$1" '"dns.pdns.notify"' \
    && has "$1" 'activity::log_activity'
}

detect_frontend_transfers() {
  has "$1" '/pdns/transfers' \
    && has "$1" '/pdns/notify' \
    && has "$1" 'ALLOW-AXFR-FROM' \
    && has "$1" 'ALSO-NOTIFY' \
    && has "$1" 'Notify Secondaries'
}

echo "── §1 Route registration & owner scoping ──"
if detect_routes "$C_MOD"; then
  ok "1.1 mod.rs registers GET/PUT /api/dns/zones/{id}/pdns/transfers and POST /pdns/notify"
else
  bad "1.1 mod.rs missing PowerDNS transfer or notify route registration"
fi

if ! detect_routes '.route("/api/dns/zones/{id}/pdns/transfers", get(dns::pdns_get_transfers))'; then
  ok "1.2 CONTROL: route detector rejects missing PUT transfers or POST notify routes"
else
  bad "1.2 CONTROL: route detector accepted incomplete routes"
fi

FN_GET=$(fn_body_of "$C_DNS" pdns_get_transfers)
FN_PUT=$(fn_body_of "$C_DNS" pdns_update_transfers)
FN_NOTIFY=$(fn_body_of "$C_DNS" pdns_notify)
if detect_owner_scope "$FN_GET" && detect_owner_scope "$FN_PUT" && detect_owner_scope "$FN_NOTIFY"; then
  ok "1.3 all three PowerDNS transfer handlers enforce admin role, owner-scoped get_zone, and powerdns provider"
else
  bad "1.3 one or more PowerDNS transfer handlers missing admin/owner/provider guard"
fi

if ! detect_owner_scope 'pub async fn pdns_notify() { require_admin(&claims.role)?; if zone.provider != "powerdns" {} }'; then
  ok "1.4 CONTROL: owner-scope detector rejects handler missing get_zone(&state, id, claims.sub)"
else
  bad "1.4 CONTROL: owner-scope detector accepted handler without owner scoping"
fi

echo
echo "── §2 Strict input validation, metadata wiring & audit logging ──"
if detect_validation "$C_DNS"; then
  ok "2.1 AXFR/NOTIFY validators reuse valid_panel_ip_entry, reject port 0, cap entries, and write both metadata kinds"
else
  bad "2.1 missing strict AXFR/NOTIFY validation or metadata write wiring"
fi

BAD_DNS=$(printf 'fn validate_axfr_entry(raw: &str) {}\nfn validate_notify_target(raw: &str) { let _ = raw.parse::<std::net::SocketAddr>(); }\npub async fn pdns_update_transfers() { put_pdns_metadata("ALLOW-AXFR-FROM"); }\n')
if ! detect_validation "$BAD_DNS"; then
  ok "2.2 CONTROL: validation detector rejects unvalidated metadata writes or port-0 acceptance"
else
  bad "2.2 CONTROL: validation detector accepted unsafe validator"
fi

if detect_audit_logging "$C_DNS" \
   && has "$T_DNS" 'validate_axfr_entry_accepts_ips_cidrs_and_auto_ns' \
   && has "$T_DNS" 'validate_notify_target_accepts_ips_and_ports' \
   && has "$T_DNS" 'normalize_transfer_list_dedups_and_enforces_cap' \
   && has "$T_DNS" 'parse_pdns_transfer_metadata_extracts_axfr_and_notify'; then
  ok "2.3 transfer updates and NOTIFY are logged to DNS changelog and pinned by unit tests"
else
  bad "2.3 missing activity logging or unit tests for PowerDNS transfer validation/parsing"
fi

if ! detect_audit_logging 'pub async fn pdns_notify() { Ok(()) }'; then
  ok "2.4 CONTROL: audit detector rejects handlers missing dns.pdns.* activity events"
else
  bad "2.4 CONTROL: audit detector accepted unlogged handler"
fi

echo
echo "── §3 Frontend Zone Transfers panel ──"
if detect_frontend_transfers "$C_UI" && has "$C_UI" 'setShowTransfers(false)'; then
  ok "3.1 Dns.tsx exposes PowerDNS Transfers panel (ALLOW-AXFR-FROM, ALSO-NOTIFY, Notify Secondaries) and resets on zone change"
else
  bad "3.1 Dns.tsx missing PowerDNS Transfers panel controls or zone-switch reset"
fi

if ! detect_frontend_transfers 'const panel = "ALLOW-AXFR-FROM";'; then
  ok "3.2 CONTROL: frontend detector rejects incomplete Transfers UI"
else
  bad "3.2 CONTROL: frontend detector accepted incomplete UI"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
