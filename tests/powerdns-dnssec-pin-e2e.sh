#!/usr/bin/env bash
# Regression pins: PowerDNS DNSSEC management (GET/PUT /api/dns/zones/{id}/dnssec + Dns.tsx UI).
# Ensures PowerDNS DNSSEC endpoints enforce admin + owner-scoped zone lookup, never serialize
# privatekey material (allow-listed PublicDnssecKey struct), enable api_rectify + NSEC3 and
# rectify the zone after state changes, log DNSSEC mutations to activity_logs, and gate
# disabling DNSSEC in the UI behind ConfirmDialog with a SERVFAIL warning.
# Pure source analysis + negative controls; no box, no network, no build.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | awk '
    /^[[:space:]]*\/\*/ && /\*\/[[:space:]]*$/ { next }
    /^[[:space:]]*\/\*/                        { inblk = 1; next }
    inblk { if ($0 ~ /\*\/[[:space:]]*$/) inblk = 0; next }
    /^[[:space:]]*\/\//                        { next }
    { print }
  '
}

fnbody() {
  local src="$1" sig="$2"
  awk -v sig="$sig" '
    index($0, sig) { inside = 1 }
    inside { print }
    inside && /^}$/ { exit }
  ' <<<"$src"
}

hasF() { grep -qF -- "$2" <<<"$1"; }

MOD=panel/backend/src/routes/mod.rs
DNS=panel/backend/src/routes/dns.rs
UI=panel/frontend/src/pages/Dns.tsx

for f in "$MOD" "$DNS" "$UI"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_MOD=$(awk '/^[[:space:]]*\/\// { next } { print }' "$MOD")
C_DNS=$(code_of "$DNS")
C_UI=$(cat "$UI")

check_route_wired() {
  local src="$1"
  hasF "$src" '"/api/dns/zones/{id}/dnssec", get(dns::dnssec_status).put(dns::update_dnssec)'
}

check_dns_struct_no_privkey() {
  local src="$1"
  local sbody pbody
  sbody=$(fnbody "$src" 'struct PublicDnssecKey')
  pbody=$(fnbody "$src" 'fn parse_pdns_cryptokeys(')
  hasF "$sbody" 'public_key: String' \
    && hasF "$sbody" 'ds: Vec<String>' \
    && ! hasF "$sbody" 'privatekey' \
    && ! hasF "$pbody" 'privatekey'
}

check_dns_handlers() {
  local src="$1"
  local f_get f_put
  f_get=$(fnbody "$src" 'pub async fn dnssec_status(')
  f_put=$(fnbody "$src" 'pub async fn update_dnssec(')
  hasF "$f_get" 'require_admin(&claims.role)?' \
    && hasF "$f_get" 'get_zone(&state, id, claims.sub).await?' \
    && hasF "$f_get" 'fetch_pdns_dnssec(' \
    && hasF "$f_put" 'require_admin(&claims.role)?' \
    && hasF "$f_put" 'get_zone(&state, id, claims.sub).await?' \
    && hasF "$f_put" '"api_rectify": true' \
    && hasF "$f_put" '/rectify' \
    && hasF "$f_put" '"dns.dnssec.enable"' \
    && hasF "$f_put" '"dns.dnssec.disable"' \
    && hasF "$f_put" 'activity::log_activity('
}

check_ui_dnssec() {
  local src="$1"
  hasF "$src" 'zone.provider === "cloudflare" || zone.provider === "powerdns"' \
    && hasF "$src" 'api.put<DnssecStatus>(`/dns/zones/${selectedZone.id}/dnssec`' \
    && hasF "$src" 'type: "disable-dnssec"' \
    && hasF "$src" 'SERVFAIL' \
    && hasF "$src" 'Public Key (DNSKEY)' \
    && hasF "$src" 'DS Records'
}

if check_route_wired "$C_MOD"; then
  ok "1.1 mod.rs registers GET and PUT on /api/dns/zones/{id}/dnssec"
else
  bad "1.1 mod.rs missing PUT dns::update_dnssec on /api/dns/zones/{id}/dnssec"
fi

if check_dns_struct_no_privkey "$C_DNS"; then
  ok "1.2 PublicDnssecKey allow-lists public fields and excludes privatekey by construction"
else
  bad "1.2 PublicDnssecKey missing or references privatekey"
fi

if check_dns_handlers "$C_DNS"; then
  ok "1.3 dnssec_status and update_dnssec enforce admin + owner scope, api_rectify, rectify, and audit logging"
else
  bad "1.3 dnssec_status/update_dnssec missing owner scope, api_rectify, rectify, or audit logging"
fi

if check_ui_dnssec "$C_UI"; then
  ok "1.4 Dns.tsx loads DNSSEC for PowerDNS, renders DS/DNSKEY export, and gates disable behind ConfirmDialog"
else
  bad "1.4 Dns.tsx missing PowerDNS DNSSEC load, DS/DNSKEY export, or ConfirmDialog disable warning"
fi

RAW_DNS=$(cat "$DNS")
if hasF "$RAW_DNS" 'fn parse_pdns_cryptokeys_extracts_registrar_fields_and_drops_privatekey()' \
  && hasF "$RAW_DNS" 'fn build_pdns_dnssec_response_handles_disabled_zone()'; then
  ok "1.5 dns.rs includes behavioral Rust unit tests for cryptokey parsing and privatekey exclusion"
else
  bad "1.5 missing unit tests for PowerDNS DNSSEC parsing in dns.rs"
fi

# Negative controls
MUT_PRIV="$TMP/dns_priv.rs"
sed 's/public_key: String,/public_key: String, privatekey: String,/' "$DNS" > "$MUT_PRIV"
if ! check_dns_struct_no_privkey "$(code_of "$MUT_PRIV")"; then
  ok "1.6 negative control: adding privatekey field to PublicDnssecKey fails detector"
else
  bad "1.6 negative control failed: detector accepted privatekey field on PublicDnssecKey"
fi

MUT_RECT="$TMP/dns_norect.rs"
sed 's|/rectify|/noop|' "$DNS" > "$MUT_RECT"
if ! check_dns_handlers "$(code_of "$MUT_RECT")"; then
  ok "1.7 negative control: removing PowerDNS /rectify call fails detector"
else
  bad "1.7 negative control failed: detector accepted missing /rectify call"
fi

MUT_OWNER="$TMP/dns_noowner.rs"
sed 's/get_zone(&state, id, claims.sub).await?/get_zone_any(\&state, id).await?/' "$DNS" > "$MUT_OWNER"
if ! check_dns_handlers "$(code_of "$MUT_OWNER")"; then
  ok "1.8 negative control: dropping owner-scoped get_zone fails detector"
else
  bad "1.8 negative control failed: detector accepted unscoped zone lookup"
fi

MUT_AUDIT="$TMP/dns_noaudit.rs"
sed 's/"dns.dnssec.disable"/"other.action"/' "$DNS" > "$MUT_AUDIT"
if ! check_dns_handlers "$(code_of "$MUT_AUDIT")"; then
  ok "1.9 negative control: dropping dns.dnssec.disable audit action fails detector"
else
  bad "1.9 negative control failed: detector accepted missing dns.dnssec.disable audit action"
fi

MUT_UI="$TMP/Dns_noconfirm.tsx"
sed 's/type: "disable-dnssec"/type: "noop"/' "$UI" > "$MUT_UI"
if ! check_ui_dnssec "$(cat "$MUT_UI")"; then
  ok "1.10 negative control: removing disable-dnssec ConfirmDialog gate in Dns.tsx fails detector"
else
  bad "1.10 negative control failed: detector accepted missing disable-dnssec ConfirmDialog"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
