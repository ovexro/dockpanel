#!/usr/bin/env bash
#
# Regression pin: the sign-in geo-IP lookup can be switched off, never sends private addresses
# (IPv4 or IPv6), and the alert for a new address still fires without a location.
#
# WHAT WAS WRONG. lookup_geo_ip skipped "private" addresses by string prefix (192.168., 10., 172.),
# which also skipped every public 172.x address and knew nothing of IPv6, so a private IPv6 client
# was sent to ip-api.com. Every login and registration address went there over plain HTTP, with no
# switch and no mention in the docs. And the alert only fired when ip-api answered: with the
# service down, a login from a new address raised nothing.
#
# Pure source analysis: no box, no network, no build. Comments are stripped.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

SH=panel/backend/src/services/security_hardening.rs
AU=panel/backend/src/routes/auth.rs
ST=panel/backend/src/routes/settings.rs
UI=panel/frontend/src/pages/Settings.tsx
DOC=docs/guides/security-hardening.md
for f in "$SH" "$AU" "$ST" "$UI" "$DOC"; do
  [ -f "$f" ] || { bad "MISSING SUBJECT FILE: $f"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }
done

strip() { sed 's://.*$::' | tr -d ' \t\n'; }
chk() { # <haystack> <needle> <want: has|hasnt> <label>
  case "$1" in
    *"$2"*) [ "$3" = has ] && ok "$4" || bad "$4" ;;
    *)      [ "$3" = has ] && bad "$4" || ok "$4" ;;
  esac
}

echo "lookup_geo_ip"
LF=$(awk '/^pub async fn lookup_geo_ip\(/{f=1} f{print} f&&/^}/{exit}' "$SH" | strip)
[ -n "$LF" ] || { bad "lookup_geo_ip not found"; printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"; exit 1; }
chk "$LF" 'is_local_address(ip)'              has   "private and local addresses are answered locally"
chk "$LF" 'starts_with("172.")'               hasnt "no string-prefix test for private ranges"
chk "$LF" 'ip.parse::<std::net::IpAddr>().ok()?' has "text that is not an address is never put into the request"
AF=$(awk '/^fn is_local_address\(/{f=1} f{print} f&&/^}/{exit}' "$SH" | strip)
chk "$AF" 'crate::helpers::ip_is_internal'    has   "the range test is the shared one (IPv4 and IPv6)"
chk "$(strip < "$SH")" 'get_setting_bool(pool,"security_geo_lookup_enabled",true)' has "the lookup switch defaults to on"

echo "auth.rs"
AUF=$(strip < "$AU")
n=$(printf '%s' "$AUF" | grep -o 'geo_lookup_enabled(&pool)' | wc -l)
[ "$n" -ge 2 ] && ok "login and registration both ask the switch first" || bad "login and registration both ask the switch first ($n)"
chk "$AUF" 'ifletSome(refgeo)=geo{ifis_new_ip' hasnt "a new-address alert no longer needs ip-api to have answered"
chk "$AUF" 'geo.clone().unwrap_or_default()'   has   "alerts take whatever location is known"

echo "settings, UI, docs"
chk "$(strip < "$ST")" '"security_geo_lookup_enabled"' has "the key is accepted by PUT /settings"
chk "$(strip < "$UI")" 'security_geo_lookup_enabled'   has "Settings has the Geo-IP Lookup toggle"
chk "$(tr -d ' \t\n' < "$DOC")" 'ip-api.com'           has "the guide says what is sent and to whom"
chk "$(tr -d ' \t\n' < "$DOC")" 'plainHTTP'            has "the guide says it is plain HTTP"

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
