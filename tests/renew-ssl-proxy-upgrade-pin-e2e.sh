#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Strip comments and #[cfg(test)] modules (never pipes into grep -q).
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

hasF()  { grep -qF -- "$2" <<<"$1"; }
hasE()  { grep -qE -- "$2" <<<"$1"; }
cntF()  { local n; n=$(grep -cF -- "$2" <<<"$1" || true); printf '%s' "${n:-0}"; }

# Regression pins: renew-ssl plain-HTTP proxy upgrade & shared extract_proxy_port helper
# Pure source analysis + negative controls; no box, no network, no build.

SSL_ROUTE=panel/agent/src/routes/ssl.rs
[ -f "$SSL_ROUTE" ] || { bad "SETUP: missing $SSL_ROUTE"; exit 1; }
C_SR=$(code_of "$SSL_ROUTE")

echo "── renew-ssl plain-HTTP proxy upgrade & shared extract_proxy_port ──"

check_renew_proxy() {
  local src="$1"
  local ep_fn renew_fn ep_calls cfg_calls
  ep_fn=$(fnbody "$src" 'fn extract_proxy_port(')
  renew_fn=$(fnbody "$src" 'async fn renew(')
  ep_calls=$(cntF "$src" 'extract_proxy_port')
  cfg_calls=$(cntF "$src" 'minimal_ssl_site_config')
  hasF "$ep_fn" '127.0.0.1:' \
    && hasF "$ep_fn" 'localhost:' \
    && [ "$ep_calls" -ge 3 ] \
    && [ "$cfg_calls" -ge 5 ] \
    && ! hasF "$src" "split(':').last()" \
    && hasF "$renew_fn" 'read_existing_vhost(&domain)' \
    && hasF "$renew_fn" 'vhost_has_ssl_certificate' \
    && hasF "$renew_fn" 'minimal_ssl_site_config("proxy", Some(port))'
}

if check_renew_proxy "$C_SR"; then
  ok "1.1 extract_proxy_port shared across upload_cert, renew, and provision_dns01 (fragile split(':').last() removed)"
else
  bad "1.1 extract_proxy_port / renew plain-HTTP proxy upgrade invariant failed"
fi

RENEW_BODY=$(fnbody "$C_SR" 'async fn renew(')
if [ "$(cntF "$RENEW_BODY" 'enable_ssl_for_site(')" -eq 2 ]; then
  ok "1.2 renew enables SSL both when runtime is Some and when upgrading a plain-HTTP proxy vhost under None"
else
  bad "1.2 expected 2 enable_ssl_for_site calls in renew, found $(cntF "$RENEW_BODY" 'enable_ssl_for_site(')"
fi

if hasF "$C_SR" 'nginx::vhost_paths(domain)' && [ "$(cntF "$C_SR" 'read_existing_vhost(')" -ge 4 ]; then
  ok "1.3 vhost lookups go through shared read_existing_vhost (nginx::vhost_paths) across upload_cert, renew, and provision_dns01"
else
  bad "1.3 vhost lookups do not consistently use shared read_existing_vhost / nginx::vhost_paths"
fi

MUT_SR="$TMP/routes_ssl_mut.rs"
sed 's/extract_proxy_port(vhost)/vhost.lines().find(|l| l.contains("proxy_pass")).and_then(|l| l.split(''':''').last()).and_then(|s| s.parse().ok())/' "$SSL_ROUTE" > "$MUT_SR"
if ! check_renew_proxy "$(code_of "$MUT_SR")"; then
  ok "1.4 negative control: restoring inline split(':').last() fails detector"
else
  bad "1.4 negative control failed: detector accepted inline split(':').last()"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
