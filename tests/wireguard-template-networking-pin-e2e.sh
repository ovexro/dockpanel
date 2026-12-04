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

# Regression pins: WireGuard template caps, sysctls, and UDP 0.0.0.0 bind
# Pure source analysis + negative controls; no box, no network, no build.

DOCKER_APPS=panel/agent/src/services/docker_apps.rs
[ -f "$DOCKER_APPS" ] || { bad "SETUP: missing $DOCKER_APPS"; exit 1; }
C_DA=$(code_of "$DOCKER_APPS")

echo "── WireGuard template caps, sysctls, and UDP bind ──"

check_wg_caps() {
  local src="$1"
  hasF "$src" 'static TEMPLATE_EXTRA_CAPS' \
    && hasF "$src" '"wireguard", &["NET_ADMIN"]' \
    && ! hasF "$src" 'SYS_MODULE'
}

check_wg_udp_bind() {
  local src="$1"
  local deploy_fn bind_fn
  deploy_fn=$(fnbody "$src" 'pub async fn deploy_app(')
  bind_fn=$(fnbody "$src" 'fn template_bind_host_ip(')
  hasF "$bind_fn" 'ends_with("/udp")' \
    && hasF "$bind_fn" '"0.0.0.0"' \
    && hasF "$bind_fn" '"127.0.0.1"' \
    && hasF "$deploy_fn" 'template_bind_host_ip(template.container_port)' \
    && hasF "$deploy_fn" 'template_cap_add(template.id)' \
    && hasF "$deploy_fn" 'template_sysctls(template.id)'
}

if check_wg_caps "$C_DA"; then
  ok "1.1 TEMPLATE_EXTRA_CAPS grants NET_ADMIN to wireguard and never grants SYS_MODULE"
else
  bad "1.1 WireGuard extra caps missing NET_ADMIN or dangerously grants SYS_MODULE"
fi

if hasF "$C_DA" 'static TEMPLATE_SYSCTLS' && hasF "$C_DA" 'net.ipv4.conf.all.src_valid_mark'; then
  ok "1.2 TEMPLATE_SYSCTLS configures net.ipv4.conf.all.src_valid_mark=1 for wireguard"
else
  bad "1.2 TEMPLATE_SYSCTLS missing net.ipv4.conf.all.src_valid_mark"
fi

if check_wg_udp_bind "$C_DA"; then
  ok "1.3 deploy_app wires template_bind_host_ip (/udp -> 0.0.0.0, TCP -> 127.0.0.1), template_cap_add, and template_sysctls"
else
  bad "1.3 deploy_app does not wire template UDP bind / caps / sysctls helpers"
fi

MUT_WG_SYSMOD="$TMP/docker_apps_sysmod.rs"
sed 's/"NET_ADMIN"/"NET_ADMIN", "SYS_MODULE"/' "$DOCKER_APPS" > "$MUT_WG_SYSMOD"
if ! check_wg_caps "$(code_of "$MUT_WG_SYSMOD")"; then
  ok "1.4 negative control: granting SYS_MODULE fails detector"
else
  bad "1.4 negative control failed: detector accepted SYS_MODULE"
fi

MUT_WG_LOOPBACK="$TMP/docker_apps_loopback.rs"
sed 's/template_bind_host_ip(template.container_port)/"127.0.0.1"/' "$DOCKER_APPS" > "$MUT_WG_LOOPBACK"
if ! check_wg_udp_bind "$(code_of "$MUT_WG_LOOPBACK")"; then
  ok "1.5 negative control: hardcoding 127.0.0.1 in deploy_app fails detector"
else
  bad "1.5 negative control failed: detector accepted hardcoded 127.0.0.1"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
