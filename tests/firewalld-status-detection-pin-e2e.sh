#!/usr/bin/env bash
# Regression pins: firewalld detection in diagnostics, telemetry, install_status, and Settings UI.
# Ensures firewalld hosts do not emit bogus `service-inactive-ufw` warnings, report
# `"firewall": { "backend": ... }` alongside an honest `"ufw"` field, and render a
# non-destructive "System" badge in Settings instead of offering UFW install/uninstall.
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

FW=panel/agent/src/services/firewall.rs
DIAG=panel/agent/src/services/diagnostics.rs
TELEM=panel/agent/src/routes/telemetry.rs
INST=panel/agent/src/routes/service_installer.rs
SETTINGS=panel/frontend/src/pages/Settings.tsx

for f in "$FW" "$DIAG" "$TELEM" "$INST" "$SETTINGS"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_FW=$(code_of "$FW")
C_DIAG=$(code_of "$DIAG")
C_TELEM=$(code_of "$TELEM")
C_INST=$(code_of "$INST")
C_SET=$(cat "$SETTINGS")

check_fw_helpers() {
  local src="$1"
  local hfn
  hfn=$(fnbody "$src" 'pub async fn host_firewall_unit()')
  hasF "$src" 'pub fn is_firewalld_installed() -> bool' \
    && hasF "$hfn" 'is_firewalld_installed()' \
    && hasF "$hfn" '"firewalld"' \
    && hasF "$hfn" '"ufw"'
}

check_diag_uses_fw() {
  local src="$1"
  local body
  body=$(fnbody "$src" 'async fn check_services()')
  hasF "$body" 'firewall::host_firewall_unit().await' \
    && hasF "$body" '(firewall_unit, "Firewall")' \
    && ! hasF "$body" '("ufw", "Firewall")'
}

check_telem_uses_fw() {
  local src="$1"
  local body
  body=$(fnbody "$src" 'async fn system_info()')
  hasF "$body" 'firewall::host_firewall_unit().await' \
    && hasF "$body" 'name: display_name,'
}

check_install_status_fw() {
  local src="$1"
  local body
  body=$(fnbody "$src" 'async fn install_status()')
  hasF "$body" 'firewall::host_firewall_unit().await' \
    && hasF "$body" '"ufw": { "installed": ufw_installed, "active": ufw_active }' \
    && hasF "$body" '"firewall": { "backend": fw_backend, "installed": fw_installed, "active": fw_active }'
}

check_ufw_enforcing() {
  local fw="$1" diag="$2" telem="$3"
  hasF "$(fnbody "$fw" 'pub async fn is_enforcing(')" 'safe_command("ufw").arg("status")' \
    && hasF "$(fnbody "$fw" 'pub async fn host_firewall_unit()')" 'is_enforcing("ufw").await' \
    && hasF "$(fnbody "$diag" 'async fn check_services()')" 'firewall::is_enforcing(service).await' \
    && hasF "$(fnbody "$telem" 'async fn system_info()')" 'firewall::is_enforcing(&unit).await'
}

if check_fw_helpers "$C_FW"; then
  ok "1.1 firewall.rs exports is_firewalld_installed() and host_firewall_unit() resolving firewalld vs ufw"
else
  bad "1.1 firewall.rs missing is_firewalld_installed() or host_firewall_unit()"
fi

if check_diag_uses_fw "$C_DIAG"; then
  ok "1.2 diagnostics::check_services resolves host_firewall_unit() instead of hardcoding ufw"
else
  bad "1.2 diagnostics::check_services still hardcodes ufw or does not call host_firewall_unit()"
fi

if check_telem_uses_fw "$C_TELEM"; then
  ok "1.3 telemetry::system_info probes and reports host_firewall_unit() instead of always querying ufw"
else
  bad "1.3 telemetry::system_info does not resolve host_firewall_unit()"
fi

if check_install_status_fw "$C_INST"; then
  ok "1.4 service_installer::install_status reports firewall backend/installed/active while keeping ufw honest"
else
  bad "1.4 service_installer::install_status missing firewall object or broke ufw honesty"
fi

if hasF "$C_SET" 'status?.firewall?.backend === "firewalld"' \
  && hasF "$C_SET" 'Firewall (firewalld)' \
  && hasF "$C_SET" 'svc.id === "ufw" && isFirewalld'; then
  ok "1.5 Settings.tsx renders Firewall (firewalld) with non-destructive System badge"
else
  bad "1.5 Settings.tsx missing firewalld label or System badge"
fi

# Negative controls
MUT_DIAG="$TMP/diag_ufw.rs"
sed 's/(firewall_unit, "Firewall")/("ufw", "Firewall")/' "$DIAG" > "$MUT_DIAG"
if ! check_diag_uses_fw "$(code_of "$MUT_DIAG")"; then
  ok "1.6 negative control: restoring hardcoded ("ufw", "Firewall") in diagnostics fails detector"
else
  bad "1.6 negative control failed: detector accepted hardcoded ufw in diagnostics"
fi

MUT_TELEM="$TMP/telem_ufw.rs"
sed 's/firewall::host_firewall_unit().await/"ufw"/' "$TELEM" > "$MUT_TELEM"
if ! check_telem_uses_fw "$(code_of "$MUT_TELEM")"; then
  ok "1.7 negative control: removing host_firewall_unit() from telemetry fails detector"
else
  bad "1.7 negative control failed: detector accepted hardcoded ufw in telemetry"
fi

MUT_INST="$TMP/inst_nofw.rs"
sed 's/"firewall": { "backend": fw_backend, "installed": fw_installed, "active": fw_active },//' "$INST" > "$MUT_INST"
if ! check_install_status_fw "$(code_of "$MUT_INST")"; then
  ok "1.8 negative control: dropping firewall key from install_status fails detector"
else
  bad "1.8 negative control failed: detector accepted missing firewall key in install_status"
fi

if check_ufw_enforcing "$C_FW" "$C_DIAG" "$C_TELEM"; then
  ok "1.9 ufw state comes from 'ufw status', not from the ufw.service unit"
else
  bad "1.9 ufw state is read from systemd again (fresh Debian reports a running ufw as inactive)"
fi

MUT_FW="$TMP/fw_unit.rs"
sed 's/is_enforcing("ufw").await/run("systemctl", \&["is-active", "--quiet", "ufw"]).await/' "$FW" > "$MUT_FW"
if ! check_ufw_enforcing "$(code_of "$MUT_FW")" "$C_DIAG" "$C_TELEM"; then
  ok "1.10 negative control: asking systemd about ufw again fails detector"
else
  bad "1.10 negative control failed: detector accepted a systemd probe for ufw"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
