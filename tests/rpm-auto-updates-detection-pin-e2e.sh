#!/usr/bin/env bash
# Regression pins: cross-distro automatic security updates detection (APT + RPM dnf-automatic).
# Ensures diagnostics::check_security and server_utils::auto_updates_status both use the
# single shared host_env::is_auto_updates_enabled() detector, require apply_updates = yes
# for generic dnf-automatic.timer (no false-green on stock EL9/EL10), parse the actual
# APT::Periodic::Unattended-Upgrade directive (no false-green when disabled with "0"),
# use kill_on_drop(true) on systemctl probes, and tailor the RPM diagnostics description.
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

HOST_ENV=panel/agent/src/services/host_env.rs
DIAG=panel/agent/src/services/diagnostics.rs
UTILS=panel/agent/src/routes/server_utils.rs

for f in "$HOST_ENV" "$DIAG" "$UTILS"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_HOST=$(code_of "$HOST_ENV")
C_DIAG=$(code_of "$DIAG")
C_UTILS=$(code_of "$UTILS")

check_host_env_detector() {
  local src="$1"
  local f_enabled f_unit
  f_enabled=$(fnbody "$src" 'pub async fn is_auto_updates_enabled() -> bool')
  f_unit=$(fnbody "$src" 'async fn is_systemd_unit_active(unit: &str) -> bool')
  hasF "$f_enabled" 'PkgMgr::Rpm' \
    && hasF "$f_enabled" 'dnf-automatic-install.timer' \
    && hasF "$f_enabled" 'dnf-automatic.timer' \
    && hasF "$f_enabled" 'dnf5-automatic.timer' \
    && hasF "$f_enabled" '/etc/dnf/automatic.conf' \
    && hasF "$f_enabled" 'dnf_automatic_applies_updates(&c)' \
    && hasF "$f_enabled" '/etc/apt/apt.conf.d/20auto-upgrades' \
    && hasF "$f_enabled" 'apt_auto_updates_enabled(&c)' \
    && hasF "$f_unit" 'kill_on_drop(true)'
}

check_diag_uses_shared() {
  local src="$1"
  local body desc
  body=$(fnbody "$src" 'async fn check_security()')
  desc=$(fnbody "$src" 'fn no_auto_updates_description(')
  hasF "$body" 'host_env::is_auto_updates_enabled().await' \
    && ! hasF "$body" '/etc/apt/apt.conf.d/20auto-upgrades' \
    && hasF "$body" 'no_auto_updates_description(mgr)' \
    && hasF "$desc" 'PkgMgr::Rpm' \
    && hasF "$desc" 'dnf-automatic'
}

check_utils_uses_shared() {
  local src="$1"
  local body
  body=$(fnbody "$src" 'async fn auto_updates_status()')
  hasF "$body" 'host_env::is_auto_updates_enabled().await' \
    && ! hasF "$body" '/etc/apt/apt.conf.d/20auto-upgrades' \
    && ! hasF "$body" '.contains("\"1\"")'
}

if check_host_env_detector "$C_HOST"; then
  ok "1.1 host_env::is_auto_updates_enabled covers RPM timers + automatic.conf apply_updates, APT directive parser, and kill_on_drop(true)"
else
  bad "1.1 host_env::is_auto_updates_enabled missing RPM/APT checks or kill_on_drop(true)"
fi

if check_diag_uses_shared "$C_DIAG"; then
  ok "1.2 diagnostics::check_security delegates to host_env::is_auto_updates_enabled and uses distro-appropriate description"
else
  bad "1.2 diagnostics::check_security still hardcodes /etc/apt/apt.conf.d/20auto-upgrades or Debian-only description"
fi

if check_utils_uses_shared "$C_UTILS"; then
  ok "1.3 server_utils::auto_updates_status delegates to host_env::is_auto_updates_enabled with no duplicate APT file check"
else
  bad "1.3 server_utils::auto_updates_status still duplicates hardcoded /etc/apt/apt.conf.d/20auto-upgrades lookup"
fi

# Verify pure parsers are backed by real unit tests in host_env.rs and diagnostics.rs.
RAW_HOST=$(cat "$HOST_ENV")
RAW_DIAG=$(cat "$DIAG")
if hasF "$RAW_HOST" 'fn apt_auto_updates_parses_unattended_upgrade_directive()' \
  && hasF "$RAW_HOST" 'fn dnf_automatic_parses_commands_apply_updates()' \
  && hasF "$RAW_DIAG" 'fn no_auto_updates_description_matches_package_manager_family()'; then
  ok "1.4 APT/DNF parsers and diagnostics description have behavioral Rust unit tests"
else
  bad "1.4 missing behavioral unit tests for auto-updates parsers or diagnostics description"
fi

# Negative controls
MUT_HOST_NO_CONF="$TMP/host_no_conf.rs"
sed 's/dnf_automatic_applies_updates(&c)/true/' "$HOST_ENV" > "$MUT_HOST_NO_CONF"
if ! check_host_env_detector "$(code_of "$MUT_HOST_NO_CONF")"; then
  ok "1.5 negative control: dropping dnf_automatic_applies_updates check fails detector"
else
  bad "1.5 negative control failed: detector accepted skipping automatic.conf apply_updates check"
fi

MUT_HOST_NO_KOD="$TMP/host_no_kod.rs"
sed 's/cmd\.kill_on_drop(true);//' "$HOST_ENV" > "$MUT_HOST_NO_KOD"
if ! check_host_env_detector "$(code_of "$MUT_HOST_NO_KOD")"; then
  ok "1.6 negative control: removing kill_on_drop(true) from systemctl probe fails detector"
else
  bad "1.6 negative control failed: detector accepted missing kill_on_drop(true)"
fi

MUT_DIAG="$TMP/diag_apt.rs"
sed 's|crate::services::host_env::is_auto_updates_enabled().await|tokio::fs::metadata("/etc/apt/apt.conf.d/20auto-upgrades").await.is_ok()|' "$DIAG" > "$MUT_DIAG"
if ! check_diag_uses_shared "$(code_of "$MUT_DIAG")"; then
  ok "1.7 negative control: restoring metadata(/etc/apt/apt.conf.d/20auto-upgrades) in diagnostics fails detector"
else
  bad "1.7 negative control failed: detector accepted Debian-only metadata probe in diagnostics"
fi

MUT_UTILS="$TMP/utils_apt.rs"
sed 's|crate::services::host_env::is_auto_updates_enabled().await|tokio::fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades").await.map(|c| c.contains("\\"1\\"")).unwrap_or(false)|' "$UTILS" > "$MUT_UTILS"
if ! check_utils_uses_shared "$(code_of "$MUT_UTILS")"; then
  ok "1.8 negative control: restoring hardcoded 20auto-upgrades read in server_utils fails detector"
else
  bad "1.8 negative control failed: detector accepted duplicate APT read in server_utils"
fi

echo
printf 'PASS %d  FAIL %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
