#!/usr/bin/env bash
# Regression pin for RPM/EL10 PowerDNS configuration path, sandbox entry,
# SELinux labeling, PostgreSQL schema lookup, and uninstall cleanup.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

UNIT=panel/agent/dockpanel-agent.service
SI=panel/agent/src/routes/service_installer.rs

for f in "$UNIT" "$SI"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

code_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { exit }
      print heldline
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    { print }
  ' "$1" | grep -vE '^[[:space:]]*(///|//!|//|\*|/\*)'
}

tests_of() {
  awk '
    held == 1 {
      if ($0 ~ /^mod /) { in_tests = 1; print heldline }
      held = 0
    }
    /^#\[cfg\(test\)\]$/ { held = 1; heldline = $0; next }
    in_tests { print }
  ' "$1"
}

fn_body_of() {
  awk -v name="$2" '
    /^(pub(\(crate\))? )?(async )?fn / {
      if ($0 ~ "^(pub(\\(crate\\))? )?(async )?fn " name "\\(") { inside=1; print; next }
      inside=0
    }
    inside { print }
  ' <<<"$1"
}

has() { grep -qF -- "$2" <<<"$1"; }

detect_hardcoded_powerdns_conf() {
  has "$1" 'install -o root -g pdns -m 640 {staged} /etc/powerdns/pdns.conf'
}

SI_CODE=$(code_of "$SI")
SI_TESTS=$(tests_of "$SI")
UNIT_TXT=$(cat "$UNIT")

echo "── §0 instrument and negative control ──"
if [ "$(wc -l <<<"$SI_CODE")" -gt 1200 ]; then
  ok "code_of preserved production code in panel/agent/src/routes/service_installer.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'let cmd = format!("mkdir -p /etc/powerdns && install -o root -g pdns -m 640 {staged} /etc/powerdns/pdns.conf");\n' > "$TMP/bad_pdns.rs"
if detect_hardcoded_powerdns_conf "$(code_of "$TMP/bad_pdns.rs")"; then
  ok "CONTROL: detector catches hardcoded /etc/powerdns/pdns.conf install command"
else
  bad "CONTROL: detector failed to catch hardcoded /etc/powerdns/pdns.conf"
fi

echo
echo "── §1 RPM PowerDNS paths, sandbox unit, SELinux, and cleanup ──"
if has "$UNIT_TXT" '-/etc/powerdns' && has "$UNIT_TXT" '-/etc/pdns'; then
  ok "dockpanel-agent.service ReadWritePaths covers both -/etc/powerdns and -/etc/pdns"
else
  bad "dockpanel-agent.service missing -/etc/pdns alongside -/etc/powerdns"
fi

STAGE_FN=$(fn_body_of "$SI_CODE" stage_and_install_pdns_conf)
if ! detect_hardcoded_powerdns_conf "$STAGE_FN" \
   && has "$SI_CODE" 'fn pdns_conf_dir_for(is_rpm: bool)' \
   && has "$SI_CODE" '"/etc/pdns"' \
   && has "$STAGE_FN" 'pdns_conf_dir().await' \
   && has "$STAGE_FN" 'selinux_restorecon_path' \
   && has "$SI_TESTS" 'pdns_conf_dir_for_tracks_pkg_manager_family'; then
  ok "stage_and_install_pdns_conf routes RPM to /etc/pdns/pdns.conf with SELinux restorecon and unit test"
else
  bad "stage_and_install_pdns_conf RPM path mapping, restorecon, or unit test missing"
fi

INSTALL_PDNS=$(fn_body_of "$SI_CODE" install_powerdns)
if has "$INSTALL_PDNS" 'selinux_label_dir_with_fallback' \
   && has "$INSTALL_PDNS" '"pdns_var_lib_t"' \
   && has "$INSTALL_PDNS" '"named_cache_t"'; then
  ok "install_powerdns labels /var/lib/powerdns with pdns_var_lib_t (fallback named_cache_t)"
else
  bad "install_powerdns missing SELinux labeling for /var/lib/powerdns"
fi

if has "$INSTALL_PDNS" '/usr/share/doc/pdns-backend-pgsql/schema.pgsql.sql' \
   && has "$INSTALL_PDNS" '/usr/share/doc/pdns/schema.pgsql.sql' \
   && has "$INSTALL_PDNS" '/usr/share/doc/pdns-backend-postgresql/schema.pgsql.sql'; then
  ok "install_powerdns probes Debian and RPM PostgreSQL schema doc paths"
else
  bad "install_powerdns missing RPM PostgreSQL schema doc candidates"
fi

UNINSTALL_PDNS=$(fn_body_of "$SI_CODE" uninstall_powerdns)
if has "$UNINSTALL_PDNS" '"/etc/powerdns/pdns.conf"' \
   && has "$UNINSTALL_PDNS" '"/etc/pdns/pdns.conf"'; then
  ok "uninstall_powerdns removes pdns.conf from both /etc/powerdns and /etc/pdns"
else
  bad "uninstall_powerdns does not clean up /etc/pdns/pdns.conf"
fi

if has "$SI_CODE" 'failed to label {path} with any candidate type' \
   && has "$(code_of panel/agent/src/services/agent_unit.rs)" 'optional && e.raw_os_error() == Some(libc::EROFS)'; then
  ok "SELinux labeling warns on total failure and heal_agent_unit tolerates EROFS for optional -/etc/pdns"
else
  bad "missing SELinux label warning or heal_agent_unit EROFS tolerance for optional paths"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
