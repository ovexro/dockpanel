#!/usr/bin/env bash
#
# Regression pin: parallel multi-PHP (8.1-8.5) on RPM distributions via Remi SCL.
#
# Load-bearing invariants pinned here:
#   §1 Remi SCL naming, socket, unit, and package safety
#   §2 Remi repository setup, rollback hygiene, and unit test coverage
#   §3 Install, extensions, status, and surgical uninstall
#   §4 Maintainer conditions: explicit admin action only, UI & docs disclosure
#      (including undo steps), and rollback on failed fresh Remi install
#   §5 Negative controls proving every detector fails on the real defect
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

PKG=panel/agent/src/services/pkg.rs
PHP=panel/agent/src/routes/php.rs
SI=panel/agent/src/routes/service_installer.rs
NGINX=panel/agent/src/services/nginx.rs
SETTINGS=panel/frontend/src/pages/Settings.tsx
PICKER=panel/frontend/src/components/PhpVersionPicker.tsx
PHP_DOC=docs/guides/php-versions.md
SUMMARY=docs/SUMMARY.md

for f in "$PKG" "$PHP" "$SI" "$NGINX" "$SETTINGS" "$PICKER" "$PHP_DOC" "$SUMMARY"; do
  [ -f "$f" ] || { echo "missing $f"; exit 1; }
done

# Code only: test module cut at its cfg line, // comments blanked.
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}
# One top-level fn body (closing brace in column 0), comment-stripped.
fnbody() { code_of "$1" | awk "/^(pub(\\(crate\\))? )?(async )?fn $2\\(/,/^}/"; }
# Here-strings, never pipelines into grep -q (pipefail + SIGPIPE).
has()      { grep -qE -- "$2" <<<"$1"; }
nonempty() { [ "$(grep -c . <<<"$1")" -ge "$2" ]; }

has_remi_acl_patch() {
  has "$1" 'listen\\\\\.acl_users' && has "$1" 'nginx' && has "$1" '/etc/opt/remi/' && has "$1" 'acl_out\.status\.success\(\)'
}

has_surgical_remi_uninstall() {
  has "$1" 'is_remi' && has "$1" 'dnf remove -y .\{prefix\}-php-\*'
}

has_rpm_only_arch_strip() {
  has "$1" 'if rpm' && has "$1" "rsplit_once\('\.'\)" && ! has "$1" "split\('\.'\)"
}

has_non_remi_rpm_ext_format() {
  has "$1" 'PkgMgr::Rpm' && has "$1" 'format!\("php-\{extension\}"\)'
}

has_picker_repo_disclosure() {
  has "$1" 'selected\.third_party_repo' && has "$1" 'adds \{selected\.third_party_repo\}'
}

has_remi_rollback_on_install_err() {
  has "$1" 'added_remi' && has "$1" 'remove_repo\(pkg::Repo::Remi\)'
}

echo "§1 Remi SCL naming, socket, unit, and package safety"

B=$(fnbody "$PKG" remi_php_prefix)
if nonempty "$B" 4 && has "$B" "split_once\('\.'\)" && has "$B" 'is_ascii_digit\(\)'; then
  ok "remi_php_prefix validates numeric major.minor segments before formatting"
else
  bad "remi_php_prefix does not validate numeric major.minor segments"
fi

B=$(fnbody "$PKG" php_rpm_name)
if nonempty "$B" 5 && has "$B" '!ext\.starts_with\("php-"\)' ; then
  ok "php_rpm_name passes Remi SCL package names (phpXY-php-*) through untouched"
else
  bad "php_rpm_name would collapse Remi SCL names onto system php-*"
fi

B=$(fnbody "$PKG" resolve_php_fpm_socket)
if has "$B" 'remi_php_socket_path' && has "$B" '/run/php/php' && has "$B" '/run/php-fpm/www\.sock'; then
  ok "resolve_php_fpm_socket checks Debian, Remi SCL, and system RPM sockets"
else
  bad "resolve_php_fpm_socket lost one of the three socket paths"
fi

B_UNIT=$(fnbody "$PKG" php_fpm_unit_for)
B_RELOAD=$(fnbody "$NGINX" reload_php_fpm)
if has "$B_UNIT" 'is_remi_php_installed' && has "$B_UNIT" 'remi_php_fpm_unit' && has "$B_RELOAD" 'php_fpm_unit_for'; then
  ok "php_fpm_unit_for dispatches Remi SCL units and nginx reload_php_fpm uses it"
else
  bad "php_fpm_unit_for or nginx::reload_php_fpm no longer routes Remi SCL units"
fi

B=$(fnbody "$PKG" remi_release_url)
if has "$B" '"almalinux" \| "rocky" \| "centos"' && has "$B" '"fedora"' && ! has "$B" '"rhel"|"ol"'; then
  ok "remi_release_url targets supported EL rebuilds + Fedora and excludes unsupported rhel/ol"
else
  bad "remi_release_url distro set drifted (expected almalinux/rocky/centos + fedora, no rhel/ol)"
fi

echo
echo "§2 Remi repository setup and rollback hygiene"

B=$(fnbody "$PKG" add_repo)
if has "$B" 'Repo::Remi' && has "$B" 'curl -sfI' && has "$B" 'epel-release' && has "$B" '--set-enabled crb'; then
  ok "add_repo(Repo::Remi) pre-checks URL reachability and enables EPEL + CRB on EL"
else
  bad "add_repo(Repo::Remi) is missing reachability pre-check or EPEL/CRB setup"
fi

B=$(fnbody "$PKG" repo_artifact_paths)
B_RM=$(fnbody "$PKG" remove_repo)
B_INST=$(fnbody "$PKG" remi_repo_installed)
PKG_FULL=$(cat "$PKG")
if has "$B" 'Repo::Remi' && has "$B" 'remi-safe\.repo' && has "$B" 'remi\.repo' && has "$B" 'remi-modular\.repo' \
   && has "$PKG_FULL" 'fn remi_cleanup_covers_all_three_repo_files'; then
  ok "repo_artifact_paths(Repo::Remi) tracks all three Remi repo files with its unit test"
else
  bad "repo_artifact_paths(Repo::Remi) or its unit test is missing"
fi

if has "$B_RM" 'Repo::Remi' && has "$B_RM" 'remove\(&\["remi-release"\]\)' \
   && has "$B_INST" 'remi_repo_files_present_in' && has "$B_INST" 'remi_repo_configured' \
   && has "$(fnbody "$PKG" add_repo)" 'reinstall -y' \
   && has "$PKG_FULL" 'fn remi_repo_configured_requires_both_rpm_and_repo_file_for_retry'; then
  ok "Remi rollback removes remi-release RPM, remi_repo_installed checks repo files, and add_repo supports reinstall retry"
else
  bad "Remi rollback/retry recovery is incomplete (host could get stuck with remi-release installed and missing .repo files)"
fi

if has "$(fnbody "$PKG" remi_repo_notice_for)" 'remi_release_url\(os_id, major\)\?'; then
  ok "remi_repo_notice_for gates picker disclosure on remi_release_url (never advertises Remi on rhel/ol)"
else
  bad "remi_repo_notice_for does not gate on remi_release_url (could advertise Remi on rhel/ol)"
fi

echo
echo "§3 Install, extensions, status, and surgical uninstall"

B=$(fnbody "$PHP" install_version)
if has "$B" 'rpm_install_requires_remi' && has "$B" 'install_version_rpm' && has "$B" 'install_version_remi'; then
  ok "install_version installs native distro PHP first via rpm_install_requires_remi and uses Remi SCL otherwise"
else
  bad "install_version no longer prefers native distro PHP before falling back to Remi SCL"
fi

B=$(fnbody "$PHP" install_version_remi)
B_ACL=$(fnbody "$PHP" ensure_fpm_nginx_acl)
if has "$B" 'Repo::Remi' && has "$B" 'remi_php_pkg_name' && has "$B" 'ensure_fpm_nginx_acl' && has_remi_acl_patch "$B"$'\n'"$B_ACL" && has_remi_rollback_on_install_err "$B"; then
  ok "install_version_remi configures Remi with rollback on failure, maps SCL extensions, and patches nginx socket ACL"
else
  bad "install_version_remi is missing Repo::Remi, rollback, extension mapping, or nginx ACL patch (502 risk)"
fi

B=$(fnbody "$PHP" list_extensions)
B_PARSE=$(fnbody "$PHP" parse_available_extension)
if has "$B" 'remi_php_cli_bin' && has "$B" 'is_remi' && has "$B" 'dnf_query\('; then
  ok "list_extensions queries Remi CLI binary and lists packages outside the agent unit"
else
  bad "list_extensions lost Remi CLI or dnf_query handling"
fi

if has "$B" 'parse_available_extension' && has "$B" 'kill_on_drop\(true\)' && has "$B" 'timeout' \
   && has_rpm_only_arch_strip "$B_PARSE" \
   && has "$B_PARSE" '"phpdbg"' && has "$B_PARSE" '"embedded"' && has "$B_PARSE" '"litespeed"' \
   && has "$B_PARSE" '"-devel"' && has "$B_PARSE" '"-debuginfo"' && has "$B_PARSE" '"-debugsource"'; then
  ok "list_extensions strips .arch only on RPM (rsplit_once), bounds dnf with timeout+kill_on_drop, and excludes non-extension packages"
else
  bad "list_extensions lost Debian-safe rsplit_once('.'), timeout+kill_on_drop, or debug/devel/phpdbg filtering"
fi

B=$(fnbody "$PHP" install_extension)
if has "$B" 'is_remi_php_installed' && has "$B" 'remi_php_pkg_name' && has "$B" 'php_fpm_unit_for'; then
  ok "install_extension maps Remi extension names and restarts the right FPM unit"
else
  bad "install_extension no longer supports Remi SCL packages or unit names"
fi

if has_non_remi_rpm_ext_format "$B"; then
  ok "install_extension formats non-Remi RPM extensions as php-{extension} for stock RPM PHP"
else
  bad "install_extension formats non-Remi RPM extensions as php{version}-{extension}, breaking stock RPM extensions"
fi

B=$(fnbody "$PHP" uninstall_version)
if has_surgical_remi_uninstall "$B"; then
  ok "uninstall_version removes only '{prefix}-php-*' for Remi versions, preserving sibling installs"
else
  bad "uninstall_version does not scope Remi removals to '{prefix}-php-*'"
fi

B_ST=$(fnbody "$SI" install_status)
B_VER=$(fnbody "$SI" detect_php_version)
B_UNINST=$(fnbody "$SI" uninstall_php)
if has "$B_ST" 'is_remi_php_installed' && has "$B_ST" 'remi_php_fpm_unit' && has "$B_VER" 'is_remi_php_installed'; then
  ok "service_installer install_status and detect_php_version recognize Remi-only RPM hosts"
else
  bad "service_installer ignores Remi SCL installs on the Services status page"
fi

if has "$B_ST" '"versions": php_versions' && has "$B_ST" 'installed_php_version' \
   && has "$B_UNINST" 'is_remi_php_installed' && has "$B_UNINST" '\{prefix\}-php-\*'; then
  ok "service_installer reports all installed PHP versions and handles Remi-only hosts in uninstall_php"
else
  bad "service_installer lost multi-PHP versions reporting or Remi-aware uninstall_php"
fi

SETTINGS_SRC=$(code_of "$SETTINGS")
if has "$SETTINGS_SRC" 's\?\.php\?\.versions\?\.length'; then
  ok "Settings.tsx renders all installed PHP versions when present"
else
  bad "Settings.tsx no longer renders multi-PHP versions from install_status"
fi

echo
echo "§4 Explicit admin action, UI disclosure, and PHP versions docs (with undo)"

# Condition 1: Repo::Remi is NEVER called from service_installer.rs or list_versions/list_extensions
SI_SRC=$(code_of "$SI")
LV_BODY=$(fnbody "$PHP" list_versions)
PHP_CODE=$(code_of "$PHP")
REMI_ADD_CALLS=$(grep -cE 'add_repo\(.*Repo::Remi\)' <<<"$PHP_CODE" || true)
if [ "${REMI_ADD_CALLS:-0}" -eq 1 ] && ! has "$SI_SRC" 'Repo::Remi' && ! has "$LV_BODY" 'add_repo'; then
  ok "add_repo(Repo::Remi) is called solely inside php.rs::install_version_remi (never as a side effect)"
else
  bad "Repo::Remi is called outside install_version_remi or in service_installer.rs (count=${REMI_ADD_CALLS:-0})"
fi

# Condition 2a: agent /php/versions exposes per-version third_party_repo notice & PhpVersionPicker renders it
PICKER_SRC=$(cat "$PICKER")
if has "$LV_BODY" 'third_party_repo' && has "$LV_BODY" 'remi_repo_notice' && has_picker_repo_disclosure "$PICKER_SRC"; then
  ok "list_versions exposes third_party_repo (Remi + EPEL/CRB) and PhpVersionPicker discloses it before/during install"
else
  bad "third_party_repo disclosure missing from list_versions or PhpVersionPicker.tsx"
fi

# Condition 2b: docs/guides/php-versions.md documents Remi, EPEL/CRB, exact Debian Sury paths, real uninstall commands (never fake `dockpanel php uninstall`), and is linked in SUMMARY.md
DOC_SRC=$(cat "$PHP_DOC")
SUM_SRC=$(cat "$SUMMARY")
if has "$DOC_SRC" 'Remi' && has "$DOC_SRC" 'EPEL' && has "$DOC_SRC" 'CRB' && has "$DOC_SRC" 'dnf remove -y remi-release' \
   && has "$DOC_SRC" '/etc/apt/sources\.list\.d/sury-php\.list' \
   && has "$DOC_SRC" '/usr/share/keyrings/deb\.sury\.org-php\.gpg' \
   && ! has "$DOC_SRC" 'dockpanel php uninstall' \
   && has "$SUM_SRC" 'guides/php-versions\.md'; then
  ok "docs/guides/php-versions.md documents Remi/EPEL/CRB, exact Debian Sury files, real uninstall steps (no fake CLI command), and is linked in docs/SUMMARY.md"
else
  bad "PHP versions documentation has wrong Debian paths, references nonexistent CLI uninstall, or is missing SUMMARY.md link"
fi

echo
echo "§5 controls: the arms fire on the real defects"

PLANT_UNINSTALL=$'let purge_cmd = if rpm {\n    "dnf remove -y \x27php-*\x27 2>&1".to_string()\n};'
if has_surgical_remi_uninstall "$PLANT_UNINSTALL"; then
  bad "the uninstall check accepted an unscoped dnf remove 'php-*' — it cannot fail"
else
  ok "an unscoped dnf remove 'php-*' is rejected (negative control fired)"
fi

PLANT_ACL=$'async fn install_version_remi(version: &str) {\n    pkg::install(&[fpm_pkg, cli_pkg]).await;\n    systemctl_restart(&unit);\n}'
if has_remi_acl_patch "$PLANT_ACL"; then
  bad "the ACL check accepted install_version_remi without the nginx ACL patch — it cannot fail"
else
  ok "install_version_remi without the nginx ACL patch is rejected (negative control fired)"
fi

PLANT_SPLIT=$'let pkg = pkg.split(\x27.\x27).next().unwrap_or(pkg);'
if has_rpm_only_arch_strip "$PLANT_SPLIT"; then
  bad "the arch-strip check accepted unguarded .split('.') — it cannot fail"
else
  ok "unguarded .split('.') that broke Debian php8.3-gd is rejected (negative control fired)"
fi

PLANT_EXT=$'let package = if pkg::is_remi_php_installed(version).await {\n    pkg::remi_php_pkg_name(version, extension).unwrap()\n} else {\n    format!("php{version}-{extension}")\n};'
if has_non_remi_rpm_ext_format "$PLANT_EXT"; then
  bad "the non-Remi RPM extension check accepted php{version}-{extension} without an RPM branch — it cannot fail"
else
  ok "missing non-Remi RPM php-{extension} branch is rejected (negative control fired)"
fi

PLANT_PICKER=$'<p>PHP {value} is not installed on this server.</p>'
if has_picker_repo_disclosure "$PLANT_PICKER"; then
  bad "the picker disclosure check accepted a picker without third_party_repo notice — it cannot fail"
else
  ok "picker without third_party_repo disclosure is rejected (negative control fired)"
fi

PLANT_ROLLBACK=$'pkg::install(&[fpm_pkg, cli_pkg]).await?;'
if has_remi_rollback_on_install_err "$PLANT_ROLLBACK"; then
  bad "the rollback check accepted install_version_remi without remove_repo rollback — it cannot fail"
else
  ok "install_version_remi without remove_repo rollback is rejected (negative control fired)"
fi

# A stale module stream is reset before enabling, only with no php-common left.
has_gated_stream_reset() {
  local gate reset enable
  gate=$(grep -nE -- "$2" <<<"$1" | head -1 | cut -d: -f1)
  reset=$(grep -nE -- 'module.{1,4}reset' <<<"$1" | head -1 | cut -d: -f1)
  enable=$(grep -nE -- 'module.{1,4}enable' <<<"$1" | head -1 | cut -d: -f1)
  [ -n "$gate" ] && [ -n "$reset" ] && [ -n "$enable" ] && [ "$gate" -lt "$reset" ] && [ "$reset" -lt "$enable" ]
}
AGENT_GATE='code\(\) == Some\(1\)'
SETUP_GATE='if ! rpm -q php-common'

if has_gated_stream_reset "$(fnbody "$PKG" enable_php_stream)" "$AGENT_GATE"; then
  ok "enable_php_stream resets a stale module stream, only when php-common is not installed"
else
  bad "enable_php_stream does not reset the module stream behind a php-common check"
fi

if has_gated_stream_reset "$(sed -n '/^install_php() {/,/^}/p' scripts/setup.sh)" "$SETUP_GATE"; then
  ok "setup.sh resets a stale module stream, only when php-common is not installed"
else
  bad "setup.sh does not reset the module stream behind a php-common check"
fi

PLANT_STREAM=$'.args(["-y", "module", "reset", "php"])\n.args(["-y", "module", "enable", &stream])'
if has_gated_stream_reset "$PLANT_STREAM" "$AGENT_GATE"; then
  bad "the stream-reset check accepted an ungated reset — it cannot fail"
else
  ok "an ungated module reset is rejected (negative control fired)"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
