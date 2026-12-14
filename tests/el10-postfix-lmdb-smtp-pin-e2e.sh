#!/usr/bin/env bash
# Regression pins for EL10 Postfix LMDB, SELinux/runtime-dir, cross-distro
# msmtp SMTP relay, and shared services/host_env.rs primitives (Bugs #1, #6, #20).
#
#   Bug #1  EL10 removed Berkeley DB (`hash:`) from Postfix in favour of `lmdb:`.
#           Hardcoded `hash:` in virtual_mailbox_maps, virtual_alias_maps,
#           smtp_sasl_password_maps, and smtpd_sender_login_maps broke Postfix
#           on AlmaLinux/Rocky 10; submission chroot=y also failed without a
#           Debian chroot jail; relay_remove left `.lmdb` behind; relay_configure
#           hardcoded Debian's CA bundle path.
#   Bug #6  Fresh EL10 Postfix installs needed `/var/lib/postfix` created and
#           owned by `postfix:postfix` plus SELinux `restorecon -RF` across
#           `/etc/postfix`, `/var/spool/postfix`, `/var/lib/postfix`, and
#           `/etc/dovecot`. `/var/vmail` SELinux labelling now delegates to the
#           shared `host_env::selinux_label_path`.
#   Bug #20 `services/smtp.rs` was Debian-only: `ensure_msmtp` ran `apt-get`
#           only, `tls_trust_file` hardcoded Debian's CA bundle, PHP ini drops
#           touched only `/etc/php/mods-available`, and `/var/log/msmtp.log`
#           hardcoded `root:www-data`.
#   Shared  `services/host_env.rs` centralises SELinux detection/labelling,
#           CA-bundle probing, web/PHP-FPM owner/group resolution via libc, and
#           unsandboxed cross-distro PHP ini drop-in writes gated on `php.ini`
#           (never bare `Path::new("/etc/php.d").exists()`).
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

HOST_ENV=panel/agent/src/services/host_env.rs
SVC_MOD=panel/agent/src/services/mod.rs
MAIL=panel/agent/src/routes/mail.rs
SMTP=panel/agent/src/services/smtp.rs

for f in "$HOST_ENV" "$SVC_MOD" "$MAIL" "$SMTP"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

# Production code only (strips #[cfg(test)] mod ... and line/block comments).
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

has()   { grep -qF -- "$2" <<<"$1"; }
hasre() { grep -qE -- "$2" <<<"$1"; }

# Detectors reused for both real subjects and planted negative controls.
detect_hardcoded_postfix_hash() {
  hasre "$1" '(virtual_mailbox_maps|virtual_alias_maps|smtp_sasl_password_maps|smtpd_sender_login_maps)[[:space:]]*=[[:space:]]*hash:'
}
detect_hardcoded_ca_bundle() {
  hasre "$1" '(tls_trust_file|smtp_tls_CAfile)[[:space:]]*=?[[:space:]]*/etc/ssl/certs/ca-certificates\.crt'
}
detect_bare_php_d_exists() {
  hasre "$1" 'Path::new\("/etc/php\.d"\)\.exists\(\)'
}
detect_apt_only_msmtp() {
  has "$1" 'safe_command_sync_unsandboxed("apt-get"' && ! has "$1" '"dnf"'
}

HOST_ENV_CODE=$(code_of "$HOST_ENV")
HOST_ENV_TESTS=$(tests_of "$HOST_ENV")
SVC_MOD_CODE=$(code_of "$SVC_MOD")
MAIL_CODE=$(code_of "$MAIL")
MAIL_TESTS=$(tests_of "$MAIL")
SMTP_CODE=$(code_of "$SMTP")

echo "── §0 instrument and negative controls ──"

if [ "$(wc -l <<<"$HOST_ENV_CODE")" -gt 100 ] && [ "$(wc -l <<<"$MAIL_CODE")" -gt 500 ] && [ "$(wc -l <<<"$SMTP_CODE")" -gt 100 ]; then
  ok "code_of preserved production code for host_env.rs, mail.rs, and smtp.rs"
else
  bad "code_of stripped too much production code — checks below would be vacuous"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

printf 'virtual_mailbox_maps = hash:/etc/postfix/virtual_mailbox_maps\n' > "$TMP/bad_hash.rs"
BAD_HASH=$(code_of "$TMP/bad_hash.rs")
if detect_hardcoded_postfix_hash "$BAD_HASH"; then
  ok "CONTROL: detector catches planted hardcoded Postfix hash: map"
else
  bad "CONTROL: detector failed to catch planted Postfix hash: map"
fi

printf 'tls_trust_file /etc/ssl/certs/ca-certificates.crt\n' > "$TMP/bad_ca.rs"
BAD_CA=$(code_of "$TMP/bad_ca.rs")
if detect_hardcoded_ca_bundle "$BAD_CA"; then
  ok "CONTROL: detector catches planted hardcoded Debian CA bundle"
else
  bad "CONTROL: detector failed to catch planted hardcoded Debian CA bundle"
fi

printf 'if Path::new("/etc/php.d").exists() {}\n' > "$TMP/bad_phpd.rs"
BAD_PHPD=$(code_of "$TMP/bad_phpd.rs")
if detect_bare_php_d_exists "$BAD_PHPD"; then
  ok "CONTROL: detector catches planted bare Path::new(\"/etc/php.d\").exists() anti-trap"
else
  bad "CONTROL: detector failed to catch planted bare /etc/php.d exists check"
fi

printf 'let _ = safe_command_sync_unsandboxed("apt-get", &[]);\n' > "$TMP/bad_apt.rs"
BAD_APT=$(code_of "$TMP/bad_apt.rs")
if detect_apt_only_msmtp "$BAD_APT"; then
  ok "CONTROL: detector catches planted apt-get-only msmtp installer"
else
  bad "CONTROL: detector failed to catch planted apt-get-only msmtp installer"
fi

echo
echo "── §1 shared services/host_env.rs primitives ──"

if has "$SVC_MOD_CODE" 'pub mod host_env;'; then
  ok "services/mod.rs exports host_env"
else
  bad "services/mod.rs does not export host_env"
fi

if has "$HOST_ENV_CODE" 'pub fn is_selinux_enabled()' && has "$HOST_ENV_CODE" '/sys/fs/selinux/enforce'; then
  ok "is_selinux_enabled probes /sys/fs/selinux/enforce (covers Enforcing and Permissive)"
else
  bad "is_selinux_enabled missing or does not probe /sys/fs/selinux/enforce"
fi

if has "$HOST_ENV_CODE" 'pub async fn selinux_label_path' \
   && has "$HOST_ENV_CODE" '"fcontext", "-a", "-t"' \
   && has "$HOST_ENV_CODE" '"fcontext", "-m", "-t"' \
   && has "$HOST_ENV_CODE" 'safe_command_unsandboxed("restorecon"' \
   && has "$HOST_ENV_CODE" 'safe_command_unsandboxed("chcon"'; then
  ok "selinux_label_path runs semanage fcontext -a/-m, restorecon -RF, and chcon fallback unsandboxed"
else
  bad "selinux_label_path is missing semanage -a/-m, restorecon, or chcon fallback"
fi

if has "$HOST_ENV_CODE" 'pub async fn selinux_restorecon' && has "$HOST_ENV_CODE" '"-RF"'; then
  ok "selinux_restorecon runs restorecon -RF unsandboxed"
else
  bad "selinux_restorecon missing or does not pass -RF"
fi

if has "$HOST_ENV_CODE" 'pub fn detect_ca_bundle()' \
   && has "$HOST_ENV_CODE" '/etc/ssl/certs/ca-certificates.crt' \
   && has "$HOST_ENV_CODE" '/etc/pki/tls/certs/ca-bundle.crt' \
   && has "$HOST_ENV_CODE" '/etc/ssl/certs/ca-bundle.crt'; then
  ok "detect_ca_bundle probes Debian, RHEL/EL10, and fallback CA bundle paths"
else
  bad "detect_ca_bundle is missing one or more distro CA bundle paths"
fi

if has "$HOST_ENV_CODE" 'pub fn web_log_group()' \
   && has "$HOST_ENV_CODE" 'services::accounts::group_id' \
   && ! has "$(cat "$HOST_ENV")" '#[allow(dead_code)]'; then
  ok "web_log_group resolves host group via the thread-safe account lookup with zero #[allow(dead_code)] helpers"
else
  bad "web_log_group missing or host_env.rs still carries #[allow(dead_code)] helpers"
fi

if ! detect_bare_php_d_exists "$HOST_ENV_CODE" \
   && has "$HOST_ENV_CODE" 'etc/php.ini' \
   && has "$HOST_ENV_CODE" 'etc/php.d' \
   && has "$HOST_ENV_CODE" 'etc/opt/remi' \
   && has "$HOST_ENV_CODE" 'mods-available'; then
  ok "PHP ini directory discovery covers Debian, RPM (gated on php.ini), and Remi SCL without bare /etc/php.d trap"
else
  bad "PHP ini discovery regressed or fell into the bare /etc/php.d exists trap"
fi

if has "$HOST_ENV_CODE" 'pub async fn write_php_ini_dropin' \
   && has "$HOST_ENV_CODE" 'safe_command_unsandboxed' \
   && ! hasre "$HOST_ENV_CODE" 'fs::(write|create_dir_all|copy|rename)|File::create'; then
  ok "PHP ini drop-in writer runs unsandboxed with zero production fs::write calls in host_env.rs"
else
  bad "PHP ini drop-in writer missing unsandboxed execution or added direct fs::write in host_env.rs"
fi

echo
echo "── §2 Bug #1: Postfix LMDB map type & EL10 submission chroot ──"

if has "$MAIL_CODE" 'async fn postfix_map_type()' && has "$MAIL_CODE" '"default_database_type"'; then
  ok "mail.rs queries postconf -h default_database_type via postfix_map_type()"
else
  bad "postfix_map_type() missing or no longer queries default_database_type"
fi

if detect_hardcoded_postfix_hash "$MAIL_CODE"; then
  bad "hardcoded hash: Postfix map type remains in mail.rs production code"
else
  ok "zero hardcoded hash: Postfix map specs remain in mail.rs"
fi

if has "$MAIL_CODE" 'virtual_mailbox_maps={map_type}:{POSTFIX_VIRTUAL_MAILBOX}' \
   && has "$MAIL_CODE" 'virtual_alias_maps={map_type}:{POSTFIX_VIRTUAL_ALIAS}'; then
  ok "mail_install heals existing installs with postconf -e for virtual_mailbox_maps and virtual_alias_maps"
else
  bad "mail_install no longer runs postconf -e to heal virtual_mailbox_maps/virtual_alias_maps"
fi

if ! detect_hardcoded_ca_bundle "$MAIL_CODE" && has "$MAIL_CODE" 'host_env::detect_ca_bundle()'; then
  ok "relay_configure resolves smtp_tls_CAfile via host_env::detect_ca_bundle()"
else
  bad "relay_configure still hardcodes Debian CA bundle or does not call host_env::detect_ca_bundle()"
fi

if has "$MAIL_CODE" '/etc/postfix/sasl_passwd.db' && has "$MAIL_CODE" '/etc/postfix/sasl_passwd.lmdb'; then
  ok "relay_remove cleans up both .db and .lmdb sasl_passwd maps"
else
  bad "relay_remove does not remove both .db and .lmdb sasl_passwd maps"
fi

if has "$MAIL_CODE" 'submission inet n - n - - smtpd' && ! has "$MAIL_CODE" 'submission inet n - y'; then
  ok "submission service uses unchrooted column 5 (n), safe on both Debian and EL10"
else
  bad "submission service still enables chroot (y) — breaks on EL10 without a chroot jail"
fi

echo
echo "── §3 Bug #6: Postfix runtime dir & SELinux restorecon ──"

if has "$MAIL_CODE" 'async fn ensure_postfix_runtime_dir()' \
   && has "$MAIL_CODE" 'ensure_postfix_runtime_dir().await' \
   && has "$MAIL_CODE" '"/var/lib/postfix"' \
   && has "$MAIL_CODE" '"postfix:postfix"'; then
  ok "mail_install creates /var/lib/postfix owned by postfix:postfix unsandboxed"
else
  bad "ensure_postfix_runtime_dir missing or not called from mail_install"
fi

if has "$MAIL_CODE" 'restore_mail_selinux_labels().await' \
   && has "$MAIL_CODE" 'host_env::selinux_restorecon(&[' \
   && has "$MAIL_CODE" '"/etc/postfix"' \
   && has "$MAIL_CODE" '"/var/spool/postfix"' \
   && has "$MAIL_CODE" '"/var/lib/postfix"' \
   && has "$MAIL_CODE" '"/etc/dovecot"'; then
  ok "mail_install restores SELinux labels on /etc/postfix, /var/spool/postfix, /var/lib/postfix, and /etc/dovecot"
else
  bad "mail_install no longer restores SELinux labels on all four mail trees"
fi

if has "$MAIL_CODE" 'host_env::selinux_label_path(VMAIL_DIR, "mail_spool_t").await' \
   && ! has "$MAIL_CODE" 'safe_command_unsandboxed("semanage"'; then
  ok "label_vmail_for_selinux delegates to host_env::selinux_label_path without duplicated semanage code"
else
  bad "label_vmail_for_selinux no longer delegates cleanly to host_env::selinux_label_path"
fi

echo
echo "── §4 Bug #20: Cross-distro msmtp SMTP relay (services/smtp.rs) ──"

if ! detect_apt_only_msmtp "$SMTP_CODE" \
   && has "$SMTP_CODE" 'pkg::install(RELAY_PACKAGES)' \
   && has "$SMTP_CODE" 'const RELAY_PACKAGES: &[&str] = &["msmtp"];' \
   && ! has "$SMTP_CODE" '"msmtp-mta"'; then
  ok "ensure_msmtp installs msmtp alone (never msmtp-mta) through serialized pkg::install"
else
  bad "ensure_msmtp bypasses pkg::install or pulls msmtp-mta, which removes Postfix (GH #193)"
fi

if ! detect_hardcoded_ca_bundle "$SMTP_CODE" && has "$SMTP_CODE" 'host_env::detect_ca_bundle()'; then
  ok "smtp::configure resolves tls_trust_file via host_env::detect_ca_bundle()"
else
  bad "smtp::configure hardcodes Debian CA bundle or does not call host_env::detect_ca_bundle()"
fi

if has "$SMTP_CODE" 'host_env::remove_php_ini_dropin(' \
   && ! has "$SMTP_CODE" 'write_php_ini_dropin' \
   && ! has "$SMTP_CODE" '/etc/php/mods-available'; then
  ok "smtp removes the old PHP sendmail override from every PHP and never writes one"
else
  bad "smtp points PHP mail() at the relay again, which PHP cannot read (GH #193)"
fi

if has "$SMTP_CODE" 'host_env::web_log_group()' && ! has "$SMTP_CODE" '"root:www-data"'; then
  ok "smtp::configure owns /var/log/msmtp.log via host_env::web_log_group() instead of hardcoded root:www-data"
else
  bad "smtp::configure still hardcodes root:www-data for /var/log/msmtp.log"
fi

echo
echo "── §5 Unit tests ──"

if has "$HOST_ENV_TESTS" 'fn detect_ca_bundle_picks_first_present_and_falls_back' \
   && has "$HOST_ENV_TESTS" 'fn resolve_web_log_group_follows_distro_precedence' \
   && has "$HOST_ENV_TESTS" 'fn ini_filename_validation_rejects_traversal_and_junk' \
   && has "$HOST_ENV_TESTS" 'fn discover_php_ini_dirs_ignores_bare_dirs_without_php_ini' \
   && has "$MAIL_TESTS" 'fn postfix_map_type_detects_lmdb_and_defaults_to_hash'; then
  ok "unit tests cover host_env.rs primitives and Postfix LMDB detection"
else
  bad "expected unit tests missing in host_env.rs or mail.rs"
fi

echo
echo "── relay_configure keeps its promise ──"
# The relay password was written 0644 and chmod'ed afterwards with the result
# discarded; postmap and the reload were discarded too, so a relay Postfix could
# not authenticate against was reported as configured.
if has "$MAIL_CODE" 'write_secret_file_atomic("/etc/postfix/sasl_passwd"' \
   && has "$MAIL_CODE" '.mode(0o600)'; then
  ok "sasl_passwd is created 0600 from the start, never world-readable"
else
  bad "sasl_passwd is not written through the 0600 helper"
fi
if has "$MAIL_CODE" 'postmap sasl_passwd failed' && has "$MAIL_CODE" 'postfix did not reload'; then
  ok "relay_configure fails when postmap or the postfix reload fails"
else
  bad "relay_configure ignores a failed postmap or reload"
fi

if has "$MAIL_CODE" 'run_checked("chown", &["opendkim:opendkim", &private_path]).await?' \
   && has "$MAIL_CODE" 'run_checked("chown", &["-R", "vmail:vmail", &maildir]).await?'; then
  ok "a DKIM key or maildir that cannot be handed to its service account fails the request"
else
  bad "DKIM key / maildir ownership failures are discarded again"
fi

if has "$MAIL_CODE" 'run_checked("postmap", &[POSTFIX_VIRTUAL_MAILBOX]).await?' \
   && has "$MAIL_CODE" 'run_checked("chown", &["-R", "vmail:vmail", &format!("{maildir}/{user}")]).await?' \
   && has "$MAIL_CODE" 'chown root:dovecot failed' \
   && has "$MAIL_CODE" 'could not restrict the archive to 0600'; then
  ok "virtual-map postmap, restore ownership, dovecot users and the 0600 backup archive fail the request when they fail"
else
  bad "a virtual-map postmap / restore chown / dovecot users chown / backup chmod failure is discarded again"
fi

NGINX_RS=panel/agent/src/routes/nginx.rs
if [ "$(grep -c 'chown_cache_dir(&cache_dir)' "$NGINX_RS")" -eq 2 ] \
   && ! grep -q 'let _ = safe_command_sync("chown")' "$NGINX_RS" \
   && grep -q 'fn chown_cache_dir' "$NGINX_RS"; then
  ok "a FastCGI cache directory nginx cannot write fails the request (apply and purge) instead of reporting a working cache"
else
  bad "the FastCGI cache directory chown is discarded again"
fi

DEPLOY_RS=panel/agent/src/services/deploy.rs
if grep -q 'async fn hand_tree_to_web_user(dir: &str, site: &str) -> Result<(), String>' "$DEPLOY_RS" \
   && ! grep -q 'let _ = safe_command' <<<"$(awk '/async fn hand_tree_to_web_user/,/^}/' "$DEPLOY_RS")" \
   && ! grep -q 'hand_tree_to_web_user(.*)\.await;' "$DEPLOY_RS" \
   && grep -q 'could not hand it to the site.s user' panel/agent/src/services/diagnostics.rs; then
  ok "handing a deployed tree (and a created docroot) to the site's user fails the deploy when chown/chmod fails, and .git is never left the application's"
else
  bad "a deploy tree / docroot ownership failure is discarded again"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
