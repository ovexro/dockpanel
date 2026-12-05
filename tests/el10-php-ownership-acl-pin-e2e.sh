#!/usr/bin/env bash
# Regression pin for RPM/EL10 PHP-FPM nginx socket ACLs, cross-distro
# PHP/Laravel/WordPress site ownership (apache:nginx on RPM), and symlink-safe
# SELinux writable-directory labeling.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

HOST_ENV=panel/agent/src/services/host_env.rs
PHP_RT=panel/agent/src/routes/php.rs
SI_RT=panel/agent/src/routes/service_installer.rs
NGINX_RT=panel/agent/src/routes/nginx.rs
CMS=panel/agent/src/services/cms.rs
DEPLOY=panel/agent/src/services/deploy.rs
WP=panel/agent/src/services/wordpress.rs
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh

for f in "$HOST_ENV" "$PHP_RT" "$SI_RT" "$NGINX_RT" "$CMS" "$DEPLOY" "$WP" "$SETUP" "$UPDATE"; do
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

sh_code_of() { grep -vE '^[[:space:]]*#' "$1"; }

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

detect_symlink_following_is_dir() {
  has "$1" '.filter(|p| p.is_dir())'
}

detect_hardcoded_www_data_chown() {
  has "$1" '"www-data:www-data"'
}

HOST_ENV_CODE=$(code_of "$HOST_ENV")
HOST_ENV_TESTS=$(tests_of "$HOST_ENV")
PHP_CODE=$(code_of "$PHP_RT")
SI_CODE=$(code_of "$SI_RT")
NGINX_CODE=$(code_of "$NGINX_RT")
CMS_CODE=$(code_of "$CMS")
DEPLOY_CODE=$(code_of "$DEPLOY")
WP_CODE=$(code_of "$WP")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")

echo "── §0 instrument and negative controls ──"
if [ "$(wc -l <<<"$HOST_ENV_CODE")" -gt 300 ] && [ "$(wc -l <<<"$WP_CODE")" -gt 400 ]; then
  ok "code_of preserved production code in host_env.rs and wordpress.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'fn existing(d: &Path) -> Vec<PathBuf> { SUBS.iter().map(|s| d.join(s)).filter(|p| p.is_dir()).collect() }\n' > "$TMP/bad_sym.rs"
if detect_symlink_following_is_dir "$(code_of "$TMP/bad_sym.rs")"; then
  ok "CONTROL: detector catches symlink-following .filter(|p| p.is_dir())"
else
  bad "CONTROL: detector failed to catch symlink-following is_dir"
fi

printf 'safe_command("chown").args(["-R", "www-data:www-data", path]);\n' > "$TMP/bad_chown.rs"
if detect_hardcoded_www_data_chown "$(code_of "$TMP/bad_chown.rs")"; then
  ok "CONTROL: detector catches hardcoded www-data:www-data chown"
else
  bad "CONTROL: detector failed to catch hardcoded www-data:www-data chown"
fi

echo
echo "── §1 PHP-FPM nginx socket ACL across stock RPM, Remi, service installer, and setup.sh ──"
if has "$PHP_CODE" 'pub(crate) async fn ensure_fpm_nginx_acl(' \
   && has "$(fn_body_of "$PHP_CODE" install_version_rpm)" 'ensure_fpm_nginx_acl("/etc/php-fpm.d/www.conf")' \
   && has "$(fn_body_of "$PHP_CODE" install_version_remi)" 'ensure_fpm_nginx_acl(' \
   && has "$(fn_body_of "$SI_CODE" install_php)" 'ensure_fpm_nginx_acl("/etc/php-fpm.d/www.conf")' \
   && has "$SETUP_CODE" 'listen\.acl_users'; then
  ok "all RPM/Remi PHP-FPM install paths patch listen.acl_users for nginx"
else
  bad "one or more RPM/Remi PHP-FPM install paths missing listen.acl_users nginx ACL patch"
fi

echo
echo "── §2 Cross-distro site ownership (apache:nginx on RPM) ──"
if has "$HOST_ENV_CODE" '("apache", "nginx")' \
   && has "$HOST_ENV_TESTS" 'resolve_php_site_owner_and_nginx_owner_follow_distro_precedence'; then
  ok "host_env::php_site_owner maps RPM hosts to (apache, nginx) with unit tests"
else
  bad "host_env::php_site_owner missing (apache, nginx) mapping or unit tests"
fi

if ! detect_hardcoded_www_data_chown "$CMS_CODE" \
   && ! detect_hardcoded_www_data_chown "$DEPLOY_CODE" \
   && ! detect_hardcoded_www_data_chown "$WP_CODE" \
   && has "$NGINX_CODE" 'hand_docroot_to_php(' \
   && ! has "$NGINX_CODE" '.args([&owner, doc_root' \
   && has "$NGINX_CODE" 'nginx_owner()'; then
  ok "cms.rs, deploy.rs, wordpress.rs, and routes/nginx.rs use host_env owners instead of hardcoded www-data"
else
  bad "hardcoded www-data:www-data chown remains or host_env owner helpers missing"
fi

echo
echo "── §3 Symlink-safe, non-bloating SELinux writable-dir labeling ──"
RW_FN=$(fn_body_of "$HOST_ENV_CODE" existing_php_writable_dirs)
LBL_FN=$(fn_body_of "$HOST_ENV_CODE" label_php_writable_dirs)
if ! detect_symlink_following_is_dir "$RW_FN" \
   && has "$RW_FN" 'symlink_metadata' \
   && has "$RW_FN" 'canonicalize' \
   && has "$LBL_FN" 'chcon' \
   && has "$LBL_FN" '"-P"' \
   && has "$LBL_FN" '"-h"' \
   && ! has "$LBL_FN" 'semanage' \
   && has "$HOST_ENV_TESTS" 'existing_php_writable_dirs_rejects_symlinks_and_files'; then
  ok "label_php_writable_dirs verifies every component via symlink_metadata + canonicalize and uses chcon -R -P -h (no per-site semanage bloat)"
else
  bad "label_php_writable_dirs symlink guard, chcon -R -P -h, or symlink rejection test missing"
fi

if has "$SETUP_CODE" '/var/www/[^/]+/(storage|bootstrap/cache|database|wp-content|public/wp-content|var|writable|public/sites/default/files|public/administrator/cache|public/administrator/logs|public/cache|public/images|public/media|public/tmp)(/.*)?' \
   && has "$UPDATE_CODE" '/var/www/[^/]+/(storage|bootstrap/cache|database|wp-content|public/wp-content|var|writable|public/sites/default/files|public/administrator/cache|public/administrator/logs|public/cache|public/images|public/media|public/tmp)(/.*)?'; then
  ok "setup.sh and update.sh install a single static wildcard fcontext rule for PHP writable subdirs"
else
  bad "setup.sh or update.sh missing wildcard fcontext rule for PHP writable subdirs"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
