#!/usr/bin/env bash
#
# Regression pin: the agent's file manager never acts on a path string it
# checked earlier. A site's own user can swap any folder for a symlink at any
# moment, so every operation walks from the site root with O_NOFOLLOW and acts
# on the directory it holds open (/proc/self/fd/N/<name>).
#
#   1. the service opens with O_NOFOLLOW and works relative to held handles
#   2. the routes hand a SitePath to the service and open nothing by name
#   3. no service verb takes a bare path, so a caller cannot skip the walk
#   4. the swap-after-check unit tests exist
#   5. the .env, wp-config and PHP-log handlers use the same layer
#   6. negative control: the detector fails on the real defect
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

NGX=panel/agent/src/routes/nginx.rs
SVC=panel/agent/src/services/files.rs
RT=panel/agent/src/routes/files.rs
UP=panel/agent/src/routes/server_utils.rs
for f in "$SVC" "$RT" "$UP"; do [ -f "$f" ] || { echo "missing $f"; exit 1; }; done

# Code only: test module cut at its cfg line, // comments blanked.
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/\/\/.*$/, ""); print }' "$1"
}
has() { grep -qE -- "$2" <<<"$1"; }

SVC_CODE=$(code_of "$SVC")

# Opens something by a path string that came from a check, not from a handle.
opens_by_checked_path() {
  has "$1" '(fs::(File::open|write|read|read_to_string|create_dir_all|remove_file|remove_dir_all|rename|metadata)|OpenOptions::new\(\)[^;]*\.open)\(&?(safe|full_path|target|from|to)\b'
}

if has "$SVC_CODE" 'O_NOFOLLOW' && has "$SVC_CODE" '/proc/self/fd/'; then
  ok "the service walks with O_NOFOLLOW and acts through /proc/self/fd/<held dir>"
else
  bad "the service no longer opens with O_NOFOLLOW relative to a held directory"
fi

if opens_by_checked_path "$(code_of "$RT")" || opens_by_checked_path "$(code_of "$UP")"; then
  bad "a route opens the checked path by name again"
else
  ok "the routes open nothing by the checked path (service verbs do it through handles)"
fi

if has "$(code_of "$RT")" 'files::(resolve_safe_path|resolve_safe_child)' && has "$SVC_CODE" 'pub fn resolve_safe_path\([^)]*\) -> Result<SitePath'; then
  ok "resolve_safe_path hands back a SitePath, not a PathBuf"
else
  bad "resolve_safe_path returns a bare path again"
fi

if has "$SVC_CODE" 'pub async fn (read_file|write_file|upload_file|create_entry|delete_entry|list_directory)\([a-z_]+: &(Path|PathBuf)\b' \
   || has "$SVC_CODE" 'pub async fn rename_entry\([a-z_]+: &(Path|PathBuf)\b'; then
  bad "a service verb takes a bare path again, so a caller can skip the walk"
else
  ok "every service verb takes a SitePath"
fi

TESTS=$(awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ {p=1} p' "$SVC")
if has "$TESTS" 'fn a_folder_swapped_after_the_check_is_never_followed' \
   && has "$TESTS" 'fn a_file_swapped_after_the_check_is_never_followed' \
   && has "$TESTS" 'fn every_verb_still_works_through_an_in_site_symlink'; then
  ok "the swap-after-check unit tests are present"
else
  bad "a swap-after-check unit test was removed"
fi

# Handlers that run as root on files the site's own user can replace with a symlink.
NGX_CODE=$(code_of "$NGX")
env_body=$(awk '/^async fn (get_env|set_env)\(/,/^}/' <<<"$NGX_CODE")
if has "$env_body" 'resolve_safe_path\(&domain, ".env"\)' \
   && ! has "$env_body" 'std::fs::(read_to_string|write)|format!\("/var/www/\{domain\}/\.env"\)|"chown"'; then
  ok "the .env handlers go through the pinned-path layer (no read/write/chown by name)"
else
  bad "a .env handler reads, writes or chowns /var/www/<domain>/.env by name again"
fi

wp_body=$(awk '/^async fn (redis_enable|redis_disable)\(/,/^}/' <<<"$NGX_CODE")
if has "$wp_body" 'resolve_safe_path\(&domain, "public/wp-config.php"\)' \
   && ! has "$wp_body" 'std::fs::(read_to_string|write)\(&wp_config'; then
  ok "the Redis wp-config handlers go through the pinned-path layer"
else
  bad "a Redis handler reads or writes wp-config.php by name again"
fi

log_body=$(awk '/^async fn php_errors\(/,/^}/' <<<"$NGX_CODE")
if has "$log_body" 'tail_lines' && ! has "$log_body" '^[[:space:]]*format!\("/var/www/[^"]*laravel[.]log"\),'; then
  ok "php_errors reads the in-site log through the pinned-path layer"
else
  bad "php_errors tails a path inside /var/www by name again"
fi

# The WordPress hardening and security check: wp-config.php and uploads/.htaccess are
# touched through the pinned-path layer, never chmod/chown/read by name.
WPV=panel/agent/src/services/wp_vulnerability.rs
# This file has a cfg(test) helper above its code, so cut at the first test MODULE instead.
WPV_CODE=$(awk '/^mod [a-z_]+_tests/ { exit } { sub(/\/\/.*$/, ""); print }' "$WPV")
harden_body=$(awk '/^pub async fn apply_hardening\(/,/^}/' <<<"$WPV_CODE")
if has "$harden_body" 'wp_site_path\(domain, wp_config_rel\)' \
   && has "$harden_body" 'chmod_existing' && has "$harden_body" 'chown_existing' \
   && ! has "$harden_body" '"chmod"|"chown"|wp-config\.php"\)\)'; then
  ok "apply_hardening chmods/chowns wp-config.php through the pinned-path layer"
else
  bad "apply_hardening touches wp-config.php by name again (chmod/chown follow a symlink)"
fi

if has "$harden_body" '"disable-file-editing" \| "wp-config-perms" \| "debug-disabled" \| "force-ssl" \| "auto-updates"' \
   && has "$harden_body" 'wp_config_path\.is_err\(\)'; then
  ok "every wp-cli wp-config fix is refused when wp-config.php leaves the site"
else
  bad "a wp-config fix can run wp-cli against a symlinked wp-config.php"
fi

check_body=$(awk '/^pub async fn check_security\(/,/^}/' <<<"$WPV_CODE")
if has "$check_body" 'wp_site_path\(domain, wp_config_rel\)' \
   && ! has "$check_body" 'std::fs::(read_to_string|metadata)'; then
  ok "check_security reads wp-config.php and the uploads .htaccess through the pinned-path layer"
else
  bad "check_security reads wp-config.php by name again"
fi

PLANT=$'let safe = files::resolve_safe_path(&domain, rel)?;\nlet content = tokio::fs::read_to_string(&safe).await?;'
if opens_by_checked_path "$PLANT"; then
  ok "opening the checked path by name is rejected (negative control fired)"
else
  bad "the detector accepted an open by checked path name: it cannot fail"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
