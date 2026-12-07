#!/usr/bin/env bash
# Anything that EXECUTES content a site owner can write must not run as root:
# a PHP file in the site tree (wp-config.php, artisan, a CMS installer), or a
# cron line of a site no administrator owns. Each of these ran as root once, and
# each handed the host to whoever could edit that one file or add that one line.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

A=panel/agent/src
B=panel/backend/src
code_of() {
  awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit }
       { sub(/^[[:space:]]*\/\/.*$/, ""); print }' "$1"
}
has() { grep -qE -- "$2" <<<"$1"; }
body() { awk "/^$2/,/^}/" <<<"$(code_of "$1")"; }

# A command built to run wp-cli, php or sudo-to-wp with root's identity.
root_php() { grep -qE 'safe_command(_sync|_unsandboxed)?\((WP_CLI|"wp"|"php"|"sudo")\)' <<<"$1"; }

echo "1. the drop itself"
H=$(body "$A/safe_cmd.rs" 'pub fn web_command')
S=$(body "$A/safe_cmd.rs" 'pub fn site_command')
D=$(body "$A/safe_cmd.rs" 'fn command_as')
if has "$D" '\.uid\(uid\)\.gid\(gid\)' && has "$H" 'web_ids\(\)\?' && has "$H" 'command_as\(uid, gid' \
   && has "$S" 'ok_or_else' && has "$S" '\?' && has "$S" 'command_as\(uid, gid'; then
  ok "web_command and site_command set uid and gid, and fail when there is no user"
else bad "web_command does not drop privileges or does not fail closed"; fi

echo "2. wp-cli and artisan"
HITS=""
for f in "$A/services/wordpress.rs" "$A/services/wp_vulnerability.rs" "$A/routes/nginx.rs" "$A/routes/deploy.rs" "$A/routes/wordpress.rs"; do
  if root_php "$(code_of "$f")"; then HITS="$HITS $f"; fi
done
if [ -z "$HITS" ]; then ok "no wp-cli or php command is built with root's identity"
else bad "root wp-cli/php in:$HITS"; fi
if has "$(body "$A/routes/deploy.rs" 'async fn laravel_migrate')" 'site_command\(&site_dir, "php"\)'; then
  ok "laravel-migrate runs the repository's artisan as the web user"
else bad "laravel-migrate does not run as the web user"; fi
if has "$(body "$A/services/cms.rs" 'async fn run_cmd_in')" 'site_command\(dir, program\)'; then
  ok "CMS installers run programs from the site tree as the web user"
else bad "run_cmd_in runs a program from the site tree as root"; fi

echo "3. scheduled commands"
W=$(code_of "$A/services/wordpress.rs")
if has "$W" 'as_site_user\(Some\(domain\), &update\)' && has "$(code_of "$A/main.rs")" 'migrate_auto_update_lines'; then
  ok "the auto-update line drops to the site's user, and old lines are rewritten at start"
else bad "an auto-update cron line can run wp-cli as root"; fi
C=$(code_of "$A/routes/crons.rs")
if has "$(grep -B2 'pub run_as_root: bool' <<<"$C")" '#\[serde\(default\)\]'; then
  ok "a cron without the flag does not run as root"
else bad "run_as_root does not default to false"; fi
if has "$(body "$A/routes/crons.rs" 'async fn sync_crons')" 'as_site_user\(cron\.domain\.as_deref\(\), &cron\.command\)' \
   && has "$(body "$A/routes/crons.rs" 'async fn run_cron')" 'web_command\("bash"\)' \
   && has "$(body "$A/routes/crons.rs" 'async fn run_cron')" 'site_command\('; then
  ok "both the scheduled line and run-now honour the flag"
else bad "a cron path ignores run_as_root"; fi

echo "4. who gets root"
P=$(code_of "$B/routes/crons.rs")
if has "$P" '"run_as_root": c\.run_as_root && owner_is_admin' \
   && has "$P" '"run_as_root": cron\.run_as_root && site_owner_is_admin\(&state\.db, id\)'; then
  ok "root needs the job's own tick and an administrator owner, scheduled and run-now"
else bad "the panel grants root without the job's tick or the owner's role"; fi
if has "$(body "$B/routes/crons.rs" 'async fn require_root_grant')" 'claims\.role == "admin" && site_owner_is_admin' \
   && has "$P" 'require_root_grant\(&state\.db, id, &claims\)'; then
  ok "only an administrator can tick a job, on an administrator's site"
else bad "the root tick is not restricted"; fi
SD=$(code_of "$A/services/deploy.rs")
if has "$(body "$A/services/deploy.rs" 'fn script_shell')" 'site_command\(site_dir, "bash"\)' \
   && [ "$(grep -c 'script_shell(&site_dir, ' <<<"$SD")" -eq 2 ] \
   && [ "$(grep -c 'safe_command("bash")' <<<"$SD")" -eq 1 ]; then
  ok "both deploy paths run the script as the site's user unless root is ticked"
else bad "a deploy path picks the script's identity on its own"; fi
if [ "$(grep -B2 'pub script_as_root: bool' "$A/routes/deploy.rs" | grep -c '#\[serde(default)\]')" -eq 2 ] \
   && has "$(code_of "$B/routes/deploy.rs")" 'config\.script_as_root && deploy_script\.is_some\(\)'; then
  ok "a deploy request without the tick does not run as root"
else bad "script_as_root does not default to false"; fi
if has "$(code_of "$B/main.rs")" 'routes::crons::run_resync' \
   && has "$(code_of "$B/routes/sites.rs")" 'crons::resync_all' \
   && has "$(code_of "$B/routes/users.rs")" 'crons::resync_all'; then
  ok "lines are rewritten at start, periodically, on transfer and on role change"
else bad "existing cron lines are not re-evaluated"; fi

echo "5. root does not read or write for a tenant on the way"
U=$(code_of "$A/services/app_process.rs")
if ! grep -q '^EnvironmentFile=' <<<"$U" && has "$U" '^ExecStart=\{AGENT_BIN\} \{env_flag\} ' \
   && has "$(code_of "$A/main.rs")" 'migrate_env_file_units'; then
  ok "an app's .env is loaded by the app's own user, and old units are rewritten at start"
else bad "PID1 reads a file the site owner controls, or old units are left as they were"; fi
if has "$(body "$A/services/env_exec.rs" 'pub fn run')" 'geteuid\(\) \} == 0'; then
  ok "the .env loader refuses to run as root"
else bad "the .env loader can run as root"; fi
I=$(code_of "$A/services/image_optimize.rs")
O=$(body "$A/routes/nginx.rs" 'async fn optimize_images')
if has "$I" 'web_command\(tool\)' && has "$I" 'files::create_new_file' \
   && ! has "$O" 'safe_command\("(cwebp|avifenc)"\)'; then
  ok "images are converted as the web user and written through the pinned layer"
else bad "image conversion runs or writes as root by path"; fi

J=$(body "$A/services/cms.rs" 'pub async fn install_joomla')
if has "$J" 'hand_docroot_to_web_user' && has "$J" 'run_cmd_in\(&public_dir, "php", &\["-r", PHP_UNZIP' \
   && ! has "$J" 'chown_site|run_cmd\("unzip"|safe_command\("ch(own|mod)"\)'; then
  ok "Joomla is unpacked as the web user and root never chowns inside the document root"
else bad "root writes or chowns by path in a document root the site owner can replace"; fi
C=$(code_of "$A/services/cms.rs")
S=$(awk '/^    async fn composer/,/^    }/' <<<"$C")
if has "$S" 'run_cmd_in\(&self\.path\(\), "env"' && ! has "$C" 'run_cmd\((COMPOSER|&composer|"php"|"composer"|"env")'; then
  ok "Composer and its package scripts run as the web user"
else bad "a Composer-based installer can run package code as root"; fi

echo "6. negative control"
if root_php 'safe_command(WP_CLI)' && root_php 'safe_command("php")'; then
  ok "the detector flags the old root invocations"
else bad "the detector missed the defect it exists for"; fi

echo
echo "tenant-code-not-root: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
