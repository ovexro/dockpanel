#!/usr/bin/env bash
# Regression pin: no agent code writes the Debian web user into a chown.
# v2.246.0 made the web user per-distro (www-data / apache:nginx) but seven
# routes kept `chown -R www-data:www-data`; on the RHEL family that user does not
# exist, chown failed, the result was discarded, and a restored / cloned /
# migrated site stayed root-owned. All of them now go through host_env.
#   run: bash tests/web-owner-everywhere-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/panel/agent/src"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

NEEDLE='"www-data:www-data"'

if grep -qF -- "$NEEDLE" <<<'x.args(["-R", "www-data:www-data", p]);'; then
  ok "CONTROL: the needle matches a hardcoded owner"
else
  bad "CONTROL: the needle is blind"
fi

H=$(grep -rn --include=*.rs -F -- "$NEEDLE" "$SRC" || true)
[ -z "$H" ] && ok "no hardcoded \"www-data:www-data\" anywhere in the agent" || bad "hardcoded owner remains: $(echo "$H" | head -3)"

for f in routes/backups.rs services/staging.rs services/migration.rs services/app_process.rs; do
  grep -q 'hand_tree_except_git' "$SRC/$f" && ok "$f uses the shared handover" || bad "$f does not use hand_tree_except_git"
done
for f in services/sftp_accounts.rs services/site_user.rs; do
  grep -q 'php_site_owner()' "$SRC/$f" && ok "$f resolves the owner per distro" || bad "$f does not resolve the owner"
done
grep -q 'site_user::of_path' "$SRC/services/diagnostics.rs" && ok "services/diagnostics.rs hands a docroot to the site's user" || bad "services/diagnostics.rs does not ask site_user"
grep -qF 'listen.owner = {listen_owner}' "$SRC/services/nginx.rs" && ok "a pool's socket is the web user's, not the workers'" || bad "the pool socket follows the pool user (502 on SFTP sites after a restart)"
grep -q 'spawn(services::nginx::heal_sftp_pool_sockets())' "$SRC/main.rs" && ok "existing SFTP pools are repaired at agent start" || bad "the SFTP pool repair is not run at start"
n=$(grep -c 'hand_tree_except_git_async' "$SRC/services/staging.rs" || true)
[ "$n" -eq 2 ] && ok "staging clone and sync both hand the tree over" || bad "staging uses the handover $n times, want 2"
if grep -q 'fn tree_handover_plan' "$SRC/services/host_env.rs" && grep -q 'OsStr::new(".git")' "$SRC/services/host_env.rs"; then
  ok "the shared helper keeps .git out of the app's hands"
else
  bad "helper lost its .git rule"
fi
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
