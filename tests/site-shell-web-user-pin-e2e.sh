#!/usr/bin/env bash
# Regression pin (audit zone 4): the site terminal and the panic backstop use the host's web user;
# a new upload belongs to the web user (the site's own code can replace it);
# the upload answer does not hand the site owner the server's absolute path.
# `www-data` was a literal in the forked child: on the RHEL family (apache/nginx) getpwnam
# returned null and every site shell exited at once without a word.
#   run: bash tests/site-shell-web-user-pin-e2e.sh
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$REPO/panel/agent/src/routes/terminal.rs"
S="$REPO/panel/agent/src/routes/security.rs"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

code=$(grep -v '^\s*//' "$T" | sed '/#\[cfg(test)\]/,$d')
grep -q '"www-data' <<<"$code" && bad "terminal.rs names www-data in code" || ok "terminal.rs has no www-data literal in code"
grep -q 'getpwnam' <<<"$code" && bad "the forked child still looks the user up (getpwnam)" || ok "no user lookup in the forked child"
body=$(awk '/^fn open_pty_shell/{g=1} g{print} g&&/^}/{exit}' "$T")
pre=$(sed '/libc::fork()/,$d' <<<"$body")
grep -q 'site_user::of(domain)' <<<"$pre" && ok "the site's user is resolved before the fork" || bad "site_user::of is not called before the fork"
grep -q 'cannot open a site shell' <<<"$pre" && ok "a host without the web user refuses with a sentence" || bad "missing web user is not reported"
sec=$(grep -v '^\s*//' "$S")
grep -q '"-u", "www-data"' <<<"$sec" && bad "the panic backstop kills by the literal www-data" || ok "the panic backstop uses the resolved web user"
U="$REPO/panel/agent/src/routes/server_utils.rs"
body=$(awk '/^async fn file_upload/{g=1} g{print} g&&/^}/{exit}' "$U")
grep -q '"path": path_str' <<<"$body" && bad "the upload answer carries the absolute server path" || ok "the upload answer carries the site-relative path"
F="$REPO/panel/agent/src/services/files.rs"
body=$(awk '/^pub async fn upload_file/{g=1} g{print} g&&/^}/{exit}' "$F")
grep -q 'create_new(true)' <<<"$body" && ok "a new upload is created exclusively (tells new from existing, refuses a symlink)" || bad "upload_file no longer creates new files exclusively"
grep -q 'site_user::of_path' <<<"$body" && grep -q 'fchown' <<<"$body" && ok "a new upload is handed to the site's user" || bad "a new upload stays root-owned"
echo "pass=$PASS fail=$FAIL"; [ "$FAIL" -eq 0 ]
