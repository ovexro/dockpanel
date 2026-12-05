#!/usr/bin/env bash
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1"; }

code_of() {
  awk '
    in_test == 1 {
      if ($0 ~ /^}$/) { in_test = 0 }
      next
    }
    held == 1 {
      if ($0 ~ /^mod /) { in_test = 1; held = 0; next }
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

BACKUPS=panel/agent/src/services/backups.rs
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
INSTALL_AGENT=scripts/install-agent.sh

for f in "$BACKUPS" "$SETUP" "$UPDATE" "$INSTALL_AGENT"; do
  [ -f "$f" ] || { bad "SETUP: missing $f"; exit 1; }
done

C_BK=$(code_of "$BACKUPS")
S_SETUP=$(cat "$SETUP")
S_UPDATE=$(cat "$UPDATE")
S_IA=$(cat "$INSTALL_AGENT")

echo "── Hardened live SQLite backup & benign tar exit-1 pins ──"

check_magic_header_detection() {
  local src="$1"
  local find_fn open_fn
  find_fn=$(fnbody "$src" 'fn find_sqlite_files(')
  open_fn=$(fnbody "$src" 'fn open_nofollow_readonly(')
  hasF "$src" 'SQLite format 3\0' \
    && hasF "$open_fn" 'libc::O_NOFOLLOW' \
    && hasF "$find_fn" 'is_sqlite_file(&path)' \
    && hasF "$find_fn" 'MAX_SQLITE_SCAN_DEPTH' \
    && ! hasF "$find_fn" 'Some("sqlite" | "sqlite3")'
}

check_unprivileged_setpriv_vacuum() {
  local src="$1"
  local stage_fn ugid_fn
  stage_fn=$(fnbody "$src" 'async fn stage_sqlite_snapshots_with_bin(')
  ugid_fn=$(fnbody "$src" 'fn resolve_snapshot_ugid(')
  hasF "$stage_fn" 'safe_command("setpriv")' \
    && hasF "$stage_fn" '--no-new-privs' \
    && hasF "$stage_fn" '--clear-groups' \
    && hasF "$stage_fn" 'VACUUM INTO' \
    && hasF "$stage_fn" 'busy_timeout=30000' \
    && hasF "$stage_fn" 'kill_on_drop(true)' \
    && hasF "$ugid_fn" 'meta.mode() & 0o022 != 0'
}

check_nofollow_copy_and_mode() {
  local src="$1"
  local copy_fn
  copy_fn=$(fnbody "$src" 'fn copy_untrusted_sqlite_nofollow(')
  hasF "$copy_fn" 'open_nofollow_readonly(src)' \
    && hasF "$copy_fn" 'is_symlink()' \
    && hasF "$copy_fn" '&header != SQLITE_MAGIC' \
    && hasF "$copy_fn" 'orig_mode & 0o777'
}

check_fail_closed_and_disk_check() {
  local src="$1"
  local create_fn space_fn
  create_fn=$(fnbody "$src" 'pub async fn create_backup(')
  space_fn=$(fnbody "$src" 'fn check_free_space_for_two_pass_tar(')
  hasF "$create_fn" 'find_sqlite_files(&site_root)' \
    && hasF "$create_fn" 'stage_sqlite_snapshots_with_bin(' \
    && hasF "$create_fn" 'check_free_space_for_two_pass_tar(' \
    && hasF "$create_fn" 'return Err(e);' \
    && hasF "$space_fn" 'libc::statvfs('
}

check_tar_two_pass_and_cleanup() {
  local src="$1"
  local create_fn
  create_fn=$(fnbody "$src" 'pub async fn create_backup(')
  hasF "$create_fn" '--exclude=./{rel_s}' \
    && hasF "$create_fn" '--exclude=./{rel_s}-wal' \
    && hasF "$create_fn" '--exclude=./{rel_s}-shm' \
    && hasF "$create_fn" '--exclude=./{rel_s}-journal' \
    && hasF "$create_fn" '"rf".into()' \
    && hasF "$create_fn" 'safe_command("gzip")' \
    && hasF "$create_fn" 'remove_dir_all(&sqlite_stage)' \
    && hasF "$create_fn" 'remove_file(&tmp_tar)' \
    && hasF "$create_fn" 'remove_file(&tmp_tar_gz)'
}

check_benign_tar_rejects_db() {
  local src="$1"
  local helper_fn db_fn
  helper_fn=$(fnbody "$src" 'fn is_benign_tar_exit_one(')
  db_fn=$(fnbody "$src" 'fn looks_like_sqlite_member_path(')
  hasF "$helper_fn" 'status.code() != Some(1)' \
    && hasF "$helper_fn" 'lines.is_empty()' \
    && hasF "$helper_fn" 'looks_like_sqlite_member_path(member, site_root)' \
    && hasF "$db_fn" '".db"' \
    && hasF "$db_fn" '".sqlite"' \
    && hasF "$db_fn" 'is_sqlite_file(&candidate)'
}

check_installers_declare_sqlite3() {
  local s_setup="$1" s_update="$2" s_ia="$3"
  hasF "$s_setup" 'cron sqlite3' \
    && hasF "$s_setup" 'cronie sqlite' \
    && hasF "$s_update" 'command -v sqlite3' \
    && hasF "$s_update" 'apt-get install -y sqlite3' \
    && hasF "$s_update" 'dnf install -y sqlite' \
    && hasF "$s_ia" 'sshpass sqlite3' \
    && hasF "$s_ia" 'sshpass sqlite'
}

if check_magic_header_detection "$C_BK"; then
  ok "find_sqlite_files detects SQLite DBs by magic header (including .db) with O_NOFOLLOW and bounded depth"
else
  bad "find_sqlite_files missing magic-header scan, O_NOFOLLOW, or depth cap"
fi

MUT=$(sed 's/libc::O_NOFOLLOW/0/g' <<<"$C_BK")
if ! check_magic_header_detection "$MUT"; then
  ok "negative control: dropping O_NOFOLLOW triggers magic-header detector"
else
  bad "negative control failed: magic-header detector missed dropped O_NOFOLLOW"
fi

if check_unprivileged_setpriv_vacuum "$C_BK"; then
  ok "stage_sqlite_snapshots runs VACUUM INTO via setpriv --reuid/--regid --clear-groups --no-new-privs"
else
  bad "stage_sqlite_snapshots missing unprivileged setpriv drop or VACUUM INTO"
fi

MUT=$(sed 's/safe_command("setpriv")/safe_command("sqlite3")/g' <<<"$C_BK")
if ! check_unprivileged_setpriv_vacuum "$MUT"; then
  ok "negative control: dropping setpriv privilege drop triggers snapshot detector"
else
  bad "negative control failed: snapshot detector missed dropped setpriv"
fi

if check_nofollow_copy_and_mode "$C_BK"; then
  ok "copy_untrusted_sqlite_nofollow refuses symlinks, checks SQLite header, and preserves original file mode"
else
  bad "copy_untrusted_sqlite_nofollow missing symlink guard, header check, or mode preservation"
fi

MUT=$(sed 's/orig_mode & 0o777/0o644/g' <<<"$C_BK")
if ! check_nofollow_copy_and_mode "$MUT"; then
  ok "negative control: hardcoding 0644 triggers mode-preservation detector"
else
  bad "negative control failed: detector missed hardcoded 0644 mode"
fi

if check_fail_closed_and_disk_check "$C_BK"; then
  ok "create_backup fails closed on SQLite snapshot errors and checks statvfs free space before two-pass tar"
else
  bad "create_backup missing fail-closed propagation or statvfs space check"
fi

MUT=$(sed 's/libc::statvfs(/noop_statvfs(/g' <<<"$C_BK")
if ! check_fail_closed_and_disk_check "$MUT"; then
  ok "negative control: removing statvfs disk check triggers space detector"
else
  bad "negative control failed: detector missed removed statvfs check"
fi

if check_tar_two_pass_and_cleanup "$C_BK"; then
  ok "create_backup excludes live SQLite/journal files in pass 1, appends snapshots in pass 2, and cleans all temp artifacts"
else
  bad "create_backup missing two-pass exclusion, append, or cleanup"
fi

MUT=$(sed 's/--exclude=\.\/{rel_s}-wal/--keep-wal/g' <<<"$C_BK")
if ! check_tar_two_pass_and_cleanup "$MUT"; then
  ok "negative control: dropping -wal exclusion triggers two-pass detector"
else
  bad "negative control failed: two-pass detector missed dropped -wal exclusion"
fi

if check_benign_tar_rejects_db "$C_BK"; then
  ok "is_benign_tar_exit_one excludes database files (.db/.sqlite/magic-header) from the benign exit-1 set"
else
  bad "is_benign_tar_exit_one missing database exclusion guard"
fi

MUT=$(sed 's/looks_like_sqlite_member_path(member, site_root)/false/g' <<<"$C_BK")
if ! check_benign_tar_rejects_db "$MUT"; then
  ok "negative control: accepting DB files as benign triggers exit-1 detector"
else
  bad "negative control failed: exit-1 detector missed dropped DB exclusion"
fi

if check_installers_declare_sqlite3 "$S_SETUP" "$S_UPDATE" "$S_IA"; then
  ok "setup.sh, update.sh, and install-agent.sh install sqlite3/sqlite on Debian and RPM hosts"
else
  bad "installer scripts missing sqlite3/sqlite package declarations"
fi

MUT=$(sed 's/cron sqlite3/cron/g' <<<"$S_SETUP")
if ! check_installers_declare_sqlite3 "$MUT" "$S_UPDATE" "$S_IA"; then
  ok "negative control: removing sqlite3 from setup.sh triggers installer detector"
else
  bad "negative control failed: installer detector missed removed sqlite3"
fi

printf '\nResults: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
