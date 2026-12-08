#!/usr/bin/env bash
# Regression pin for live SQLite site backup snapshotting & strict tar exit-1 handling.
#
#   1. FD-based directory traversal (`openat(..., O_NOFOLLOW | O_DIRECTORY)` +
#      `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)`) holding each target's
#      `parent_fd` and anchoring `sqlite3` via `pre_exec` `fchdir(parent_fd)` +
#      bare `./filename` so folder-swap races cannot redirect outside the site.
#   2. Strict site-owner enforcement (`validate_snapshot_owner` +
#      `resolve_allowed_site_ugid`): `sqlite3` runs via `setpriv` ONLY as the
#      expected site owner, never adopts foreign UIDs, and never falls back to
#      `(0, 0)` root.
#   3. Fail-closed on missing `sqlite3` / locked DB / identity swap; `VACUUM INTO`
#      with `busy_timeout=30000`; `O_NOFOLLOW` untrusted snapshot copy preserving
#      original mode; `statvfs` two-pass free-space check; `--no-wildcards`
#      before `tar --exclude`; DB files excluded from benign tar exit 1.
#   4. `sqlite3` / `sqlite` declared in `setup.sh`, `update.sh`, `install-agent.sh`.
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

BACKUPS=panel/agent/src/services/backups.rs
AGENT_MAIN=panel/agent/src/main.rs
AGENT_UNIT=panel/agent/dockpanel-agent.service
SETUP=scripts/setup.sh
UPDATE=scripts/update.sh
INSTALL_AGENT=scripts/install-agent.sh

for f in "$BACKUPS" "$AGENT_MAIN" "$AGENT_UNIT" "$SETUP" "$UPDATE" "$INSTALL_AGENT"; do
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

detect_root_fallback() {
  has "$1" 'Ok((0, 0))'
}
detect_path_string_walk() {
  has "$1" 'std::fs::read_dir('
}
detect_tmpfs_scratch() {
  has "$1" 'std::env::temp_dir('
}
detect_blocking_open() {
  has "$1" 'O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC'
}

CODE=$(code_of "$BACKUPS")
TESTS=$(tests_of "$BACKUPS")
MAIN_CODE=$(code_of "$AGENT_MAIN")
UNIT_CODE=$(sh_code_of "$AGENT_UNIT")
SETUP_CODE=$(sh_code_of "$SETUP")
UPDATE_CODE=$(sh_code_of "$UPDATE")
INSTALL_CODE=$(sh_code_of "$INSTALL_AGENT")

echo "── §0 instrument and negative controls ──"
if [ "$(wc -l <<<"$CODE")" -gt 500 ]; then
  ok "code_of preserved production code in backups.rs"
else
  bad "code_of stripped too much production code"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'fn bad_owner() -> Result<(u32, u32), String> { Ok((0, 0)) }\n' > "$TMP/bad_root.rs"
if detect_root_fallback "$(code_of "$TMP/bad_root.rs")"; then
  ok "CONTROL: detector catches planted (0, 0) root fallback"
else
  bad "CONTROL: detector failed to catch planted (0, 0) root fallback"
fi

printf 'fn bad_walk(d: &Path) { let _ = std::fs::read_dir(d); }\n' > "$TMP/bad_walk.rs"
if detect_path_string_walk "$(code_of "$TMP/bad_walk.rs")"; then
  ok "CONTROL: detector catches planted path-string std::fs::read_dir walk"
else
  bad "CONTROL: detector failed to catch path-string std::fs::read_dir"
fi

printf 'fn bad_tmp() { let _ = std::env::temp_dir().join("x"); }\n' > "$TMP/bad_tmp.rs"
if detect_tmpfs_scratch "$(code_of "$TMP/bad_tmp.rs")"; then
  ok "CONTROL: detector catches planted /tmp tmpfs std::env::temp_dir scratch dir"
else
  bad "CONTROL: detector failed to catch planted std::env::temp_dir scratch dir"
fi

printf 'let fd = libc::openat(d, n, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC);\n' > "$TMP/bad_fifo.rs"
if detect_blocking_open "$(code_of "$TMP/bad_fifo.rs")"; then
  ok "CONTROL: detector catches planted blocking openat without O_NONBLOCK"
else
  bad "CONTROL: detector failed to catch planted blocking openat without O_NONBLOCK"
fi

echo
echo "── §1 FD-based O_NOFOLLOW | O_DIRECTORY scan & fchdir-anchored snapshot ──"
FIND_FN=$(fn_body_of "$CODE" find_sqlite_files)
STAGE_FN=$(fn_body_of "$CODE" stage_sqlite_snapshots_with_bin)

OPEN_RO_FN=$(fn_body_of "$CODE" open_nofollow_readonly)
if ! detect_path_string_walk "$FIND_FN" \
   && ! detect_blocking_open "$FIND_FN" \
   && has "$CODE" 'libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC' \
   && has "$FIND_FN" 'libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC' \
   && has "$OPEN_RO_FN" 'libc::O_NOFOLLOW | libc::O_NONBLOCK' \
   && has "$FIND_FN" 'libc::fdopendir' \
   && has "$FIND_FN" 'fstatat_nofollow' \
   && has "$FIND_FN" 'libc::ELOOP' \
   && has "$FIND_FN" 'SQLITE_MAGIC' \
   && has "$FIND_FN" 'MAX_SQLITE_SCAN_DEPTH'; then
  ok "find_sqlite_files and open_nofollow_readonly walk by O_NOFOLLOW handles with O_NONBLOCK (FIFO-swap safe)"
else
  bad "find_sqlite_files or open_nofollow_readonly missing O_NONBLOCK or FD-based O_NOFOLLOW walk"
fi

if has "$STAGE_FN" 'cmd.pre_exec' \
   && has "$STAGE_FN" 'libc::fchdir(dir_raw_fd)' \
   && has "$STAGE_FN" 'format!("./{file_name_str}")' \
   && has "$STAGE_FN" 'fstatat_nofollow(&target.parent_fd' \
   && has "$STAGE_FN" 'post_st.st_ino as u64 != target.ino'; then
  ok "stage_sqlite_snapshots_with_bin anchors sqlite3 via pre_exec fchdir(parent_fd) with pre/post inode checks"
else
  bad "stage_sqlite_snapshots_with_bin missing fchdir(parent_fd) or pre/post inode verification"
fi

echo
echo "── §2 Strict site-owner enforcement (never root, never adopt foreign UID) ──"
OWNER_FN=$(fn_body_of "$CODE" resolve_allowed_site_ugid)
VALID_FN=$(fn_body_of "$CODE" validate_snapshot_owner)

if ! detect_root_fallback "$OWNER_FN" \
   && ! detect_root_fallback "$VALID_FN" \
   && has "$OWNER_FN" 'host_env::php_site_owner()' \
   && has "$VALID_FN" 'if allowed_uid == 0' \
   && has "$VALID_FN" 'if target_uid == 0' \
   && has "$VALID_FN" 'if target_uid != allowed_uid' \
   && has "$STAGE_FN" 'safe_command("setpriv")' \
   && has "$STAGE_FN" '"--no-new-privs"'; then
  ok "snapshot drops to fixed expected site owner via setpriv and refuses root or foreign UIDs"
else
  bad "snapshot owner guard missing, retains (0, 0) fallback, or omits setpriv"
fi

echo
echo "── §3 VACUUM INTO, untrusted O_NOFOLLOW copy, --no-wildcards, statvfs & strict tar exit 1 ──"
COPY_FN=$(fn_body_of "$CODE" copy_untrusted_sqlite_nofollow)
CREATE_FN=$(fn_body_of "$CODE" create_backup)
TAR1_FN=$(fn_body_of "$CODE" is_benign_tar_exit_one)

if has "$STAGE_FN" 'PRAGMA busy_timeout=30000; VACUUM INTO' \
   && has "$COPY_FN" 'open_nofollow_readonly' \
   && has "$COPY_FN" 'orig_mode & 0o777'; then
  ok "VACUUM INTO + 30s busy_timeout + O_NOFOLLOW untrusted snapshot copy preserving mode"
else
  bad "VACUUM INTO, O_NOFOLLOW copy, or mode preservation missing"
fi

if has "$CREATE_FN" 'check_free_space_for_two_pass_tar' \
   && has "$CREATE_FN" '"--no-wildcards".into()' \
   && has "$CREATE_FN" '"--no-unquote".into()' \
   && has "$CREATE_FN" '--exclude=./{rel_s}' \
   && has "$TAR1_FN" 'looks_like_sqlite_member_path'; then
  ok "two-pass tar checks free space, passes --no-wildcards --no-unquote before --exclude, and rejects DBs under tar exit 1"
else
  bad "two-pass tar missing free-space check, --no-wildcards/--no-unquote, or DB exclusion under exit 1"
fi

SCRATCH_FN=$(fn_body_of "$CODE" prepare_unpriv_sqlite_scratch_dir)
if has "$CODE" 'const SQLITE_SCRATCH_ROOT: &str = "/var/lib/dockpanel/sqlite-snapshots";' \
   && ! detect_tmpfs_scratch "$STAGE_FN" \
   && ! detect_tmpfs_scratch "$SCRATCH_FN" \
   && has "$SCRATCH_FN" 'from_mode(0o711)' \
   && has "$SCRATCH_FN" 'mode(0o700)' \
   && has "$STAGE_FN" '"SQLITE_TMPDIR"' \
   && has "$STAGE_FN" '"TMPDIR"'; then
  ok "unprivileged SQLite scratch dir lives on disk under /var/lib/dockpanel/sqlite-snapshots (0711 parent, 0700 per-run dir, never /tmp tmpfs)"
else
  bad "unprivileged SQLite scratch dir missing on-disk /var/lib/dockpanel root, 0711/0700 modes, or still references std::env::temp_dir"
fi

if has "$UNIT_CODE" 'MemoryHigh=384M' \
   && has "$UNIT_CODE" 'MemoryMax=512M' \
   && has "$MAIN_CODE" 'services::backups::cleanup_stale_sqlite_staging();'; then
  ok "dockpanel-agent.service throttles dirty page cache via MemoryHigh=384M and main.rs sweeps stale SQLite staging on startup"
else
  bad "missing MemoryHigh=384M in dockpanel-agent.service or cleanup_stale_sqlite_staging() call in main.rs"
fi

echo
echo "── §4 Installer packages & unit tests ──"
if has "$SETUP_CODE" 'sqlite3' && has "$UPDATE_CODE" 'sqlite3' && has "$INSTALL_CODE" 'sqlite3'; then
  ok "setup.sh, update.sh, and install-agent.sh declare sqlite3/sqlite package installation"
else
  bad "one or more installer scripts missing sqlite3/sqlite declaration"
fi

if has "$TESTS" 'fn validate_snapshot_owner_refuses_root_and_foreign_uid' \
   && has "$TESTS" 'fn sqlite_snapshot_ignores_folder_swap_between_scan_and_snapshot' \
   && has "$TESTS" 'fn stage_sqlite_snapshots_fails_loudly_when_sqlite3_is_missing' \
   && has "$TESTS" 'fn sqlite_scratch_dir_uses_on_disk_var_lib_dockpanel_with_0711_parent_and_0700_run_dir' \
   && has "$TESTS" 'fn sqlite_snapshot_handles_apostrophe_glob_chars_and_wal_journal_mode' \
   && has "$TESTS" 'fn find_sqlite_files_and_open_nofollow_do_not_hang_on_fifo_swap' \
   && has "$TESTS" 'fn cleanup_stale_sqlite_staging_reclaims_orphans_and_preserves_other_entries' \
   && has "$TESTS" 'fn benign_tar_exit_one_accepts_logs_and_dirs_but_rejects_databases_and_fatal_errors'; then
  ok "unit tests cover FIFO swap, startup sweep, on-disk 0711/0700 scratch dir, apostrophe/glob/WAL DBs, folder-swap race, root/foreign UID refusal, missing sqlite3, and tar exit-1 DB rejection"
else
  bad "one or more required unit tests missing in backups.rs"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
