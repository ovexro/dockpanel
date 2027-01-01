#!/usr/bin/env bash
# Regression pin for concurrent site backup races, missing volume preflight,
# and empty Docker volume verification & restore drills.
#
#   1. `make_staging` in `panel/agent/src/services/backups.rs` prefixes a per-call
#      UUID before `{tag}` and creates the leaf directory with non-recursive
#      `DirBuilder::new().mode(0o700).create(&dir)` so two backups running in the
#      same second never share a staging tree while preserving the `-sqlite`
#      suffix matched by `cleanup_stale_sqlite_staging_at`.
#   2. `create_backup` holds `crate::site_lock::lock_site(&format!("backup:{domain}")).await`
#      (bound to `_guard`, NOT the whole-site `lock_site(domain)` key) for its
#      full duration so concurrent backups serialize without stalling nginx/SSL/
#      analytics/alias edits, disambiguates same-second filenames via
#      `next_available_backup_filename`, and tags two-pass SQLite temp tar paths
#      with a per-run UUID (`run_id`).
#   3. `verify_volume_archive` in `panel/agent/src/services/backup_verify.rs`
#      uses `tar_archive_entry_count` (`tar tzf`) to distinguish legitimately
#      empty Docker volumes (>= 1 entry, such as `./`) from zero-entry EOF-only
#      tar streams (`archive_entries == 0`) and computes its verdict via
#      `volume_backup_passed(&checks)`.
#   4. `backup_volume` in `panel/agent/src/services/volume_backup.rs` verifies
#      volume existence via `docker volume inspect` before `create_dir_all` or
#      `docker run -v` so missing volumes fail with 404 instead of being
#      silently auto-created as empty volumes.
#   5. `run_volume_drill` / `evaluate_volume_probe` in
#      `panel/agent/src/services/backup_drill.rs` treats a cleanly restored
#      empty volume the same way verification does (passing when
#      `tar_archive_entry_count > 0`, still failing on zero-entry streams).
#
# Pure source analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

BACKUPS=panel/agent/src/services/backups.rs
VERIFY=panel/agent/src/services/backup_verify.rs
VOL_SVC=panel/agent/src/services/volume_backup.rs
VOL_ROUTE=panel/agent/src/routes/volume_backup.rs
DRILL=panel/agent/src/services/backup_drill.rs

for f in "$BACKUPS" "$VERIFY" "$VOL_SVC" "$VOL_ROUTE" "$DRILL"; do
  [ -f "$f" ] || { echo "missing subject $f"; exit 1; }
done

TMPDIR_PIN=$(mktemp -d)
trap 'rm -rf "$TMPDIR_PIN"' EXIT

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
  local src="$1" name="$2"
  awk -v fn="$name" '
    $0 ~ ("fn " fn "\\(") { inside = 1; depth = 0 }
    inside {
      print
      line = $0
      opens = gsub(/\{/, "{", line)
      closes = gsub(/\}/, "}", line)
      depth += opens - closes
      if (depth <= 0 && opens + closes > 0) { exit }
    }
  ' <<<"$src"
}

hasF() { grep -Fq -- "$2" <<<"$1"; }

check_make_staging() {
  local fn_body
  fn_body=$(fn_body_of "$1" make_staging)
  hasF "$fn_body" 'uuid::Uuid::new_v4()' \
    && hasF "$fn_body" '{}-{tag}' \
    && hasF "$fn_body" 'DirBuilder::new()' \
    && hasF "$fn_body" '.create(&dir)' \
    && ! hasF "$fn_body" 'staging_root().join(tag)' \
    && ! hasF "$fn_body" 'create_dir_all(&dir)'
}

check_create_backup_lock() {
  local fn_body
  fn_body=$(fn_body_of "$1" create_backup)
  hasF "$fn_body" 'let _guard = crate::site_lock::lock_site(&format!("backup:{domain}")).await;' \
    && ! hasF "$fn_body" 'lock_site(domain)'
}

check_create_backup_filename() {
  local fn_body
  fn_body=$(fn_body_of "$1" create_backup)
  hasF "$fn_body" 'next_available_backup_filename(&dest_dir, domain, &timestamp)' \
    && ! hasF "$fn_body" 'let filename = format!("{domain}-{timestamp}.tar.gz");'
}

check_tmp_tar_unique() {
  local fn_body
  fn_body=$(fn_body_of "$1" create_backup)
  hasF "$fn_body" 'let run_id = uuid::Uuid::new_v4()' \
    && hasF "$fn_body" '.{filename}.{run_id}.tmp.tar' \
    && hasF "$fn_body" '.{filename}.{run_id}.tmp.tar.gz'
}

check_volume_empty_handling() {
  local helper_body fn_body
  helper_body=$(fn_body_of "$1" tar_archive_entry_count)
  fn_body=$(fn_body_of "$1" verify_volume_archive)
  hasF "$helper_body" '"tzf"' \
    && hasF "$helper_body" 'kill_on_drop(true)' \
    && hasF "$fn_body" 'tar_archive_entry_count(backup_path).await' \
    && hasF "$fn_body" 'archive_entries > 0' \
    && hasF "$fn_body" '0 archive entries' \
    && ! hasF "$fn_body" 'passed: file_count > 0,'
}

check_volume_verdict() {
  local fn_body
  fn_body=$(fn_body_of "$1" verify_volume_archive)
  hasF "$fn_body" 'volume_backup_passed(&checks)' \
    && ! hasF "$fn_body" 'passed: checks_passed == checks_run,'
}

check_volume_preflight() {
  local fn_body inspect_line mkdir_line run_line
  fn_body=$(fn_body_of "$1" backup_volume)
  hasF "$fn_body" 'ensure_volume_exists(volume_name).await?;' || return 1
  inspect_line=$(grep -nF 'ensure_volume_exists(volume_name).await?;' <<<"$fn_body" | head -n1 | cut -d: -f1)
  mkdir_line=$(grep -nF 'create_dir_all(&dest_dir)' <<<"$fn_body" | head -n1 | cut -d: -f1)
  run_line=$(grep -nF 'safe_command("docker")' <<<"$fn_body" | head -n1 | cut -d: -f1)
  [ -n "$inspect_line" ] && [ -n "$mkdir_line" ] && [ -n "$run_line" ] \
    && [ "$inspect_line" -lt "$mkdir_line" ] \
    && [ "$inspect_line" -lt "$run_line" ]
}

check_drill_empty_handling() {
  local fn_body
  fn_body=$(fn_body_of "$1" evaluate_volume_probe)
  hasF "$fn_body" 'tar_archive_entry_count(backup_path).await' \
    && hasF "$fn_body" 'if archive_entries == 0' \
    && hasF "$fn_body" 'empty volume'
}

BACKUPS_CODE=$(code_of "$BACKUPS")
BACKUPS_TESTS=$(tests_of "$BACKUPS")
VERIFY_CODE=$(code_of "$VERIFY")
VERIFY_TESTS=$(tests_of "$VERIFY")
VOL_SVC_CODE=$(code_of "$VOL_SVC")
VOL_SVC_TESTS=$(tests_of "$VOL_SVC")
VOL_ROUTE_CODE=$(code_of "$VOL_ROUTE")
DRILL_CODE=$(code_of "$DRILL")
DRILL_TESTS=$(tests_of "$DRILL")

echo "── 1. Concurrent site backup serialization & unique staging ──"

if check_make_staging "$BACKUPS_CODE"; then
  ok "1.1 make_staging uses UUID prefix before {tag} and non-recursive DirBuilder::create"
else
  bad "1.1 make_staging does not create unique non-shared staging dirs preserving suffix"
fi

if check_create_backup_lock "$BACKUPS_CODE"; then
  ok "1.2 create_backup holds scoped backup:{domain} lock and never takes whole-site lock_site(domain)"
else
  bad "1.2 create_backup missing scoped backup:{domain} lock or still holds whole-site lock_site(domain)"
fi

if check_create_backup_filename "$BACKUPS_CODE"; then
  ok "1.3 create_backup disambiguates same-second archive names via next_available_backup_filename"
else
  bad "1.3 create_backup can overwrite same-second archive files"
fi

if check_tmp_tar_unique "$BACKUPS_CODE"; then
  ok "1.4 two-pass SQLite temp tar paths include a per-run UUID"
else
  bad "1.4 two-pass SQLite temp tar paths lack a per-run UUID"
fi

if hasF "$BACKUPS_TESTS" 'fn make_staging_returns_distinct_dirs_for_identical_tags' \
  && hasF "$BACKUPS_TESTS" 'fn next_available_backup_filename_disambiguates_same_second_collisions' \
  && hasF "$BACKUPS_TESTS" 'fn concurrent_site_backups_with_live_sqlite_both_succeed_with_distinct_archives' \
  && hasF "$BACKUPS_TESTS" 'fn create_backup_does_not_block_on_whole_site_lock'; then
  ok "1.5 backups.rs unit tests pin staging uniqueness, filename disambiguation, concurrent SQLite backups, and non-blocking whole-site lock"
else
  bad "1.5 backups.rs missing concurrent backup / staging / non-blocking lock unit tests"
fi

MUT_STAGE="$TMPDIR_PIN/mut_stage.rs"
sed 's/root.join(format!("{}-{tag}", uuid::Uuid::new_v4().simple()))/staging_root().join(tag)/' "$BACKUPS" > "$MUT_STAGE"
MUT_STAGE_CODE=$(code_of "$MUT_STAGE")
if ! check_make_staging "$MUT_STAGE_CODE"; then
  ok "1.6 negative control: reverting make_staging to shared tag dir fails detector"
else
  bad "1.6 negative control failed: detector accepted shared staging dir"
fi

MUT_WHOLE_LOCK="$TMPDIR_PIN/mut_whole_lock.rs"
sed 's/lock_site(&format!("backup:{domain}"))/lock_site(domain)/' "$BACKUPS" > "$MUT_WHOLE_LOCK"
MUT_WHOLE_LOCK_CODE=$(code_of "$MUT_WHOLE_LOCK")
if ! check_create_backup_lock "$MUT_WHOLE_LOCK_CODE"; then
  ok "1.7 negative control: reverting create_backup to whole-site lock_site(domain) fails detector"
else
  bad "1.7 negative control failed: detector accepted blocking whole-site lock_site(domain)"
fi

MUT_LOCK="$TMPDIR_PIN/mut_lock.rs"
grep -v 'site_lock::lock_site(&format!("backup:{domain}"))' "$BACKUPS" > "$MUT_LOCK"
MUT_LOCK_CODE=$(code_of "$MUT_LOCK")
if ! check_create_backup_lock "$MUT_LOCK_CODE"; then
  ok "1.8 negative control: removing backup lock from create_backup fails detector"
else
  bad "1.8 negative control failed: detector accepted unlocked create_backup"
fi

MUT_FNAME="$TMPDIR_PIN/mut_fname.rs"
sed 's/next_available_backup_filename(&dest_dir, domain, &timestamp)/format!("{domain}-{timestamp}.tar.gz")/' "$BACKUPS" > "$MUT_FNAME"
MUT_FNAME_CODE=$(code_of "$MUT_FNAME")
if ! check_create_backup_filename "$MUT_FNAME_CODE"; then
  ok "1.9 negative control: reverting create_backup to bare timestamp filename fails detector"
else
  bad "1.9 negative control failed: detector accepted clobbering same-second filename"
fi

echo
echo "── 2. Empty Docker volume backup verification ──"

VOL_PASS_FN=$(fn_body_of "$VERIFY_CODE" volume_backup_passed)
if hasF "$VOL_PASS_FN" '"file_exists"' \
  && hasF "$VOL_PASS_FN" '"extract_success"' \
  && hasF "$VOL_PASS_FN" '"file_count"'; then
  ok "2.1 volume_backup_passed requires file_exists, extract_success, and file_count"
else
  bad "2.1 volume_backup_passed missing required checks"
fi

if check_volume_empty_handling "$VERIFY_CODE"; then
  ok "2.2 verify_volume_archive uses tar_archive_entry_count (tar tzf) when file_count == 0 (empty volume passes, 0-entry stream fails)"
else
  bad "2.2 verify_volume_archive does not distinguish empty volumes from 0-entry tar streams"
fi

if check_volume_verdict "$VERIFY_CODE"; then
  ok "2.3 verify_volume_archive computes verdict via volume_backup_passed(&checks)"
else
  bad "2.3 verify_volume_archive does not use volume_backup_passed(&checks)"
fi

if hasF "$VERIFY_TESTS" 'fn volume_backup_passed_requires_all_three_checks' \
  && hasF "$VERIFY_TESTS" 'fn verify_volume_archive_passes_for_legitimately_empty_volume' \
  && hasF "$VERIFY_TESTS" 'fn verify_volume_archive_passes_for_populated_volume' \
  && hasF "$VERIFY_TESTS" 'fn verify_volume_archive_fails_for_zero_entry_tar_stream' \
  && hasF "$VERIFY_TESTS" 'fn verify_volume_archive_fails_for_corrupt_archive'; then
  ok "2.4 backup_verify.rs unit tests cover verdict helper, empty, populated, 0-entry, and corrupt volume archives"
else
  bad "2.4 backup_verify.rs missing volume verification unit tests"
fi

MUT_VOL_EMPTY="$TMPDIR_PIN/mut_vol_empty.rs"
sed 's/"tzf"/"xzf"/g; s/archive_entries > 0/file_count > 0/g' "$VERIFY" > "$MUT_VOL_EMPTY"
MUT_VOL_EMPTY_CODE=$(code_of "$MUT_VOL_EMPTY")
if ! check_volume_empty_handling "$MUT_VOL_EMPTY_CODE"; then
  ok "2.5 negative control: removing tar tzf archive-entry check fails detector"
else
  bad "2.5 negative control failed: detector accepted blind file_count > 0 check"
fi

MUT_VOL_VERDICT="$TMPDIR_PIN/mut_vol_verdict.rs"
sed 's/volume_backup_passed(&checks)/checks_passed == checks_run/' "$VERIFY" > "$MUT_VOL_VERDICT"
MUT_VOL_VERDICT_CODE=$(code_of "$MUT_VOL_VERDICT")
if ! check_volume_verdict "$MUT_VOL_VERDICT_CODE"; then
  ok "2.6 negative control: reverting verify_volume_archive away from volume_backup_passed fails detector"
else
  bad "2.6 negative control failed: detector accepted raw checks_passed == checks_run"
fi

echo
echo "── 3. Missing Docker volume preflight in backup_volume ──"

ENSURE_FN=$(fn_body_of "$VOL_SVC_CODE" ensure_volume_exists)
CLASSIFY_FN=$(fn_body_of "$VOL_SVC_CODE" classify_volume_inspect_failure)
if hasF "$ENSURE_FN" '"volume", "inspect", volume_name' \
  && hasF "$ENSURE_FN" 'kill_on_drop(true)' \
  && hasF "$CLASSIFY_FN" 'no such volume' \
  && hasF "$CLASSIFY_FN" 'Docker volume not found:'; then
  ok "3.1 ensure_volume_exists inspects Docker volumes with kill_on_drop and classifies missing volumes"
else
  bad "3.1 ensure_volume_exists missing docker volume inspect or missing-volume classification"
fi

if check_volume_preflight "$VOL_SVC_CODE"; then
  ok "3.2 backup_volume checks ensure_volume_exists before create_dir_all and docker run"
else
  bad "3.2 backup_volume does not verify volume existence before creating dirs / mounting volume"
fi

VOL_CREATE_FN=$(fn_body_of "$VOL_ROUTE_CODE" create)
if hasF "$VOL_CREATE_FN" 'Docker volume not found:' \
  && hasF "$VOL_CREATE_FN" 'StatusCode::NOT_FOUND' \
  && hasF "$VOL_CREATE_FN" 'StatusCode::INTERNAL_SERVER_ERROR'; then
  ok "3.3 routes/volume_backup.rs::create returns 404 for missing volume and 500 for daemon faults"
else
  bad "3.3 routes/volume_backup.rs::create does not classify missing volumes as 404"
fi

if hasF "$VOL_SVC_TESTS" 'fn classify_volume_inspect_failure_distinguishes_missing_volume_from_daemon_fault'; then
  ok "3.4 volume_backup.rs unit test pins missing-volume vs daemon-fault classification"
else
  bad "3.4 volume_backup.rs missing inspect failure classification unit test"
fi

MUT_VOL_PREFLIGHT="$TMPDIR_PIN/mut_vol_preflight.rs"
grep -v 'ensure_volume_exists(volume_name).await?;' "$VOL_SVC" > "$MUT_VOL_PREFLIGHT"
MUT_VOL_PREFLIGHT_CODE=$(code_of "$MUT_VOL_PREFLIGHT")
if ! check_volume_preflight "$MUT_VOL_PREFLIGHT_CODE"; then
  ok "3.5 negative control: removing ensure_volume_exists from backup_volume fails detector"
else
  bad "3.5 negative control failed: detector accepted backup_volume without volume preflight"
fi

echo
echo "── 4. Empty Docker volume restore drill parity ──"

RUN_DRILL_FN=$(fn_body_of "$DRILL_CODE" run_volume_drill)
if hasF "$RUN_DRILL_FN" 'evaluate_volume_probe(&stdout,'; then
  ok "4.1 run_volume_drill delegates probe verdict evaluation to evaluate_volume_probe"
else
  bad "4.1 run_volume_drill does not call evaluate_volume_probe"
fi

if check_drill_empty_handling "$DRILL_CODE"; then
  ok "4.2 evaluate_volume_probe uses tar_archive_entry_count when files == 0 (empty volume passes, 0-entry fails)"
else
  bad "4.2 evaluate_volume_probe does not handle legitimately empty volumes consistently with verify"
fi

if hasF "$DRILL_TESTS" 'fn evaluate_volume_probe_passes_populated_volume' \
  && hasF "$DRILL_TESTS" 'fn evaluate_volume_probe_passes_legitimately_empty_volume' \
  && hasF "$DRILL_TESTS" 'fn evaluate_volume_probe_fails_zero_entry_tar_stream' \
  && hasF "$DRILL_TESTS" 'fn evaluate_volume_probe_fails_corrupt_archive'; then
  ok "4.3 backup_drill.rs unit tests cover populated, legitimately empty, 0-entry, and corrupt volume drills"
else
  bad "4.3 backup_drill.rs missing empty-volume drill unit tests"
fi

MUT_DRILL="$TMPDIR_PIN/mut_drill.rs"
sed 's/if archive_entries == 0/if true/; s/tar_archive_entry_count(backup_path).await/0usize/' "$DRILL" > "$MUT_DRILL"
MUT_DRILL_CODE=$(code_of "$MUT_DRILL")
if ! check_drill_empty_handling "$MUT_DRILL_CODE"; then
  ok "4.4 negative control: failing unconditionally on files == 0 in evaluate_volume_probe fails detector"
else
  bad "4.4 negative control failed: detector accepted unconditional failure on empty restored volume"
fi

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" -eq 0 ]
