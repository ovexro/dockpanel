use crate::safe_cmd::{safe_command, DockerEnvFile};
use crate::services::encryption;

#[derive(serde::Serialize)]
pub struct VerificationResult {
    pub passed: bool,
    pub checks_run: i32,
    pub checks_passed: i32,
    pub details: Vec<VerificationCheck>,
    pub duration_ms: u64,
}

#[derive(serde::Serialize)]
pub struct VerificationCheck {
    pub name: String,
    pub passed: bool,
    pub message: String,
}

/// A site backup counts as verified only if every CRITICAL check passed. `has_entry_point`
/// is informational (a valid non-web backup legitimately has no index.*) and must not gate
/// the verdict. The previous `checks_passed >= checks_run - 1` slack certified a corrupt,
/// non-extractable archive as passed=true whenever `extract_success` was the single failing
/// check (only 2 checks run in that case) — the lesson-#51 EOF-as-success trap re-introduced
/// in the verify safety net itself. Extracted so the decision is unit-testable.
fn site_backup_passed(checks: &[VerificationCheck]) -> bool {
    checks.iter().all(|c| c.name == "has_entry_point" || c.passed)
}

/// Verify a site backup: extract to temp dir, check file count and structure.
pub async fn verify_site_backup(domain: &str, filename: &str) -> Result<VerificationResult, String> {
    let start = std::time::Instant::now();
    let mut checks = Vec::new();

    let backup_path = format!("/var/backups/dockpanel/{domain}/{filename}");
    if !std::path::Path::new(&backup_path).exists() {
        return Err("Backup file not found".to_string());
    }

    // Check 1: File exists and has reasonable size
    let meta = std::fs::metadata(&backup_path)
        .map_err(|e| format!("Cannot read file: {e}"))?;
    checks.push(VerificationCheck {
        name: "file_exists".into(),
        passed: meta.len() > 100,
        message: format!("Backup file size: {} bytes", meta.len()),
    });

    // Check 2: Extract to temp dir and verify contents
    let temp_dir = format!("/tmp/dockpanel-verify-{}", uuid::Uuid::new_v4());
    std::fs::create_dir_all(&temp_dir).map_err(|e| format!("Temp dir: {e}"))?;

    let extract_ok = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        safe_command("tar")
            .args(["xzf", &backup_path, "-C", &temp_dir, "--no-same-owner", "--no-same-permissions"])
            .output(),
    )
    .await
    .map(|r| r.map(|o| o.status.success()).unwrap_or(false))
    .unwrap_or(false);

    checks.push(VerificationCheck {
        name: "extract_success".into(),
        passed: extract_ok,
        message: if extract_ok { "Archive extracts cleanly".into() } else { "Failed to extract archive".into() },
    });

    // Check 3: Count files in extracted directory
    if extract_ok {
        let count_output = safe_command("find")
            .args([&temp_dir, "-type", "f"])
            .output()
            .await;
        let file_count = count_output
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
            .unwrap_or(0);

        checks.push(VerificationCheck {
            name: "file_count".into(),
            passed: file_count > 0,
            message: format!("{file_count} files extracted"),
        });

        // Check 4: Look for common web files (index.php/html, wp-config.php, etc.)
        let has_index = std::path::Path::new(&format!("{temp_dir}/index.php")).exists()
            || std::path::Path::new(&format!("{temp_dir}/index.html")).exists()
            || std::path::Path::new(&format!("{temp_dir}/public/index.html")).exists()
            || std::path::Path::new(&format!("{temp_dir}/public/index.php")).exists();

        checks.push(VerificationCheck {
            name: "has_entry_point".into(),
            passed: has_index,
            message: if has_index { "Entry point found (index.php/html)".into() } else { "No index file found (may be expected for non-web backups)".into() },
        });
    }

    // Cleanup temp dir
    std::fs::remove_dir_all(&temp_dir).ok();

    let checks_run = checks.len() as i32;
    let checks_passed = checks.iter().filter(|c| c.passed).count() as i32;
    let passed = site_backup_passed(&checks);

    Ok(VerificationResult {
        passed,
        checks_run,
        checks_passed,
        details: checks,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Validate a resource name (database, app, container, etc.).
fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Verify a database backup by restoring to a temporary container.
pub async fn verify_db_backup(
    db_type: &str,
    db_name: &str,
    filename: &str,
    encryption_key: Option<&str>,
) -> Result<VerificationResult, String> {
    let start = std::time::Instant::now();
    let mut checks = Vec::new();

    if !is_valid_name(db_name) {
        return Err("Invalid database name".to_string());
    }
    if !is_valid_name(filename) {
        return Err("Invalid filename".to_string());
    }

    let backup_path = format!("/var/backups/dockpanel/databases/{db_name}/{filename}");
    if !std::path::Path::new(&backup_path).exists() {
        return Err("Backup file not found".to_string());
    }

    // Check 1: File size
    let meta = std::fs::metadata(&backup_path)
        .map_err(|e| format!("Cannot read file: {e}"))?;
    checks.push(VerificationCheck {
        name: "file_exists".into(),
        passed: meta.len() > 30,
        message: format!("Dump file size: {} bytes", meta.len()),
    });

    let container_name = format!("dockpanel-verify-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let test_password = "verify_test_pass_12345";

    // Check 2: an encrypted dump is verified through a temporary plaintext copy.
    let plaintext = encryption::plaintext_of(&backup_path, encryption_key).await;
    match &plaintext {
        Ok(Some(_)) => checks.push(VerificationCheck {
            name: "decrypt".into(),
            passed: true,
            message: "Integrity tag valid, backup decrypted".into(),
        }),
        Ok(None) => {}
        Err(e) => checks.push(VerificationCheck {
            name: "decrypt".into(),
            passed: false,
            message: e.clone(),
        }),
    }

    // Check 3: Spin up temporary database container and restore
    let restore_ok = match &plaintext {
        Err(_) => false,
        Ok(copy) => {
            let dump = copy.as_ref().map_or(backup_path.as_str(), |c| c.path());
            match db_type {
                "mysql" | "mariadb" => verify_mysql_restore(dump, &container_name, db_name, test_password, &mut checks).await,
                "postgres" | "postgresql" => verify_postgres_restore(dump, &container_name, db_name, test_password, &mut checks).await,
                _ => {
                    checks.push(VerificationCheck {
                        name: "restore".into(),
                        passed: false,
                        message: format!("Unsupported DB type for verification: {db_type}"),
                    });
                    false
                }
            }
        }
    };

    // Cleanup: remove temporary container
    safe_command("docker")
        .args(["rm", "-f", &container_name])
        .output()
        .await
        .ok();

    let checks_run = checks.len() as i32;
    let checks_passed = checks.iter().filter(|c| c.passed).count() as i32;

    Ok(VerificationResult {
        passed: restore_ok && checks_passed == checks_run,
        checks_run,
        checks_passed,
        details: checks,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

async fn verify_mysql_restore(
    backup_path: &str,
    container_name: &str,
    db_name: &str,
    password: &str,
    checks: &mut Vec<VerificationCheck>,
) -> bool {
    // MySQL's own server for a mysqldump file (external MySQL, GH #225).
    let scratch = crate::services::external_db::mysql_scratch(backup_path).await;
    // Start temp MySQL container. Bootstrap credential via --env-file, not
    // `-e KEY=value`: see `DockerEnvFile`.
    let run_env_file = match DockerEnvFile::new(&[
        ("MYSQL_DATABASE", db_name),
        ("MYSQL_ROOT_PASSWORD", password),
    ]) {
        Ok(f) => f,
        Err(e) => {
            checks.push(VerificationCheck {
                name: "temp_container".into(),
                passed: false,
                message: format!("Failed to prepare credentials: {e}"),
            });
            return false;
        }
    };
    let start_ok = safe_command("docker")
        .arg("run").arg("-d").arg("--name").arg(container_name)
        .arg("--env-file").arg(run_env_file.path())
        .args([scratch.memory, scratch.image])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !start_ok {
        checks.push(VerificationCheck {
            name: "temp_container".into(),
            passed: false,
            message: "Failed to start temporary MySQL container".into(),
        });
        return false;
    }

    let exec_env_file = match DockerEnvFile::new(&[("MYSQL_PWD", password)]) {
        Ok(f) => f,
        Err(e) => {
            checks.push(VerificationCheck {
                name: "temp_container".into(),
                passed: false,
                message: format!("Failed to prepare credentials: {e}"),
            });
            return false;
        }
    };

    // Wait for the server to be ready
    let mut ready = false;
    for _ in 0..scratch.ready_secs {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let check = safe_command("docker")
            .arg("exec").arg("--env-file").arg(exec_env_file.path())
            .args([container_name, scratch.client, "-u", "root"])
            .args(scratch.probe_args)
            .args(["-e", "SELECT 1"])
            .output()
            .await;
        if check.map(|o| o.status.success()).unwrap_or(false) {
            ready = true;
            break;
        }
    }

    checks.push(VerificationCheck {
        name: "temp_container".into(),
        passed: ready,
        message: if ready { "Temporary MySQL container ready".into() } else { format!("{} container failed to start within {}s", scratch.image, scratch.ready_secs) },
    });

    if !ready {
        return false;
    }

    // Restore the dump using direct process piping (no shell interpolation)
    let zcat_child = safe_command("zcat")
        .arg(backup_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();

    let restore_ok = match zcat_child {
        Ok(mut zcat) => {
            let zcat_stdout = zcat.stdout.take();
            match zcat_stdout {
                Some(stdout) => {
                    let docker_ok = tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        safe_command("docker")
                            .arg("exec").arg("-i")
                            .arg("--env-file").arg(exec_env_file.path())
                            .args([container_name, scratch.client, "-u", "root", db_name])
                            .stdin(stdout.into_owned_fd().unwrap())
                            .output(),
                    )
                    .await
                    .map(|r| r.map(|o| o.status.success()).unwrap_or(false))
                    .unwrap_or(false);
                    // A truncated/corrupt .gz makes zcat exit non-zero while mariadb can read
                    // a clean EOF at a statement boundary and exit 0 (lesson #51 EOF-as-success).
                    // Require the decompressor to have succeeded too — mirrors the hardened
                    // database_backup.rs::restore_mysql. Without it the verify safety net
                    // certifies a corrupt backup as passed.
                    // Bound the decompressor wait: safe_command sets no kill_on_drop, so a
                    // timed-out (dropped) docker future leaves docker orphaned holding zcat's
                    // pipe read-end — an UNbounded zcat.wait() could then hang the task forever.
                    // zcat exits ~instantly on every non-hang path (docker drained the stream on
                    // success; zcat already errored on truncation), so 5s is ample headroom.
                    let zcat_ok = tokio::time::timeout(std::time::Duration::from_secs(5), zcat.wait())
                        .await.ok().and_then(|r| r.ok()).map(|s| s.success()).unwrap_or(false);
                    docker_ok && zcat_ok
                }
                None => false,
            }
        }
        Err(_) => false,
    };

    checks.push(VerificationCheck {
        name: "restore_dump".into(),
        passed: restore_ok,
        message: if restore_ok { "Dump restored successfully".into() } else { "Failed to restore dump".into() },
    });

    if !restore_ok {
        return false;
    }

    // Verify: count tables
    let table_count = safe_command("docker")
        .arg("exec").arg("--env-file").arg(exec_env_file.path())
        .args([
            container_name, scratch.client, "-u", "root", db_name,
            "-e", "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()",
            "--batch", "--skip-column-names",
        ])
        .output()
        .await
        .map(|o| {
            String::from_utf8_lossy(&o.stdout).trim().parse::<i32>().unwrap_or(0)
        })
        .unwrap_or(0);

    checks.push(VerificationCheck {
        name: "table_count".into(),
        passed: table_count > 0,
        message: format!("{table_count} tables found after restore"),
    });

    table_count > 0
}

async fn verify_postgres_restore(
    backup_path: &str,
    container_name: &str,
    db_name: &str,
    password: &str,
    checks: &mut Vec<VerificationCheck>,
) -> bool {
    // At least the dump's own PostgreSQL major (GH #225: external servers).
    let scratch_image = crate::services::external_db::pg_scratch_image(backup_path).await;
    // Start temp PostgreSQL container. Bootstrap credential via --env-file,
    // not `-e KEY=value`: see `DockerEnvFile`.
    let run_env_file = match DockerEnvFile::new(&[
        ("POSTGRES_DB", db_name),
        ("POSTGRES_USER", "verify"),
        ("POSTGRES_PASSWORD", password),
    ]) {
        Ok(f) => f,
        Err(e) => {
            checks.push(VerificationCheck {
                name: "temp_container".into(),
                passed: false,
                message: format!("Failed to prepare credentials: {e}"),
            });
            return false;
        }
    };
    let start_ok = safe_command("docker")
        .arg("run").arg("-d").arg("--name").arg(container_name)
        .arg("--env-file").arg(run_env_file.path())
        .arg("--memory=256m").arg(&scratch_image)
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !start_ok {
        checks.push(VerificationCheck {
            name: "temp_container".into(),
            passed: false,
            message: "Failed to start temporary PostgreSQL container".into(),
        });
        return false;
    }

    let exec_env_file = match DockerEnvFile::new(&[("PGPASSWORD", password)]) {
        Ok(f) => f,
        Err(e) => {
            checks.push(VerificationCheck {
                name: "temp_container".into(),
                passed: false,
                message: format!("Failed to prepare credentials: {e}"),
            });
            return false;
        }
    };

    // Wait for PostgreSQL to be ready (up to 30s)
    let mut ready = false;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let check = safe_command("docker")
            .arg("exec").arg("--env-file").arg(exec_env_file.path())
            .args([container_name, "psql", "-U", "verify", "-d", db_name, "-c", "SELECT 1"])
            .output()
            .await;
        if check.map(|o| o.status.success()).unwrap_or(false) {
            ready = true;
            break;
        }
    }

    checks.push(VerificationCheck {
        name: "temp_container".into(),
        passed: ready,
        message: if ready { "Temporary PostgreSQL container ready".into() } else { "PostgreSQL container failed to start within 30s".into() },
    });

    if !ready {
        return false;
    }

    // Restore the dump using direct process piping (no shell interpolation)
    let zcat_child = safe_command("zcat")
        .arg(backup_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();

    let restore_ok = match zcat_child {
        Ok(mut zcat) => {
            let zcat_stdout = zcat.stdout.take();
            match zcat_stdout {
                Some(stdout) => {
                    let docker_ok = tokio::time::timeout(
                        std::time::Duration::from_secs(120),
                        safe_command("docker")
                            .arg("exec").arg("-i")
                            .arg("--env-file").arg(exec_env_file.path())
                            .args([
                                container_name,
                                "psql", "-U", "verify", "-d", db_name, "--quiet",
                                // Without these, psql reports success for a dump
                                // whose statements failed, and leaves the partial
                                // result behind — so a truncated backup that still
                                // produced *some* tables passes the table-count
                                // check below and is reported "verified" (lesson
                                // #51). The dumps restored here are written by
                                // database_backup.rs with --no-owner --no-acl and
                                // no --clean, so there are no DROP statements to
                                // fail spuriously against this fresh scratch DB.
                                "-v", "ON_ERROR_STOP=1", "--single-transaction",
                            ])
                            .stdin(stdout.into_owned_fd().unwrap())
                            .output(),
                    )
                    .await
                    .map(|r| r.map(|o| o.status.success()).unwrap_or(false))
                    .unwrap_or(false);
                    // ON_ERROR_STOP+single-transaction catch a mid-statement truncation, but a
                    // .gz cut on a clean statement boundary still lets psql see EOF and COMMIT
                    // the partial prefix (exit 0). Require the decompressor to have succeeded
                    // too (lesson #51) — mirrors database_backup.rs::restore_postgres.
                    // Bound the decompressor wait: safe_command sets no kill_on_drop, so a
                    // timed-out (dropped) docker future leaves docker orphaned holding zcat's
                    // pipe read-end — an UNbounded zcat.wait() could then hang the task forever.
                    // zcat exits ~instantly on every non-hang path (docker drained the stream on
                    // success; zcat already errored on truncation), so 5s is ample headroom.
                    let zcat_ok = tokio::time::timeout(std::time::Duration::from_secs(5), zcat.wait())
                        .await.ok().and_then(|r| r.ok()).map(|s| s.success()).unwrap_or(false);
                    docker_ok && zcat_ok
                }
                None => false,
            }
        }
        Err(_) => false,
    };

    checks.push(VerificationCheck {
        name: "restore_dump".into(),
        passed: restore_ok,
        message: if restore_ok { "Dump restored successfully".into() } else { "Failed to restore dump".into() },
    });

    if !restore_ok {
        return false;
    }

    // Verify: count tables
    let table_count = safe_command("docker")
        .arg("exec").arg("--env-file").arg(exec_env_file.path())
        .args([
            container_name, "psql", "-U", "verify", "-d", db_name,
            "-t", "-c", "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public'",
        ])
        .output()
        .await
        .map(|o| {
            String::from_utf8_lossy(&o.stdout).trim().parse::<i32>().unwrap_or(0)
        })
        .unwrap_or(0);

    checks.push(VerificationCheck {
        name: "table_count".into(),
        passed: table_count > 0,
        message: format!("{table_count} tables found after restore"),
    });

    table_count > 0
}

/// Count non-empty archive entries reported by `tar tzf`.
///
/// Used by both volume verification and volume restore drills when an extracted
/// volume has 0 regular files: a legitimately empty Docker volume (`tar czf -C
/// /volume .`) still carries at least `./` (count >= 1), whereas a zero-entry
/// EOF-only tar stream (e.g. gzipped zero blocks) lists 0 entries and must fail.
pub(crate) async fn tar_archive_entry_count(backup_path: &std::path::Path) -> usize {
    let Some(backup_path_str) = backup_path.to_str() else {
        return 0;
    };
    let list_output = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        safe_command("tar")
            .args(["tzf", backup_path_str])
            .kill_on_drop(true)
            .output(),
    )
    .await;
    list_output
        .ok()
        .and_then(|r| r.ok())
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count()
        })
        .unwrap_or(0)
}

/// A volume backup counts as verified only if all three checks ran and passed
/// (`file_exists`, `extract_success`, and `file_count`). Mirrors
/// [`site_backup_passed`] so a corrupt or truncated archive cannot pass with
/// fewer checks.
fn volume_backup_passed(checks: &[VerificationCheck]) -> bool {
    ["file_exists", "extract_success", "file_count"]
        .iter()
        .all(|req| checks.iter().any(|c| c.name == *req && c.passed))
}

/// Verify a volume backup: extract to temp dir, check contents.
pub async fn verify_volume_backup(
    container_name: &str,
    filename: &str,
) -> Result<VerificationResult, String> {
    if !super::volume_backup::is_valid_docker_name(container_name) {
        return Err("Invalid container name".to_string());
    }
    if filename.len() > 255 || !super::volume_backup::is_safe_filename(filename) {
        return Err("Invalid filename".to_string());
    }

    let backup_path = format!("/var/backups/dockpanel/volumes/{container_name}/{filename}");
    let path = std::path::Path::new(&backup_path);
    if !path.exists() {
        return Err("Backup file not found".to_string());
    }

    verify_volume_archive(path).await
}

/// Archive-level volume backup verification, factored out from
/// [`verify_volume_backup`] so unit tests can exercise real `.tar.gz` archives
/// (populated, legitimately empty, zero-entry, and corrupt) without touching
/// `/var/backups/dockpanel/volumes`.
async fn verify_volume_archive(
    backup_path: &std::path::Path,
) -> Result<VerificationResult, String> {
    let start = std::time::Instant::now();
    let mut checks = Vec::new();
    let backup_path_str = backup_path
        .to_str()
        .ok_or_else(|| "Invalid backup path encoding".to_string())?;

    // Check 1: File size
    let meta = std::fs::metadata(backup_path).map_err(|e| format!("Cannot read file: {e}"))?;
    checks.push(VerificationCheck {
        name: "file_exists".into(),
        passed: meta.len() > 50,
        message: format!("Volume backup size: {} bytes", meta.len()),
    });

    // Check 2: Extract to temp dir
    let temp_dir = format!("/tmp/dockpanel-verify-{}", uuid::Uuid::new_v4());
    std::fs::create_dir_all(&temp_dir).map_err(|e| format!("Temp dir: {e}"))?;

    let extract_ok = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        safe_command("tar")
            .args([
                "xzf",
                backup_path_str,
                "-C",
                &temp_dir,
                "--no-same-owner",
                "--no-same-permissions",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map(|r| r.map(|o| o.status.success()).unwrap_or(false))
    .unwrap_or(false);

    checks.push(VerificationCheck {
        name: "extract_success".into(),
        passed: extract_ok,
        message: if extract_ok {
            "Archive extracts cleanly".into()
        } else {
            "Failed to extract archive".into()
        },
    });

    // Check 3: Count extracted files, and distinguish a legitimately empty
    // Docker volume (valid tar containing at least `./` or subdirectories) from
    // a zero-entry EOF-only tar stream (e.g. gzipped all-zero blocks where
    // `tar xzf` exits 0 but `tar tzf` lists 0 entries).
    if extract_ok {
        let count_output = safe_command("find")
            .args([&temp_dir, "-type", "f"])
            .kill_on_drop(true)
            .output()
            .await;
        let file_count = count_output
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
            .unwrap_or(0);

        if file_count > 0 {
            checks.push(VerificationCheck {
                name: "file_count".into(),
                passed: true,
                message: format!("{file_count} files in volume backup"),
            });
        } else {
            let archive_entries = tar_archive_entry_count(backup_path).await;

            let (passed, message) = if archive_entries > 0 {
                let noun = if archive_entries == 1 {
                    "archive entry"
                } else {
                    "archive entries"
                };
                (
                    true,
                    format!("0 files in volume backup (empty volume; {archive_entries} {noun})"),
                )
            } else {
                (
                    false,
                    "0 files and 0 archive entries in volume backup".into(),
                )
            };

            checks.push(VerificationCheck {
                name: "file_count".into(),
                passed,
                message,
            });
        }
    }

    // Cleanup
    std::fs::remove_dir_all(&temp_dir).ok();

    let checks_run = checks.len() as i32;
    let checks_passed = checks.iter().filter(|c| c.passed).count() as i32;
    let passed = volume_backup_passed(&checks);

    Ok(VerificationResult {
        passed,
        checks_run,
        checks_passed,
        details: checks,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chk(name: &str, passed: bool) -> VerificationCheck {
        VerificationCheck { name: name.into(), passed, message: String::new() }
    }

    // s248: the site-backup verify verdict must treat extract_success + file_count as
    // CRITICAL and has_entry_point as informational. The old `checks_passed >= checks_run - 1`
    // slack certified a corrupt, non-extractable archive as passed (lesson #51 in the safety net).
    #[test]
    fn site_backup_fails_when_extract_fails() {
        // Corrupt archive: file present (>100B) but tar extract fails → only 2 checks run.
        let checks = vec![chk("file_exists", true), chk("extract_success", false)];
        assert!(!site_backup_passed(&checks), "a non-extractable archive must NOT pass verify");
    }

    #[test]
    fn site_backup_fails_on_empty_archive() {
        // Extract succeeds but zero files → file_count is a critical failure.
        let checks = vec![
            chk("file_exists", true),
            chk("extract_success", true),
            chk("file_count", false),
            chk("has_entry_point", false),
        ];
        assert!(!site_backup_passed(&checks));
    }

    #[test]
    fn site_backup_passes_when_only_entry_point_missing() {
        // A valid non-web backup (no index.*) must still pass — has_entry_point is informational.
        let checks = vec![
            chk("file_exists", true),
            chk("extract_success", true),
            chk("file_count", true),
            chk("has_entry_point", false),
        ];
        assert!(site_backup_passed(&checks));
    }

    #[test]
    fn site_backup_passes_all_critical() {
        let checks = vec![
            chk("file_exists", true),
            chk("extract_success", true),
            chk("file_count", true),
            chk("has_entry_point", true),
        ];
        assert!(site_backup_passed(&checks));
    }

    #[test]
    fn volume_backup_passed_requires_all_three_checks() {
        assert!(!volume_backup_passed(&[
            chk("file_exists", true),
            chk("extract_success", false),
        ]));
        assert!(!volume_backup_passed(&[
            chk("file_exists", false),
            chk("extract_success", true),
            chk("file_count", true),
        ]));
        assert!(!volume_backup_passed(&[
            chk("file_exists", true),
            chk("extract_success", true),
            chk("file_count", false),
        ]));
        assert!(volume_backup_passed(&[
            chk("file_exists", true),
            chk("extract_success", true),
            chk("file_count", true),
        ]));
    }

    #[tokio::test]
    async fn verify_volume_archive_passes_for_legitimately_empty_volume() {
        let base = std::env::temp_dir().join(format!("dp-vol-empty-{}", uuid::Uuid::new_v4()));
        let vol_dir = base.join("vol");
        std::fs::create_dir_all(&vol_dir).unwrap();
        let archive = base.join("empty-vol.tar.gz");

        let status = std::process::Command::new("tar")
            .args([
                "czf",
                archive.to_str().unwrap(),
                "-C",
                vol_dir.to_str().unwrap(),
                ".",
            ])
            .status()
            .expect("tar");
        assert!(status.success());

        let res = verify_volume_archive(&archive)
            .await
            .expect("verify result");
        assert!(
            res.passed,
            "legitimately empty volume archive must pass: {:?}",
            res.details
                .iter()
                .map(|c| (&c.name, c.passed, &c.message))
                .collect::<Vec<_>>()
        );
        assert_eq!(res.checks_run, 3);
        assert_eq!(res.checks_passed, 3);
        let fc = res.details.iter().find(|c| c.name == "file_count").unwrap();
        assert!(fc.passed);
        assert!(fc.message.contains("empty volume"), "got: {}", fc.message);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn verify_volume_archive_passes_for_populated_volume() {
        let base = std::env::temp_dir().join(format!("dp-vol-pop-{}", uuid::Uuid::new_v4()));
        let vol_dir = base.join("vol");
        std::fs::create_dir_all(&vol_dir).unwrap();
        std::fs::write(vol_dir.join("plugin.json"), b"{\"name\":\"demo\"}").unwrap();
        let archive = base.join("pop-vol.tar.gz");

        let status = std::process::Command::new("tar")
            .args([
                "czf",
                archive.to_str().unwrap(),
                "-C",
                vol_dir.to_str().unwrap(),
                ".",
            ])
            .status()
            .expect("tar");
        assert!(status.success());

        let res = verify_volume_archive(&archive)
            .await
            .expect("verify result");
        assert!(res.passed);
        assert_eq!(res.checks_run, 3);
        assert_eq!(res.checks_passed, 3);
        let fc = res.details.iter().find(|c| c.name == "file_count").unwrap();
        assert_eq!(fc.message, "1 files in volume backup");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn verify_volume_archive_fails_for_zero_entry_tar_stream() {
        // A gzipped block of all-zero tar EOF records can exceed 50 bytes AND
        // make `tar xzf` exit 0 while carrying zero archive entries at all.
        let base = std::env::temp_dir().join(format!("dp-vol-zero-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let raw = base.join("zeros.tar");
        // 20 KiB of zeros compressed at -1 produces >50 bytes with 0 tar entries.
        std::fs::write(&raw, vec![0u8; 20 * 1024]).unwrap();
        let status = std::process::Command::new("gzip")
            .args(["-1", "-f", raw.to_str().unwrap()])
            .status()
            .expect("gzip");
        assert!(status.success());
        let archive = base.join("zeros.tar.gz");
        assert!(std::fs::metadata(&archive).unwrap().len() > 50);

        let res = verify_volume_archive(&archive)
            .await
            .expect("verify result");
        assert!(
            !res.passed,
            "zero-entry tar stream must NOT pass verification"
        );
        let fc = res.details.iter().find(|c| c.name == "file_count").unwrap();
        assert!(!fc.passed);
        assert!(
            fc.message.contains("0 archive entries"),
            "got: {}",
            fc.message
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn verify_volume_archive_fails_for_corrupt_archive() {
        let base = std::env::temp_dir().join(format!("dp-vol-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let archive = base.join("corrupt.tar.gz");
        std::fs::write(&archive, vec![b'X'; 256]).unwrap();

        let res = verify_volume_archive(&archive)
            .await
            .expect("verify result");
        assert!(!res.passed, "corrupt archive must fail verification");
        assert_eq!(res.checks_run, 2);
        assert_eq!(res.checks_passed, 1);

        let _ = std::fs::remove_dir_all(&base);
    }
}
