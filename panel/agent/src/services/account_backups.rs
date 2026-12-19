//! Full Account Backup & Restore (cPanel-style single-archive account export).
//!
//! Packages a tenant's sites (`/var/www/{domain}`), attached/owned databases
//! (container or native/external), mail domains (`/var/vmail/{domain}`), and
//! the panel-provided `manifest.json` (sites config, DNS zones/records, mail
//! accounts/aliases metadata, crons) into one root-only `.tar.gz` archive under
//! `/var/backups/dockpanel/accounts/{account_slug}/`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::routes::is_valid_domain;
use crate::safe_cmd::safe_command;
use crate::services::backups::{compute_file_sha256, DbFailure, DbSpec};
use crate::services::database_backup;

const ACCOUNT_BACKUPS_SUBDIR: &str = "accounts";
const VMAIL_ROOT: &str = "/var/vmail";

#[cfg(not(test))]
fn webroot_root() -> PathBuf {
    PathBuf::from("/var/www")
}
#[cfg(not(test))]
fn backups_root() -> PathBuf {
    PathBuf::from("/var/backups/dockpanel")
}
#[cfg(not(test))]
fn vmail_root() -> PathBuf {
    PathBuf::from(VMAIL_ROOT)
}

#[cfg(test)]
fn test_root() -> PathBuf {
    std::env::temp_dir().join("dockpanel-agent-account-backup-tests")
}
#[cfg(test)]
fn webroot_root() -> PathBuf {
    test_root().join("www")
}
#[cfg(test)]
fn backups_root() -> PathBuf {
    test_root().join("backups")
}
#[cfg(test)]
fn vmail_root() -> PathBuf {
    test_root().join("vmail")
}

pub fn is_valid_account_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !slug.starts_with('-')
}

pub fn is_safe_archive_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains("..")
        && name.ends_with(".tar.gz")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn account_dir(slug: &str) -> PathBuf {
    backups_root().join(ACCOUNT_BACKUPS_SUBDIR).join(slug)
}

#[derive(Deserialize)]
pub struct CreateAccountBackupRequest {
    pub manifest: serde_json::Value,
    #[serde(default)]
    pub site_domains: Vec<String>,
    #[serde(default)]
    pub databases: Vec<DbSpec>,
    #[serde(default)]
    pub mail_domains: Vec<String>,
}

#[derive(Serialize)]
pub struct ItemFailure {
    pub name: String,
    pub error: String,
}

#[derive(Serialize)]
pub struct AccountBackupResult {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub sites_included: Vec<String>,
    pub sites_failed: Vec<ItemFailure>,
    pub databases_included: Vec<String>,
    pub databases_failed: Vec<DbFailure>,
    pub mail_included: Vec<String>,
    pub mail_failed: Vec<ItemFailure>,
}

#[derive(Deserialize, Default)]
pub struct RestoreAccountBackupRequest {
    #[serde(default = "default_true")]
    pub restore_sites: bool,
    #[serde(default = "default_true")]
    pub restore_databases: bool,
    #[serde(default = "default_true")]
    pub restore_mail: bool,
    #[serde(default)]
    pub site_domains: Vec<String>,
    #[serde(default)]
    pub databases: Vec<DbSpec>,
    #[serde(default)]
    pub mail_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Default)]
pub struct AccountRestoreReport {
    pub sites_restored: Vec<String>,
    pub sites_failed: Vec<ItemFailure>,
    pub databases_restored: Vec<String>,
    pub databases_failed: Vec<DbFailure>,
    pub mail_restored: Vec<String>,
    pub mail_failed: Vec<ItemFailure>,
}

impl AccountRestoreReport {
    pub fn ok(&self) -> bool {
        self.sites_failed.is_empty()
            && self.databases_failed.is_empty()
            && self.mail_failed.is_empty()
    }
}

struct StagingGuard(PathBuf);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn restrict_dir_0700(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("Failed to create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to chmod 0700 {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn restrict_file_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

async fn tar_dir_to_gz(src_dir: &Path, archive_path: &Path) -> Result<(), String> {
    let out = safe_command("tar")
        .args(["-czf"])
        .arg(archive_path)
        .args(["-C"])
        .arg(src_dir)
        .arg(".")
        .output()
        .await
        .map_err(|e| format!("Failed to run tar: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "tar failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    restrict_file_0600(archive_path);
    Ok(())
}

async fn validate_tar_entries(archive_path: &Path) -> Result<(), String> {
    let out = safe_command("tar")
        .args(["-tzf"])
        .arg(archive_path)
        .output()
        .await
        .map_err(|e| format!("Failed to inspect archive: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Corrupt archive: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let entry = line.trim();
        if entry.starts_with('/')
            || entry.split('/').any(|seg| seg == "..")
        {
            return Err(format!("Archive contains unsafe path entry: {entry}"));
        }
    }
    Ok(())
}

async fn untar_gz_into(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    validate_tar_entries(archive_path).await?;
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Failed to create {}: {e}", dest_dir.display()))?;
    let out = safe_command("tar")
        .args(["--no-same-owner", "--no-same-permissions", "-xzf"])
        .arg(archive_path)
        .args(["-C"])
        .arg(dest_dir)
        .output()
        .await
        .map_err(|e| format!("Failed to extract archive: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

async fn dump_spec_to_dir(spec: &DbSpec, dest_dir: &Path) -> Result<String, String> {
    let info = if let Some(target) = &spec.remote {
        target.validate()?;
        crate::services::external_db::dump(target, &spec.db_name, &spec.user, &spec.password).await?
    } else {
        match spec.db_type.as_str() {
            "mysql" | "mariadb" => {
                database_backup::dump_mysql(
                    &spec.container_name,
                    &spec.db_name,
                    &spec.user,
                    &spec.password,
                )
                .await?
            }
            "postgres" | "postgresql" => {
                database_backup::dump_postgres(
                    &spec.container_name,
                    &spec.db_name,
                    &spec.user,
                    &spec.password,
                )
                .await?
            }
            "mongo" | "mongodb" => {
                database_backup::dump_mongo(&spec.container_name, &spec.db_name).await?
            }
            other => return Err(format!("Unsupported database engine '{other}'")),
        }
    };
    let src = database_backup::get_backup_path(&spec.db_name, &info.filename)?;
    let filename = format!("{}.sql.gz", spec.db_name);
    let dest = dest_dir.join(&filename);
    std::fs::rename(&src, &dest)
        .map_err(|e| format!("Failed to stage dump for {}: {e}", spec.db_name))?;
    restrict_file_0600(&dest);
    Ok(filename)
}

pub async fn create_account_backup(
    slug: &str,
    req: &CreateAccountBackupRequest,
) -> Result<AccountBackupResult, String> {
    if !is_valid_account_slug(slug) {
        return Err("Invalid account slug".into());
    }

    let dest_dir = account_dir(slug);
    restrict_dir_0700(&backups_root())?;
    restrict_dir_0700(&backups_root().join(ACCOUNT_BACKUPS_SUBDIR))?;
    restrict_dir_0700(&dest_dir)?;

    let staging_parent = backups_root().join(".staging");
    restrict_dir_0700(&staging_parent)?;
    let staging_dir = staging_parent.join(format!("account-{slug}-{}", uuid::Uuid::new_v4().simple()));
    restrict_dir_0700(&staging_dir)?;
    let _guard = StagingGuard(staging_dir.clone());

    let sites_dir = staging_dir.join("sites");
    let dbs_dir = staging_dir.join("databases");
    let mail_dir = staging_dir.join("mail");
    restrict_dir_0700(&sites_dir)?;
    restrict_dir_0700(&dbs_dir)?;
    restrict_dir_0700(&mail_dir)?;

    let mut sites_included = Vec::new();
    let mut sites_failed = Vec::new();
    for domain in &req.site_domains {
        if !is_valid_domain(domain) {
            sites_failed.push(ItemFailure {
                name: domain.clone(),
                error: "Invalid domain name".into(),
            });
            continue;
        }
        let src = webroot_root().join(domain);
        if !src.is_dir() {
            sites_failed.push(ItemFailure {
                name: domain.clone(),
                error: "Site directory not found on disk".into(),
            });
            continue;
        }
        let archive = sites_dir.join(format!("{domain}.tar.gz"));
        match tar_dir_to_gz(&src, &archive).await {
            Ok(()) => sites_included.push(domain.clone()),
            Err(e) => sites_failed.push(ItemFailure {
                name: domain.clone(),
                error: e,
            }),
        }
    }

    let mut databases_included = Vec::new();
    let mut databases_failed = Vec::new();
    for spec in &req.databases {
        match dump_spec_to_dir(spec, &dbs_dir).await {
            Ok(_) => databases_included.push(spec.db_name.clone()),
            Err(e) => databases_failed.push(DbFailure {
                db_name: spec.db_name.clone(),
                error: e,
            }),
        }
    }

    let mut mail_included = Vec::new();
    let mut mail_failed = Vec::new();
    for domain in &req.mail_domains {
        if !is_valid_domain(domain) {
            mail_failed.push(ItemFailure {
                name: domain.clone(),
                error: "Invalid mail domain".into(),
            });
            continue;
        }
        let src = vmail_root().join(domain);
        if !src.is_dir() {
            // Mail domain may exist in DB before any mail has arrived; skip quietly.
            continue;
        }
        let archive = mail_dir.join(format!("{domain}.tar.gz"));
        match tar_dir_to_gz(&src, &archive).await {
            Ok(()) => mail_included.push(domain.clone()),
            Err(e) => mail_failed.push(ItemFailure {
                name: domain.clone(),
                error: e,
            }),
        }
    }

    // Write full manifest (panel metadata + concrete archive inventory)
    let mut full_manifest = req.manifest.clone();
    if let Some(obj) = full_manifest.as_object_mut() {
        obj.insert(
            "archive_inventory".into(),
            serde_json::json!({
                "sites_included": sites_included,
                "sites_failed": sites_failed,
                "databases_included": databases_included,
                "databases_failed": databases_failed,
                "mail_included": mail_included,
                "mail_failed": mail_failed,
            }),
        );
    }
    let manifest_bytes = serde_json::to_vec_pretty(&full_manifest)
        .map_err(|e| format!("Failed to serialize manifest: {e}"))?;
    let manifest_path = staging_dir.join("manifest.json");
    std::fs::write(&manifest_path, manifest_bytes)
        .map_err(|e| format!("Failed to write manifest: {e}"))?;
    restrict_file_0600(&manifest_path);

    let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("account-{slug}-{ts}.tar.gz");
    let final_path = dest_dir.join(&filename);
    tar_dir_to_gz(&staging_dir, &final_path).await?;

    let meta = std::fs::metadata(&final_path)
        .map_err(|e| format!("Failed to stat archive: {e}"))?;
    let sha256 = final_path
        .to_str()
        .map(|s| compute_file_sha256(s));
    let sha256 = match sha256 {
        Some(fut) => fut.await,
        None => None,
    };

    Ok(AccountBackupResult {
        filename,
        size_bytes: meta.len(),
        sha256,
        sites_included,
        sites_failed,
        databases_included,
        databases_failed,
        mail_included,
        mail_failed,
    })
}

pub fn resolve_account_backup_path(slug: &str, filename: &str) -> Result<PathBuf, String> {
    if !is_valid_account_slug(slug) {
        return Err("Invalid account slug".into());
    }
    if !is_safe_archive_name(filename) {
        return Err("Invalid archive filename".into());
    }
    let path = account_dir(slug).join(filename);
    if !path.is_file() {
        return Err("Account backup archive not found".into());
    }
    Ok(path)
}

pub fn delete_account_backup(slug: &str, filename: &str) -> Result<(), String> {
    if !is_valid_account_slug(slug) {
        return Err("Invalid account slug".into());
    }
    if !is_safe_archive_name(filename) {
        return Err("Invalid archive filename".into());
    }
    let path = account_dir(slug).join(filename);
    if path.exists() {
        std::fs::remove_file(&path)
            .map_err(|e| format!("Failed to delete archive: {e}"))?;
    }
    Ok(())
}

pub async fn restore_account_backup(
    slug: &str,
    filename: &str,
    req: &RestoreAccountBackupRequest,
) -> Result<AccountRestoreReport, String> {
    let archive_path = resolve_account_backup_path(slug, filename)?;

    let staging_parent = backups_root().join(".staging");
    restrict_dir_0700(&staging_parent)?;
    let staging_dir =
        staging_parent.join(format!("account-restore-{slug}-{}", uuid::Uuid::new_v4().simple()));
    restrict_dir_0700(&staging_dir)?;
    let _guard = StagingGuard(staging_dir.clone());

    untar_gz_into(&archive_path, &staging_dir).await?;

    let mut report = AccountRestoreReport::default();

    if req.restore_sites {
        let sites_dir = staging_dir.join("sites");
        for domain in &req.site_domains {
            if !is_valid_domain(domain) {
                report.sites_failed.push(ItemFailure {
                    name: domain.clone(),
                    error: "Invalid domain name".into(),
                });
                continue;
            }
            let site_tar = sites_dir.join(format!("{domain}.tar.gz"));
            if !site_tar.is_file() {
                continue;
            }
            let _lock = crate::site_lock::lock_site(domain).await;
            let dest = webroot_root().join(domain);
            match untar_gz_into(&site_tar, &dest).await {
                Ok(()) => {
                    if let Some(dest_s) = dest.to_str() {
                        crate::services::host_env::hand_tree_except_git_async(dest_s).await;
                    }
                    report.sites_restored.push(domain.clone());
                }
                Err(e) => report.sites_failed.push(ItemFailure {
                    name: domain.clone(),
                    error: e,
                }),
            }
        }
    }

    if req.restore_databases {
        let dbs_dir = staging_dir.join("databases");
        let by_name: HashMap<&str, &DbSpec> = req
            .databases
            .iter()
            .map(|s| (s.db_name.as_str(), s))
            .collect();
        for (db_name, spec) in by_name {
            let dump_path = dbs_dir.join(format!("{db_name}.sql.gz"));
            if !dump_path.is_file() {
                continue;
            }
            let Some(dump_str) = dump_path.to_str() else {
                report.databases_failed.push(DbFailure {
                    db_name: db_name.to_string(),
                    error: "Invalid dump path".into(),
                });
                continue;
            };
            let outcome = if let Some(target) = &spec.remote {
                match target.validate() {
                    Ok(()) => {
                        crate::services::external_db::restore(
                            target,
                            &spec.db_name,
                            &spec.user,
                            &spec.password,
                            dump_str,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            } else {
                match spec.db_type.as_str() {
                    "mysql" | "mariadb" => {
                        database_backup::restore_mysql(
                            &spec.container_name,
                            &spec.db_name,
                            &spec.user,
                            &spec.password,
                            dump_str,
                        )
                        .await
                    }
                    "postgres" | "postgresql" => {
                        database_backup::restore_postgres(
                            &spec.container_name,
                            &spec.db_name,
                            &spec.user,
                            &spec.password,
                            dump_str,
                        )
                        .await
                    }
                    "mongo" | "mongodb" => {
                        database_backup::restore_mongo(
                            &spec.container_name,
                            &spec.db_name,
                            dump_str,
                        )
                        .await
                    }
                    other => Err(format!("Unsupported database engine '{other}'")),
                }
            };
            match outcome {
                Ok(()) => report.databases_restored.push(db_name.to_string()),
                Err(e) => report.databases_failed.push(DbFailure {
                    db_name: db_name.to_string(),
                    error: e,
                }),
            }
        }
    }

    if req.restore_mail {
        let mail_dir = staging_dir.join("mail");
        for domain in &req.mail_domains {
            if !is_valid_domain(domain) {
                report.mail_failed.push(ItemFailure {
                    name: domain.clone(),
                    error: "Invalid mail domain".into(),
                });
                continue;
            }
            let mail_tar = mail_dir.join(format!("{domain}.tar.gz"));
            if !mail_tar.is_file() {
                continue;
            }
            let dest = vmail_root().join(domain);
            match untar_gz_into(&mail_tar, &dest).await {
                Ok(()) => {
                    // Best-effort hand back to vmail:vmail if account exists on host.
                    if let Some(dest_s) = dest.to_str() {
                        let _ = safe_command("chown")
                            .args(["-R", "vmail:vmail", dest_s])
                            .output()
                            .await;
                    }
                    report.mail_restored.push(domain.clone());
                }
                Err(e) => report.mail_failed.push(ItemFailure {
                    name: domain.clone(),
                    error: e,
                }),
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_filename_validation() {
        assert!(is_valid_account_slug("user_abc-123"));
        assert!(!is_valid_account_slug(""));
        assert!(!is_valid_account_slug("../etc"));
        assert!(!is_valid_account_slug("UpperCase"));
        assert!(!is_valid_account_slug("-leading-dash"));

        assert!(is_safe_archive_name("account-u1-20261219-030000.tar.gz"));
        assert!(!is_safe_archive_name("../evil.tar.gz"));
        assert!(!is_safe_archive_name("foo/bar.tar.gz"));
        assert!(!is_safe_archive_name("not-a-tarball.zip"));
    }

    #[tokio::test]
    async fn roundtrip_account_backup_and_restore_files() {
        let slug = format!("acct_{}", uuid::Uuid::new_v4().simple());
        let domain = format!("acct-{}.example.test", &slug[5..13]);
        let site_dir = webroot_root().join(&domain);
        std::fs::create_dir_all(site_dir.join("public")).unwrap();
        std::fs::write(site_dir.join("public/index.html"), "hello-v1").unwrap();

        let req = CreateAccountBackupRequest {
            manifest: serde_json::json!({ "account_email": "tenant@example.test" }),
            site_domains: vec![domain.clone()],
            databases: vec![],
            mail_domains: vec![],
        };
        let created = create_account_backup(&slug, &req).await.unwrap();
        assert_eq!(created.sites_included, vec![domain.clone()]);
        assert!(created.size_bytes > 0);
        assert!(resolve_account_backup_path(&slug, &created.filename).is_ok());

        // Overwrite live file, then restore from archive
        std::fs::write(site_dir.join("public/index.html"), "mutated").unwrap();
        let restore_req = RestoreAccountBackupRequest {
            restore_sites: true,
            restore_databases: false,
            restore_mail: false,
            site_domains: vec![domain.clone()],
            databases: vec![],
            mail_domains: vec![],
        };
        let report = restore_account_backup(&slug, &created.filename, &restore_req)
            .await
            .unwrap();
        assert!(report.ok());
        assert_eq!(report.sites_restored, vec![domain.clone()]);
        assert_eq!(
            std::fs::read_to_string(site_dir.join("public/index.html")).unwrap(),
            "hello-v1"
        );

        delete_account_backup(&slug, &created.filename).unwrap();
        let _ = std::fs::remove_dir_all(&site_dir);
    }
}
