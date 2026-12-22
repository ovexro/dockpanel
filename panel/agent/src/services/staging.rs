use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::safe_cmd::safe_command;
use crate::services::files::PinnedDir;

const WEB_ROOT: &str = "/var/www";

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.contains("..") || domain.contains('/')
        || domain.contains('\\') || domain.contains('\0')
        || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Invalid domain format".to_string());
    }
    Ok(())
}

/// Make `target` hold what `source` holds, without touching `target` itself.
///
/// Never `rsync -a source/ target/`: that also gives `target` the owner and mode
/// of `source`. A push from a site on the shared web user reopened a closed site
/// to every other account, and a sync from a closed one shut the other site's
/// account out of its own folder (GH #246). So the entries are named one by one,
/// and what `source` no longer has is removed here, as `--delete` would.
pub(crate) async fn mirror_contents(source: &str, target: &str) -> Result<(), String> {
    let entries = remove_extra_entries(Path::new(source), Path::new(target))?;
    if entries.is_empty() {
        return Ok(());
    }
    let mut target = target.trim_end_matches('/').to_string();
    target.push('/');
    let output = safe_command("rsync")
        .args(["-a", "--delete", "--"])
        .args(&entries)
        .arg(&target)
        .output()
        .await
        .map_err(|e| format!("Failed to run rsync: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("rsync failed: {stderr}"));
    }
    Ok(())
}

/// Drop every entry of `target` whose name `source` lacks, and return the paths
/// of `source`'s entries. Nothing is removed unless all of `source` could be read.
pub(crate) fn remove_extra_entries(source: &Path, target: &Path) -> Result<Vec<PathBuf>, String> {
    let names = entry_names(source)?;
    let held = PinnedDir::open(target)
        .map_err(|e| format!("Failed to open {}: {e}", target.display()))?;
    for name in entry_names(&held.proc_path())? {
        if !names.contains(&name) {
            held.remove(&name).map_err(|e| {
                format!("Failed to remove {}: {e}", target.join(&name).display())
            })?;
        }
    }
    Ok(names.iter().map(|name| source.join(name)).collect())
}

fn entry_names(dir: &Path) -> Result<BTreeSet<OsString>, String> {
    std::fs::read_dir(dir)
        .and_then(|entries| entries.map(|e| e.map(|e| e.file_name())).collect())
        .map_err(|e| format!("Failed to read {}: {e}", dir.display()))
}

/// Clone site files from source to target domain using rsync.
/// Creates the target directory if it doesn't exist.
pub async fn clone_files(source_domain: &str, target_domain: &str) -> Result<String, String> {
    validate_domain(source_domain)?;
    validate_domain(target_domain)?;

    // Held through the rsync+chown below, both sites at once, in a fixed
    // order — see site_lock's module doc.
    let _guard = crate::site_lock::lock_sites(source_domain, target_domain).await;

    let source = format!("{WEB_ROOT}/{source_domain}/");
    let target = format!("{WEB_ROOT}/{target_domain}/");

    if !Path::new(&source).exists() {
        return Err(format!("Source directory not found: {source}"));
    }

    // Create target directory
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| format!("Failed to create target directory: {e}"))?;

    mirror_contents(&source, &target).await?;

    // Fix ownership to www-data — everything except `.git`, which stays root's.
    // rsync just copied the source tree verbatim, `.git` included if the source
    // is git-deployed; handing it to www-data gives the app `config`/`hooks/`
    // that `deploy.rs::clone_or_pull` runs as root on the next deploy. Mirrors
    // `deploy.rs::hand_tree_to_web_user`.
    crate::services::host_env::hand_tree_except_git_async(&target).await;

    Ok(format!("Cloned {source} → {target}"))
}

/// Sync files between two site directories.
/// direction: "prod_to_staging" or "staging_to_prod"
pub async fn sync_files(source_domain: &str, target_domain: &str) -> Result<String, String> {
    validate_domain(source_domain)?;
    validate_domain(target_domain)?;

    // Held through the rsync+chown below — same reasoning as `clone_files`.
    let _guard = crate::site_lock::lock_sites(source_domain, target_domain).await;

    let source = format!("{WEB_ROOT}/{source_domain}/");
    let target = format!("{WEB_ROOT}/{target_domain}/");

    if !Path::new(&source).exists() {
        return Err(format!("Source directory not found: {source}"));
    }
    if !Path::new(&target).exists() {
        return Err(format!("Target directory not found: {target}"));
    }

    mirror_contents(&source, &target).await?;

    // Fix ownership — everything except `.git`. See `clone_files` above for why.
    crate::services::host_env::hand_tree_except_git_async(&target).await;

    Ok(format!("Synced {source} → {target}"))
}

/// Get disk usage of a site directory in bytes.
pub async fn site_disk_usage(domain: &str) -> Result<u64, String> {
    validate_domain(domain)?;
    let path = format!("{WEB_ROOT}/{domain}");
    if !Path::new(&path).exists() {
        return Ok(0);
    }

    let output = safe_command("du")
        .args(["-sb", &path])
        .output()
        .await
        .map_err(|e| format!("du failed: {e}"))?;

    if !output.status.success() {
        return Ok(0);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "Failed to parse du output".to_string())
}

/// Delete a site's web directory.
pub async fn delete_site_files(domain: &str) -> Result<(), String> {
    validate_domain(domain)?;

    // Held through the delete below — see site_lock's module doc.
    let _guard = crate::site_lock::lock_site(domain).await;

    let path = format!("{WEB_ROOT}/{domain}");
    if Path::new(&path).exists() {
        tokio::fs::remove_dir_all(&path)
            .await
            .map_err(|e| format!("Failed to delete {path}: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_the_target_entries_the_source_lacks_are_removed() {
        let base = std::env::temp_dir().join(format!("dp-mirror-{}", uuid::Uuid::new_v4()));
        let (source, target) = (base.join("source"), base.join("target"));
        std::fs::create_dir_all(source.join("public")).unwrap();
        std::fs::create_dir_all(target.join("public")).unwrap();
        std::fs::create_dir_all(target.join("stale/deep")).unwrap();
        std::fs::create_dir_all(base.join("outside")).unwrap();
        std::fs::write(base.join("outside/keep"), "x").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), target.join("link")).unwrap();
        std::fs::write(source.join(".env"), "x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).unwrap();

        let entries = remove_extra_entries(&source, &target).unwrap();

        assert_eq!(entries, vec![source.join(".env"), source.join("public")]);
        assert!(target.join("public").is_dir());
        assert!(!target.join("stale").exists());
        // A link is removed as a link: what it points at is not the site's.
        assert!(std::fs::symlink_metadata(target.join("link")).is_err());
        assert!(base.join("outside/keep").exists());
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777, 0o750);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn an_unreadable_source_removes_nothing() {
        let target = std::env::temp_dir().join(format!("dp-mirror-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("index.html"), "x").unwrap();
        assert!(remove_extra_entries(Path::new("/nonexistent/dockpanel-x"), &target).is_err());
        assert!(target.join("index.html").exists());
        std::fs::remove_dir_all(&target).unwrap();
    }
}
