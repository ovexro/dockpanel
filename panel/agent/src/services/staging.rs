use std::path::Path;
use crate::safe_cmd::safe_command;

const WEB_ROOT: &str = "/var/www";

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.contains("..") || domain.contains('/')
        || domain.contains('\\') || domain.contains('\0')
        || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Invalid domain format".to_string());
    }
    Ok(())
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

    // rsync -a preserves permissions, ownership, timestamps
    // --delete ensures target is an exact copy
    let output = safe_command("rsync")
        .args(["-a", "--delete", &source, &target])
        .output()
        .await
        .map_err(|e| format!("Failed to run rsync: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("rsync failed: {stderr}"));
    }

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

    let output = safe_command("rsync")
        .args(["-a", "--delete", &source, &target])
        .output()
        .await
        .map_err(|e| format!("Failed to run rsync: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("rsync failed: {stderr}"));
    }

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
