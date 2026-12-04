use std::path::{Path, PathBuf};
use tokio::fs;

use crate::safe_cmd::safe_command;

const WEBROOT: &str = "/var/www";
const EXTRACT_TIMEOUT_SECS: u64 = 240;

#[derive(serde::Serialize)]
pub struct ExtractResult {
    pub success: bool,
    pub destination: String,
}

#[derive(serde::Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
}

#[derive(serde::Serialize)]
pub struct FileContent {
    pub content: String,
    pub size: u64,
    pub modified: String,
}

/// Resolve a user-provided path to a safe absolute path within /var/www/{domain}/.
/// Prevents path traversal attacks.
pub fn resolve_safe_path(domain: &str, relative_path: &str) -> Result<PathBuf, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    resolve_within(&base, relative_path)
}

/// Resolve a path that must name something INSIDE the site root — never the root itself.
///
/// `resolve_within` deliberately permits the site root, because listing it is the file
/// manager's default view (`?path=/`). Containment and identity are different questions,
/// though, and only the containment one was being asked: `.`, `""` and `/` all canonicalise
/// to the webroot, and a path always starts with itself, so the traversal check passes them.
/// A destructive verb handed that path is a request to erase the entire site in one call —
/// `remove_dir_all` on the webroot takes the site with it, and the caller sees `success`.
///
/// So the read verbs keep using the permissive resolver and the destructive ones use this,
/// which refuses the root and lets everything below it through unchanged.
pub fn resolve_safe_child(domain: &str, relative_path: &str) -> Result<PathBuf, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    let resolved = resolve_within(&base, relative_path)?;
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    if resolved == canon_base {
        return Err("Refusing to operate on the site root itself".into());
    }
    Ok(resolved)
}

/// Core of [`resolve_safe_path`], parameterized on the base directory so it is
/// unit-testable. Guarantees the returned path is inside `base` AND that no symlink
/// sits in the to-be-created portion of the path — otherwise a create/upload sink
/// (which opens O_CREAT and follows the final symlink) could write OUTSIDE the site
/// root as root. A LIVE symlink escaping the root is caught by canonicalize + the
/// `starts_with` check; a DANGLING symlink is invisible to `exists()`/canonicalize
/// (stat follows it, sees the absent target) but visible to lstat, so it is rejected
/// explicitly here.
pub(crate) fn resolve_within(base: &Path, relative_path: &str) -> Result<PathBuf, String> {
    // Normalize: strip leading slashes (traversal via ".." is rejected below).
    let cleaned = relative_path.trim_start_matches('/');
    let candidate = base.join(cleaned);

    // Canonicalize base (must exist).
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;

    let canon = if candidate.exists() {
        // Existing target: canonicalize fully resolves symlinks, and the
        // starts_with check below then guarantees the resolved target is in-root.
        candidate
            .canonicalize()
            .map_err(|e| format!("Path error: {e}"))?
    } else {
        // Target does not exist yet (create/write/upload). Walk up to the first
        // existing ancestor.
        let mut existing = candidate.clone();
        let mut trail = Vec::new();
        while !existing.exists() {
            if let Some(name) = existing.file_name() {
                trail.push(name.to_owned());
            } else {
                return Err("Invalid path".into());
            }
            existing = existing.parent().ok_or("Invalid path")?.to_path_buf();
        }
        // `exists()` follows symlinks, so a DANGLING symlink read as "absent" and
        // became a trailing component. Re-check each trailing component on the REAL
        // filesystem path with lstat and refuse ANY symlink — a create/upload sink
        // would otherwise follow it out of the site root (sandbox escape).
        let mut real = existing.clone();
        for component in trail.iter().rev() {
            real = real.join(component);
            if let Ok(meta) = std::fs::symlink_metadata(&real) {
                if meta.file_type().is_symlink() {
                    return Err("Path traversal denied (symlink in target path)".into());
                }
            }
        }
        // Build the returned path on the CANONICAL ancestor so starts_with is
        // symlink-free.
        let mut resolved = existing
            .canonicalize()
            .map_err(|e| format!("Path resolution error: {e}"))?;
        for component in trail.into_iter().rev() {
            resolved = resolved.join(component);
        }
        resolved
    };

    if !canon.starts_with(&canon_base) {
        return Err("Path traversal denied".into());
    }

    Ok(canon)
}

// `ensure_site_root` used to live here, and `list` called it before resolving. It was the
// only silent failure in the file manager: asked for a domain this host does not serve, it
// created `/var/www/<domain>` as root and answered 200 with an empty listing, which then
// unblocked write/create/upload into a directory no vhost serves. Every other verb already
// fails loudly ("Site root does not exist"), and site provisioning creates the webroot, so
// nothing legitimate depended on creating it here. Removing it turns that silence into an
// error. Note it also means a site whose document root was pointed somewhere other than
// `/var/www/<domain>` now reports that plainly instead of showing an empty invented folder.

/// List directory contents.
/// The `site_root` parameter is used to strip absolute paths to relative paths in the response.
/// If `None`, paths are returned relative to the listed directory.
pub async fn list_directory(path: &Path, site_root: Option<&Path>) -> Result<Vec<FileEntry>, String> {
    let mut entries = Vec::new();
    let mut reader = fs::read_dir(path)
        .await
        .map_err(|e| format!("Cannot read directory: {e}"))?;

    while let Some(entry) = reader
        .next_entry()
        .await
        .map_err(|e| format!("Read entry error: {e}"))?
    {
        let meta = entry.metadata().await.ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(|t| {
                let dt: chrono::DateTime<chrono::Utc> = t.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_default();

        let name = entry.file_name().to_string_lossy().to_string();
        let abs_path = format!("{}/{}", path.display(), &name);

        // Return paths relative to the site root to avoid leaking server paths.
        // `path` is already canonical, so canonicalize the root too (in case
        // /var/www is itself a symlink) and strip that. Fail CLOSED to the bare
        // name — never the absolute server path — if the strip misses.
        let relative_path = if let Some(root) = site_root {
            let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
            match std::path::Path::new(&abs_path).strip_prefix(&canon_root) {
                Ok(rel) => rel.to_string_lossy().to_string(),
                Err(_) => name.clone(),
            }
        } else {
            name.clone()
        };

        entries.push(FileEntry {
            path: relative_path,
            name,
            is_dir,
            size,
            modified,
        });
    }

    // Sort: directories first, then alphabetical
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    Ok(entries)
}

/// Read file content (text only, max 2MB).
pub async fn read_file(path: &Path) -> Result<FileContent, String> {
    let meta = fs::metadata(path)
        .await
        .map_err(|e| format!("File not found: {e}"))?;

    if meta.len() > 2 * 1024 * 1024 {
        return Err("File too large (max 2MB)".into());
    }

    let content = fs::read_to_string(path)
        .await
        .map_err(|_| "File is binary or not readable as text".to_string())?;

    let modified = meta
        .modified()
        .ok()
        .map(|t| {
            let dt: chrono::DateTime<chrono::Utc> = t.into();
            dt.format("%Y-%m-%d %H:%M:%S").to_string()
        })
        .unwrap_or_default();

    Ok(FileContent {
        content,
        size: meta.len(),
        modified,
    })
}

/// Write file content. Creates parent directories if needed.
pub async fn write_file(path: &Path, content: &str) -> Result<(), String> {
    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("Failed to create directory: {e}"))?;
        }
    }
    // Write atomically via a collision-free temp sibling in the same (validated)
    // directory, then rename over the target. `with_extension("tmp")` would REPLACE
    // the extension and could clobber a distinct real sibling (saving report.php
    // would destroy an existing report.tmp). The UUID alone guarantees uniqueness, so
    // keep the temp name a FIXED short length — embedding the real filename could push
    // the component past NAME_MAX (255) for a long-but-valid basename -> ENAMETOOLONG
    // on save. Clean up the temp on any failure so a failed write can't leak orphans.
    let tmp = match path.parent() {
        Some(parent) => parent.join(format!(".dptmp.{}", uuid::Uuid::new_v4())),
        None => return Err("Invalid path".into()),
    };
    if let Err(e) = fs::write(&tmp, content).await {
        let _ = fs::remove_file(&tmp).await;
        return Err(format!("Failed to write: {e}"));
    }
    if let Err(e) = fs::rename(&tmp, path).await {
        let _ = fs::remove_file(&tmp).await;
        return Err(format!("Failed to finalize write: {e}"));
    }
    Ok(())
}

/// Create a file or directory.
pub async fn create_entry(path: &Path, is_dir: bool) -> Result<(), String> {
    if path.exists() {
        return Err("Path already exists".into());
    }
    if is_dir {
        fs::create_dir_all(path)
            .await
            .map_err(|e| format!("Failed to create directory: {e}"))?;
    } else {
        // Ensure parent exists
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await.ok();
        }
        fs::write(path, "")
            .await
            .map_err(|e| format!("Failed to create file: {e}"))?;
    }
    Ok(())
}

/// Rename/move an entry.
pub async fn rename_entry(from: &Path, to: &Path) -> Result<(), String> {
    if !from.exists() {
        return Err("Source does not exist".into());
    }
    if to.exists() {
        return Err("Destination already exists".into());
    }
    fs::rename(from, to)
        .await
        .map_err(|e| format!("Rename failed: {e}"))?;
    Ok(())
}

/// Delete a file or directory.
pub async fn delete_entry(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err("Path does not exist".into());
    }
    if path.is_dir() {
        fs::remove_dir_all(path)
            .await
            .map_err(|e| format!("Failed to delete directory: {e}"))?;
    } else {
        fs::remove_file(path)
            .await
            .map_err(|e| format!("Failed to delete file: {e}"))?;
    }
    Ok(())
}

/// Reject archive member paths that could escape the extraction directory.
fn validate_archive_member_path(member: &str) -> Result<(), String> {
    if member.is_empty() || member.contains('\0') {
        return Err("Refusing to extract archive with invalid entry path".into());
    }
    if member.starts_with('/') || member.contains('\\') {
        return Err(format!("Refusing to extract unsafe archive path: {member}"));
    }
    if member.split('/').any(|part| part == "..") {
        return Err(format!("Refusing to extract path-traversal entry: {member}"));
    }
    Ok(())
}

/// Inspect `unzip -Z` mode listing and `unzip -Z -1` raw entry names before
/// extracting so symlinks and traversal entries are rejected upfront.
fn validate_zip_listing(zipinfo_stdout: &str, names_stdout: &str) -> Result<(), String> {
    for line in zipinfo_stdout.lines() {
        let trimmed = line.trim();
        if let Some(mode) = trimmed.split_whitespace().next() {
            if mode.starts_with('l')
                && mode.len() >= 4
                && mode
                    .chars()
                    .skip(1)
                    .all(|c| matches!(c, 'r' | 'w' | 'x' | 's' | 'S' | 't' | 'T' | '-'))
            {
                return Err("Refusing to extract archive containing symbolic links".into());
            }
        }
    }
    for name in names_stdout.lines() {
        let trimmed = name.trim_end_matches('\r');
        if !trimmed.is_empty() {
            validate_archive_member_path(trimmed)?;
        }
    }
    Ok(())
}

/// Inspect `tar -tvf` mode listing and `tar -tf` raw entry names before
/// extracting so symlinks, hardlinks, device nodes, and traversal entries are
/// rejected upfront.
fn validate_tar_listing(verbose_stdout: &str, names_stdout: &str) -> Result<(), String> {
    for line in verbose_stdout.lines() {
        match line.chars().next() {
            Some('l') => {
                return Err("Refusing to extract archive containing symbolic links".into());
            }
            Some('h') => {
                return Err("Refusing to extract archive containing hard links".into());
            }
            Some('c' | 'b' | 'p' | 's') => {
                return Err("Refusing to extract archive containing special device files".into());
            }
            _ => {}
        }
    }
    for name in names_stdout.lines() {
        let trimmed = name.trim_end_matches('\r');
        if !trimmed.is_empty() {
            validate_archive_member_path(trimmed)?;
        }
    }
    Ok(())
}

async fn run_archive_cmd(
    mut cmd: tokio::process::Command,
    tool: &str,
    timeout_secs: u64,
) -> Result<std::process::Output, String> {
    cmd.kill_on_drop(true);
    tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        cmd.output(),
    )
    .await
    .map_err(|_| format!("Archive operation timed out after {timeout_secs}s"))?
    .map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("The '{tool}' utility is not installed on this server")
        } else {
            format!("Failed to run {tool}: {e}")
        }
    })
}

/// Extract a `.zip`, `.tar`, `.tar.gz`, or `.tgz` archive inside `/var/www/{domain}/`.
pub async fn extract_archive(
    domain: &str,
    archive_rel: &str,
    target_dir_rel: &str,
    overwrite: bool,
) -> Result<ExtractResult, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    extract_archive_at(&base, archive_rel, target_dir_rel, overwrite).await
}

/// Core of [`extract_archive`], parameterized on the site root so it is
/// unit-testable without touching `/var/www`.
pub(crate) async fn extract_archive_at(
    base: &Path,
    archive_rel: &str,
    target_dir_rel: &str,
    overwrite: bool,
) -> Result<ExtractResult, String> {
    let archive_path = resolve_within(base, archive_rel)?;
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    if archive_path == canon_base {
        return Err("Refusing to operate on the site root itself".into());
    }
    if !archive_path.exists() {
        return Err("Archive file does not exist".into());
    }
    if archive_path.is_dir() {
        return Err("Archive path is a directory".into());
    }

    let name_lower = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let is_zip = name_lower.ends_with(".zip");
    let is_tar_gz = name_lower.ends_with(".tar.gz") || name_lower.ends_with(".tgz");
    let is_tar = !is_tar_gz && name_lower.ends_with(".tar");

    if !is_zip && !is_tar_gz && !is_tar {
        return Err("Unsupported archive format. Use .zip, .tar, .tar.gz, or .tgz".into());
    }

    let target_dir = resolve_within(base, target_dir_rel)?;
    if target_dir.exists() && !target_dir.is_dir() {
        return Err("Destination path is not a directory".into());
    }

    // Pre-scan archive members before creating target_dir or writing anything.
    if is_zip {
        let mut info_cmd = safe_command("unzip");
        info_cmd.arg("-Z").arg(&archive_path).kill_on_drop(true);
        let info_out = run_archive_cmd(info_cmd, "unzip", EXTRACT_TIMEOUT_SECS).await?;
        if !info_out.status.success() && info_out.status.code() != Some(1) {
            let stderr = String::from_utf8_lossy(&info_out.stderr);
            return Err(format!("Failed to inspect ZIP archive: {}", stderr.trim()));
        }

        let mut names_cmd = safe_command("unzip");
        names_cmd.args(["-Z", "-1"]).arg(&archive_path).kill_on_drop(true);
        let names_out = run_archive_cmd(names_cmd, "unzip", EXTRACT_TIMEOUT_SECS).await?;
        if !names_out.status.success() && names_out.status.code() != Some(1) {
            let stderr = String::from_utf8_lossy(&names_out.stderr);
            return Err(format!("Failed to list ZIP archive entries: {}", stderr.trim()));
        }

        validate_zip_listing(
            &String::from_utf8_lossy(&info_out.stdout),
            &String::from_utf8_lossy(&names_out.stdout),
        )?;
    } else {
        let list_verbose_flag = if is_tar_gz { "-tzvf" } else { "-tvf" };
        let list_names_flag = if is_tar_gz { "-tzf" } else { "-tf" };

        let mut verbose_cmd = safe_command("tar");
        verbose_cmd
            .arg(list_verbose_flag)
            .arg(&archive_path)
            .kill_on_drop(true);
        let verbose_out = run_archive_cmd(verbose_cmd, "tar", EXTRACT_TIMEOUT_SECS).await?;
        if !verbose_out.status.success() {
            let stderr = String::from_utf8_lossy(&verbose_out.stderr);
            return Err(format!("Failed to inspect archive: {}", stderr.trim()));
        }

        let mut names_cmd = safe_command("tar");
        names_cmd
            .arg(list_names_flag)
            .arg(&archive_path)
            .kill_on_drop(true);
        let names_out = run_archive_cmd(names_cmd, "tar", EXTRACT_TIMEOUT_SECS).await?;
        if !names_out.status.success() {
            let stderr = String::from_utf8_lossy(&names_out.stderr);
            return Err(format!("Failed to list archive entries: {}", stderr.trim()));
        }

        validate_tar_listing(
            &String::from_utf8_lossy(&verbose_out.stdout),
            &String::from_utf8_lossy(&names_out.stdout),
        )?;
    }

    if !target_dir.exists() {
        fs::create_dir_all(&target_dir)
            .await
            .map_err(|e| format!("Failed to create destination directory: {e}"))?;
    }

    if is_zip {
        let mut cmd = safe_command("unzip");
        cmd.arg(if overwrite { "-o" } else { "-n" })
            .arg(&archive_path)
            .arg("-d")
            .arg(&target_dir)
            .kill_on_drop(true);
        let out = run_archive_cmd(cmd, "unzip", EXTRACT_TIMEOUT_SECS).await?;
        // unzip returns 1 for minor warnings (such as skipped existing files).
        if !out.status.success() && out.status.code() != Some(1) {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("Extraction failed: {}", stderr.trim()));
        }
    } else {
        let mut cmd = safe_command("tar");
        cmd.arg(if is_tar_gz { "xzf" } else { "xf" })
            .arg(&archive_path)
            .args(["--no-same-owner", "--no-same-permissions"]);
        if !overwrite {
            cmd.arg("--skip-old-files");
        }
        cmd.arg("-C").arg(&target_dir).kill_on_drop(true);

        let out = run_archive_cmd(cmd, "tar", EXTRACT_TIMEOUT_SECS).await?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("Extraction failed: {}", stderr.trim()));
        }
    }

    let destination = match target_dir.strip_prefix(&canon_base) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => rel.to_string_lossy().to_string(),
        Err(_) => ".".to_string(),
    };

    Ok(ExtractResult {
        success: true,
        destination,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tmpbase() -> PathBuf {
        // std::env::temp_dir() is /tmp on Linux (canonical). Canonicalize anyway so
        // the assertions hold regardless of the host layout.
        let d = std::env::temp_dir().join(format!("dp-fmtest-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    // The sandbox-escape primitive: a DANGLING symlink leaf (target absent) must be
    // rejected — otherwise create/upload would fs::write THROUGH it as root.
    #[test]
    fn rejects_dangling_symlink_leaf() {
        let base = tmpbase();
        symlink("/nonexistent-dp-escape-target-xyz", base.join("evil")).unwrap();
        let r = resolve_within(&base, "evil");
        assert!(r.is_err(), "dangling symlink leaf must be rejected, got {r:?}");
        // Also when the escape target is a real-but-privileged path that does not yet
        // exist as a file (the /etc/cron.d root-RCE vector).
        symlink("/etc/cron.d/dp-pwn-xyz", base.join("evil2")).unwrap();
        assert!(resolve_within(&base, "evil2").is_err());
        // And when reached through a real subdir.
        std::fs::create_dir_all(base.join("pub")).unwrap();
        symlink("/etc/dp-passwd-xyz", base.join("pub/link")).unwrap();
        assert!(resolve_within(&base, "pub/link").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    // A LIVE symlink escaping the root (target exists) stays rejected via canonicalize.
    #[test]
    fn rejects_live_symlink_escaping_root() {
        let base = tmpbase();
        symlink("/etc", base.join("etclink")).unwrap();
        assert!(resolve_within(&base, "etclink").is_err());
        assert!(resolve_within(&base, "etclink/passwd").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn rejects_dotdot_traversal() {
        let base = tmpbase();
        assert!(resolve_within(&base, "../../etc/passwd").is_err());
        assert!(resolve_within(&base, "a/../../../etc/passwd").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    // Normal creates must still work.
    #[test]
    fn allows_new_files() {
        let base = tmpbase();
        assert!(resolve_within(&base, "newfile.txt").unwrap().starts_with(&base));
        std::fs::create_dir_all(base.join("wp-content")).unwrap();
        let r = resolve_within(&base, "wp-content/x.php").unwrap();
        assert!(r.starts_with(&base) && r.ends_with("wp-content/x.php"));
        std::fs::remove_dir_all(&base).ok();
    }

    // A legit IN-ROOT symlink directory (e.g. `current -> releases/v1`) must still
    // allow creating files beneath it — the escape fix must not break this.
    #[test]
    fn allows_create_through_in_root_symlink_dir() {
        let base = tmpbase();
        std::fs::create_dir_all(base.join("releases/v1")).unwrap();
        symlink(base.join("releases/v1"), base.join("current")).unwrap();
        let r = resolve_within(&base, "current/new.txt").unwrap();
        assert!(r.starts_with(&base), "in-root symlink-dir create must be allowed, got {r:?}");
        std::fs::remove_dir_all(&base).ok();
    }

    // Regression: the atomic-write temp name must not overflow NAME_MAX for a
    // long-but-legal basename (the collision-free-temp fix must not embed the name).
    #[tokio::test]
    async fn write_file_handles_long_basename() {
        let base = tmpbase();
        let target = base.join("a".repeat(230)); // valid (<=255), long enough to overflow if embedded
        write_file(&target, "hello").await.expect("save of a long-named file must succeed");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn archive_member_path_rejects_traversal_and_absolute_paths() {
        assert!(validate_archive_member_path("index.html").is_ok());
        assert!(validate_archive_member_path("./assets/app.js").is_ok());
        assert!(validate_archive_member_path("assets/").is_ok());
        assert!(validate_archive_member_path("").is_err());
        assert!(validate_archive_member_path("a\0b").is_err());
        assert!(validate_archive_member_path("/etc/passwd").is_err());
        assert!(validate_archive_member_path("../etc/passwd").is_err());
        assert!(validate_archive_member_path("sub/../../etc/passwd").is_err());
        assert!(validate_archive_member_path("sub\\..\\evil").is_err());
    }

    #[test]
    fn tar_listing_rejects_symlinks_hardlinks_and_devices() {
        let ok_verbose = "drwxr-xr-x root/root 0 2026-01-01 00:00 site/\n-rw-r--r-- root/root 5 2026-01-01 00:00 site/index.html\n";
        let ok_names = "site/\nsite/index.html\n";
        assert!(validate_tar_listing(ok_verbose, ok_names).is_ok());

        let symlink_verbose = "lrwxrwxrwx root/root 0 2026-01-01 00:00 evil -> /etc/passwd\n";
        assert!(validate_tar_listing(symlink_verbose, "evil\n").is_err());

        let hardlink_verbose = "hrw-r--r-- root/root 0 2026-01-01 00:00 evil link to /etc/passwd\n";
        assert!(validate_tar_listing(hardlink_verbose, "evil\n").is_err());

        let dev_verbose = "crw-r--r-- root/root 1, 3 2026-01-01 00:00 devnull\n";
        assert!(validate_tar_listing(dev_verbose, "devnull\n").is_err());

        assert!(validate_tar_listing(ok_verbose, "../escape\n").is_err());
    }

    #[test]
    fn zip_listing_rejects_symlinks_and_traversal() {
        let ok_info = "Archive:  site.zip\nZip file size: 100 bytes, number of entries: 1\n-rw-r--r--  3.0 unx        5 tx defN 26-Jan-01 00:00 index.html\n1 file, 5 bytes uncompressed, 5 bytes compressed:  0.0%\n";
        assert!(validate_zip_listing(ok_info, "index.html\n").is_ok());

        let symlink_info = "lrwxrwxrwx  3.0 unx       11 tx stor 26-Jan-01 00:00 evil\n";
        assert!(validate_zip_listing(symlink_info, "evil\n").is_err());

        assert!(validate_zip_listing(ok_info, "../evil.txt\n").is_err());
    }

    #[tokio::test]
    async fn extract_archive_at_extracts_tar_gz_and_respects_overwrite() {
        let base = tmpbase();
        let src = base.join("_src");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("index.html"), "new-v2").unwrap();
        std::fs::write(src.join("nested/app.js"), "console.log(2);").unwrap();

        let archive = base.join("release.tar.gz");
        let status = std::process::Command::new("tar")
            .args(["czf", archive.to_str().unwrap(), "-C", src.to_str().unwrap(), "index.html", "nested"])
            .status()
            .expect("tar");
        assert!(status.success());

        // Existing file should survive when overwrite=false.
        std::fs::create_dir_all(base.join("out")).unwrap();
        std::fs::write(base.join("out/index.html"), "keep-v1").unwrap();

        let res = extract_archive_at(&base, "release.tar.gz", "out", false)
            .await
            .expect("extract without overwrite should succeed");
        assert!(res.success);
        assert_eq!(res.destination, "out");
        assert_eq!(std::fs::read_to_string(base.join("out/index.html")).unwrap(), "keep-v1");
        assert_eq!(std::fs::read_to_string(base.join("out/nested/app.js")).unwrap(), "console.log(2);");

        // Overwrite=true replaces the existing file.
        let res2 = extract_archive_at(&base, "release.tar.gz", "out", true)
            .await
            .expect("extract with overwrite should succeed");
        assert!(res2.success);
        assert_eq!(std::fs::read_to_string(base.join("out/index.html")).unwrap(), "new-v2");

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn extract_archive_at_refuses_symlink_in_tar() {
        let base = tmpbase();
        let src = base.join("_src");
        std::fs::create_dir_all(&src).unwrap();
        symlink("/etc/passwd", src.join("leak")).unwrap();

        let archive = base.join("evil.tar");
        let status = std::process::Command::new("tar")
            .args(["cf", archive.to_str().unwrap(), "-C", src.to_str().unwrap(), "leak"])
            .status()
            .expect("tar");
        assert!(status.success());

        let err = extract_archive_at(&base, "evil.tar", "unpacked", false)
            .await
            .err()
            .expect("tar containing symlink must be refused");
        assert!(err.contains("symbolic links"), "unexpected error: {err}");
        assert!(!base.join("unpacked").exists(), "target dir must not be created on pre-scan refusal");

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn extract_archive_at_rejects_bad_inputs() {
        let base = tmpbase();
        std::fs::write(base.join("plain.txt"), "not an archive").unwrap();
        std::fs::create_dir_all(base.join("folder")).unwrap();

        assert!(extract_archive_at(&base, ".", ".", false).await.is_err());
        assert!(extract_archive_at(&base, "missing.zip", ".", false).await.is_err());
        assert!(extract_archive_at(&base, "folder", ".", false).await.is_err());
        assert!(extract_archive_at(&base, "plain.txt", ".", false).await.is_err());

        std::fs::remove_dir_all(&base).ok();
    }
}
