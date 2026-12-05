use std::io::Read;
use std::path::{Component, Path, PathBuf};
use tokio::fs;

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};

const WEBROOT: &str = "/var/www";
const EXTRACT_TIMEOUT_SECS: u64 = 240;
const MAX_EXTRACT_ENTRIES: usize = 50_000;
const MAX_EXTRACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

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

/// Parse a user-supplied relative path (e.g., `"sub/dir"` or `"."`) into safe
/// single-segment components, rejecting traversal, leading slashes, backslashes,
/// and NUL bytes.
fn parse_safe_components(rel: &str, allow_root: bool) -> Result<Vec<String>, String> {
    if rel.contains('\0') || rel.contains('\\') {
        return Err("Invalid path".into());
    }
    let trimmed = rel.trim();
    if !allow_root && (trimmed.is_empty() || trimmed == ".") {
        return Err("Refusing to operate on the site root itself".into());
    }
    if trimmed == "." || trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('/') {
        return Err("Invalid path".into());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("Path traversal denied".into());
        }
        parts.push(seg.to_string());
    }
    if !allow_root && parts.is_empty() {
        return Err("Refusing to operate on the site root itself".into());
    }
    Ok(parts)
}

/// Validate and normalize an entry path read from inside a `.zip` or `.tar`
/// archive into safe normal path components.
fn parse_archive_entry_components(raw: &str) -> Result<Vec<String>, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("Refusing to extract archive with invalid entry path".into());
    }
    if raw.starts_with('/') || raw.contains('\\') {
        return Err(format!("Refusing to extract unsafe archive path: {raw}"));
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| format!("Refusing to extract non-UTF-8 entry path: {raw}"))?;
                if s_str.contains('\\') || s_str.contains('\0') {
                    return Err(format!("Refusing to extract unsafe archive path: {raw}"));
                }
                parts.push(s_str.to_string());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Refusing to extract path-traversal entry: {raw}"));
            }
        }
    }
    Ok(parts)
}

fn open_dir_nofollow_parts(root: &Dir, parts: &[String]) -> Result<Dir, String> {
    let mut cur = root
        .try_clone()
        .map_err(|e| format!("Failed to clone site root handle: {e}"))?;
    for part in parts {
        cur = cur.open_dir_nofollow(part).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Path does not exist".to_string()
            } else {
                format!("Refusing to traverse symbolic link or invalid directory '{part}': {e}")
            }
        })?;
    }
    Ok(cur)
}

fn ensure_dir_nofollow_parts(root: &Dir, parts: &[String]) -> Result<Dir, String> {
    let mut cur = root
        .try_clone()
        .map_err(|e| format!("Failed to clone site root handle: {e}"))?;
    for part in parts {
        match cur.open_dir_nofollow(part) {
            Ok(sub) => {
                cur = sub;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if cur.symlink_metadata(part).is_ok() {
                    return Err(format!(
                        "Refusing to traverse symbolic link or non-directory '{part}'"
                    ));
                }
                match cur.create_dir(part) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(ce) => {
                        return Err(format!("Failed to create directory '{part}': {ce}"));
                    }
                }
                cur = cur.open_dir_nofollow(part).map_err(|oe| {
                    format!("Refusing to traverse symbolic link or invalid directory '{part}': {oe}")
                })?;
            }
            Err(e) => {
                return Err(format!(
                    "Refusing to traverse symbolic link or invalid directory '{part}': {e}"
                ));
            }
        }
    }
    Ok(cur)
}

fn open_archive_file_nofollow(root: &Dir, parts: &[String]) -> Result<std::fs::File, String> {
    let (leaf, parents) = parts
        .split_last()
        .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
    let parent = match open_dir_nofollow_parts(root, parents) {
        Ok(d) => d,
        Err(e) if e == "Path does not exist" => return Err("Archive file does not exist".into()),
        Err(e) => return Err(e),
    };

    if let Ok(meta) = parent.symlink_metadata(leaf) {
        if meta.file_type().is_symlink() {
            return Err("Refusing to follow symbolic link for archive file".into());
        }
        if meta.is_dir() {
            return Err("Archive path is a directory".into());
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    let file = parent.open_with(leaf, &opts).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Archive file does not exist".to_string()
        } else {
            format!("Refusing to open archive file '{leaf}': {e}")
        }
    })?;
    Ok(file.into_std())
}

fn write_extracted_file_nofollow<R: Read>(
    parent: &Dir,
    leaf: &str,
    reader: &mut R,
    overwrite: bool,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if let Ok(meta) = parent.symlink_metadata(leaf) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing to write through symbolic link '{leaf}'"));
        }
        if meta.is_dir() {
            return Err(format!("Destination '{leaf}' is a directory"));
        }
        if !overwrite {
            return Ok(());
        }
    }

    let remaining = MAX_EXTRACT_BYTES.saturating_sub(*total_bytes);
    let mut opts = OpenOptions::new();
    opts.write(true).follow(FollowSymlinks::No);
    if overwrite {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }

    let out_file = match parent.open_with(leaf, &opts) {
        Ok(f) => f,
        Err(e) if !overwrite && e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(meta) = parent.symlink_metadata(leaf) {
                if meta.file_type().is_symlink() {
                    return Err(format!("Refusing to write through symbolic link '{leaf}'"));
                }
            }
            return Ok(());
        }
        Err(e) => {
            return Err(format!("Refusing to write destination file '{leaf}': {e}"));
        }
    };

    let mut std_out = out_file.into_std();
    let mut limited = reader.take(remaining + 1);
    let copied = match std::io::copy(&mut limited, &mut std_out) {
        Ok(n) => n,
        Err(e) => {
            drop(std_out);
            let _ = parent.remove_file(leaf);
            return Err(format!("Failed to write extracted file '{leaf}': {e}"));
        }
    };

    if copied > remaining {
        drop(std_out);
        let _ = parent.remove_file(leaf);
        return Err(format!(
            "Refusing to extract archive exceeding {} MB uncompressed size limit",
            MAX_EXTRACT_BYTES / (1024 * 1024)
        ));
    }

    *total_bytes += copied;
    Ok(())
}

fn check_extract_budget(
    deadline: std::time::Instant,
    entry_count: &mut usize,
) -> Result<(), String> {
    if std::time::Instant::now() >= deadline {
        return Err(format!(
            "Archive extraction timed out after {EXTRACT_TIMEOUT_SECS}s"
        ));
    }
    *entry_count += 1;
    if *entry_count > MAX_EXTRACT_ENTRIES {
        return Err(format!(
            "Refusing to extract archive with more than {MAX_EXTRACT_ENTRIES} entries"
        ));
    }
    Ok(())
}

fn extract_tar_stream<R: Read>(
    mut archive: tar::Archive<R>,
    target_dir: &Dir,
    overwrite: bool,
    deadline: std::time::Instant,
) -> Result<(), String> {
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tar archive: {e}"))?;

    for entry_res in entries {
        check_extract_budget(deadline, &mut entry_count)?;

        let mut entry = entry_res.map_err(|e| format!("Failed to read tar entry: {e}"))?;
        let entry_type = entry.header().entry_type();
        let is_dir = match entry_type {
            tar::EntryType::Directory => true,
            tar::EntryType::Regular | tar::EntryType::GNUSparse => false,
            tar::EntryType::Symlink | tar::EntryType::Link => {
                return Err("Refusing to extract archive containing symbolic or hard links".into());
            }
            other => {
                return Err(format!(
                    "Refusing to extract unsupported tar entry type: {other:?}"
                ));
            }
        };

        let raw_path = entry
            .path()
            .map_err(|e| format!("Invalid tar entry path: {e}"))?;
        let raw_str = raw_path
            .to_str()
            .ok_or_else(|| "Refusing to extract non-UTF-8 archive path".to_string())?
            .to_string();
        let parts = parse_archive_entry_components(&raw_str)?;
        if parts.is_empty() {
            continue;
        }

        if is_dir {
            ensure_dir_nofollow_parts(target_dir, &parts)?;
        } else {
            let (leaf, parents) = parts
                .split_last()
                .ok_or_else(|| "Invalid archive entry path".to_string())?;
            let parent_dir = ensure_dir_nofollow_parts(target_dir, parents)?;
            write_extracted_file_nofollow(&parent_dir, leaf, &mut entry, overwrite, &mut total_bytes)?;
        }
    }

    Ok(())
}

fn extract_zip_stream(
    file: std::fs::File,
    target_dir: &Dir,
    overwrite: bool,
    deadline: std::time::Instant,
) -> Result<(), String> {
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Failed to read ZIP archive: {e}"))?;

    if archive.len() > MAX_EXTRACT_ENTRIES {
        return Err(format!(
            "Refusing to extract archive with more than {MAX_EXTRACT_ENTRIES} entries"
        ));
    }

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    for i in 0..archive.len() {
        check_extract_budget(deadline, &mut entry_count)?;

        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed to read ZIP entry: {e}"))?;

        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
        {
            return Err("Refusing to extract archive containing symbolic links".into());
        }

        let is_dir = entry.is_dir();
        let raw_name = entry
            .name()
            .map_err(|e| format!("Invalid ZIP entry name: {e}"))?
            .to_string();
        let parts = parse_archive_entry_components(&raw_name)?;
        if parts.is_empty() {
            continue;
        }

        if is_dir {
            ensure_dir_nofollow_parts(target_dir, &parts)?;
        } else {
            let (leaf, parents) = parts
                .split_last()
                .ok_or_else(|| "Invalid archive entry path".to_string())?;
            let parent_dir = ensure_dir_nofollow_parts(target_dir, parents)?;
            write_extracted_file_nofollow(&parent_dir, leaf, &mut entry, overwrite, &mut total_bytes)?;
        }
    }

    Ok(())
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
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let archive_parts = parse_safe_components(archive_rel, false)?;
    let target_parts = parse_safe_components(target_dir_rel, true)?;

    let archive_name_lower = archive_parts
        .last()
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let is_zip = archive_name_lower.ends_with(".zip");
    let is_tar_gz =
        archive_name_lower.ends_with(".tar.gz") || archive_name_lower.ends_with(".tgz");
    let is_tar = !is_tar_gz && archive_name_lower.ends_with(".tar");

    if !is_zip && !is_tar_gz && !is_tar {
        return Err("Unsupported archive format. Use .zip, .tar, .tar.gz, or .tgz".into());
    }

    let destination = if target_parts.is_empty() {
        ".".to_string()
    } else {
        target_parts.join("/")
    };

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(EXTRACT_TIMEOUT_SECS);
    let task = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let root_dir = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;

        // Open the archive handle ONCE via nofollow traversal and extract from
        // that same open file handle (no check-then-extract race, no shell wildcards).
        let archive_file = open_archive_file_nofollow(&root_dir, &archive_parts)?;
        let target_dir = ensure_dir_nofollow_parts(&root_dir, &target_parts)?;

        if is_zip {
            extract_zip_stream(archive_file, &target_dir, overwrite, deadline)
        } else if is_tar_gz {
            let decoder = flate2::read::GzDecoder::new(archive_file);
            extract_tar_stream(tar::Archive::new(decoder), &target_dir, overwrite, deadline)
        } else {
            extract_tar_stream(tar::Archive::new(archive_file), &target_dir, overwrite, deadline)
        }
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(EXTRACT_TIMEOUT_SECS),
        task,
    )
    .await
    .map_err(|_| format!("Archive extraction timed out after {EXTRACT_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("Extraction task failed: {e}"))??;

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
        assert_eq!(parse_archive_entry_components("index.html").unwrap(), vec!["index.html"]);
        assert_eq!(
            parse_archive_entry_components("./assets/app.js").unwrap(),
            vec!["assets", "app.js"]
        );
        assert_eq!(parse_archive_entry_components("assets/").unwrap(), vec!["assets"]);
        assert!(parse_archive_entry_components("").is_err());
        assert!(parse_archive_entry_components("a\0b").is_err());
        assert!(parse_archive_entry_components("/etc/passwd").is_err());
        assert!(parse_archive_entry_components("../etc/passwd").is_err());
        assert!(parse_archive_entry_components("sub/../../etc/passwd").is_err());
        assert!(parse_archive_entry_components("sub\\..\\evil").is_err());
    }

    fn build_tar_gz_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn build_zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let cur = std::io::Cursor::new(Vec::new());
        let mut w = zip::ZipWriter::new(cur);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[tokio::test]
    async fn extract_archive_at_extracts_tar_gz_and_zip_respecting_overwrite() {
        let base = tmpbase();
        std::fs::write(
            base.join("release.tar.gz"),
            build_tar_gz_bytes(&[("index.html", b"new-v2"), ("nested/app.js", b"console.log(2);")]),
        )
        .unwrap();
        std::fs::write(
            base.join("x[1].zip"),
            build_zip_bytes(&[("hello.txt", b"bracket-zip")]),
        )
        .unwrap();
        std::fs::write(
            base.join("x1.zip"),
            build_zip_bytes(&[("wrong.txt", b"wrong-zip")]),
        )
        .unwrap();

        std::fs::create_dir_all(base.join("out")).unwrap();
        std::fs::write(base.join("out/index.html"), "keep-v1").unwrap();

        let res = extract_archive_at(&base, "release.tar.gz", "out", false)
            .await
            .expect("extract without overwrite should succeed");
        assert!(res.success);
        assert_eq!(res.destination, "out");
        assert_eq!(std::fs::read_to_string(base.join("out/index.html")).unwrap(), "keep-v1");
        assert_eq!(
            std::fs::read_to_string(base.join("out/nested/app.js")).unwrap(),
            "console.log(2);"
        );

        let res2 = extract_archive_at(&base, "release.tar.gz", "out", true)
            .await
            .expect("extract with overwrite should succeed");
        assert!(res2.success);
        assert_eq!(std::fs::read_to_string(base.join("out/index.html")).unwrap(), "new-v2");

        // Brackets in filename must extract literally, not wildcard-match x1.zip.
        extract_archive_at(&base, "x[1].zip", "zipout", false)
            .await
            .expect("zip with brackets must extract literally");
        assert_eq!(
            std::fs::read_to_string(base.join("zipout/hello.txt")).unwrap(),
            "bracket-zip"
        );
        assert!(!base.join("zipout/wrong.txt").exists());

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn extract_archive_at_refuses_preexisting_destination_symlinks_in_both_formats() {
        let base = tmpbase();
        let outside = tmpbase();

        std::fs::create_dir_all(base.join("out")).unwrap();
        symlink(&outside, base.join("out/d")).unwrap();

        std::fs::write(
            base.join("attack.tar.gz"),
            build_tar_gz_bytes(&[("d/pwn", b"owned")]),
        )
        .unwrap();
        std::fs::write(
            base.join("attack.zip"),
            build_zip_bytes(&[("d/pwn", b"owned")]),
        )
        .unwrap();

        for overwrite in [false, true] {
            let tar_err = extract_archive_at(&base, "attack.tar.gz", "out", overwrite).await;
            assert!(tar_err.is_err(), "tar must refuse existing dir symlink (overwrite={overwrite})");
            assert!(!outside.join("pwn").exists(), "tar must not write outside root");

            let zip_err = extract_archive_at(&base, "attack.zip", "out", overwrite).await;
            assert!(zip_err.is_err(), "zip must refuse existing dir symlink (overwrite={overwrite})");
            assert!(!outside.join("pwn").exists(), "zip must not write outside root");
        }

        // Also refuse a pre-existing file symlink at destination.
        symlink(outside.join("leaf-pwn"), base.join("out/leaf")).unwrap();
        std::fs::write(
            base.join("leaf.tar.gz"),
            build_tar_gz_bytes(&[("leaf", b"owned")]),
        )
        .unwrap();
        std::fs::write(
            base.join("leaf.zip"),
            build_zip_bytes(&[("leaf", b"owned")]),
        )
        .unwrap();
        assert!(extract_archive_at(&base, "leaf.tar.gz", "out", true).await.is_err());
        assert!(extract_archive_at(&base, "leaf.zip", "out", true).await.is_err());
        assert!(!outside.join("leaf-pwn").exists());

        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[tokio::test]
    async fn extract_archive_at_refuses_symlinks_inside_tar_and_zip() {
        let base = tmpbase();

        // Tar containing a symlink entry
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_cksum();
            builder.append_link(&mut header, "leak", "/etc/passwd").unwrap();
            builder.finish().unwrap();
        }
        std::fs::write(base.join("evil.tar"), tar_buf).unwrap();
        let err = extract_archive_at(&base, "evil.tar", "unpacked_tar", false)
            .await
            .err()
            .expect("tar containing symlink must be refused");
        assert!(err.contains("symbolic"), "unexpected error: {err}");

        // Zip containing a symlink entry
        let mut zip_cur = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut zip_cur);
            w.add_symlink("leak", "/etc/passwd", zip::write::SimpleFileOptions::default())
                .unwrap();
            w.finish().unwrap();
        }
        std::fs::write(base.join("evil.zip"), zip_cur.into_inner()).unwrap();
        let err_zip = extract_archive_at(&base, "evil.zip", "unpacked_zip", false)
            .await
            .err()
            .expect("zip containing symlink must be refused");
        assert!(err_zip.contains("symbolic"), "unexpected error: {err_zip}");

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
