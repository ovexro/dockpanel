use std::path::{Path, PathBuf};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use tokio::fs;

const WEBROOT: &str = "/var/www";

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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BulkFailure {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BulkResult {
    pub succeeded: Vec<String>,
    pub failed: Vec<BulkFailure>,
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

const MAX_COPY_DEPTH: usize = 64;
const MAX_COPY_ENTRIES: usize = 50_000;

/// Parse a user-supplied relative path into safe single-segment components,
/// rejecting traversal, leading slashes, backslashes, and NUL bytes.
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
            Ok(sub) => cur = sub,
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

fn copy_file_nofollow(
    src_dir: &Dir,
    src_name: &Path,
    dst_dir: &Dir,
    dst_name: &Path,
) -> Result<(), String> {
    let mut read_opts = OpenOptions::new();
    read_opts.read(true).follow(FollowSymlinks::No);
    let mut src_file = src_dir.open_with(src_name, &read_opts).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Source does not exist".to_string()
        } else {
            format!("Refusing to open source file: {e}")
        }
    })?;

    let mut write_opts = OpenOptions::new();
    write_opts
        .write(true)
        .create_new(true)
        .follow(FollowSymlinks::No);
    let mut dst_file = dst_dir.open_with(dst_name, &write_opts).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            if let Ok(meta) = dst_dir.symlink_metadata(dst_name) {
                if meta.file_type().is_symlink() {
                    return "Refusing to write through symbolic link at destination".to_string();
                }
            }
            "Destination already exists".to_string()
        } else {
            format!("Failed to create destination file: {e}")
        }
    })?;

    if let Err(e) = std::io::copy(&mut src_file, &mut dst_file) {
        drop(dst_file);
        let _ = dst_dir.remove_file(dst_name);
        return Err(format!("Copy failed: {e}"));
    }
    Ok(())
}

fn copy_dir_nofollow(
    src_parent: &Dir,
    src_name: &Path,
    dst_parent: &Dir,
    dst_name: &Path,
    depth: usize,
    entries_copied: &mut usize,
) -> Result<(), String> {
    if depth > MAX_COPY_DEPTH {
        return Err("Refusing to copy directory deeper than maximum recursion depth".into());
    }
    let src_dir = src_parent.open_dir_nofollow(src_name).map_err(|e| {
        format!("Refusing to traverse symbolic link or invalid source directory: {e}")
    })?;
    dst_parent
        .create_dir(dst_name)
        .map_err(|e| format!("Failed to create destination directory: {e}"))?;
    let dst_dir = dst_parent.open_dir_nofollow(dst_name).map_err(|e| {
        format!("Refusing to traverse symbolic link or invalid destination directory: {e}")
    })?;

    let entries = src_dir
        .entries()
        .map_err(|e| format!("Failed to read source directory: {e}"))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Read entry error: {e}"))?;
        let child_name = entry.file_name();
        let meta = match src_dir.symlink_metadata(&child_name) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Never follow or duplicate symlinks during recursive copy.
        if meta.file_type().is_symlink() {
            continue;
        }
        *entries_copied += 1;
        if *entries_copied > MAX_COPY_ENTRIES {
            return Err(format!(
                "Refusing to copy more than {MAX_COPY_ENTRIES} entries in one operation"
            ));
        }
        if meta.is_dir() {
            copy_dir_nofollow(
                &src_dir,
                Path::new(&child_name),
                &dst_dir,
                Path::new(&child_name),
                depth + 1,
                entries_copied,
            )?;
        } else {
            copy_file_nofollow(&src_dir, Path::new(&child_name), &dst_dir, Path::new(&child_name))?;
        }
    }

    Ok(())
}

fn copy_entry_nofollow_parts(
    root: &Dir,
    from_parts: &[String],
    to_parts: &[String],
) -> Result<(), String> {
    let (src_leaf, src_parents) = from_parts
        .split_last()
        .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
    let (dst_leaf, dst_parents) = to_parts
        .split_last()
        .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;

    let src_parent = match open_dir_nofollow_parts(root, src_parents) {
        Ok(d) => d,
        Err(e) if e == "Path does not exist" => return Err("Source does not exist".into()),
        Err(e) => return Err(e),
    };
    let src_meta = src_parent.symlink_metadata(src_leaf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "Source does not exist".to_string()
        } else {
            format!("Failed to stat source: {e}")
        }
    })?;
    if src_meta.file_type().is_symlink() {
        return Err("Refusing to follow symbolic link at source".into());
    }
    if src_meta.is_dir() && to_parts.starts_with(from_parts) {
        return Err("Cannot copy a directory into itself".into());
    }

    let dst_parent = ensure_dir_nofollow_parts(root, dst_parents)?;
    if let Ok(dst_meta) = dst_parent.symlink_metadata(dst_leaf) {
        if dst_meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write through symbolic link '{dst_leaf}'"
            ));
        }
        return Err("Destination already exists".into());
    }

    if src_meta.is_dir() {
        let mut count = 0usize;
        copy_dir_nofollow(
            &src_parent,
            Path::new(src_leaf),
            &dst_parent,
            Path::new(dst_leaf),
            0,
            &mut count,
        )
    } else {
        copy_file_nofollow(
            &src_parent,
            Path::new(src_leaf),
            &dst_parent,
            Path::new(dst_leaf),
        )
    }
}

/// Copy a file or directory recursively inside `/var/www/{domain}/` without
/// following symlinks in either source or destination paths.
pub async fn copy_entry(domain: &str, from_rel: &str, to_rel: &str) -> Result<(), String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    copy_entry_at(&base, from_rel, to_rel).await
}

pub(crate) async fn copy_entry_at(
    base: &Path,
    from_rel: &str,
    to_rel: &str,
) -> Result<(), String> {
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let from_parts = parse_safe_components(from_rel, false)?;
    let to_parts = parse_safe_components(to_rel, false)?;

    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        copy_entry_nofollow_parts(&root, &from_parts, &to_parts)
    })
    .await
    .map_err(|e| format!("Copy task failed: {e}"))?
}

/// Duplicate a file or directory within its parent directory inside `/var/www/{domain}/`.
pub async fn duplicate_entry(domain: &str, rel: &str) -> Result<String, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    duplicate_entry_at(&base, rel).await
}

pub(crate) async fn duplicate_entry_at(base: &Path, rel: &str) -> Result<String, String> {
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let parts = parse_safe_components(rel, false)?;

    tokio::task::spawn_blocking(move || -> Result<String, String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        let (leaf, parents) = parts
            .split_last()
            .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
        let parent = open_dir_nofollow_parts(&root, parents)?;
        let src_meta = parent.symlink_metadata(leaf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Path does not exist".to_string()
            } else {
                format!("Failed to stat source: {e}")
            }
        })?;
        if src_meta.file_type().is_symlink() {
            return Err("Refusing to follow symbolic link at source".into());
        }

        let leaf_path = Path::new(leaf);
        let stem = leaf_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("file");
        let ext = leaf_path.extension().and_then(|e| e.to_str());
        let is_dir = src_meta.is_dir();

        let mut candidate_name = if is_dir || ext.is_none() {
            format!("{stem} (copy)")
        } else {
            format!("{stem} (copy).{}", ext.unwrap())
        };

        let mut counter = 2usize;
        while parent.symlink_metadata(&candidate_name).is_ok() {
            candidate_name = if is_dir || ext.is_none() {
                format!("{stem} (copy {counter})")
            } else {
                format!("{stem} (copy {counter}).{}", ext.unwrap())
            };
            counter += 1;
        }

        if is_dir {
            let mut count = 0usize;
            copy_dir_nofollow(
                &parent,
                Path::new(leaf),
                &parent,
                Path::new(&candidate_name),
                0,
                &mut count,
            )?;
        } else {
            copy_file_nofollow(
                &parent,
                Path::new(leaf),
                &parent,
                Path::new(&candidate_name),
            )?;
        }
        Ok(candidate_name)
    })
    .await
    .map_err(|e| format!("Duplicate task failed: {e}"))?
}

/// Copy multiple entries into `target_dir_rel` inside `/var/www/{domain}/`.
pub async fn bulk_copy(
    domain: &str,
    sources: &[String],
    target_dir_rel: &str,
) -> Result<BulkResult, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    bulk_transfer_at(&base, sources, target_dir_rel, false).await
}

/// Move multiple entries into `target_dir_rel` inside `/var/www/{domain}/`.
pub async fn bulk_move(
    domain: &str,
    sources: &[String],
    target_dir_rel: &str,
) -> Result<BulkResult, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    bulk_transfer_at(&base, sources, target_dir_rel, true).await
}

pub(crate) async fn bulk_transfer_at(
    base: &Path,
    sources: &[String],
    target_dir_rel: &str,
    is_move: bool,
) -> Result<BulkResult, String> {
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let target_parts = parse_safe_components(target_dir_rel, true)?;
    let sources_owned = sources.to_vec();

    tokio::task::spawn_blocking(move || -> Result<BulkResult, String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        let target_dir = open_dir_nofollow_parts(&root, &target_parts)?;

        let mut succeeded = Vec::new();
        let mut failed = Vec::new();

        for src_rel in &sources_owned {
            let src_parts = match parse_safe_components(src_rel, false) {
                Ok(p) => p,
                Err(e) => {
                    failed.push(BulkFailure {
                        path: src_rel.clone(),
                        error: e,
                    });
                    continue;
                }
            };
            let Some((src_leaf, src_parents)) = src_parts.split_last() else {
                failed.push(BulkFailure {
                    path: src_rel.clone(),
                    error: "Refusing to operate on the site root itself".into(),
                });
                continue;
            };

            let mut dst_parts = target_parts.clone();
            dst_parts.push(src_leaf.clone());

            let op_res = if is_move {
                (|| -> Result<(), String> {
                    let src_parent = match open_dir_nofollow_parts(&root, src_parents) {
                        Ok(d) => d,
                        Err(e) if e == "Path does not exist" => {
                            return Err("Source does not exist".into());
                        }
                        Err(e) => return Err(e),
                    };
                    let src_meta = src_parent.symlink_metadata(src_leaf).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            "Source does not exist".to_string()
                        } else {
                            format!("Failed to stat source: {e}")
                        }
                    })?;
                    if src_meta.file_type().is_symlink() {
                        return Err("Refusing to move symbolic link".into());
                    }
                    if src_meta.is_dir() && dst_parts.starts_with(&src_parts) {
                        return Err("Cannot move a directory into itself".into());
                    }
                    if let Ok(dst_meta) = target_dir.symlink_metadata(src_leaf) {
                        if dst_meta.file_type().is_symlink() {
                            return Err(format!(
                                "Refusing to overwrite symbolic link '{src_leaf}'"
                            ));
                        }
                        return Err("Destination already exists".into());
                    }
                    src_parent
                        .rename(src_leaf, &target_dir, src_leaf)
                        .map_err(|e| format!("Move failed: {e}"))
                })()
            } else {
                copy_entry_nofollow_parts(&root, &src_parts, &dst_parts)
            };

            match op_res {
                Ok(()) => succeeded.push(src_rel.clone()),
                Err(e) => failed.push(BulkFailure {
                    path: src_rel.clone(),
                    error: e,
                }),
            }
        }

        Ok(BulkResult { succeeded, failed })
    })
    .await
    .map_err(|e| format!("Bulk transfer task failed: {e}"))?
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

    #[tokio::test]
    async fn copy_and_duplicate_skip_symlinks_and_refuse_self_copy() {
        let base = tmpbase();
        let outside = tmpbase();
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::write(base.join("src/file.txt"), "hello").unwrap();
        symlink("/etc/passwd", base.join("src/secret-link")).unwrap();
        symlink(&outside, base.join("escape_dir")).unwrap();

        copy_entry_at(&base, "src", "copied")
            .await
            .expect("copy_entry_at should succeed");
        assert_eq!(std::fs::read_to_string(base.join("copied/file.txt")).unwrap(), "hello");
        assert!(!base.join("copied/secret-link").exists(), "symlinks must not be copied");

        let dup_name = duplicate_entry_at(&base, "src/file.txt")
            .await
            .expect("duplicate_entry_at should succeed");
        assert_eq!(dup_name, "file (copy).txt");
        assert_eq!(std::fs::read_to_string(base.join("src/file (copy).txt")).unwrap(), "hello");

        let self_copy = copy_entry_at(&base, "src", "src/nested").await;
        assert!(self_copy.is_err(), "copying a directory into itself must fail");

        let sym_dst = copy_entry_at(&base, "src/file.txt", "escape_dir/pwn.txt").await;
        assert!(sym_dst.is_err(), "must refuse copying through destination directory symlink");
        assert!(!outside.join("pwn.txt").exists(), "must not write outside root");

        let sym_src = duplicate_entry_at(&base, "src/secret-link").await;
        assert!(sym_src.is_err(), "must refuse duplicating a symlink directly");

        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[tokio::test]
    async fn bulk_transfer_at_handles_copy_move_and_refuses_symlinks() {
        let base = tmpbase();
        let outside = tmpbase();
        std::fs::write(base.join("a.txt"), "alpha").unwrap();
        std::fs::write(base.join("b.txt"), "beta").unwrap();
        std::fs::create_dir_all(base.join("dest")).unwrap();
        symlink(&outside, base.join("escape_dir")).unwrap();

        let copy_res = bulk_transfer_at(
            &base,
            &["a.txt".into(), ".".into()],
            "dest",
            false,
        )
        .await
        .unwrap();
        assert_eq!(copy_res.succeeded, vec!["a.txt"]);
        assert_eq!(copy_res.failed.len(), 1);
        assert!(base.join("a.txt").exists());
        assert_eq!(std::fs::read_to_string(base.join("dest/a.txt")).unwrap(), "alpha");

        let move_res = bulk_transfer_at(&base, &["b.txt".into()], "dest", true)
            .await
            .unwrap();
        assert_eq!(move_res.succeeded, vec!["b.txt"]);
        assert!(!base.join("b.txt").exists());
        assert_eq!(std::fs::read_to_string(base.join("dest/b.txt")).unwrap(), "beta");

        let escape_copy = bulk_transfer_at(&base, &["a.txt".into()], "escape_dir", false).await;
        assert!(escape_copy.is_err(), "must refuse bulk copy into symlinked target_dir");
        assert!(!outside.join("a.txt").exists());

        let escape_move = bulk_transfer_at(&base, &["a.txt".into()], "escape_dir", true).await;
        assert!(escape_move.is_err(), "must refuse bulk move into symlinked target_dir");
        assert!(!outside.join("a.txt").exists());

        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
