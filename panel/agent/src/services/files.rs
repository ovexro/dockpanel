use std::io::Read;
use std::path::{Path, PathBuf};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use tokio::fs;

const WEBROOT: &str = "/var/www";
const CHOWN_TIMEOUT_SECS: u64 = 120;
const MAX_PERM_DEPTH: usize = 64;

#[derive(serde::Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
    pub permissions: Option<String>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

#[derive(serde::Serialize)]
pub struct FileStat {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size: u64,
    pub mime_type: String,
    pub permissions_octal: String,
    pub permissions_symbolic: String,
    pub owner: String,
    pub group: String,
    pub uid: u32,
    pub gid: u32,
    pub created: String,
    pub modified: String,
    pub accessed: String,
    pub sha256: Option<String>,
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

        #[cfg(unix)]
        let (permissions, owner, group) = {
            use std::os::unix::fs::MetadataExt;
            if let Some(ref m) = meta {
                (
                    Some(format!("{:04o}", m.mode() & 0o777)),
                    Some(m.uid().to_string()),
                    Some(m.gid().to_string()),
                )
            } else {
                (None, None, None)
            }
        };

        #[cfg(not(unix))]
        let (permissions, owner, group) = (
            Some("0644".to_string()),
            Some("www-data".to_string()),
            Some("www-data".to_string()),
        );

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
            permissions,
            owner,
            group,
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

fn format_symbolic_permissions(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let prefix = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    };
    let rwx = |shift: u32| -> (char, char, char) {
        let r = if (mode >> (shift + 2)) & 1 == 1 { 'r' } else { '-' };
        let w = if (mode >> (shift + 1)) & 1 == 1 { 'w' } else { '-' };
        let x = if (mode >> shift) & 1 == 1 { 'x' } else { '-' };
        (r, w, x)
    };
    let (ur, uw, ux) = rwx(6);
    let (gr, gw, gx) = rwx(3);
    let (or, ow, ox) = rwx(0);
    format!("{prefix}{ur}{uw}{ux}{gr}{gw}{gx}{or}{ow}{ox}")
}

fn mime_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        "md" | "markdown" => "text/markdown",
        "txt" | "log" | "env" | "conf" | "ini" => "text/plain",
        "php" => "application/x-httpd-php",
        "sh" => "application/x-sh",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
}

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

fn format_unix_ts(secs: i64) -> String {
    if secs >= 0 {
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64);
        let dt: chrono::DateTime<chrono::Utc> = t.into();
        dt.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        String::new()
    }
}

/// Inspect detailed metadata and optional streaming SHA-256 checksum without following symlinks.
pub async fn stat_entry(
    domain: &str,
    rel_path: &str,
    calculate_checksum: bool,
) -> Result<FileStat, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    stat_entry_at(&base, rel_path, calculate_checksum).await
}

pub(crate) async fn stat_entry_at(
    base: &Path,
    rel_path: &str,
    calculate_checksum: bool,
) -> Result<FileStat, String> {
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let parts = parse_safe_components(rel_path, true)?;
    let rel_owned = rel_path.to_string();

    tokio::task::spawn_blocking(move || -> Result<FileStat, String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;

        let (parent, leaf_opt): (Dir, Option<&String>) = if let Some((leaf, parents)) = parts.split_last() {
            let p = open_dir_nofollow_parts(&root, parents).map_err(|e| {
                if e == "Path does not exist" {
                    format!("File not found: {rel_owned}")
                } else {
                    e
                }
            })?;
            (p, Some(leaf))
        } else {
            (root, None)
        };

        let meta = match leaf_opt {
            Some(leaf) => parent
                .symlink_metadata(leaf)
                .map_err(|e| format!("File not found: {e}"))?,
            None => parent
                .dir_metadata()
                .map_err(|e| format!("File not found: {e}"))?,
        };

        let is_symlink = meta.file_type().is_symlink();
        let is_dir = !is_symlink && meta.is_dir();
        let size = meta.len();
        let name = leaf_opt.cloned().unwrap_or_else(|| ".".to_string());
        let mime_type = if is_symlink {
            "inode/symlink".to_string()
        } else if is_dir {
            "inode/directory".to_string()
        } else {
            mime_type_for_path(Path::new(&name)).to_string()
        };

        let symlink_target = if let (true, Some(leaf)) = (is_symlink, leaf_opt) {
            parent
                .read_link_contents(leaf)
                .ok()
                .map(|p| p.to_string_lossy().to_string())
        } else {
            None
        };

        #[cfg(unix)]
        let (permissions_octal, permissions_symbolic, uid, gid, owner, group, modified, created, accessed) = {
            let st = match leaf_opt {
                Some(leaf) => rustix::fs::statat(
                    &parent,
                    leaf,
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                ),
                None => rustix::fs::fstat(&parent),
            }
            .map_err(|e| format!("File not found: {e}"))?;

            let mode = st.st_mode as u32;
            let octal = format!("{:04o}", mode & 0o777);
            let symbolic = format_symbolic_permissions(mode, is_dir, is_symlink);
            let uid = st.st_uid as u32;
            let gid = st.st_gid as u32;
            let mtime = format_unix_ts(st.st_mtime as i64);
            let ctime = format_unix_ts(st.st_ctime as i64);
            let atime = format_unix_ts(st.st_atime as i64);
            (
                octal,
                symbolic,
                uid,
                gid,
                uid.to_string(),
                gid.to_string(),
                mtime.clone(),
                if ctime.is_empty() { mtime.clone() } else { ctime },
                if atime.is_empty() { mtime } else { atime },
            )
        };

        #[cfg(not(unix))]
        let (permissions_octal, permissions_symbolic, uid, gid, owner, group, modified, created, accessed) = (
            "0644".to_string(),
            format_symbolic_permissions(0o644, is_dir, is_symlink),
            1000,
            1000,
            "www-data".to_string(),
            "www-data".to_string(),
            String::new(),
            String::new(),
            String::new(),
        );

        let sha256 = if let (true, false, false, Some(leaf)) =
            (calculate_checksum, is_dir, is_symlink, leaf_opt)
        {
            if size <= 50 * 1024 * 1024 && meta.is_file() {
                compute_sha256_nofollow(&parent, leaf).ok()
            } else {
                None
            }
        } else {
            None
        };

        Ok(FileStat {
            name,
            path: rel_owned,
            is_dir,
            is_symlink,
            symlink_target,
            size,
            mime_type,
            permissions_octal,
            permissions_symbolic,
            owner,
            group,
            uid,
            gid,
            created,
            modified,
            accessed,
            sha256,
        })
    })
    .await
    .map_err(|e| format!("Stat task failed: {e}"))?
}

fn compute_sha256_nofollow(parent: &Dir, leaf: &str) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    let mut file = parent
        .open_with(leaf, &opts)
        .map_err(|e| format!("Failed to open file for checksum: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Checksum read failed: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(unix)]
fn fchmod_entry_nofollow(
    parent: &Dir,
    name: &Path,
    meta: &cap_std::fs::Metadata,
    mode: rustix::fs::Mode,
) -> Result<Option<Dir>, String> {
    if meta.file_type().is_symlink() {
        return Ok(None);
    }
    if meta.is_dir() {
        let dir = parent.open_dir_nofollow(name).map_err(|e| {
            format!("Refusing to traverse symbolic link or invalid directory: {e}")
        })?;
        rustix::fs::fchmod(&dir, mode).map_err(|e| format!("chmod failed: {e}"))?;
        Ok(Some(dir))
    } else if meta.is_file() {
        let mut opts = OpenOptions::new();
        opts.read(true).follow(FollowSymlinks::No);
        let file = parent
            .open_with(name, &opts)
            .map_err(|e| format!("Refusing to open file for chmod: {e}"))?;
        rustix::fs::fchmod(&file.into_std(), mode).map_err(|e| format!("chmod failed: {e}"))?;
        Ok(None)
    } else {
        Err("Refusing to change permissions on special file".into())
    }
}

/// Change permissions (chmod) on a file or directory without following symlinks.
pub async fn chmod_entry(
    domain: &str,
    rel_path: &str,
    mode: u32,
    recursive: bool,
) -> Result<(), String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    chmod_entry_at(&base, rel_path, mode, recursive).await
}

pub(crate) async fn chmod_entry_at(
    base: &Path,
    rel_path: &str,
    mode: u32,
    recursive: bool,
) -> Result<(), String> {
    if mode > 0o777 {
        return Err("Invalid permission mode (expected 0000-0777)".into());
    }
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let parts = parse_safe_components(rel_path, false)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(CHOWN_TIMEOUT_SECS);

    let task = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        let (leaf, parents) = parts
            .split_last()
            .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
        let parent = open_dir_nofollow_parts(&root, parents)?;
        let meta = parent.symlink_metadata(leaf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Path does not exist".to_string()
            } else {
                format!("Failed to stat path: {e}")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to change permissions on symbolic link".into());
        }

        #[cfg(unix)]
        {
            let mode_flags = rustix::fs::Mode::from_raw_mode(mode as rustix::fs::RawMode);
            let Some(root_sub) = fchmod_entry_nofollow(&parent, Path::new(leaf), &meta, mode_flags)? else {
                return Ok(());
            };
            if !recursive {
                return Ok(());
            }

            let mut stack: Vec<(Dir, usize)> = vec![(root_sub, 0)];
            while let Some((dir, depth)) = stack.pop() {
                if std::time::Instant::now() >= deadline {
                    return Err(format!("chmod timed out after {CHOWN_TIMEOUT_SECS}s"));
                }
                if depth >= MAX_PERM_DEPTH {
                    return Err("Refusing to chmod deeper than maximum recursion depth".into());
                }
                let entries = dir
                    .entries()
                    .map_err(|e| format!("Failed to read directory during chmod: {e}"))?;
                for entry_res in entries {
                    let entry =
                        entry_res.map_err(|e| format!("Read entry error during chmod: {e}"))?;
                    let child_name = entry.file_name();
                    let child_meta = match dir.symlink_metadata(&child_name) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    if child_meta.file_type().is_symlink() {
                        continue;
                    }
                    if let Some(sub) =
                        fchmod_entry_nofollow(&dir, Path::new(&child_name), &child_meta, mode_flags)?
                    {
                        stack.push((sub, depth + 1));
                    }
                }
            }
        }

        #[cfg(not(unix))]
        let _ = (recursive, deadline);

        Ok(())
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(CHOWN_TIMEOUT_SECS),
        task,
    )
    .await
    .map_err(|_| format!("chmod timed out after {CHOWN_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("chmod task failed: {e}"))?
}

fn is_valid_posix_owner_or_group(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(unix)]
fn resolve_posix_uid(owner: &str) -> Result<u32, String> {
    if let Ok(uid) = owner.parse::<u32>() {
        return Ok(uid);
    }
    let c_name = std::ffi::CString::new(owner).map_err(|_| "Invalid owner or group format".to_string())?;
    let mut pwd: libc::passwd = unsafe {
        // SAFETY: passwd is a plain C POD struct; zero-initializing before getpwnam_r is standard.
        std::mem::zeroed()
    };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            // SAFETY: c_name is valid NUL-terminated, buf has buf.len() writable bytes.
            libc::getpwnam_r(c_name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut res)
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(format!(
                "Failed to resolve user '{owner}': {}",
                std::io::Error::from_raw_os_error(rc)
            ));
        }
        if res.is_null() {
            return Err(format!("Unknown user: {owner}"));
        }
        return Ok(pwd.pw_uid);
    }
}

#[cfg(unix)]
fn resolve_posix_gid(group: &str) -> Result<u32, String> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    let c_name = std::ffi::CString::new(group).map_err(|_| "Invalid owner or group format".to_string())?;
    let mut grp: libc::group = unsafe {
        // SAFETY: group is a plain C POD struct; zero-initializing before getgrnam_r is standard.
        std::mem::zeroed()
    };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut res: *mut libc::group = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            // SAFETY: c_name is valid NUL-terminated, buf has buf.len() writable bytes.
            libc::getgrnam_r(c_name.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut res)
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(format!(
                "Failed to resolve group '{group}': {}",
                std::io::Error::from_raw_os_error(rc)
            ));
        }
        if res.is_null() {
            return Err(format!("Unknown group: {group}"));
        }
        return Ok(grp.gr_gid);
    }
}

/// Change owner and group (chown) in-process via `chownat(AT_SYMLINK_NOFOLLOW)`
/// without following symlinks in either path resolution or recursive traversal.
pub async fn chown_entry(
    domain: &str,
    rel_path: &str,
    owner: &str,
    group: &str,
    recursive: bool,
) -> Result<(), String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    chown_entry_at(&base, rel_path, owner, group, recursive).await
}

pub(crate) async fn chown_entry_at(
    base: &Path,
    rel_path: &str,
    owner: &str,
    group: &str,
    recursive: bool,
) -> Result<(), String> {
    if !is_valid_posix_owner_or_group(owner) || !is_valid_posix_owner_or_group(group) {
        return Err("Invalid owner or group format".into());
    }
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let parts = parse_safe_components(rel_path, false)?;
    let owner_owned = owner.to_string();
    let group_owned = group.to_string();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(CHOWN_TIMEOUT_SECS);

    let task = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        let (leaf, parents) = parts
            .split_last()
            .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
        let parent = open_dir_nofollow_parts(&root, parents)?;
        let meta = parent.symlink_metadata(leaf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Path does not exist".to_string()
            } else {
                format!("Failed to stat path: {e}")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to change ownership on symbolic link".into());
        }

        #[cfg(unix)]
        {
            let uid = rustix::fs::Uid::from_raw(resolve_posix_uid(&owner_owned)?);
            let gid = rustix::fs::Gid::from_raw(resolve_posix_gid(&group_owned)?);

            rustix::fs::chownat(
                &parent,
                leaf.as_str(),
                Some(uid),
                Some(gid),
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|e| format!("chown failed: {e}"))?;

            if recursive && meta.is_dir() {
                let root_sub = parent.open_dir_nofollow(leaf).map_err(|e| {
                    format!("Refusing to traverse symbolic link or invalid directory '{leaf}': {e}")
                })?;
                let mut stack: Vec<(Dir, usize)> = vec![(root_sub, 0)];
                while let Some((dir, depth)) = stack.pop() {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("chown timed out after {CHOWN_TIMEOUT_SECS}s"));
                    }
                    if depth >= MAX_PERM_DEPTH {
                        return Err("Refusing to chown deeper than maximum recursion depth".into());
                    }
                    let entries = dir
                        .entries()
                        .map_err(|e| format!("Failed to read directory during chown: {e}"))?;
                    for entry_res in entries {
                        let entry =
                            entry_res.map_err(|e| format!("Read entry error during chown: {e}"))?;
                        let child_name = entry.file_name();
                        let child_meta = match dir.symlink_metadata(&child_name) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        if child_meta.file_type().is_symlink() {
                            continue;
                        }
                        rustix::fs::chownat(
                            &dir,
                            child_name.as_os_str(),
                            Some(uid),
                            Some(gid),
                            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .map_err(|e| format!("chown failed: {e}"))?;
                        if child_meta.is_dir() {
                            let sub = dir.open_dir_nofollow(&child_name).map_err(|e| {
                                format!("Refusing to traverse symbolic link or invalid directory: {e}")
                            })?;
                            stack.push((sub, depth + 1));
                        }
                    }
                }
            }
        }

        #[cfg(not(unix))]
        let _ = (owner_owned, group_owned, recursive, deadline);

        Ok(())
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(CHOWN_TIMEOUT_SECS),
        task,
    )
    .await
    .map_err(|_| format!("chown timed out after {CHOWN_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("chown task failed: {e}"))?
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
    async fn stat_chmod_and_chown_skip_and_refuse_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let base = tmpbase();
        let outside = tmpbase();
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let file = sub.join("hello.txt");
        std::fs::write(&file, "abc").unwrap();

        let outside_file = outside.join("outside.txt");
        std::fs::write(&outside_file, "secret").unwrap();
        std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&outside_file, sub.join("link.txt")).unwrap();
        symlink(&outside, base.join("escape_dir")).unwrap();

        chmod_entry_at(&base, "sub", 0o750, true)
            .await
            .expect("chmod should succeed");
        let sub_mode = std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        let outside_mode = std::fs::metadata(&outside_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(sub_mode, 0o750);
        assert_eq!(file_mode, 0o750);
        assert_eq!(outside_mode, 0o600, "recursive chmod must not follow symlinks");

        // Pre-existing symlink at target or parent must be refused.
        assert!(chmod_entry_at(&base, "sub/link.txt", 0o777, false).await.is_err());
        assert!(chmod_entry_at(&base, "escape_dir/outside.txt", 0o777, false).await.is_err());
        assert_eq!(
            std::fs::metadata(&outside_file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert!(chown_entry_at(&base, "sub/link.txt", "0", "0", false).await.is_err());
        assert!(chown_entry_at(&base, "escape_dir/outside.txt", "0", "0", false).await.is_err());
        assert!(chmod_entry_at(&base, "sub/hello.txt", 0o9999, false).await.is_err());
        assert!(!is_valid_posix_owner_or_group("-rf"));
        assert!(is_valid_posix_owner_or_group("www-data"));

        let st = stat_entry_at(&base, "sub/hello.txt", true).await.unwrap();
        assert_eq!(st.permissions_octal, "0750");
        assert_eq!(
            st.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        let sym_st = stat_entry_at(&base, "sub/link.txt", true).await.unwrap();
        assert!(sym_st.is_symlink);
        assert!(sym_st.sha256.is_none(), "symlinks must not be opened for SHA-256");

        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
