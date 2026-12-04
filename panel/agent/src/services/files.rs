use std::io::Read;
use std::path::{Path, PathBuf};
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use tokio::fs;

const WEBROOT: &str = "/var/www";
const ARCHIVE_TIMEOUT_SECS: u64 = 240;
const MAX_ARCHIVE_ENTRIES: usize = 50_000;
const MAX_COMPRESS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_COMPRESS_DEPTH: usize = 64;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ArchiveEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
    pub modified: Option<String>,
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

fn open_archive_file_nofollow(root: &Dir, parts: &[String]) -> Result<std::fs::File, String> {
    let (leaf, parents) = parts
        .split_last()
        .ok_or_else(|| "Refusing to operate on the site root itself".to_string())?;
    let parent = match open_dir_nofollow_parts(root, parents) {
        Ok(d) => d,
        Err(e) if e == "Path does not exist" => return Err("Archive does not exist".into()),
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
            "Archive does not exist".to_string()
        } else {
            format!("Refusing to open archive file '{leaf}': {e}")
        }
    })?;
    Ok(file.into_std())
}

fn check_archive_budget(
    deadline: std::time::Instant,
    entry_count: &mut usize,
) -> Result<(), String> {
    if std::time::Instant::now() >= deadline {
        return Err(format!(
            "Archive operation timed out after {ARCHIVE_TIMEOUT_SECS}s"
        ));
    }
    *entry_count += 1;
    if *entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "Refusing archive exceeding {MAX_ARCHIVE_ENTRIES} entries"
        ));
    }
    Ok(())
}

trait ArchiveSink {
    fn add_dir(&mut self, archive_rel: &str) -> Result<(), String>;
    fn add_file(
        &mut self,
        archive_rel: &str,
        file: std::fs::File,
        total_bytes: &mut u64,
    ) -> Result<(), String>;
}

struct TarSink<W: std::io::Write> {
    builder: tar::Builder<W>,
}

impl<W: std::io::Write> ArchiveSink for TarSink<W> {
    fn add_dir(&mut self, archive_rel: &str) -> Result<(), String> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_cksum();
        let name = if archive_rel.ends_with('/') {
            archive_rel.to_string()
        } else {
            format!("{archive_rel}/")
        };
        self.builder
            .append_data(&mut header, &name, std::io::empty())
            .map_err(|e| format!("Compression failed: {e}"))
    }

    fn add_file(
        &mut self,
        archive_rel: &str,
        file: std::fs::File,
        total_bytes: &mut u64,
    ) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to read file metadata: {e}"))?;
        let size = meta.len();
        if *total_bytes + size > MAX_COMPRESS_BYTES {
            return Err(format!(
                "Refusing to compress files exceeding {} MB maximum compression limit",
                MAX_COMPRESS_BYTES / (1024 * 1024)
            ));
        }

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0o644u32;

        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(size);
        header.set_mode(mode);
        header.set_mtime(mtime);
        header.set_cksum();

        let mut limited = file.take(size);
        self.builder
            .append_data(&mut header, archive_rel, &mut limited)
            .map_err(|e| format!("Compression failed: {e}"))?;
        *total_bytes += size;
        Ok(())
    }
}

struct ZipSink<W: std::io::Write + std::io::Seek> {
    writer: zip::ZipWriter<W>,
}

impl<W: std::io::Write + std::io::Seek> ArchiveSink for ZipSink<W> {
    fn add_dir(&mut self, archive_rel: &str) -> Result<(), String> {
        let name = if archive_rel.ends_with('/') {
            archive_rel.to_string()
        } else {
            format!("{archive_rel}/")
        };
        self.writer
            .add_directory(name, zip::write::SimpleFileOptions::default())
            .map_err(|e| format!("Compression failed: {e}"))
    }

    fn add_file(
        &mut self,
        archive_rel: &str,
        file: std::fs::File,
        total_bytes: &mut u64,
    ) -> Result<(), String> {
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to read file metadata: {e}"))?;
        let size = meta.len();
        if *total_bytes + size > MAX_COMPRESS_BYTES {
            return Err(format!(
                "Refusing to compress files exceeding {} MB maximum compression limit",
                MAX_COMPRESS_BYTES / (1024 * 1024)
            ));
        }

        self.writer
            .start_file(archive_rel, zip::write::SimpleFileOptions::default())
            .map_err(|e| format!("Compression failed: {e}"))?;
        let mut limited = file.take(size);
        let copied = std::io::copy(&mut limited, &mut self.writer)
            .map_err(|e| format!("Compression failed: {e}"))?;
        *total_bytes += copied;
        Ok(())
    }
}

fn append_dir_recursive_nofollow<S: ArchiveSink>(
    dir: &Dir,
    current_parts: &[String],
    skip_out_parts: &[String],
    sink: &mut S,
    deadline: std::time::Instant,
    entry_count: &mut usize,
    total_bytes: &mut u64,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_COMPRESS_DEPTH {
        return Err("Refusing to compress directory deeper than maximum recursion depth".into());
    }

    let entries = dir
        .entries()
        .map_err(|e| format!("Failed to read directory during compression: {e}"))?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Failed to read directory entry: {e}"))?;
        let os_name = entry.file_name();
        let Some(name_str) = os_name.to_str() else {
            continue;
        };

        let meta = match dir.symlink_metadata(name_str) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Never follow or archive symlinks.
        if meta.file_type().is_symlink() {
            continue;
        }

        let mut next_parts = current_parts.to_vec();
        next_parts.push(name_str.to_string());
        if next_parts == skip_out_parts {
            continue;
        }

        check_archive_budget(deadline, entry_count)?;
        let archive_rel = next_parts.join("/");

        if meta.is_dir() {
            sink.add_dir(&archive_rel)?;
            let sub = dir.open_dir_nofollow(name_str).map_err(|e| {
                format!("Refusing to traverse symbolic link or invalid directory '{name_str}': {e}")
            })?;
            append_dir_recursive_nofollow(
                &sub,
                &next_parts,
                skip_out_parts,
                sink,
                deadline,
                entry_count,
                total_bytes,
                depth + 1,
            )?;
        } else {
            let mut opts = OpenOptions::new();
            opts.read(true).follow(FollowSymlinks::No);
            let file = dir
                .open_with(name_str, &opts)
                .map_err(|e| format!("Refusing to open source file '{name_str}': {e}"))?;
            sink.add_file(&archive_rel, file.into_std(), total_bytes)?;
        }
    }

    Ok(())
}

fn append_sources_nofollow<S: ArchiveSink>(
    root: &Dir,
    source_parts_list: &[Vec<String>],
    skip_out_parts: &[String],
    sink: &mut S,
    deadline: std::time::Instant,
) -> Result<(), String> {
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    for src_parts in source_parts_list {
        if src_parts.is_empty() {
            append_dir_recursive_nofollow(
                root,
                &[],
                skip_out_parts,
                sink,
                deadline,
                &mut entry_count,
                &mut total_bytes,
                0,
            )?;
            continue;
        }

        let (leaf, parents) = src_parts
            .split_last()
            .ok_or_else(|| "Invalid source path".to_string())?;
        let parent = open_dir_nofollow_parts(root, parents)?;
        let meta = parent
            .symlink_metadata(leaf)
            .map_err(|_| format!("Source does not exist: {}", src_parts.join("/")))?;
        if meta.file_type().is_symlink() {
            return Err("Refusing to compress symbolic link".into());
        }

        check_archive_budget(deadline, &mut entry_count)?;
        let archive_rel = src_parts.join("/");

        if meta.is_dir() {
            sink.add_dir(&archive_rel)?;
            let sub = parent.open_dir_nofollow(leaf).map_err(|e| {
                format!("Refusing to traverse symbolic link or invalid directory '{leaf}': {e}")
            })?;
            append_dir_recursive_nofollow(
                &sub,
                src_parts,
                skip_out_parts,
                sink,
                deadline,
                &mut entry_count,
                &mut total_bytes,
                1,
            )?;
        } else {
            let mut opts = OpenOptions::new();
            opts.read(true).follow(FollowSymlinks::No);
            let file = parent
                .open_with(leaf, &opts)
                .map_err(|e| format!("Refusing to open source file '{leaf}': {e}"))?;
            sink.add_file(&archive_rel, file.into_std(), &mut total_bytes)?;
        }
    }

    Ok(())
}

/// Compress selected files or directories into `.zip`, `.tar`, or `.tar.gz`/`.tgz`.
pub async fn compress_entries(
    domain: &str,
    source_rels: &[String],
    archive_name: &str,
    target_dir_rel: &str,
) -> Result<String, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    compress_entries_at(&base, source_rels, archive_name, target_dir_rel).await
}

pub(crate) async fn compress_entries_at(
    base: &Path,
    source_rels: &[String],
    archive_name: &str,
    target_dir_rel: &str,
) -> Result<String, String> {
    if source_rels.is_empty() {
        return Err("No source files specified".into());
    }

    let clean_archive = archive_name.trim().to_string();
    if clean_archive.is_empty()
        || clean_archive.starts_with('-')
        || clean_archive.contains('/')
        || clean_archive.contains('\\')
        || clean_archive.contains("..")
        || clean_archive.contains('\0')
    {
        return Err("Invalid archive name".into());
    }

    let lower_archive = clean_archive.to_lowercase();
    let is_zip = lower_archive.ends_with(".zip");
    let is_tar_gz = lower_archive.ends_with(".tar.gz") || lower_archive.ends_with(".tgz");
    let is_tar = !is_tar_gz && lower_archive.ends_with(".tar");

    if !is_zip && !is_tar_gz && !is_tar {
        return Err("Unsupported archive format. Use .zip, .tar.gz, .tgz, or .tar".into());
    }

    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let target_parts = parse_safe_components(target_dir_rel, true)?;

    let mut source_parts_list = Vec::with_capacity(source_rels.len());
    for src in source_rels {
        source_parts_list.push(parse_safe_components(src, true)?);
    }
    let sources_raw = source_rels.to_vec();

    let mut out_parts = target_parts.clone();
    out_parts.push(clean_archive.clone());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(ARCHIVE_TIMEOUT_SECS);
    let archive_name_clone = clean_archive.clone();

    let task = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;

        let target_dir = match open_dir_nofollow_parts(&root, &target_parts) {
            Ok(d) => d,
            Err(e) if e == "Path does not exist" => {
                return Err("Target path is not a directory".into());
            }
            Err(e) => return Err(e),
        };

        if let Ok(meta) = target_dir.symlink_metadata(&archive_name_clone) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Refusing to overwrite symbolic link '{archive_name_clone}'"
                ));
            }
            return Err("Destination archive already exists".into());
        }

        // Validate every source exists and is not a symlink BEFORE creating the archive file.
        for (idx, src_parts) in source_parts_list.iter().enumerate() {
            if let Some((leaf, parents)) = src_parts.split_last() {
                let parent = match open_dir_nofollow_parts(&root, parents) {
                    Ok(d) => d,
                    Err(e) if e == "Path does not exist" => {
                        return Err(format!("Source does not exist: {}", sources_raw[idx]));
                    }
                    Err(e) => return Err(e),
                };
                let meta = parent.symlink_metadata(leaf).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        format!("Source does not exist: {}", sources_raw[idx])
                    } else {
                        format!("Failed to stat source: {e}")
                    }
                })?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to compress symbolic link: {}",
                        sources_raw[idx]
                    ));
                }
            }
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).follow(FollowSymlinks::No);
        let out_file = target_dir
            .open_with(&archive_name_clone, &opts)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    "Destination archive already exists".to_string()
                } else {
                    format!("Failed to create archive file: {e}")
                }
            })?
            .into_std();

        let write_res: Result<(), String> = if is_zip {
            let mut sink = ZipSink {
                writer: zip::ZipWriter::new(out_file),
            };
            let res = append_sources_nofollow(
                &root,
                &source_parts_list,
                &out_parts,
                &mut sink,
                deadline,
            );
            if res.is_ok() {
                sink.writer
                    .finish()
                    .map(|_| ())
                    .map_err(|e| format!("Compression failed: {e}"))
            } else {
                res
            }
        } else if is_tar_gz {
            let enc = flate2::write::GzEncoder::new(out_file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            builder.follow_symlinks(false);
            let mut sink = TarSink { builder };
            let res = append_sources_nofollow(
                &root,
                &source_parts_list,
                &out_parts,
                &mut sink,
                deadline,
            );
            if res.is_ok() {
                let enc = sink
                    .builder
                    .into_inner()
                    .map_err(|e| format!("Compression failed: {e}"))?;
                enc.finish()
                    .map(|_| ())
                    .map_err(|e| format!("Compression failed: {e}"))
            } else {
                res
            }
        } else {
            let mut builder = tar::Builder::new(out_file);
            builder.follow_symlinks(false);
            let mut sink = TarSink { builder };
            let res = append_sources_nofollow(
                &root,
                &source_parts_list,
                &out_parts,
                &mut sink,
                deadline,
            );
            if res.is_ok() {
                sink.builder
                    .finish()
                    .map_err(|e| format!("Compression failed: {e}"))
            } else {
                res
            }
        };

        if write_res.is_err() {
            let _ = target_dir.remove_file(&archive_name_clone);
        }
        write_res
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(ARCHIVE_TIMEOUT_SECS),
        task,
    )
    .await
    .map_err(|_| format!("Archive operation timed out after {ARCHIVE_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("Compression task failed: {e}"))??;

    Ok(clean_archive)
}

/// Inspect `.zip`, `.tar`, `.tar.gz`, or `.tgz` archive contents without unpacking.
pub async fn inspect_archive(domain: &str, archive_rel: &str) -> Result<Vec<ArchiveEntry>, String> {
    let base = PathBuf::from(format!("{WEBROOT}/{domain}"));
    inspect_archive_at(&base, archive_rel).await
}

pub(crate) async fn inspect_archive_at(
    base: &Path,
    archive_rel: &str,
) -> Result<Vec<ArchiveEntry>, String> {
    let canon_base = base
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
    let archive_parts = parse_safe_components(archive_rel, false)?;
    let name_lower = archive_parts
        .last()
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let is_zip = name_lower.ends_with(".zip");
    let is_tar_gz = name_lower.ends_with(".tar.gz") || name_lower.ends_with(".tgz");
    let is_tar = !is_tar_gz && name_lower.ends_with(".tar");

    if !is_zip && !is_tar_gz && !is_tar {
        return Err("Unsupported archive format. Use .zip, .tar.gz, .tgz, or .tar".into());
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(ARCHIVE_TIMEOUT_SECS);
    let task = tokio::task::spawn_blocking(move || -> Result<Vec<ArchiveEntry>, String> {
        let root = Dir::open_ambient_dir(&canon_base, cap_std::ambient_authority())
            .map_err(|e| format!("Failed to open site root: {e}"))?;
        let archive_file = open_archive_file_nofollow(&root, &archive_parts)?;
        let mut entry_count: usize = 0;

        if is_zip {
            let mut archive = zip::ZipArchive::new(archive_file)
                .map_err(|e| format!("Failed to inspect ZIP archive: {e}"))?;
            let total = archive.len();
            if total > MAX_ARCHIVE_ENTRIES {
                return Err(format!(
                    "Refusing archive exceeding {MAX_ARCHIVE_ENTRIES} entries"
                ));
            }
            let mut out = Vec::with_capacity(total);
            for i in 0..total {
                check_archive_budget(deadline, &mut entry_count)?;
                let entry = archive
                    .by_index(i)
                    .map_err(|e| format!("Failed to inspect ZIP archive entry: {e}"))?;
                let name = entry
                    .name()
                    .map_err(|e| format!("Invalid ZIP entry name: {e}"))?
                    .to_string();
                let modified = entry.last_modified().map(|dt| {
                    format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                        dt.year(),
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second()
                    )
                });
                out.push(ArchiveEntry {
                    name,
                    size: entry.size(),
                    is_dir: entry.is_dir(),
                    modified,
                });
            }
            Ok(out)
        } else {
            let reader: Box<dyn Read> = if is_tar_gz {
                Box::new(flate2::read::GzDecoder::new(archive_file))
            } else {
                Box::new(archive_file)
            };
            let mut archive = tar::Archive::new(reader);
            let entries = archive
                .entries()
                .map_err(|e| format!("Failed to inspect archive: {e}"))?;
            let mut out = Vec::new();
            for entry_res in entries {
                check_archive_budget(deadline, &mut entry_count)?;
                let entry = entry_res.map_err(|e| format!("Failed to inspect archive: {e}"))?;
                let name = entry
                    .path()
                    .map_err(|e| format!("Failed to inspect archive: {e}"))?
                    .to_string_lossy()
                    .to_string();
                let size = entry.header().size().unwrap_or(0);
                let is_dir = entry.header().entry_type().is_dir() || name.ends_with('/');
                let modified = entry.header().mtime().ok().map(|ts| ts.to_string());
                out.push(ArchiveEntry {
                    name,
                    size,
                    is_dir,
                    modified,
                });
            }
            Ok(out)
        }
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(ARCHIVE_TIMEOUT_SECS),
        task,
    )
    .await
    .map_err(|_| format!("Archive operation timed out after {ARCHIVE_TIMEOUT_SECS}s"))?
    .map_err(|e| format!("Inspect task failed: {e}"))?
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
    async fn compress_and_inspect_tar_gz_and_zip_refuse_symlinks() {
        use std::os::unix::fs::symlink;

        let base = tmpbase();
        let outside = tmpbase();
        std::fs::create_dir_all(base.join("site")).unwrap();
        std::fs::write(base.join("site/index.html"), "<h1>Hi</h1>").unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();
        symlink("/etc/passwd", base.join("site/leak")).unwrap();
        symlink(&outside, base.join("escape_dir")).unwrap();

        let created = compress_entries_at(&base, &["site".into()], "bundle.tar.gz", ".")
            .await
            .expect("compress_entries_at tar.gz should succeed");
        assert_eq!(created, "bundle.tar.gz");
        assert!(base.join("bundle.tar.gz").exists());

        // Refusing duplicate destination archive
        assert!(compress_entries_at(&base, &["site".into()], "bundle.tar.gz", ".")
            .await
            .is_err());

        // Inspecting created tar.gz returns index.html and excludes symlink
        let entries = inspect_archive_at(&base, "bundle.tar.gz")
            .await
            .expect("inspect_archive_at should succeed");
        assert!(entries.iter().any(|e| e.name.contains("index.html")));
        assert!(!entries.iter().any(|e| e.name.contains("leak")));

        // ZIP with brackets in name compresses and inspects literally without wildcard bug
        let created_zip = compress_entries_at(&base, &["site".into()], "x[1].zip", ".")
            .await
            .expect("compress_entries_at zip should succeed");
        assert_eq!(created_zip, "x[1].zip");
        let zip_entries = inspect_archive_at(&base, "x[1].zip")
            .await
            .expect("inspect_archive_at zip should succeed");
        assert!(zip_entries.iter().any(|e| e.name.contains("index.html")));
        assert!(!zip_entries.iter().any(|e| e.name.contains("leak")));

        // Pre-existing destination symlink must be refused without writing outside root
        assert!(compress_entries_at(&base, &["site".into()], "pwn.tar.gz", "escape_dir").await.is_err());
        assert!(compress_entries_at(&base, &["site".into()], "pwn.zip", "escape_dir").await.is_err());
        assert!(!outside.join("pwn.tar.gz").exists());
        assert!(!outside.join("pwn.zip").exists());

        // Invalid archive names & formats rejected
        assert!(compress_entries_at(&base, &["site".into()], "../evil.tar", ".").await.is_err());
        assert!(compress_entries_at(&base, &["site".into()], "-flag.tar", ".").await.is_err());
        assert!(compress_entries_at(&base, &["site".into()], "bad.rar", ".").await.is_err());

        std::fs::remove_dir_all(&base).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
