use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use tokio::fs;
use tokio::io::AsyncReadExt;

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

const MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;

/// A path inside a site root, checked by [`resolve_within`], to be used only
/// through handles.
///
/// The site's own user can write in the tree and can replace any folder with a
/// symlink at any moment, so a checked path *string* proves nothing by the time
/// root opens it. Every operation therefore walks from the site root one
/// component at a time, refusing symlinks, and acts relative to the folder it
/// holds open. The checked path is canonical, so an honest request never meets
/// a symlink on the way: meeting one means the tree changed under us.
#[derive(Debug)]
pub struct SitePath {
    root: PathBuf,
    path: PathBuf,
}

/// `name` inside the directory `dir` holds open, whatever that directory is
/// called by now.
fn at(dir: &File, name: impl AsRef<Path>) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}

fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// Open a regular file without following a symlink and without blocking on a
/// FIFO planted in its place.
fn open_regular(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

impl SitePath {
    pub fn new(base: &Path, relative_path: &str) -> Result<Self, String> {
        let path = resolve_within(base, relative_path)?;
        let root = base
            .canonicalize()
            .map_err(|_| format!("Site root does not exist: {}", base.display()))?;
        Ok(Self { root, path })
    }

    /// For messages and status checks. Never open or modify through it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn names(&self) -> io::Result<Vec<&OsStr>> {
        self.path
            .strip_prefix(&self.root)
            .map_err(|_| io::Error::other("path is outside the site root"))?
            .components()
            .map(|c| match c {
                Component::Normal(name) => Ok(name),
                _ => Err(io::Error::other("invalid path component")),
            })
            .collect()
    }

    fn walk(&self, names: &[&OsStr], create: bool) -> io::Result<File> {
        let mut dir = open_dir_nofollow(&self.root)?;
        for name in names {
            let next = at(&dir, name);
            if create {
                match std::fs::create_dir(&next) {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                    _ => {}
                }
            }
            dir = open_dir_nofollow(&next)?;
        }
        Ok(dir)
    }

    /// The path itself, held open as a directory.
    fn open_dir(&self) -> io::Result<File> {
        self.walk(&self.names()?, false)
    }

    /// The parent directory held open, and the final name within it.
    fn open_parent(&self, create: bool) -> io::Result<(File, OsString)> {
        let mut names = self.names()?;
        let leaf = names
            .pop()
            .ok_or_else(|| io::Error::other("the site root itself"))?;
        Ok((self.walk(&names, create)?, leaf.to_os_string()))
    }

    /// Open the file for reading.
    pub fn open_file(&self) -> io::Result<File> {
        let (dir, leaf) = self.open_parent(false)?;
        open_regular(OpenOptions::new().read(true), &at(&dir, leaf))
    }
}

/// Resolve a user-provided path to a safe path within /var/www/{domain}/.
/// Prevents path traversal attacks.
pub fn resolve_safe_path(domain: &str, relative_path: &str) -> Result<SitePath, String> {
    SitePath::new(&PathBuf::from(format!("{WEBROOT}/{domain}")), relative_path)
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
pub fn resolve_safe_child(domain: &str, relative_path: &str) -> Result<SitePath, String> {
    let resolved = resolve_safe_path(domain, relative_path)?;
    if resolved.path == resolved.root {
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
pub async fn list_directory(target: &SitePath, site_root: Option<&Path>) -> Result<Vec<FileEntry>, String> {
    let path = target.path();
    let dir = target
        .open_dir()
        .map_err(|e| format!("Cannot read directory: {e}"))?;
    let mut entries = Vec::new();
    let mut reader = fs::read_dir(at(&dir, "."))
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
pub async fn read_file(target: &SitePath) -> Result<FileContent, String> {
    let file = target
        .open_file()
        .map_err(|e| format!("File not found: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("File not found: {e}"))?;

    if meta.len() > MAX_TEXT_BYTES {
        return Err("File too large (max 2MB)".into());
    }

    // Bounded read: the file can grow after the size check.
    let mut content = String::new();
    fs::File::from_std(file)
        .take(MAX_TEXT_BYTES + 1)
        .read_to_string(&mut content)
        .await
        .map_err(|_| "File is binary or not readable as text".to_string())?;
    if content.len() as u64 > MAX_TEXT_BYTES {
        return Err("File too large (max 2MB)".into());
    }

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
pub async fn write_file(target: &SitePath, content: &str) -> Result<(), String> {
    let (dir, leaf) = target
        .open_parent(true)
        .map_err(|e| format!("Failed to create directory: {e}"))?;
    // Write atomically via a collision-free temp sibling in the same held
    // directory, then rename over the target. The temp name is a FIXED short
    // length: embedding the real filename could push it past NAME_MAX, and
    // replacing its extension could clobber a real sibling. Clean up on failure.
    let tmp = at(&dir, format!(".dptmp.{}", uuid::Uuid::new_v4()));
    let staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(content.as_bytes()));
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed to write: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp, at(&dir, leaf)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed to finalize write: {e}"));
    }
    Ok(())
}

/// Write an uploaded file in place (an existing file keeps its owner and mode).
pub async fn upload_file(target: &SitePath, bytes: &[u8]) -> Result<(), String> {
    let (dir, leaf) = target
        .open_parent(true)
        .map_err(|e| format!("Failed to create directory: {e}"))?;
    let file = open_regular(
        OpenOptions::new().write(true).create(true).truncate(true),
        &at(&dir, leaf),
    )
    .map_err(|e| format!("Failed to write file: {e}"))?;
    let mut file = fs::File::from_std(file);
    use tokio::io::AsyncWriteExt;
    file.write_all(bytes)
        .await
        .map_err(|e| format!("Failed to write file: {e}"))?;
    file.flush()
        .await
        .map_err(|e| format!("Failed to write file: {e}"))
}

/// Create a file or directory.
pub async fn create_entry(target: &SitePath, is_dir: bool) -> Result<(), String> {
    if target.path().exists() {
        return Err("Path already exists".into());
    }
    let what = if is_dir { "directory" } else { "file" };
    let fail = |e: io::Error| format!("Failed to create {what}: {e}");
    let (dir, leaf) = target.open_parent(true).map_err(fail)?;
    let new = at(&dir, leaf);
    if is_dir {
        std::fs::create_dir(new).map_err(fail)
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(new)
            .map(drop)
            .map_err(fail)
    }
}

/// Rename/move an entry.
pub async fn rename_entry(from: &SitePath, to: &SitePath) -> Result<(), String> {
    if !from.path().exists() {
        return Err("Source does not exist".into());
    }
    if to.path().exists() {
        return Err("Destination already exists".into());
    }
    let fail = |e: io::Error| format!("Rename failed: {e}");
    let (from_dir, from_leaf) = from.open_parent(false).map_err(fail)?;
    let (to_dir, to_leaf) = to.open_parent(false).map_err(fail)?;
    std::fs::rename(at(&from_dir, from_leaf), at(&to_dir, to_leaf)).map_err(fail)
}

/// Delete a file or directory.
pub async fn delete_entry(target: &SitePath) -> Result<(), String> {
    if !target.path().exists() {
        return Err("Path does not exist".into());
    }
    let (dir, leaf) = target
        .open_parent(false)
        .map_err(|e| format!("Failed to delete: {e}"))?;
    let victim = at(&dir, leaf);
    // lstat: a symlink swapped in is removed as a link, never followed
    // (`remove_dir_all` does not follow symlinks either).
    let meta = std::fs::symlink_metadata(&victim).map_err(|e| format!("Failed to delete: {e}"))?;
    if meta.is_dir() {
        fs::remove_dir_all(&victim)
            .await
            .map_err(|e| format!("Failed to delete directory: {e}"))?;
    } else {
        fs::remove_file(&victim)
            .await
            .map_err(|e| format!("Failed to delete file: {e}"))?;
    }
    drop(dir);
    Ok(())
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
        let name = "a".repeat(230); // valid (<=255), long enough to overflow if embedded
        let target = SitePath::new(&base, &name).unwrap();
        write_file(&target, "hello").await.expect("save of a long-named file must succeed");
        assert_eq!(std::fs::read_to_string(base.join(name)).unwrap(), "hello");
        std::fs::remove_dir_all(&base).ok();
    }

    /// A site with `d/f` inside, and an outside folder with its own `f`.
    fn race_fixture() -> (PathBuf, PathBuf, PathBuf) {
        let top = tmpbase();
        let (site, outside) = (top.join("site"), top.join("outside"));
        std::fs::create_dir_all(site.join("d")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(site.join("d/f"), "inside").unwrap();
        std::fs::write(outside.join("f"), "secret").unwrap();
        (top, site, outside)
    }

    /// What the tenant does between the check and the use.
    fn swap(site: &Path, outside: &Path) {
        std::fs::rename(site.join("d"), site.join("held")).unwrap();
        symlink(outside, site.join("d")).unwrap();
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    // Every verb, with the folder swapped for a symlink AFTER the check passed.
    #[tokio::test]
    async fn a_folder_swapped_after_the_check_is_never_followed() {
        let (top, site, outside) = race_fixture();
        let pin = |p: &str| SitePath::new(&site, p).unwrap();
        std::fs::write(site.join("own"), "own").unwrap();
        let (file, new, newdir, deep, dir, own, moved) = (
            pin("d/f"), pin("d/new"), pin("d/newdir"), pin("d/a/b"), pin("d"), pin("own"), pin("d/moved"),
        );
        swap(&site, &outside);

        assert!(read_file(&file).await.is_err());
        assert!(file.open_file().is_err());
        assert!(list_directory(&dir, None).await.is_err());
        assert!(write_file(&file, "pwn").await.is_err());
        assert!(write_file(&new, "pwn").await.is_err());
        assert!(write_file(&deep, "pwn").await.is_err());
        assert!(upload_file(&file, b"pwn").await.is_err());
        assert!(upload_file(&new, b"pwn").await.is_err());
        assert!(create_entry(&new, false).await.is_err());
        assert!(create_entry(&newdir, true).await.is_err());
        assert!(rename_entry(&own, &moved).await.is_err());
        assert!(rename_entry(&file, &pin("stolen")).await.is_err());
        assert!(delete_entry(&file).await.is_err());

        assert_eq!(listing(&outside), ["f"]);
        assert_eq!(std::fs::read_to_string(outside.join("f")).unwrap(), "secret");
        std::fs::remove_dir_all(&top).ok();
    }

    // The final name swapped for a symlink after the check.
    #[tokio::test]
    async fn a_file_swapped_after_the_check_is_never_followed() {
        let (top, site, outside) = race_fixture();
        let file = SitePath::new(&site, "d/f").unwrap();
        std::fs::remove_file(site.join("d/f")).unwrap();
        symlink(outside.join("f"), site.join("d/f")).unwrap();

        assert!(read_file(&file).await.is_err());
        assert!(upload_file(&file, b"pwn").await.is_err());
        // Replace and delete act on the link itself.
        write_file(&file, "new").await.unwrap();
        assert_eq!(std::fs::read_to_string(site.join("d/f")).unwrap(), "new");
        std::fs::remove_file(site.join("d/f")).unwrap();
        symlink(&outside, site.join("d/f")).unwrap();
        delete_entry(&file).await.unwrap();
        assert_eq!(std::fs::read_to_string(outside.join("f")).unwrap(), "secret");
        std::fs::remove_dir_all(&top).ok();
    }

    // Ordinary use, including a legitimate in-site symlink folder.
    #[tokio::test]
    async fn every_verb_still_works_through_an_in_site_symlink() {
        let (top, site, _) = race_fixture();
        symlink(site.join("d"), site.join("current")).unwrap();
        let pin = |p: &str| SitePath::new(&site, p).unwrap();

        assert_eq!(read_file(&pin("current/f")).await.unwrap().content, "inside");
        write_file(&pin("current/x/y"), "1").await.unwrap();
        upload_file(&pin("current/up"), b"2").await.unwrap();
        create_entry(&pin("current/dir"), true).await.unwrap();
        create_entry(&pin("current/dir/empty"), false).await.unwrap();
        rename_entry(&pin("current/up"), &pin("current/dir/up")).await.unwrap();
        assert_eq!(list_directory(&pin("current/dir"), Some(&site)).await.unwrap()[1].path, "d/dir/up");
        assert_eq!(list_directory(&pin("/"), Some(&site)).await.unwrap().len(), 2);
        delete_entry(&pin("current/dir")).await.unwrap();
        assert_eq!(listing(&site.join("d")), ["f", "x"]);
        std::fs::remove_dir_all(&top).ok();
    }
}
