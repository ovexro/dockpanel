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
    pub mode: String,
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

    /// Move the entry out of the site, to a path no site user can write.
    pub fn move_to(&self, destination: &Path) -> io::Result<()> {
        let (dir, leaf) = self.open_parent(false)?;
        std::fs::rename(at(&dir, leaf), destination)
    }

    /// Open the file for reading.
    pub fn open_file(&self) -> io::Result<File> {
        let (dir, leaf) = self.open_parent(false)?;
        open_regular(OpenOptions::new().read(true), &at(&dir, leaf))
    }
}

/// A directory held open, for work in a tree whose entries another user can
/// rename or replace. Every name is looked up inside the held directory and a
/// symlink is never walked through.
#[derive(Debug)]
pub struct PinnedDir(File);

fn plain_name(name: &OsStr) -> io::Result<&OsStr> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(n)), None) if n == name => Ok(name),
        _ => Err(io::Error::other("not a plain file name")),
    }
}

impl PinnedDir {
    pub fn open(path: &Path) -> io::Result<Self> {
        open_dir_nofollow(path).map(Self)
    }

    /// The held directory as a path that stays valid for child processes too,
    /// whatever the directory is called by now. Only while `self` is alive.
    pub fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), self.0.as_raw_fd()))
    }

    /// `name` inside the held directory.
    pub fn entry(&self, name: impl AsRef<OsStr>) -> io::Result<PathBuf> {
        Ok(self.proc_path().join(plain_name(name.as_ref())?))
    }

    /// Open the directory `name`, creating it first when asked. A symlink or a
    /// file in its place is an error.
    pub fn child(&self, name: impl AsRef<OsStr>, create: bool) -> io::Result<Self> {
        let next = self.entry(name)?;
        if create {
            match std::fs::create_dir(&next) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        open_dir_nofollow(&next).map(Self)
    }

    /// The directory holding the last component of a relative path, and that
    /// component. Every folder on the way is opened as by [`Self::child`].
    pub fn parent_of(&self, relative: &str, create: bool) -> io::Result<(Self, OsString)> {
        let mut parts = Vec::new();
        for c in Path::new(relative).components() {
            match c {
                Component::Normal(n) => parts.push(n),
                Component::CurDir => {}
                _ => return Err(io::Error::other("invalid path component")),
            }
        }
        let leaf = parts.pop().ok_or_else(|| io::Error::other("empty path"))?;
        let mut dir = Self(self.0.try_clone()?);
        for name in parts {
            dir = dir.child(name, create)?;
        }
        Ok((dir, leaf.to_os_string()))
    }

    /// Delete whatever `name` is. A symlink is removed as a link. A missing
    /// entry is not an error.
    pub fn remove(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let victim = self.entry(name)?;
        match std::fs::symlink_metadata(&victim) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&victim),
            Ok(_) => std::fs::remove_file(&victim),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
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
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.as_ref()
                .map(|m| format!("{:04o}", m.permissions().mode() & 0o7777))
                .unwrap_or_else(|| "0000".to_string())
        };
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
            mode,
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
    write_file_as(target, content, WriteAs::Plain).await
}

/// Who owns a rewritten file, and with which mode.
#[derive(Clone, Copy, Debug)]
pub enum WriteAs {
    /// A new file with the process defaults (what the file manager has always done).
    Plain,
    /// Keep the owner and mode of the file being replaced. A file that is not
    /// there yet gets `new_owner` (uid, gid) when given.
    Keep { new_owner: Option<(u32, u32)> },
}

/// The uid and gid of the web user the sites run as.
pub fn web_user() -> Option<(u32, u32)> {
    let (user, group) = crate::services::host_env::php_site_owner();
    let (uid, _) = crate::services::accounts::user_ids(user)?;
    Some((uid, crate::services::accounts::group_id(group)?))
}

/// [`write_file`] with a say over ownership. The file is rewritten by renaming a
/// finished sibling over it, so a symlink put in its place is replaced, never followed.
pub async fn write_file_as(target: &SitePath, content: &str, as_who: WriteAs) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let (dir, leaf) = target
        .open_parent(true)
        .map_err(|e| format!("Failed to create directory: {e}"))?;
    let keep = match as_who {
        WriteAs::Plain => None,
        WriteAs::Keep { new_owner } => Some(
            match std::fs::symlink_metadata(at(&dir, &leaf)).ok().filter(|m| m.is_file()) {
                Some(m) => (m.mode() & 0o7777, Some((m.uid(), m.gid()))),
                None => (0o644, new_owner),
            },
        ),
    };
    // Write atomically via a collision-free temp sibling in the same held
    // directory, then rename over the target. The temp name is a FIXED short
    // length: embedding the real filename could push it past NAME_MAX, and
    // replacing its extension could clobber a real sibling. Clean up on failure.
    let tmp = at(&dir, format!(".dptmp.{}", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if keep.is_some() {
        // Closed to everyone until owner and mode are final.
        options.mode(0o600);
    }
    let staged = options.open(&tmp).and_then(|mut f| {
        f.write_all(content.as_bytes())?;
        if let Some((mode, owner)) = keep {
            let fd = f.as_raw_fd();
            if let Some((uid, gid)) = owner {
                if unsafe { libc::fchown(fd, uid, gid) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if unsafe { libc::fchmod(fd, mode) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    });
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

/// Create a file that must not exist yet. `O_EXCL` also refuses a symlink in
/// its place, dangling or not. `false` when something is already there.
pub fn create_new_file(target: &SitePath, bytes: &[u8], owner: (u32, u32)) -> io::Result<bool> {
    let (dir, leaf) = target.open_parent(false)?;
    let path = at(&dir, leaf);
    let mut file = match OpenOptions::new().write(true).create_new(true).mode(0o644).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    let written = file.write_all(bytes).and_then(|()| {
        match unsafe { libc::fchown(file.as_raw_fd(), owner.0, owner.1) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    Ok(true)
}

/// Write an uploaded file. An existing file is rewritten in place and keeps its
/// owner and mode; a file that is not there yet is created for the web user, like
/// every other file the panel puts in a site, so the site's own code can replace it.
pub async fn upload_file(target: &SitePath, bytes: &[u8]) -> Result<(), String> {
    let (dir, leaf) = target
        .open_parent(true)
        .map_err(|e| format!("Failed to create directory: {e}"))?;
    let path = at(&dir, leaf);
    // `O_EXCL` first: it refuses a symlink in the way and tells a new file from an
    // existing one without a check-then-open race.
    let file = match OpenOptions::new().write(true).create_new(true).mode(0o644).open(&path) {
        Ok(f) => {
            let user = crate::services::site_user::of_path(&target.root);
            if let Some((uid, gid)) = user.map(|u| u.ids()) {
                // Best effort: a refused chown leaves the file as it always was.
                if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
                    tracing::warn!("upload: could not hand {} to the site's user: {}", path.display(), io::Error::last_os_error());
                }
            }
            f
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            open_regular(OpenOptions::new().write(true).truncate(true), &path)
                .map_err(|e| format!("Failed to write file: {e}"))?
        }
        Err(e) => return Err(format!("Failed to write file: {e}")),
    };
    let mut file = fs::File::from_std(file);
    use tokio::io::AsyncWriteExt;
    file.write_all(bytes)
        .await
        .map_err(|e| format!("Failed to write file: {e}"))?;
    file.flush()
        .await
        .map_err(|e| format!("Failed to write file: {e}"))
}

/// A small text file read through the pinned path, or `None` when there is none.
/// A symlink swapped in after the check is an error, never followed.
pub async fn read_text_optional(target: &SitePath) -> Result<Option<String>, String> {
    let file = match target.open_file() {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot read {}: {e}", target.path().display())),
    };
    let mut content = String::new();
    fs::File::from_std(file)
        .take(MAX_TEXT_BYTES + 1)
        .read_to_string(&mut content)
        .await
        .map_err(|e| format!("Cannot read {}: {e}", target.path().display()))?;
    if content.len() as u64 > MAX_TEXT_BYTES {
        return Err("File too large (max 2MB)".into());
    }
    Ok(Some(content))
}

/// The last `lines` lines of a log inside a site, read through the pinned path.
/// `None` when the file is not there or empty.
pub async fn tail_lines(target: &SitePath, lines: usize) -> Result<Option<String>, String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match target.open_file() {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot read {}: {e}", target.path().display())),
    };
    const WINDOW: u64 = 256 * 1024;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(WINDOW))).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    file.take(WINDOW).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let all: Vec<&str> = text.lines().collect();
    let tail = all[all.len().saturating_sub(lines)..].join("\n");
    Ok((!tail.trim().is_empty()).then_some(tail))
}

/// The mode bits of an existing file, read through the pinned path layer: a
/// symlink swapped in for it is refused at resolution, never followed here.
pub async fn mode_of(target: &SitePath) -> Result<u32, String> {
    use std::os::unix::fs::PermissionsExt;
    let file = target
        .open_file()
        .map_err(|e| format!("Cannot open {}: {e}", target.path().display()))?;
    file.metadata()
        .map(|m| m.permissions().mode() & 0o777)
        .map_err(|e| format!("Cannot stat {}: {e}", target.path().display()))
}

/// Change the mode of an existing file through the pinned path layer. The file
/// is opened `O_NOFOLLOW` and `fchmod`'d by descriptor, so a symlink swapped in
/// between the resolve and this call is refused at the open, never chmod'd by
/// following it to whatever it now points at.
pub async fn chmod_existing(target: &SitePath, mode: u32) -> Result<(), String> {
    let file = target
        .open_file()
        .map_err(|e| format!("Cannot open {}: {e}", target.path().display()))?;
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Change the owner of an existing file through the pinned path layer. Same
/// reasoning as [`chmod_existing`]: `fchown` by descriptor, never by path.
pub async fn chown_existing(target: &SitePath, owner: (u32, u32)) -> Result<(), String> {
    let file = target
        .open_file()
        .map_err(|e| format!("Cannot open {}: {e}", target.path().display()))?;
    if unsafe { libc::fchown(file.as_raw_fd(), owner.0, owner.1) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// Change the owner of an existing directory through the pinned path layer: the
/// directory is reached by the symlink-refusing walk and `fchown`'d by descriptor.
pub async fn chown_dir(target: &SitePath, owner: (u32, u32)) -> Result<(), String> {
    let dir = target
        .open_dir()
        .map_err(|e| format!("Cannot open {}: {e}", target.path().display()))?;
    if unsafe { libc::fchown(dir.as_raw_fd(), owner.0, owner.1) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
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

/// Parse a 3- or 4-digit octal permission string (`644`, `0755`, etc.) capped at `0o777`.
/// Refuses setuid/setgid/sticky bits so tenants can never grant privilege elevation.
pub fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4 || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err("Mode must be a 3- or 4-digit octal number (e.g. 0644, 0755)".into());
    }
    let val = u32::from_str_radix(trimmed, 8)
        .map_err(|_| "Invalid octal mode".to_string())?;
    if val > 0o777 {
        return Err("Special permission bits (setuid/setgid/sticky) are not allowed (max 0777)".into());
    }
    Ok(val)
}

/// Change permissions on a file or directory (optionally recursive) through the
/// symlink-refusing `O_NOFOLLOW` + `fchmod` path.
pub async fn chmod_entry(target: &SitePath, mode: u32, recursive: bool) -> Result<usize, String> {
    if mode > 0o777 {
        return Err("Special permission bits are not allowed (max 0777)".into());
    }
    if !target.path().exists() {
        return Err("Path does not exist".into());
    }
    let root = target.root.clone();
    let path = target.path.clone();
    tokio::task::spawn_blocking(move || {
        let sp = SitePath { root: root.clone(), path: path.clone() };
        let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("Cannot stat: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("Cannot chmod a symlink".into());
        }
        if meta.is_file() {
            let file = sp.open_file().map_err(|e| format!("Cannot open file: {e}"))?;
            if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                return Err(format!("chmod failed: {}", io::Error::last_os_error()));
            }
            return Ok(1usize);
        }
        if !meta.is_dir() {
            return Err("Unsupported file type".into());
        }
        let dir = sp.open_dir().map_err(|e| format!("Cannot open directory: {e}"))?;
        if unsafe { libc::fchmod(dir.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(format!("chmod failed: {}", io::Error::last_os_error()));
        }
        if !recursive {
            return Ok(1usize);
        }
        const MAX_ITEMS: usize = 50_000;
        let mut count = 1usize;
        let mut stack: Vec<(File, usize)> = vec![(dir, 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth >= 64 || count >= MAX_ITEMS {
                break;
            }
            let Ok(rd) = std::fs::read_dir(at(&cur, ".")) else {
                continue;
            };
            for entry in rd.flatten() {
                if count >= MAX_ITEMS {
                    break;
                }
                let child = at(&cur, entry.file_name());
                let Ok(cmeta) = std::fs::symlink_metadata(&child) else {
                    continue;
                };
                if cmeta.file_type().is_symlink() {
                    continue;
                }
                if cmeta.is_dir() {
                    if let Ok(sub) = open_dir_nofollow(&child) {
                        if unsafe { libc::fchmod(sub.as_raw_fd(), mode as libc::mode_t) } == 0 {
                            count += 1;
                        }
                        stack.push((sub, depth + 1));
                    }
                } else if cmeta.is_file() {
                    if let Ok(f) = open_regular(OpenOptions::new().read(true), &child) {
                        if unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) } == 0 {
                            count += 1;
                        }
                    }
                }
            }
        }
        Ok(count)
    })
    .await
    .map_err(|e| format!("chmod task failed: {e}"))?
}

/// Copy a file or directory recursively within the same site root, refusing symlinks
/// and preventing self-nesting.
pub async fn copy_entry(from: &SitePath, to: &SitePath) -> Result<(), String> {
    if !from.path().exists() {
        return Err("Source does not exist".into());
    }
    if to.path().exists() {
        return Err("Destination already exists".into());
    }
    if to.path().starts_with(from.path()) {
        return Err("Cannot copy a directory into itself".into());
    }
    let src_root = from.root.clone();
    let src_path = from.path.clone();
    let dst_root = to.root.clone();
    let dst_path = to.path.clone();
    tokio::task::spawn_blocking(move || {
        let owner = crate::services::site_user::of_path(&dst_root).map(|u| u.ids());
        copy_recursive(&src_root, &src_path, &dst_root, &dst_path, owner, 0)
    })
    .await
    .map_err(|e| format!("Copy task failed: {e}"))?
}

fn copy_recursive(
    src_root: &Path,
    src: &Path,
    dst_root: &Path,
    dst: &Path,
    owner: Option<(u32, u32)>,
    depth: usize,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if depth > 64 {
        return Err("Directory nesting too deep".into());
    }
    let meta = std::fs::symlink_metadata(src).map_err(|e| format!("Copy failed: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("Copying symlinks is not supported".into());
    }
    if meta.is_file() {
        let sp_src = SitePath { root: src_root.to_path_buf(), path: src.to_path_buf() };
        let sp_dst = SitePath { root: dst_root.to_path_buf(), path: dst.to_path_buf() };
        let mut reader = sp_src.open_file().map_err(|e| format!("Copy read failed: {e}"))?;
        let (dir, leaf) = sp_dst.open_parent(true).map_err(|e| format!("Copy dest failed: {e}"))?;
        let mode = meta.permissions().mode() & 0o777;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(at(&dir, leaf))
            .map_err(|e| format!("Copy write failed: {e}"))?;
        std::io::copy(&mut reader, &mut writer).map_err(|e| format!("Copy write failed: {e}"))?;
        if let Some((uid, gid)) = owner {
            let _ = unsafe { libc::fchown(writer.as_raw_fd(), uid, gid) };
        }
        return Ok(());
    }
    if meta.is_dir() {
        let sp_dst = SitePath { root: dst_root.to_path_buf(), path: dst.to_path_buf() };
        let (parent, leaf) = sp_dst.open_parent(true).map_err(|e| format!("Copy mkdir failed: {e}"))?;
        let target_dir = at(&parent, &leaf);
        std::fs::create_dir(&target_dir).map_err(|e| format!("Copy mkdir failed: {e}"))?;
        if let Ok(d) = open_dir_nofollow(&target_dir) {
            let mode = meta.permissions().mode() & 0o777;
            let _ = unsafe { libc::fchmod(d.as_raw_fd(), mode as libc::mode_t) };
            if let Some((uid, gid)) = owner {
                let _ = unsafe { libc::fchown(d.as_raw_fd(), uid, gid) };
            }
        }
        let sp_src = SitePath { root: src_root.to_path_buf(), path: src.to_path_buf() };
        let dir = sp_src.open_dir().map_err(|e| format!("Copy readdir failed: {e}"))?;
        let rd = std::fs::read_dir(at(&dir, ".")).map_err(|e| format!("Copy readdir failed: {e}"))?;
        for entry in rd.flatten() {
            let name = entry.file_name();
            let child_src = src.join(&name);
            if std::fs::symlink_metadata(&child_src)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            copy_recursive(src_root, &child_src, dst_root, &dst.join(&name), owner, depth + 1)?;
        }
        return Ok(());
    }
    Err("Unsupported file type".into())
}

/// Validate a single archive member path against zip-slip / tar-slip.
pub fn validate_archive_entry_path(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("Archive contains unsafe path: {raw}"));
    }
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => return Err(format!("Archive contains path traversal: {raw}")),
        }
    }
    Ok(())
}

/// Compress one or more site-relative paths into a `.tar.gz` or `.zip` archive inside the site root.
pub async fn compress_entries(
    domain: &str,
    rel_paths: &[String],
    dest_rel: &str,
    format: &str,
) -> Result<serde_json::Value, String> {
    if rel_paths.is_empty() {
        return Err("At least one file or directory must be selected".into());
    }
    if rel_paths.len() > 200 {
        return Err("Maximum 200 items per archive operation".into());
    }
    let dest = resolve_safe_path(domain, dest_rel)?;
    if dest.path().exists() {
        return Err("Destination already exists".into());
    }
    let site_root = PathBuf::from(format!("{WEBROOT}/{domain}"))
        .canonicalize()
        .map_err(|_| format!("Site root does not exist: {WEBROOT}/{domain}"))?;

    let mut checked_rel: Vec<String> = Vec::with_capacity(rel_paths.len());
    for p in rel_paths {
        let sp = resolve_safe_child(domain, p)?;
        if !sp.path().exists() {
            return Err(format!("Source does not exist: {p}"));
        }
        let rel = sp
            .path()
            .strip_prefix(&site_root)
            .map_err(|_| "Path outside site root".to_string())?
            .to_string_lossy()
            .to_string();
        if rel.is_empty() || rel.starts_with('-') {
            return Err(format!("Invalid archive member name: {p}"));
        }
        checked_rel.push(rel);
    }

    let dest_str = dest.path().to_string_lossy().to_string();
    let root_str = site_root.to_string_lossy().to_string();

    let output = match format {
        "tar.gz" | "tgz" => {
            let mut cmd = crate::safe_cmd::safe_command("tar");
            cmd.arg("-czf")
                .arg(&dest_str)
                .arg("-C")
                .arg(&root_str)
                .arg("--");
            for r in &checked_rel {
                cmd.arg(r);
            }
            cmd.output()
                .await
                .map_err(|e| format!("Failed to run tar: {e}"))?
        }
        "zip" => {
            let mut cmd = crate::safe_cmd::safe_command("zip");
            cmd.current_dir(&site_root)
                .arg("-ry")
                .arg("-q")
                .arg(&dest_str)
                .arg("--");
            for r in &checked_rel {
                cmd.arg(r);
            }
            cmd.output()
                .await
                .map_err(|e| format!("Failed to run zip (is the zip package installed?): {e}"))?
        }
        _ => return Err("Unsupported archive format (use 'zip' or 'tar.gz')".into()),
    };

    if !output.status.success() {
        let _ = std::fs::remove_file(dest.path());
        return Err(format!(
            "Archive creation failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    if let Some(user) = crate::services::site_user::of_path(&site_root) {
        let (uid, gid) = user.ids();
        if let Ok(f) = dest.open_file() {
            let _ = unsafe { libc::fchown(f.as_raw_fd(), uid, gid) };
        }
    }
    let size = std::fs::symlink_metadata(dest.path()).map(|m| m.len()).unwrap_or(0);
    Ok(serde_json::json!({
        "success": true,
        "destination": dest_rel,
        "size": size,
        "count": checked_rel.len(),
    }))
}

/// Extract a `.zip`, `.tar.gz`, `.tgz`, or `.tar` archive into `dest_dir` inside the site root.
/// Refuses any archive containing path traversal, absolute paths, symlinks, hardlinks, or >10,000 entries.
pub async fn extract_archive(
    domain: &str,
    archive: &SitePath,
    dest_dir: &SitePath,
) -> Result<serde_json::Value, String> {
    const MAX_ARCHIVE_ENTRIES: usize = 10_000;
    if !archive.path().exists() || !archive.path().is_file() {
        return Err("File not found".into());
    }
    if !dest_dir.path().exists() {
        std::fs::create_dir_all(dest_dir.path())
            .map_err(|e| format!("Failed to create extraction directory: {e}"))?;
    }
    if !dest_dir.path().is_dir() {
        return Err("Extraction target is not a directory".into());
    }

    let archive_str = archive.path().to_string_lossy().to_string();
    let dest_str = dest_dir.path().to_string_lossy().to_string();
    let lower = archive_str.to_lowercase();
    let is_zip = lower.ends_with(".zip");
    let is_tar = lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".tar");
    if !is_zip && !is_tar {
        return Err("Unsupported archive format (supported: .zip, .tar.gz, .tgz, .tar)".into());
    }

    // Pre-scan archive entries before extracting anything.
    let entry_count = if is_zip {
        let list = crate::safe_cmd::safe_command("unzip")
            .args(["-Z", "-1", &archive_str])
            .output()
            .await
            .map_err(|e| format!("Failed to inspect zip (is unzip installed?): {e}"))?;
        if !list.status.success() {
            return Err(format!(
                "Invalid zip archive: {}",
                String::from_utf8_lossy(&list.stderr).trim()
            ));
        }
        // Also check permissions/types via `unzip -Z` to reject symlinks ('l').
        let modes = crate::safe_cmd::safe_command("unzip")
            .args(["-Z", &archive_str])
            .output()
            .await
            .map_err(|e| format!("Failed to inspect zip metadata: {e}"))?;
        for line in String::from_utf8_lossy(&modes.stdout).lines() {
            if line.starts_with('l') {
                return Err("Archive contains symlinks, which are refused for security".into());
            }
        }
        let mut count = 0usize;
        for line in String::from_utf8_lossy(&list.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            count += 1;
            if count > MAX_ARCHIVE_ENTRIES {
                return Err(format!("Archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"));
            }
            validate_archive_entry_path(trimmed)?;
        }
        count
    } else {
        let list = crate::safe_cmd::safe_command("tar")
            .args(["-tvf", &archive_str])
            .output()
            .await
            .map_err(|e| format!("Failed to inspect tar archive: {e}"))?;
        if !list.status.success() {
            return Err(format!(
                "Invalid tar archive: {}",
                String::from_utf8_lossy(&list.stderr).trim()
            ));
        }
        let mut count = 0usize;
        for line in String::from_utf8_lossy(&list.stdout).lines() {
            if line.is_empty() {
                continue;
            }
            count += 1;
            if count > MAX_ARCHIVE_ENTRIES {
                return Err(format!("Archive exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"));
            }
            let first = line.chars().next().unwrap_or('?');
            if matches!(first, 'l' | 'h' | 'c' | 'b' | 'p') {
                return Err("Archive contains links or special files, which are refused for security".into());
            }
            // Standard `tar -tvf` has 5 whitespace columns before the member path.
            let member = line.split_whitespace().nth(5).unwrap_or("");
            validate_archive_entry_path(member)?;
        }
        count
    };

    // Perform extraction
    let out = if is_zip {
        crate::safe_cmd::safe_command("unzip")
            .args(["-o", "-q", &archive_str, "-d", &dest_str])
            .output()
            .await
            .map_err(|e| format!("Extraction failed: {e}"))?
    } else {
        crate::safe_cmd::safe_command("tar")
            .args([
                "--no-same-owner",
                "--no-same-permissions",
                "-xf",
                &archive_str,
                "-C",
                &dest_str,
            ])
            .output()
            .await
            .map_err(|e| format!("Extraction failed: {e}"))?
    };
    if !out.status.success() {
        return Err(format!(
            "Archive extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Strip any SUID/SGID bits and hand extracted files to the site owner.
    let _ = crate::safe_cmd::safe_command("chmod")
        .args(["-R", "u-s,g-s", &dest_str])
        .output()
        .await;
    if let Some(user) = crate::services::site_user::of(domain) {
        let _ = crate::safe_cmd::safe_command("chown")
            .args(["-R", &user.owner(), &dest_str])
            .output()
            .await;
    }

    Ok(serde_json::json!({
        "success": true,
        "extracted": entry_count,
    }))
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

    #[test]
    fn octal_mode_and_archive_entry_guards_reject_unsafe_inputs() {
        assert_eq!(parse_octal_mode("0644").unwrap(), 0o644);
        assert_eq!(parse_octal_mode("755").unwrap(), 0o755);
        assert!(parse_octal_mode("4755").is_err());
        assert!(parse_octal_mode("0899").is_err());
        assert!(validate_archive_entry_path("public/index.html").is_ok());
        assert!(validate_archive_entry_path("../etc/passwd").is_err());
        assert!(validate_archive_entry_path("/etc/passwd").is_err());
        assert!(validate_archive_entry_path("a/../../b").is_err());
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

    // The three small helpers other routes use: a symlink planted as the file itself.
    #[tokio::test]
    async fn a_symlinked_env_or_log_is_refused_not_followed() {
        let (top, site, outside) = race_fixture();
        std::fs::write(outside.join("api.env"), "JWT_SECRET=hunter2").unwrap();
        symlink(outside.join("api.env"), site.join(".env")).unwrap();
        symlink(outside.join("api.env"), site.join("d/laravel.log")).unwrap();
        // Refused at the check, before anything is opened.
        assert!(SitePath::new(&site, ".env").is_err());
        assert!(SitePath::new(&site, "d/laravel.log").is_err());
        // And if it is planted after the check, the open refuses it.
        let env = SitePath::new(&site, "d/f").unwrap();
        std::fs::remove_file(site.join("d/f")).unwrap();
        symlink(outside.join("api.env"), site.join("d/f")).unwrap();
        assert!(read_text_optional(&env).await.is_err());
        assert!(tail_lines(&env, 5).await.is_err());
        // A write replaces the link and leaves the target alone.
        write_file_as(&env, "KEY=1\n", WriteAs::Keep { new_owner: None }).await.unwrap();
        assert_eq!(std::fs::read_to_string(outside.join("api.env")).unwrap(), "JWT_SECRET=hunter2");
        assert_eq!(std::fs::read_to_string(site.join("d/f")).unwrap(), "KEY=1\n");
        std::fs::remove_dir_all(&top).ok();
    }

    #[tokio::test]
    async fn keep_preserves_mode_and_reads_back() {
        use std::os::unix::fs::PermissionsExt;
        let (top, site, _) = race_fixture();
        let f = SitePath::new(&site, "d/f").unwrap();
        std::fs::set_permissions(site.join("d/f"), std::fs::Permissions::from_mode(0o640)).unwrap();
        write_file_as(&f, "A=1\n", WriteAs::Keep { new_owner: None }).await.unwrap();
        let mode = std::fs::metadata(site.join("d/f")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
        assert_eq!(read_text_optional(&f).await.unwrap().as_deref(), Some("A=1\n"));
        assert_eq!(read_text_optional(&SitePath::new(&site, "d/none").unwrap()).await.unwrap(), None);
        std::fs::write(site.join("d/log"), (1..=50).map(|i| format!("line {i}\n")).collect::<String>()).unwrap();
        let tail = tail_lines(&SitePath::new(&site, "d/log").unwrap(), 3).await.unwrap().unwrap();
        assert_eq!(tail, "line 48\nline 49\nline 50");
        std::fs::remove_dir_all(&top).ok();
    }

    // A new upload is created; an existing file is rewritten in place (same inode, same mode).
    #[tokio::test]
    async fn upload_creates_new_and_rewrites_existing_in_place() {
        use std::os::unix::fs::MetadataExt;
        let (top, site, _) = race_fixture();
        let pin = |p: &str| SitePath::new(&site, p).unwrap();
        upload_file(&pin("d/fresh"), b"one").await.unwrap();
        assert_eq!(std::fs::read(site.join("d/fresh")).unwrap(), b"one");
        std::fs::set_permissions(site.join("d/fresh"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let ino = std::fs::metadata(site.join("d/fresh")).unwrap().ino();
        upload_file(&pin("d/fresh"), b"22").await.unwrap();
        let m = std::fs::metadata(site.join("d/fresh")).unwrap();
        assert_eq!(std::fs::read(site.join("d/fresh")).unwrap(), b"22");
        assert_eq!((m.ino(), m.mode() & 0o7777), (ino, 0o600));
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
