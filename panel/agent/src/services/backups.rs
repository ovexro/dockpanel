use std::path::{Path, PathBuf};
use crate::safe_cmd::safe_command;
use crate::services::database_backup;

const BACKUP_DIR: &str = "/var/backups/dockpanel";
const WEBROOT: &str = "/var/www";

/// Where database dumps are staged while an archive is being built or unpacked.
/// Must live under a path the agent unit lists in `ReadWritePaths`.
const STAGING_ROOT: &str = "/var/backups/dockpanel/.staging";

/// On-disk parent directory for unprivileged SQLite `VACUUM INTO` scratch runs.
/// Lives under `/var/lib/dockpanel` (already in `ReadWritePaths`) rather than
/// `/tmp` (tmpfs on Debian 13, which counts against `MemoryMax=512M`). Parent
/// mode is `0711` so the site user can traverse to its own per-run `0700` UUID
/// directory without listing sibling runs.
const SQLITE_SCRATCH_ROOT: &str = "/var/lib/dockpanel/sqlite-snapshots";

// The four roots below are indirected through functions ONLY so the unit tests
// can run hermetically under a temp directory: the real paths need root and a
// provisioned box, which CI is neither. The override exists exclusively in
// `cfg(test)` builds — a release binary has no way to relocate these.
#[cfg(not(test))]
fn webroot_root() -> PathBuf { PathBuf::from(WEBROOT) }
#[cfg(not(test))]
fn backups_root() -> PathBuf { PathBuf::from(BACKUP_DIR) }
#[cfg(not(test))]
fn staging_root() -> PathBuf { PathBuf::from(STAGING_ROOT) }
#[cfg(not(test))]
fn sqlite_scratch_root() -> PathBuf { PathBuf::from(SQLITE_SCRATCH_ROOT) }

#[cfg(test)]
fn test_root() -> PathBuf { std::env::temp_dir().join("dockpanel-agent-tests") }
#[cfg(test)]
fn webroot_root() -> PathBuf { test_root().join("www") }
#[cfg(test)]
fn backups_root() -> PathBuf { test_root().join("backups") }
#[cfg(test)]
fn staging_root() -> PathBuf { test_root().join("backups/.staging") }
#[cfg(test)]
fn sqlite_scratch_root() -> PathBuf { test_root().join("sqlite-snapshots") }

/// Directory inside the archive that holds everything DockPanel adds to a site
/// backup beyond the webroot itself. Deliberately NOT under `./` so it is a
/// distinct top-level member and can be extracted (and excluded) on its own.
const PAYLOAD_DIR: &str = ".dockpanel-backup";

/// Make the whole backup tree root-only, repairing what is already on disk.
///
/// Everything under `/var/backups/dockpanel` is a restorable copy of something
/// secret: the panel's own database — which carries `servers.agent_token` in
/// CLEARTEXT, and that token is both the Bearer credential for every
/// authenticated agent endpoint and the HMAC key the agent verifies its own
/// root-PTY tickets with (`routes/terminal.rs`) — plus every tenant's database
/// dump and every site archive, `wp-config.php` included.
///
/// The tree was created `0755` and each writer used a plain shell redirect or
/// `fs::write`, so files landed `0644`. Both panel services run as root, so
/// nothing legitimate ever needed the world bits — but on a panel host that
/// also serves sites, `www-data` is the uid EVERY hosted site's PHP runs as,
/// and `services/command_filter.rs` already records that every site resolves to
/// that one uid. Measured on the demo box at v2.87.0: **17 of 17 files readable
/// as www-data**, the newest being a full `pg_dump` of the panel database.
///
/// The directory bit is the load-bearing half: at `0700` nothing under the tree
/// is reachable by a non-root uid whatever the individual files say. The file
/// bits are defence in depth for anything that gets moved out.
///
/// Repairing on every start rather than only fixing the writers is deliberate.
/// Three writers produce these files — this agent, the panel's auto-healer, and
/// a root crontab line `setup.sh` installs — and a fix that only corrects new
/// writes would leave every install that already holds a backup exposed for
/// ever. That is the same delivery shape as the s280 install-template lesson.
/// Idempotent, cheap, and it walks a directory that holds tens of files.
pub fn secure_backup_tree() {
    secure_tree_at(&backups_root());
}

/// Reclaim leftover per-run SQLite snapshot directories after an abrupt kill
/// (e.g. SIGKILL / OOM) where RAII `TempDirGuard` could not run.
///
/// Invoked once at agent startup before HTTP backup routes begin serving, so
/// any `dp-sqlite-u-*` entry under `sqlite_scratch_root()` and `*-sqlite`
/// entry under `staging_root()` is guaranteed orphaned.
pub fn cleanup_stale_sqlite_staging() {
    cleanup_stale_sqlite_staging_at(&sqlite_scratch_root(), &staging_root());
}

fn cleanup_stale_sqlite_staging_at(scratch_root: &Path, stage_root: &Path) {
    let mut removed = 0u32;
    let sweep = |dir: &Path, matches: fn(&str) -> bool, count: &mut u32| {
        let Ok(meta) = std::fs::symlink_metadata(dir) else { return };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if !matches(&name_s) {
                continue;
            }
            let path = entry.path();
            let Ok(emeta) = std::fs::symlink_metadata(&path) else { continue };
            if emeta.file_type().is_symlink() {
                continue;
            }
            let res = if emeta.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            if res.is_ok() {
                *count += 1;
            }
        }
    };

    sweep(scratch_root, |n| n.starts_with("dp-sqlite-u-"), &mut removed);
    sweep(stage_root, |n| n.ends_with("-sqlite"), &mut removed);

    if removed > 0 {
        tracing::info!("Reclaimed {removed} stale SQLite backup staging director(y/ies) on startup");
    }
}

/// The body of [`secure_backup_tree`], parameterized on the root.
///
/// Split out for ONE reason: the tests must not share `backups_root()`. Nine
/// tests in this module use that single fixed path and cargo runs them
/// concurrently, so an arm written against it races another test's
/// `remove_dir_all` — which is exactly what happened. The first symlink arm
/// written here PASSED against a deliberately broken `tighten()`, twice, and
/// only a mutation revealed it was measuring an empty directory.
fn secure_tree_at(root: &Path) {
    use std::os::unix::fs::PermissionsExt;

    fn tighten(path: &Path, want: u32) {
        // Compare before writing so a correct tree costs one stat per entry and
        // the log line below only ever fires on a box that was actually exposed.
        let Ok(meta) = std::fs::symlink_metadata(path) else { return };
        // Never follow a symlink here: chmod would apply to its target, which is
        // an arbitrary path a writer could have aimed anywhere.
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.permissions().mode() & 0o777 != want {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(want));
        }
    }

    fn walk(dir: &Path, loosened: &mut u32) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if meta.permissions().mode() & 0o777 != 0o700 {
                    *loosened += 1;
                }
                tighten(&path, 0o700);
                walk(&path, loosened);
            } else {
                if meta.permissions().mode() & 0o007 != 0 {
                    *loosened += 1;
                }
                tighten(&path, 0o600);
            }
        }
    }

    if !root.exists() {
        return;
    }
    let mut loosened = 0u32;
    tighten(root, 0o700);
    walk(root, &mut loosened);
    if loosened > 0 {
        tracing::warn!(
            "Tightened {loosened} world-readable entries under {} — a backup there \
             carries the panel database, which holds agent tokens in cleartext",
            root.display()
        );
    }
}

/// Bump when the payload layout changes in a way a reader must know about.
const MANIFEST_SCHEMA: u32 = 1;

#[cfg(all(test, unix))]
mod backup_perm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode_of(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// A root of this arm's OWN, never `backups_root()` — see `secure_tree_at`.
    fn isolated_root() -> PathBuf {
        let d = std::env::temp_dir().join(format!("dp-bkperm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The defect, reproduced: a 0755 tree of 0644 dumps is readable by any uid
    /// on the box — and on a panel host that also serves sites, that uid is
    /// `www-data`, which runs every tenant's PHP. Measured on the demo box at
    /// v2.87.0: 17 of 17 files readable as www-data, the newest a full pg_dump
    /// carrying `servers.agent_token` in cleartext.
    #[test]
    fn a_world_readable_backup_tree_is_repaired() {
        let root = isolated_root();
        std::fs::create_dir_all(root.join("db")).unwrap();
        std::fs::write(root.join("dockpanel-db-x.sql.gz"), b"dump").unwrap();
        std::fs::write(root.join("db/nested.sql.gz"), b"dump").unwrap();
        // Exactly what the three writers leave behind today.
        for (p, m) in [
            (root.clone(), 0o755),
            (root.join("db"), 0o755),
            (root.join("dockpanel-db-x.sql.gz"), 0o644),
            (root.join("db/nested.sql.gz"), 0o644),
        ] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        }
        // The arm can only mean something if the tree really is exposed first.
        assert_eq!(mode_of(&root.join("dockpanel-db-x.sql.gz")), 0o644, "setup did not land");

        secure_tree_at(&root);

        assert_eq!(mode_of(&root), 0o700, "the backup root is still traversable");
        assert_eq!(mode_of(&root.join("db")), 0o700, "a nested backup dir is still traversable");
        assert_eq!(mode_of(&root.join("dockpanel-db-x.sql.gz")), 0o600, "the panel dump is still world-readable");
        assert_eq!(mode_of(&root.join("db/nested.sql.gz")), 0o600, "a nested dump is still world-readable");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// It must never chmod THROUGH a symlink: a writer that dropped one in the
    /// tree could otherwise aim a root-owned `set_permissions` at any path.
    #[test]
    fn it_does_not_follow_a_symlink_out_of_the_tree() {
        let root = isolated_root();
        let outside = std::env::temp_dir().join(format!("dp-outside-{}", uuid::Uuid::new_v4()));
        std::fs::write(&outside, b"not ours").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        // Non-vacuity: prove the link resolves before asserting it is not followed.
        assert_eq!(std::fs::read_to_string(root.join("link")).unwrap(), "not ours");

        secure_tree_at(&root);

        assert_eq!(mode_of(&outside), 0o644, "chmod followed a symlink out of the backup tree");
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// A database the panel wants dumped into (or restored from) a site backup.
///
/// The agent has no access to the panel's `databases` table, so the backend
/// resolves the site's databases and passes their decrypted credentials here.
#[derive(serde::Deserialize, Clone, Debug)]
pub struct DbSpec {
    pub container_name: String,
    pub db_name: String,
    pub db_type: String,
    pub user: String,
    #[serde(default)]
    pub password: String,
    /// GH #225: the database lives on an external server, reached by a client
    /// container instead of `docker exec`. The panel sets `container_name` to a
    /// `dockpanel-extdb-` name nothing ever creates, so an agent that predates
    /// this field fails the `docker exec` and reports the database missing —
    /// it never dumps a container that merely shares the name.
    #[serde(default)]
    pub remote: Option<crate::services::external_db::RemoteTarget>,
}

/// A database that could not be dumped or restored, and why. Never swallowed —
/// a backup that silently lost a database is the defect this whole path exists
/// to close.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct DbFailure {
    pub db_name: String,
    pub error: String,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct ManifestDb {
    pub db_name: String,
    pub db_type: String,
    /// File name inside `<PAYLOAD_DIR>/db/`.
    pub file: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Manifest {
    pub schema: u32,
    pub domain: String,
    pub created_at: String,
    #[serde(default)]
    pub databases: Vec<ManifestDb>,
}

#[derive(serde::Serialize, Default)]
pub struct BackupInfo {
    pub filename: String,
    pub size_bytes: u64,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Databases whose dump is inside this archive. Empty (and omitted) for a
    /// files-only backup, which is what every archive made before v2.34.0 is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases_included: Vec<String>,
    /// Databases the panel asked for that are NOT in the archive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases_failed: Vec<DbFailure>,
    /// Why a file sitting in a backup directory cannot be used, and how to fix it.
    ///
    /// `None` for every real backup, and omitted from the JSON when absent, so the
    /// site- and volume-backup responses — which share this struct — are byte-identical
    /// to what they were before this field existed. Only the database listing sets it,
    /// and only for a file it would otherwise have dropped on the floor: an operator who
    /// copies a dump into the directory and gets an empty list back has been told
    /// nothing, which is the failure this whole release is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<String>,
}

/// What a restore actually did. `ok()` is the only thing callers should treat
/// as success — a restore that put the files back but not the database is a
/// failure with a partially-changed site, not a success with a footnote.
#[derive(serde::Serialize, Default)]
pub struct RestoreReport {
    pub files_restored: bool,
    pub databases_in_archive: usize,
    pub databases_restored: Vec<String>,
    pub databases_failed: Vec<DbFailure>,
}

impl RestoreReport {
    pub fn ok(&self) -> bool {
        self.files_restored && self.databases_failed.is_empty()
    }
}

/// Create a unique staging directory that only root can read. The dumps and
/// SQLite snapshots staged inside are the site's content in plaintext, and two
/// concurrent runs in the same second must never share a staging directory
/// (otherwise one run's teardown removes the other's files mid-flight).
///
/// The UUID prefix precedes `tag` so suffix-based startup orphan sweeps
/// (`*-sqlite` in [`cleanup_stale_sqlite_staging_at`]) continue to match.
fn make_staging(tag: &str) -> Result<PathBuf, String> {
    let root = staging_root();
    std::fs::create_dir_all(&root).map_err(|e| format!("Failed to create staging root: {e}"))?;
    let dir = root.join(format!("{}-{tag}", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        // The parent is shared by every staged backup; keep it closed too.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to restrict staging root to root: {e}"))?;
        // Use non-recursive create (`mkdir`) so a collision fails loudly
        // instead of silently sharing a staging directory across runs.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("Failed to create staging dir: {e}"))?;
        // The dumps staged here are plaintext: a directory that stays open is a
        // leak, so a chmod that cannot land fails the backup (also overrides umask).
        if let Err(e) = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("Failed to restrict staging dir to root: {e}"));
        }
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&dir).map_err(|e| format!("Failed to create staging dir: {e}"))?;
    }
    Ok(dir)
}

/// Dump one database and move it into the archive payload, reusing the hardened
/// per-engine dump paths rather than re-implementing them.
async fn stage_one_dump(spec: &DbSpec, dest_dir: &Path) -> Result<ManifestDb, String> {
    let info = if let Some(target) = &spec.remote {
        target.validate()?;
        crate::services::external_db::dump(target, &spec.db_name, &spec.user, &spec.password).await?
    } else { match spec.db_type.as_str() {
        "mysql" | "mariadb" => {
            database_backup::dump_mysql(&spec.container_name, &spec.db_name, &spec.user, &spec.password).await?
        }
        "postgres" | "postgresql" => {
            database_backup::dump_postgres(&spec.container_name, &spec.db_name, &spec.user, &spec.password).await?
        }
        "mongo" | "mongodb" => {
            database_backup::dump_mongo(&spec.container_name, &spec.db_name).await?
        }
        other => return Err(format!("Unsupported database engine '{other}'")),
    } };

    // dump_* writes into the per-database backup tree; move it into the archive
    // payload so it does not also surface as a standalone database backup.
    let src = database_backup::get_backup_path(&spec.db_name, &info.filename)?;
    let dest = dest_dir.join(&info.filename);
    std::fs::rename(&src, &dest)
        .map_err(|e| format!("Failed to stage dump for {}: {e}", spec.db_name))?;

    Ok(ManifestDb {
        db_name: spec.db_name.clone(),
        db_type: spec.db_type.clone(),
        file: info.filename,
        size_bytes: info.size_bytes,
        sha256: info.sha256,
    })
}

/// Validate backup filename (prevent path traversal).
fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains("..")
        && name.ends_with(".tar.gz")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn backup_dir(domain: &str) -> PathBuf {
    backups_root().join(domain)
}

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const MAX_SQLITE_SCAN_DEPTH: usize = 32;

#[derive(Debug)]
struct SqliteTarget {
    rel: PathBuf,
    file_name: std::ffi::OsString,
    #[cfg(unix)]
    parent_fd: std::os::unix::io::OwnedFd,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    uid: u32,
    mode: u32,
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK keeps open() from blocking indefinitely if a site user
        // swaps a regular file for a FIFO between stat and open; regular files
        // ignore O_NONBLOCK on Linux.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

fn is_sqlite_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = open_nofollow_readonly(path) else {
        return false;
    };
    // Verify the opened descriptor is a regular file before reading so a FIFO
    // swapped in before open() is rejected immediately.
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return false;
    }
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf).is_ok() && &buf == SQLITE_MAGIC
}

fn is_sqlite_sidecar_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with("-wal") || lower.ends_with("-shm") || lower.ends_with("-journal")
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn openat_dir_nofollow(
    parent_fd: &std::os::unix::io::OwnedFd,
    name: &std::ffi::CStr,
) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn dup_fd_cloexec(fd: &std::os::unix::io::OwnedFd) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(dup) })
}

#[cfg(unix)]
fn fstat_fd(fd: &std::os::unix::io::OwnedFd) -> std::io::Result<libc::stat> {
    use std::os::unix::io::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

#[cfg(unix)]
fn fstatat_nofollow(
    dir_fd: &std::os::unix::io::OwnedFd,
    name: &std::ffi::CStr,
) -> std::io::Result<libc::stat> {
    use std::os::unix::io::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

/// Pure owner-enforcement guard: `sqlite3` may NEVER run as root (`uid == 0`),
/// and every discovered SQLite database MUST be owned by the expected site
/// owner rather than adopting an arbitrary UID found in the tree.
fn validate_snapshot_owner(
    target_uid: u32,
    allowed_uid: u32,
    allowed_gid: u32,
    rel_display: &str,
) -> Result<(u32, u32), String> {
    if allowed_uid == 0 {
        return Err(format!(
            "Refusing to run sqlite3 as root for {rel_display}: no unprivileged site owner resolved"
        ));
    }
    if target_uid == 0 {
        return Err(format!(
            "Refusing to snapshot root-owned SQLite database {rel_display}: sqlite3 must never run as root on site files"
        ));
    }
    if target_uid != allowed_uid {
        return Err(format!(
            "Refusing to snapshot SQLite database {rel_display} owned by unexpected uid {target_uid} (expected site owner uid {allowed_uid})"
        ));
    }
    Ok((allowed_uid, allowed_gid))
}

/// Resolve the sole allowed unprivileged `(uid, gid)` expected to own files
/// under `site_root_fd`.
///
/// - When running as `root` (`geteuid() == 0`): uses `site_root`'s own non-root
///   owner if set, otherwise resolves the host's configured web/PHP-FPM user
///   (`host_env::php_site_owner()`). Never falls back to `(0, 0)`.
/// - When running unprivileged (e.g. unit tests): uses the current `(euid, egid)`.
#[cfg(unix)]
fn resolve_allowed_site_ugid(site_root_fd: &std::os::unix::io::OwnedFd) -> Result<(u32, u32), String> {
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if euid != 0 {
        return Ok((euid, egid));
    }

    let root_st = fstat_fd(site_root_fd)
        .map_err(|e| format!("Failed to stat site root handle: {e}"))?;
    if root_st.st_uid != 0 {
        return Ok((root_st.st_uid, root_st.st_gid));
    }

    let (user_name, group_name) = crate::services::host_env::php_site_owner();
    let (uid, _) = crate::services::accounts::user_ids(user_name).ok_or_else(|| {
        format!(
            "Refusing to snapshot SQLite databases as root: expected web user '{user_name}' does not exist"
        )
    })?;
    if uid == 0 {
        return Err("Refusing to snapshot SQLite databases as root (uid 0)".to_string());
    }
    let gid = crate::services::accounts::group_id(group_name)
        .or_else(|| crate::services::accounts::group_id(user_name))
        .unwrap_or(uid);
    Ok((uid, gid))
}

/// Detect live SQLite databases anywhere inside `site_root` by walking strictly
/// through directory file descriptors opened with `O_NOFOLLOW | O_DIRECTORY`
/// (`openat` + `fdopendir` + `fstatat(AT_SYMLINK_NOFOLLOW)`).
///
/// Each returned [`SqliteTarget`] retains an open `parent_fd` handle to its
/// enclosing directory plus its verified `(dev, ino)` so the snapshot child
/// anchors directly via `fchdir(parent_fd)` and never re-resolves ancestor
/// path strings. Fails closed if a directory is swapped for a symlink mid-walk,
/// depth exceeds `MAX_SQLITE_SCAN_DEPTH`, or a path carries unsafe characters.
#[cfg(unix)]
fn find_sqlite_files(site_root: &Path) -> Result<Vec<SqliteTarget>, String> {
    use std::ffi::{CStr, OsStr};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::closedir(self.0) };
            }
        }
    }

    fn walk_fd(
        dir_fd: &std::os::unix::io::OwnedFd,
        rel_prefix: &Path,
        depth: usize,
        out: &mut Vec<SqliteTarget>,
    ) -> Result<(), String> {
        if depth > MAX_SQLITE_SCAN_DEPTH {
            return Err(format!(
                "Site webroot exceeds maximum SQLite scan depth ({MAX_SQLITE_SCAN_DEPTH}) at {}",
                rel_prefix.display()
            ));
        }

        let dup_for_dir = dup_fd_cloexec(dir_fd)
            .map_err(|e| format!("Failed to duplicate directory handle: {e}"))?;
        let dirp = unsafe { libc::fdopendir(dup_for_dir.into_raw_fd()) };
        if dirp.is_null() {
            return Err(format!(
                "Failed to read directory handle at {}: {}",
                rel_prefix.display(),
                std::io::Error::last_os_error()
            ));
        }
        let _guard = DirGuard(dirp);

        loop {
            let entry = unsafe { libc::readdir(dirp) };
            if entry.is_null() {
                break;
            }
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_bytes = c_name.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let name_os = OsStr::from_bytes(name_bytes);
            let name_str = name_os.to_string_lossy();

            let Ok(st) = fstatat_nofollow(dir_fd, c_name) else {
                continue;
            };
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                continue;
            }

            if ftype == libc::S_IFDIR {
                if matches!(name_str.as_ref(), ".git" | "node_modules" | "vendor") {
                    continue;
                }
                match openat_dir_nofollow(dir_fd, c_name) {
                    Ok(child_fd) => {
                        let child_rel = rel_prefix.join(name_os);
                        walk_fd(&child_fd, &child_rel, depth + 1, out)?;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                        return Err(format!(
                            "Refusing backup: directory {} was swapped for a symlink during SQLite scan",
                            rel_prefix.join(name_os).display()
                        ));
                    }
                    Err(_) => continue,
                }
            } else if ftype == libc::S_IFREG
                && st.st_size >= 100
                && !is_sqlite_sidecar_name(&name_str)
            {
                // O_NONBLOCK ensures a FIFO swapped in between fstatat and openat
                // never blocks a tokio worker thread; the fstat S_IFREG check
                // immediately below skips non-regular files.
                let file_raw = unsafe {
                    libc::openat(
                        dir_fd.as_raw_fd(),
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if file_raw < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::ELOOP) {
                        return Err(format!(
                            "Refusing backup: file {} was swapped for a symlink during SQLite scan",
                            rel_prefix.join(name_os).display()
                        ));
                    }
                    continue;
                }
                let mut file = unsafe { std::fs::File::from_raw_fd(file_raw) };
                let mut fst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(file.as_raw_fd(), &mut fst) } != 0
                    || (fst.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || fst.st_size < 100
                {
                    continue;
                }
                let mut buf = [0u8; 16];
                if file.read_exact(&mut buf).is_ok() && &buf == SQLITE_MAGIC {
                    let rel = rel_prefix.join(name_os);
                    let rel_str = rel.to_string_lossy();
                    // Pass 1 & 2 tar pass --no-wildcards --no-unquote and sqlite3
                    // receives `./{file_name}` via argv (never SQL-interpolated), so
                    // `'`, `*`, `?`, and `[` (e.g. `it's.db`) are safe; only control
                    // bytes that break line-oriented diagnostics are rejected.
                    if rel_str.contains(['\0', '\r', '\n']) {
                        return Err(format!(
                            "Refusing to back up live SQLite database with unsafe path characters: {rel_str}"
                        ));
                    }
                    let held_parent = dup_fd_cloexec(dir_fd).map_err(|e| {
                        format!("Failed to retain parent directory handle for {rel_str}: {e}")
                    })?;
                    out.push(SqliteTarget {
                        rel,
                        file_name: name_os.to_os_string(),
                        parent_fd: held_parent,
                        dev: fst.st_dev as u64,
                        ino: fst.st_ino as u64,
                        uid: fst.st_uid,
                        mode: (fst.st_mode as u32) & 0o7777,
                    });
                }
            }
        }
        Ok(())
    }

    let root_fd = open_dir_nofollow(site_root)
        .map_err(|e| format!("Failed to open site root {} without following symlinks: {e}", site_root.display()))?;
    let mut out = Vec::new();
    walk_fd(&root_fd, Path::new(""), 0, &mut out)?;
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

#[cfg(not(unix))]
fn find_sqlite_files(_site_root: &Path) -> Result<Vec<SqliteTarget>, String> {
    Ok(Vec::new())
}

/// Copy a snapshot produced by an unprivileged child out of its temp directory
/// into our root-only `0700` staging tree without ever following symlinks,
/// verifying the SQLite magic header and preserving the original file mode.
fn copy_untrusted_sqlite_nofollow(src: &Path, dst: &Path, orig_mode: u32) -> Result<(), String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(src)
        .map_err(|e| format!("Snapshot file missing after sqlite3 exit: {e}"))?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("Refusing non-regular or symlinked SQLite snapshot output".to_string());
    }
    let mut reader = open_nofollow_readonly(src)
        .map_err(|e| format!("Failed to open SQLite snapshot without following symlinks: {e}"))?;
    if !reader.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err("Refusing non-regular SQLite snapshot output".to_string());
    }
    let mut header = [0u8; 16];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("SQLite snapshot truncated or unreadable: {e}"))?;
    if &header != SQLITE_MAGIC {
        return Err("SQLite snapshot output does not carry a valid SQLite header".to_string());
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create trusted SQLite stage dir: {e}"))?;
    }
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| format!("Failed to create trusted SQLite stage file: {e}"))?;
    use std::io::Write;
    writer
        .write_all(&header)
        .map_err(|e| format!("Failed writing SQLite snapshot header: {e}"))?;
    std::io::copy(&mut reader, &mut writer)
        .map_err(|e| format!("Failed copying SQLite snapshot into trusted staging: {e}"))?;
    writer
        .sync_all()
        .map_err(|e| format!("Failed syncing SQLite snapshot: {e}"))?;
    drop(writer);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(orig_mode & 0o777))
            .map_err(|e| format!("Failed restoring SQLite snapshot mode: {e}"))?;
    }
    Ok(())
}

/// Stage consistent online snapshots of every detected SQLite DB under
/// `site_root` using `VACUUM INTO` executed under `setpriv` strictly as the
/// expected unprivileged site owner, anchored to each target's held directory
/// handle via `fchdir(parent_fd)` so ancestor folder swaps cannot redirect
/// `sqlite3` outside the site tree.
///
/// Fails closed on any error (missing `sqlite3`, locked DB, foreign/root owner,
/// symlink swap, or verification failure) — never silently falls back to
/// archiving a live SQLite file and never runs `sqlite3` as root.
struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("TempDirGuard path accessed after disarm")
    }

    fn disarm(&mut self) -> PathBuf {
        self.0.take().expect("TempDirGuard disarmed twice")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Prepare an on-disk per-run scratch directory under `scratch_root`
/// (`/var/lib/dockpanel/sqlite-snapshots` in production, never `/tmp` tmpfs)
/// with mode `0711` on the parent so the site user can traverse into its own
/// `0700` UUID subdirectory without listing sibling runs. When running as root,
/// only the per-run directory is chowned to `(snap_uid, snap_gid)`.
fn prepare_unpriv_sqlite_scratch_dir(
    scratch_root: &Path,
    snap_uid: u32,
    snap_gid: u32,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(scratch_root)
        .map_err(|e| format!("Failed to create SQLite scratch root: {e}"))?;
    let root_meta = std::fs::symlink_metadata(scratch_root)
        .map_err(|e| format!("Failed to stat SQLite scratch root: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("Refusing non-directory or symlinked SQLite scratch root".to_string());
    }

    let unpriv_stage = scratch_root.join(format!("dp-sqlite-u-{}", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::set_permissions(scratch_root, std::fs::Permissions::from_mode(0o711))
            .map_err(|e| format!("Failed to set mode 0711 on SQLite scratch root: {e}"))?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&unpriv_stage)
            .map_err(|e| format!("Failed to create unprivileged SQLite scratch dir: {e}"))?;
        std::fs::set_permissions(&unpriv_stage, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to set mode 0700 on SQLite scratch dir: {e}"))?;
        let running_as_root = unsafe { libc::geteuid() == 0 };
        if running_as_root {
            let c_path = std::ffi::CString::new(unpriv_stage.as_os_str().as_bytes()).map_err(|_| {
                let _ = std::fs::remove_dir_all(&unpriv_stage);
                "Invalid unprivileged scratch dir path".to_string()
            })?;
            let rc = unsafe { libc::chown(c_path.as_ptr(), snap_uid, snap_gid) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                let _ = std::fs::remove_dir_all(&unpriv_stage);
                return Err(format!(
                    "Failed to chown SQLite scratch dir to {snap_uid}:{snap_gid}: {err}"
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (snap_uid, snap_gid);
        std::fs::create_dir(&unpriv_stage)
            .map_err(|e| format!("Failed to create unprivileged SQLite scratch dir: {e}"))?;
    }
    Ok(unpriv_stage)
}

async fn stage_sqlite_snapshots_with_bin(
    site_root: &Path,
    targets: &[SqliteTarget],
    tag: &str,
    sqlite3_bin: &str,
) -> Result<PathBuf, String> {
    let mut trusted_guard = TempDirGuard::new(make_staging(&format!("{tag}-sqlite"))?);

    #[cfg(unix)]
    let (allowed_uid, allowed_gid) = {
        let root_fd = open_dir_nofollow(site_root)
            .map_err(|e| format!("Failed to open site root handle: {e}"))?;
        resolve_allowed_site_ugid(&root_fd)?
    };
    #[cfg(not(unix))]
    let (allowed_uid, allowed_gid) = (1u32, 1u32);

    let scratch_root = sqlite_scratch_root();

    for target in targets {
        let rel_display = target.rel.display().to_string();
        let trusted_dst = trusted_guard.path().join(&target.rel);

        let (snap_uid, snap_gid) =
            validate_snapshot_owner(target.uid, allowed_uid, allowed_gid, &rel_display)?;

        #[cfg(unix)]
        let c_file_name = {
            use std::os::unix::ffi::OsStrExt;
            let c_name = std::ffi::CString::new(target.file_name.as_bytes())
                .map_err(|_| format!("Invalid NUL byte in SQLite filename for {rel_display}"))?;
            // Pre-snapshot check on the held directory handle: refuse if swapped
            // for a symlink, foreign owner, or different inode.
            let pre_st = fstatat_nofollow(&target.parent_fd, &c_name)
                .map_err(|e| format!("SQLite database {rel_display} vanished before snapshot: {e}"))?;
            if (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || pre_st.st_dev as u64 != target.dev
                || pre_st.st_ino as u64 != target.ino
                || pre_st.st_uid != allowed_uid
            {
                return Err(format!(
                    "Refusing to snapshot SQLite database {rel_display}: file identity or owner changed before snapshot"
                ));
            }
            c_name
        };

        // On-disk per-run scratch dir under `/var/lib/dockpanel/sqlite-snapshots`
        // (never `/tmp` tmpfs) so large DBs cannot trip `MemoryMax=512M`.
        let unpriv_guard = TempDirGuard::new(prepare_unpriv_sqlite_scratch_dir(
            &scratch_root,
            snap_uid,
            snap_gid,
        )?);
        let unpriv_stage = unpriv_guard.path();

        let unpriv_snap = unpriv_stage.join("snap.sqlite");
        let (Some(file_name_str), Some(dst_str)) =
            (target.file_name.to_str(), unpriv_snap.to_str())
        else {
            return Err("Invalid UTF-8 path for SQLite snapshot".to_string());
        };
        if dst_str.contains(['\'', '\0', '\r', '\n']) {
            return Err("Unsafe characters in SQLite snapshot destination path".to_string());
        }

        // Prefix with `./` so leading `-` filenames are never parsed as flags,
        // while resolving strictly inside the child's `fchdir(parent_fd)` CWD.
        let local_db_arg = format!("./{file_name_str}");
        let sql = format!("PRAGMA busy_timeout=30000; VACUUM INTO '{dst_str}';");
        #[cfg(unix)]
        let drop_privs = unsafe { libc::geteuid() == 0 };
        #[cfg(not(unix))]
        let drop_privs = false;

        let mut cmd = if drop_privs {
            let mut c = safe_command("setpriv");
            c.args([
                "--reuid",
                &snap_uid.to_string(),
                "--regid",
                &snap_gid.to_string(),
                "--clear-groups",
                "--no-new-privs",
                sqlite3_bin,
                &local_db_arg,
                &sql,
            ]);
            c
        } else {
            let mut c = safe_command(sqlite3_bin);
            c.args([&local_db_arg, &sql]);
            c
        };
        cmd.env("SQLITE_TMPDIR", unpriv_stage)
            .env("TMPDIR", unpriv_stage)
            .kill_on_drop(true);

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let dir_raw_fd = target.parent_fd.as_raw_fd();
            // Anchor the child's working directory directly to the held
            // directory handle BEFORE exec so no ancestor path is re-resolved.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::fchdir(dir_raw_fd) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let res = tokio::time::timeout(std::time::Duration::from_secs(120), cmd.output()).await;
        match res {
            Ok(Ok(out)) if out.status.success() => {}
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else {
                    stdout.trim()
                };
                return Err(format!(
                    "SQLite online snapshot failed for {rel_display} (exit {:?}): {detail}",
                    out.status.code()
                ));
            }
            Ok(Err(e)) => {
                return Err(format!(
                    "Cannot snapshot live SQLite database {rel_display} ({e}) — ensure sqlite3 (and setpriv) are installed"
                ));
            }
            Err(_) => {
                return Err(format!(
                    "SQLite online snapshot timed out after 120s for {rel_display}"
                ));
            }
        }

        // Post-snapshot verification on the held directory handle: confirm the
        // file was not swapped for a symlink or foreign inode during VACUUM INTO.
        #[cfg(unix)]
        {
            let post_st = fstatat_nofollow(&target.parent_fd, &c_file_name)
                .map_err(|e| format!("SQLite database {rel_display} vanished during snapshot: {e}"))?;
            if (post_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || post_st.st_dev as u64 != target.dev
                || post_st.st_ino as u64 != target.ino
                || post_st.st_uid != allowed_uid
            {
                return Err(format!(
                    "Refusing SQLite snapshot for {rel_display}: file identity or owner changed during snapshot"
                ));
            }
        }

        copy_untrusted_sqlite_nofollow(&unpriv_snap, &trusted_dst, target.mode)
            .map_err(|e| format!("SQLite snapshot verification failed for {rel_display}: {e}"))?;
        drop(unpriv_guard);
    }

    Ok(trusted_guard.disarm())
}

fn dir_size_bytes(root: &Path) -> u64 {
    fn walk(dir: &Path, depth: usize, total: &mut u64) {
        if depth > MAX_SQLITE_SCAN_DEPTH {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&path, depth + 1, total);
            } else if meta.is_file() {
                *total = total.saturating_add(meta.len());
            }
        }
    }
    let mut total = 0u64;
    walk(root, 0, &mut total);
    total
}

#[cfg(unix)]
fn check_free_space_for_two_pass_tar(
    site_root: &Path,
    dest_dir: &Path,
    sqlite_stage: &Path,
) -> Result<(), String> {
    let c_path = std::ffi::CString::new(dest_dir.to_string_lossy().as_bytes())
        .map_err(|_| "Invalid backup destination path".to_string())?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return Ok(());
    }
    let avail = (vfs.f_bavail as u64).saturating_mul(vfs.f_frsize as u64);
    let site_bytes = dir_size_bytes(site_root);
    let stage_bytes = dir_size_bytes(sqlite_stage);
    // Two-pass writes an uncompressed tar before gzipping; require estimated
    // uncompressed bytes + 20% overhead + 64 MiB safety margin.
    let raw = site_bytes.saturating_add(stage_bytes);
    let needed = raw
        .saturating_add(raw / 5)
        .saturating_add(64 * 1024 * 1024);
    if avail < needed {
        return Err(format!(
            "Insufficient free disk space in {} for temporary uncompressed SQLite backup tar (need ~{} MB, {} MB available)",
            dest_dir.display(),
            needed / (1024 * 1024),
            avail / (1024 * 1024),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_free_space_for_two_pass_tar(
    _site_root: &Path,
    _dest_dir: &Path,
    _sqlite_stage: &Path,
) -> Result<(), String> {
    Ok(())
}

fn looks_like_sqlite_member_path(member: &str, site_root: &Path) -> bool {
    let lower = member.to_ascii_lowercase();
    for suffix in [
        ".sqlite",
        ".sqlite3",
        ".db",
        ".sdb",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".sqlite3-journal",
        ".db-wal",
        ".db-shm",
        ".db-journal",
    ] {
        if lower.ends_with(suffix) {
            return true;
        }
    }
    let rel = member.trim_start_matches("./");
    if !rel.is_empty() && !rel.contains("..") {
        let candidate = site_root.join(rel);
        if let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.is_file()
            && is_sqlite_file(&candidate)
        {
            return true;
        }
    }
    false
}

/// GNU `tar` exits 1 ("Some files differ") when a live site writes a log,
/// session, or directory entry during archival, while exit >= 2 is fatal.
/// Accept exit 1 ONLY when every stderr line is a known transient live-file
/// warning AND none of the warned paths is a SQLite database file.
fn is_benign_tar_exit_one(
    status: std::process::ExitStatus,
    stderr: &str,
    site_root: &Path,
) -> bool {
    if status.code() != Some(1) {
        return false;
    }
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return false;
    }
    const WARNINGS: &[&str] = &[
        ": file changed as we read it",
        ": file removed before we read it",
        ": File shrank by ",
        ": socket ignored",
    ];
    lines.iter().all(|line| {
        let Some(rest) = line.strip_prefix("tar: ") else {
            return false;
        };
        let Some(matched_suffix) = WARNINGS.iter().find(|w| rest.contains(**w)) else {
            return false;
        };
        let member = rest
            .split(matched_suffix)
            .next()
            .unwrap_or("")
            .trim();
        !member.is_empty() && !looks_like_sqlite_member_path(member, site_root)
    })
}

/// Pick an unused `{domain}-{timestamp}.tar.gz` archive name inside `dest_dir`.
///
/// In the common case (at most one backup per second) this returns the exact
/// traditional `{domain}-{timestamp}.tar.gz`. When two serialized backups for
/// the same site run within the same UTC second, the second gets a numeric
/// suffix (`-2`, `-3`, …) instead of silently overwriting the first archive
/// and leaving two database rows pointing at a single file.
fn next_available_backup_filename(dest_dir: &Path, domain: &str, timestamp: &str) -> String {
    let base = format!("{domain}-{timestamp}.tar.gz");
    if !dest_dir.join(&base).exists() {
        return base;
    }
    for n in 2..=1000u32 {
        let candidate = format!("{domain}-{timestamp}-{n}.tar.gz");
        if !dest_dir.join(&candidate).exists() {
            return candidate;
        }
    }
    format!(
        "{domain}-{timestamp}-{}.tar.gz",
        uuid::Uuid::new_v4().simple()
    )
}

/// Create a backup of the site's webroot, plus a dump of each database the panel
/// passes in.
///
/// Acquires [`crate::site_lock::lock_site`] under the `backup:{domain}`
/// namespace for its full duration so concurrent scheduled/policy/manual
/// backups of the same site serialize cleanly without blocking unrelated
/// whole-site operations (nginx config, analytics script, SSL, alias edits)
/// that take `lock_site(domain)`. Callers must not pre-acquire
/// `lock_site(&format!("backup:{domain}"))`.
///
/// With an empty `databases` slice this produces byte-for-byte the archive it
/// always did, so nothing about existing backups or callers changes.
pub async fn create_backup(domain: &str, databases: &[DbSpec]) -> Result<BackupInfo, String> {
    let _guard = crate::site_lock::lock_site(&format!("backup:{domain}")).await;

    let site_root = webroot_root().join(domain);
    if !site_root.exists() {
        return Err(format!("Site root does not exist: {}", site_root.display()));
    }

    let dest_dir = backup_dir(domain);
    std::fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed to create backup dir: {e}"))?;

    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let filename = next_available_backup_filename(&dest_dir, domain, &timestamp);
    let filepath = dest_dir.join(&filename);
    let filepath_str = filepath
        .to_str()
        .ok_or_else(|| "Invalid backup path encoding".to_string())?;
    let site_root_str = site_root
        .to_str()
        .ok_or_else(|| "Invalid site root path encoding".to_string())?;

    // ── Stage database dumps into the archive payload ───────────────────────
    let mut staging: Option<PathBuf> = None;
    let mut databases_included: Vec<String> = Vec::new();
    let mut databases_failed: Vec<DbFailure> = Vec::new();

    if !databases.is_empty() {
        if site_root.join(PAYLOAD_DIR).exists() {
            // The site itself owns a path we would have to shadow. Refuse the
            // payload rather than produce an archive whose restore is ambiguous.
            for spec in databases {
                databases_failed.push(DbFailure {
                    db_name: spec.db_name.clone(),
                    error: format!(
                        "site root contains a reserved '{PAYLOAD_DIR}' path; database not included"
                    ),
                });
            }
        } else {
            let stage = make_staging(&format!("{domain}-{timestamp}"))?;
            let db_dir = stage.join(PAYLOAD_DIR).join("db");
            std::fs::create_dir_all(&db_dir)
                .map_err(|e| format!("Failed to create payload dir: {e}"))?;

            let mut manifest_dbs: Vec<ManifestDb> = Vec::new();
            for spec in databases {
                match stage_one_dump(spec, &db_dir).await {
                    Ok(entry) => {
                        databases_included.push(spec.db_name.clone());
                        manifest_dbs.push(entry);
                    }
                    Err(e) => {
                        tracing::warn!("Backup for {domain}: database {} not included: {e}", spec.db_name);
                        databases_failed.push(DbFailure {
                            db_name: spec.db_name.clone(),
                            error: e,
                        });
                    }
                }
            }

            let manifest = Manifest {
                schema: MANIFEST_SCHEMA,
                domain: domain.to_string(),
                created_at: chrono::Utc::now().to_rfc3339(),
                databases: manifest_dbs,
            };
            let manifest_json = serde_json::to_string_pretty(&manifest)
                .map_err(|e| format!("Failed to serialize manifest: {e}"))?;
            std::fs::write(stage.join(PAYLOAD_DIR).join("manifest.json"), manifest_json)
                .map_err(|e| format!("Failed to write manifest: {e}"))?;

            staging = Some(stage);
        }
    }

    // Detect any live SQLite databases by magic header and stage consistent
    // unprivileged snapshots via `setpriv` + `VACUUM INTO`. Fails closed if any
    // detected SQLite DB cannot be snapshotted (never silently archives a live
    // SQLite file with raw `tar`).
    let sqlite_targets = match find_sqlite_files(&site_root) {
        Ok(targets) => targets,
        Err(e) => {
            if let Some(stage) = &staging {
                let _ = std::fs::remove_dir_all(stage);
            }
            return Err(e);
        }
    };

    if !sqlite_targets.is_empty() {
        let sqlite_stage = match stage_sqlite_snapshots_with_bin(
            &site_root,
            &sqlite_targets,
            &format!("{domain}-{timestamp}"),
            "sqlite3",
        )
        .await
        {
            Ok(dir) => dir,
            Err(e) => {
                if let Some(stage) = &staging {
                    let _ = std::fs::remove_dir_all(stage);
                }
                return Err(e);
            }
        };

        if let Err(e) = check_free_space_for_two_pass_tar(&site_root, &dest_dir, &sqlite_stage) {
            let _ = std::fs::remove_dir_all(&sqlite_stage);
            if let Some(stage) = &staging {
                let _ = std::fs::remove_dir_all(stage);
            }
            return Err(e);
        }

        let run_id = uuid::Uuid::new_v4().simple().to_string();
        let tmp_tar = dest_dir.join(format!(".{filename}.{run_id}.tmp.tar"));
        let tmp_tar_gz = dest_dir.join(format!(".{filename}.{run_id}.tmp.tar.gz"));
        let tmp_tar_str = tmp_tar
            .to_str()
            .ok_or_else(|| "Invalid temp tar path encoding".to_string())?;
        let sqlite_stage_str = sqlite_stage
            .to_str()
            .ok_or_else(|| "Invalid sqlite staging path encoding".to_string())?;

        let mut pass1_args: Vec<String> = vec!["cf".into(), tmp_tar_str.into(), "--no-wildcards".into(), "--no-unquote".into()];
        for target in &sqlite_targets {
            let rel_s = target.rel.to_string_lossy();
            pass1_args.push(format!("--exclude=./{rel_s}"));
            pass1_args.push(format!("--exclude=./{rel_s}-wal"));
            pass1_args.push(format!("--exclude=./{rel_s}-shm"));
            pass1_args.push(format!("--exclude=./{rel_s}-journal"));
        }
        pass1_args.push("-C".into());
        pass1_args.push(site_root_str.into());
        pass1_args.push(".".into());
        if let Some(stage) = &staging {
            let stage_str = stage
                .to_str()
                .ok_or_else(|| "Invalid staging path encoding".to_string())?;
            pass1_args.push("-C".into());
            pass1_args.push(stage_str.into());
            pass1_args.push(PAYLOAD_DIR.into());
        }

        let pass1_res = tokio::time::timeout(
            std::time::Duration::from_secs(300),
            safe_command("tar")
                .args(&pass1_args)
                .kill_on_drop(true)
                .output(),
        )
        .await;

        if let Some(stage) = &staging {
            let _ = std::fs::remove_dir_all(stage);
        }

        let pass1_out = match pass1_res {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let _ = std::fs::remove_dir_all(&sqlite_stage);
                let _ = std::fs::remove_file(&tmp_tar);
                return Err(format!("Failed to run tar: {e}"));
            }
            Err(_) => {
                let _ = std::fs::remove_dir_all(&sqlite_stage);
                let _ = std::fs::remove_file(&tmp_tar);
                return Err("Backup timed out (5 minutes)".to_string());
            }
        };

        let pass1_stderr = String::from_utf8_lossy(&pass1_out.stderr);
        let pass1_ok = pass1_out.status.success()
            || (is_benign_tar_exit_one(pass1_out.status, &pass1_stderr, &site_root)
                && std::fs::metadata(&tmp_tar)
                    .map(|m| m.len() > 0)
                    .unwrap_or(false));
        if !pass1_ok {
            let _ = std::fs::remove_dir_all(&sqlite_stage);
            let _ = std::fs::remove_file(&tmp_tar);
            return Err(format!("Backup failed: {pass1_stderr}"));
        }
        if !pass1_out.status.success() {
            tracing::warn!(
                "Backup for {domain}: tar completed with exit 1 (non-DB live files changed during archival): {}",
                pass1_stderr.trim()
            );
        }

        let mut pass2_args: Vec<String> = vec![
            "rf".into(),
            tmp_tar_str.into(),
            "--no-wildcards".into(),
            "--no-unquote".into(),
            "-C".into(),
            sqlite_stage_str.into(),
        ];
        for target in &sqlite_targets {
            pass2_args.push(format!("./{}", target.rel.to_string_lossy()));
        }

        let pass2_res = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            safe_command("tar")
                .args(&pass2_args)
                .kill_on_drop(true)
                .output(),
        )
        .await;

        let _ = std::fs::remove_dir_all(&sqlite_stage);

        let pass2_out = match pass2_res {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let _ = std::fs::remove_file(&tmp_tar);
                return Err(format!("Failed to append SQLite snapshots to tar: {e}"));
            }
            Err(_) => {
                let _ = std::fs::remove_file(&tmp_tar);
                return Err("Appending SQLite snapshots timed out".to_string());
            }
        };
        if !pass2_out.status.success() {
            let stderr = String::from_utf8_lossy(&pass2_out.stderr);
            let _ = std::fs::remove_file(&tmp_tar);
            return Err(format!(
                "Backup failed while appending SQLite snapshots: {stderr}"
            ));
        }

        let gzip_res = tokio::time::timeout(
            std::time::Duration::from_secs(300),
            safe_command("gzip")
                .args(["-f", tmp_tar_str])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let gzip_out = match gzip_res {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let _ = std::fs::remove_file(&tmp_tar);
                let _ = std::fs::remove_file(&tmp_tar_gz);
                return Err(format!("Failed to run gzip: {e}"));
            }
            Err(_) => {
                let _ = std::fs::remove_file(&tmp_tar);
                let _ = std::fs::remove_file(&tmp_tar_gz);
                return Err("Backup compression timed out".to_string());
            }
        };
        if !gzip_out.status.success() {
            let stderr = String::from_utf8_lossy(&gzip_out.stderr);
            let _ = std::fs::remove_file(&tmp_tar);
            let _ = std::fs::remove_file(&tmp_tar_gz);
            return Err(format!("Backup compression failed: {stderr}"));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&tmp_tar_gz, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(&tmp_tar_gz);
                return Err(format!("Failed to restrict backup archive to root: {e}"));
            }
        }
        std::fs::rename(&tmp_tar_gz, &filepath).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_tar_gz);
            format!("Failed to finalize backup archive: {e}")
        })?;
    } else {
        let mut tar_args: Vec<String> = vec![
            "czf".into(),
            filepath_str.into(),
            "-C".into(),
            site_root_str.into(),
            ".".into(),
        ];
        if let Some(stage) = &staging {
            let stage_str = stage
                .to_str()
                .ok_or_else(|| "Invalid staging path encoding".to_string())?;
            tar_args.push("-C".into());
            tar_args.push(stage_str.into());
            tar_args.push(PAYLOAD_DIR.into());
        }

        let tar_result = tokio::time::timeout(
            std::time::Duration::from_secs(300),
            // safe_command sets no kill_on_drop, so a timed-out (dropped) future
            // would otherwise leave `tar` running in the background against the
            // staged plaintext copy below — see git_build.rs/deploy.rs's fetch
            // fixes and database.rs:317, migration.rs:91, database_backup.rs:424,
            // security_scanner.rs:633 for the same fix elsewhere in this crate.
            safe_command("tar").args(&tar_args).kill_on_drop(true).output(),
        )
        .await;

        // The staged dumps are a full plaintext copy of the site's data — remove
        // them whatever happened to tar.
        if let Some(stage) = &staging {
            let _ = std::fs::remove_dir_all(stage);
        }

        let output = tar_result
            .map_err(|_| "Backup timed out (5 minutes)".to_string())?
            .map_err(|e| format!("Failed to run tar: {e}"))?;

        let stderr = String::from_utf8_lossy(&output.stderr);
        let tar_ok = output.status.success()
            || (is_benign_tar_exit_one(output.status, &stderr, &site_root)
                && std::fs::metadata(&filepath)
                    .map(|m| m.len() > 0)
                    .unwrap_or(false));
        if !tar_ok {
            std::fs::remove_file(&filepath).ok();
            return Err(format!("Backup failed: {stderr}"));
        }
        if !output.status.success() {
            tracing::warn!(
                "Backup for {domain}: tar completed with exit 1 (non-DB live files changed during archival): {}",
                stderr.trim()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                std::fs::set_permissions(&filepath, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(&filepath);
                return Err(format!("Failed to restrict backup archive to root: {e}"));
            }
        }
    }

    let meta = std::fs::metadata(&filepath)
        .map_err(|e| format!("Failed to read backup metadata: {e}"))?;

    // Warn if backup exceeds 5GB — may indicate bloated site or logs in webroot
    const BACKUP_SIZE_WARN: u64 = 5 * 1024 * 1024 * 1024;
    if meta.len() > BACKUP_SIZE_WARN {
        tracing::warn!(
            "Backup for {domain} is very large: {:.2} GB ({filename}). Consider cleaning up the site directory.",
            meta.len() as f64 / (1024.0 * 1024.0 * 1024.0)
        );
    }

    // Feature 13: Compute SHA256 hash of the backup file for integrity chain
    let sha256 = compute_file_sha256(filepath_str).await;

    tracing::info!(
        "Backup created: {filename} ({} bytes, hash: {}, databases: {} included / {} failed)",
        meta.len(),
        sha256.as_deref().unwrap_or("N/A"),
        databases_included.len(),
        databases_failed.len()
    );

    Ok(BackupInfo {
        filename,
        size_bytes: meta.len(),
        created_at: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        sha256,
        databases_included,
        databases_failed,
        ..Default::default()
    })
}

/// Compute SHA256 hash of a file (for backup integrity chain).
/// Shared by site / database / volume backup paths.
pub(crate) async fn compute_file_sha256(path: &str) -> Option<String> {
    let output = safe_command("sha256sum")
        .arg(path)
        .output()
        .await
        .ok()?;
    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        Some(stdout.split_whitespace().next()?.to_string())
    } else {
        None
    }
}

/// List backups for a domain.
pub fn list_backups(domain: &str) -> Result<Vec<BackupInfo>, String> {
    let dir = backup_dir(domain);
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut backups = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("Read dir error: {e}"))? {
        let entry = entry.map_err(|e| format!("Entry error: {e}"))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".tar.gz") {
            continue;
        }
        let meta = entry.metadata().ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let created = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(|t| {
                let dt: chrono::DateTime<chrono::Utc> = t.into();
                dt.format("%Y-%m-%d %H:%M:%S").to_string()
            })
            .unwrap_or_default();

        backups.push(BackupInfo {
            filename: name,
            size_bytes: size,
            created_at: created,
            sha256: None,
            databases_included: Vec::new(),
            databases_failed: Vec::new(),
            ..Default::default()
        });
    }

    backups.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(backups)
}

/// Extract the DockPanel payload out of an archive into `stage`, if it has one.
///
/// Returns `Ok(None)` for an archive that predates the payload (every archive
/// made before v2.34.0) — that is a normal, expected shape, not an error.
async fn extract_payload(archive: &str, stage: &Path) -> Result<Option<Manifest>, String> {
    let stage_str = stage
        .to_str()
        .ok_or_else(|| "Invalid staging path encoding".to_string())?;

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        safe_command("tar")
            .args([
                "xzf", archive,
                "--no-same-owner", "--no-same-permissions",
                "-C", stage_str,
                PAYLOAD_DIR,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Reading backup payload timed out (5 minutes)".to_string())?
    .map_err(|e| format!("Failed to run tar: {e}"))?;

    let payload_dir = stage.join(PAYLOAD_DIR);
    let manifest_path = payload_dir.join("manifest.json");

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // GNU tar's way of saying "this archive simply doesn't have that member".
        if stderr.contains("Not found in archive") || stderr.contains("not found in archive") {
            return Ok(None);
        }
        return Err(format!("Failed to read backup payload: {stderr}"));
    }

    // The archive's top-level PAYLOAD_DIR member can itself be a symlink — tar
    // extracts it as asked, with no traversal for tar's own protections to
    // catch, and plain `std::fs` calls below would follow it transparently.
    // Refuse rather than read manifest.json through a link this backup does
    // not own extracting into (same "never follow a symlink here" stance as
    // `secure_tree_at` above).
    if std::fs::symlink_metadata(&payload_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "Backup payload '{PAYLOAD_DIR}' is a symlink, not a directory — refusing to read it"
        ));
    }

    if !manifest_path.exists() {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read backup manifest: {e}"))?;
    let manifest: Manifest = serde_json::from_str(&raw)
        .map_err(|e| format!("Backup manifest is unreadable: {e}"))?;

    if manifest.schema > MANIFEST_SCHEMA {
        return Err(format!(
            "Backup was made by a newer DockPanel (manifest schema {}, this agent understands {MANIFEST_SCHEMA}). Update this server before restoring it.",
            manifest.schema
        ));
    }

    Ok(Some(manifest))
}

/// `tar` for unpacking into a live site.
///
/// `--no-same-permissions` keeps setuid/setgid bits out of the site, but it also
/// filters every mode through the umask. The agent's own 022 turned a
/// group-writable 660 into 640; with 002 only the world-write bit is dropped.
fn restore_tar() -> tokio::process::Command {
    let mut cmd = safe_command("tar");
    // SAFETY: umask(2) is async-signal-safe and cannot fail.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o002);
            Ok(())
        });
    }
    cmd
}

/// Restore a backup to the site's webroot, and restore any databases the
/// archive carries.
///
/// Files are restored first and databases last: the per-engine restore paths
/// roll back on failure, so a database that fails to load leaves the live data
/// as it was rather than half-overwritten.
pub async fn restore_backup(
    domain: &str,
    filename: &str,
    databases: &[DbSpec],
) -> Result<RestoreReport, String> {
    if !is_safe_filename(filename) {
        return Err("Invalid backup filename".into());
    }

    let filepath = backup_dir(domain).join(filename);
    if !filepath.exists() {
        return Err("Backup file not found".into());
    }

    let site_root = webroot_root().join(domain);
    std::fs::create_dir_all(&site_root)
        .map_err(|e| format!("Failed to create site root: {e}"))?;

    let filepath_str = filepath
        .to_str()
        .ok_or_else(|| "Invalid backup path encoding".to_string())?;
    let site_root_str = site_root
        .to_str()
        .ok_or_else(|| "Invalid site root path encoding".to_string())?;

    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let stage = make_staging(&format!("restore-{domain}-{timestamp}"))?;

    let result = restore_inner(
        domain, filename, filepath_str, site_root_str, &site_root, &stage, databases,
    )
    .await;

    // The staged dumps are the site's data in plaintext — never leave them behind.
    let _ = std::fs::remove_dir_all(&stage);

    result
}

#[allow(clippy::too_many_arguments)]
async fn restore_inner(
    domain: &str,
    filename: &str,
    filepath_str: &str,
    site_root_str: &str,
    site_root: &Path,
    stage: &Path,
    databases: &[DbSpec],
) -> Result<RestoreReport, String> {
    let mut report = RestoreReport::default();

    // 1. Pull the database payload out FIRST, so it never lands in the webroot.
    let manifest = extract_payload(filepath_str, stage).await?;
    let manifest_dbs = manifest.map(|m| m.databases).unwrap_or_default();
    report.databases_in_archive = manifest_dbs.len();

    // 2. Restore the files. Full overwrite ensures a clean restore;
    //    --no-same-owner prevents uid/gid hijacking. The payload is excluded so
    //    a site restored from a v1 archive does not gain a .dockpanel-backup
    //    directory full of database dumps under its document root.
    let extraction = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        restore_tar()
            .args([
                "xzf", filepath_str,
                "--no-same-owner", "--no-same-permissions",
                "--exclude", PAYLOAD_DIR,
                "--exclude", &format!("{PAYLOAD_DIR}/*"),
                "-C", site_root_str,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    // Before anything can return: a failed or timed-out tar has unpacked too.
    crate::services::sftp_accounts::reclose_site_root(domain).await;

    let output = extraction
    .map_err(|_| "Restore timed out (5 minutes)".to_string())?
    .map_err(|e| format!("Failed to run tar: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Restore failed: {stderr}"));
    }

    // Verify the restore produced a non-empty site directory
    let entries = std::fs::read_dir(site_root).map(|d| d.count()).unwrap_or(0);
    if entries == 0 {
        return Err("Restore completed but site directory is empty".to_string());
    }
    report.files_restored = true;

    // 3. Restore each database the archive carries.
    let db_dir = stage.join(PAYLOAD_DIR).join("db");
    for entry in &manifest_dbs {
        let Some(spec) = databases.iter().find(|s| s.db_name == entry.db_name) else {
            // Two different situations, and telling them apart matters to whoever
            // reads the message: the caller sent no credentials at all (the CLI
            // authenticates to this agent and cannot resolve them), or the site
            // genuinely no longer has that database.
            let error = if databases.is_empty() {
                format!(
                    "this archive contains a dump of '{}', but the caller supplied no database credentials, so it could not be restored",
                    entry.db_name
                )
            } else {
                format!(
                    "the archive contains a dump of '{}' but no such database is attached to this site now; restore it from the Databases page",
                    entry.db_name
                )
            };
            report.databases_failed.push(DbFailure { db_name: entry.db_name.clone(), error });
            continue;
        };

        // `entry.file` comes from `manifest.json` inside the archive being
        // restored — not generated by this agent on the restore path. An
        // absolute or traversal-shaped value makes `PathBuf::join` discard
        // `db_dir` entirely (`Path::join` on an absolute component replaces
        // the base), pointing `dump_path` at an arbitrary file this
        // root-running agent can read. Reject it before joining.
        if entry.file.is_empty()
            || entry.file.contains('/')
            || entry.file.contains("..")
            || Path::new(&entry.file).is_absolute()
        {
            report.databases_failed.push(DbFailure {
                db_name: entry.db_name.clone(),
                error: "the manifest names an unsafe dump filename; refusing to restore it".into(),
            });
            continue;
        }
        let dump_path = db_dir.join(&entry.file);
        if !dump_path.exists() {
            report.databases_failed.push(DbFailure {
                db_name: entry.db_name.clone(),
                error: "the manifest lists this database but its dump is missing from the archive".into(),
            });
            continue;
        }
        let Some(dump_str) = dump_path.to_str() else {
            report.databases_failed.push(DbFailure {
                db_name: entry.db_name.clone(),
                error: "Invalid dump path encoding".into(),
            });
            continue;
        };

        let outcome = if let Some(target) = &spec.remote {
            match target.validate() {
                Ok(()) => crate::services::external_db::restore(
                    target, &spec.db_name, &spec.user, &spec.password, dump_str,
                ).await,
                Err(e) => Err(e),
            }
        } else { match spec.db_type.as_str() {
            "mysql" | "mariadb" => {
                database_backup::restore_mysql(
                    &spec.container_name, &spec.db_name, &spec.user, &spec.password, dump_str,
                ).await
            }
            "postgres" | "postgresql" => {
                database_backup::restore_postgres(
                    &spec.container_name, &spec.db_name, &spec.user, &spec.password, dump_str,
                ).await
            }
            "mongo" | "mongodb" => {
                database_backup::restore_mongo(&spec.container_name, &spec.db_name, dump_str).await
            }
            other => Err(format!("Unsupported database engine '{other}'")),
        } };

        match outcome {
            Ok(()) => report.databases_restored.push(entry.db_name.clone()),
            Err(e) => {
                tracing::error!("Restore for {domain}: database {} failed: {e}", entry.db_name);
                report.databases_failed.push(DbFailure {
                    db_name: entry.db_name.clone(),
                    error: e,
                });
            }
        }
    }

    tracing::info!(
        "Backup restored: {filename} for {domain} ({entries} entries, databases: {} restored / {} failed of {} in archive)",
        report.databases_restored.len(),
        report.databases_failed.len(),
        report.databases_in_archive
    );
    Ok(report)
}

/// List files in a backup archive (max 500 entries).
pub async fn list_backup_files(domain: &str, filename: &str) -> Result<Vec<String>, String> {
    if !is_safe_filename(filename) {
        return Err("Invalid backup filename".into());
    }

    let filepath = backup_dir(domain).join(filename);
    if !filepath.exists() {
        return Err("Backup file not found".into());
    }

    let filepath_str = filepath
        .to_str()
        .ok_or_else(|| "Invalid backup path encoding".to_string())?;

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        safe_command("tar")
            .args(["tzf", filepath_str])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Listing timed out (30s)".to_string())?
    .map_err(|e| format!("Failed to run tar: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Failed to list archive: {stderr}"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let files: Vec<String> = stdout
        .lines()
        .take(500)
        .map(|l| l.to_string())
        .collect();

    Ok(files)
}

/// Restore a single file from a backup archive.
pub async fn restore_single_file(domain: &str, filename: &str, file_path: &str) -> Result<(), String> {
    if !is_safe_filename(filename) {
        return Err("Invalid backup filename".into());
    }

    // Validate file_path: no path traversal, no leading /
    if file_path.is_empty() {
        return Err("File path cannot be empty".into());
    }
    if file_path.contains("..") {
        return Err("File path must not contain '..'".into());
    }
    if file_path.starts_with('/') {
        return Err("File path must not start with '/'".into());
    }
    // Never hand back the database payload through the single-file path: those
    // dumps are the site's entire content in plaintext and the target is a
    // publicly-served document root. Today the archive's payload members carry
    // no `./` prefix while this function always adds one, so tar would not match
    // them anyway — but that is an accident of member naming, and the guard
    // should not depend on it.
    let normalized = file_path.strip_prefix("./").unwrap_or(file_path);
    if normalized == PAYLOAD_DIR || normalized.starts_with(&format!("{PAYLOAD_DIR}/")) {
        return Err(format!(
            "'{PAYLOAD_DIR}' holds this backup's database dumps and cannot be restored into the site directory; restore the whole backup instead"
        ));
    }

    let backup_filepath = backup_dir(domain).join(filename);
    if !backup_filepath.exists() {
        return Err("Backup file not found".into());
    }

    let target = webroot_root().join(domain).to_string_lossy().to_string();
    let backup_str = backup_filepath
        .to_str()
        .ok_or_else(|| "Invalid backup path encoding".to_string())?;

    // Normalize: ensure it starts with ./
    let extract_path = if file_path.starts_with("./") {
        file_path.to_string()
    } else {
        format!("./{file_path}")
    };

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        restore_tar()
            .args(["xzf", backup_str, "--no-same-owner", "--no-same-permissions", "-C", &target, &extract_path])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "Restore timed out (60s)".to_string())?
    .map_err(|e| format!("Failed to run tar: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Single-file restore failed: {stderr}"));
    }

    tracing::info!("Single file restored from {filename}: {file_path} for {domain}");
    Ok(())
}

#[cfg(test)]
mod db_payload_tests {
    use super::*;

    /// Creates `/var/www/<domain>` and removes both it and the backup dir on drop,
    /// so a failing assertion cannot leave state behind on a real box.
    struct TestSite(String);

    impl TestSite {
        fn new(tag: &str) -> Self {
            let domain = format!("dp-pin-{tag}.invalid");
            let root = webroot_root().join(&domain);
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create test site root");
            std::fs::write(root.join("index.html"), b"<h1>marker</h1>").expect("write marker");
            TestSite(domain)
        }
        fn domain(&self) -> &str { &self.0 }
        fn root(&self) -> PathBuf { webroot_root().join(&self.0) }
    }

    impl Drop for TestSite {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.root());
            let _ = std::fs::remove_dir_all(backup_dir(&self.0));
        }
    }

    fn members(archive: &Path) -> String {
        let out = std::process::Command::new("tar")
            .args(["tzf", archive.to_str().unwrap()])
            .output()
            .expect("tar tzf");
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn spec(db_name: &str, db_type: &str) -> DbSpec {
        DbSpec {
            // A container that does not exist, so the dump fails without needing
            // a live database — what is under test is how the failure is REPORTED.
            container_name: format!("dp-pin-absent-{db_name}"),
            db_name: db_name.to_string(),
            db_type: db_type.to_string(),
            user: "pinuser".into(),
            password: "pinpass".into(),
            remote: None,
        }
    }

    /// A site with no databases must produce exactly the archive it always did.
    #[tokio::test]
    async fn no_databases_produces_a_files_only_archive() {
        let site = TestSite::new("nodb");
        let info = create_backup(site.domain(), &[]).await.expect("backup");
        let archive = backup_dir(site.domain()).join(&info.filename);

        let listing = members(&archive);
        assert!(listing.contains("./index.html"), "site files must be in the archive: {listing}");
        assert!(
            !listing.contains(PAYLOAD_DIR),
            "an archive for a site with no databases must carry no payload dir: {listing}"
        );
        assert!(info.databases_included.is_empty());
        assert!(info.databases_failed.is_empty());
    }

    /// A database that cannot be dumped is REPORTED, never silently dropped.
    /// This is the whole thesis of the ship: a backup missing the site's content
    /// must not be indistinguishable from a complete one.
    #[tokio::test]
    async fn a_failed_dump_is_reported_not_swallowed() {
        let site = TestSite::new("faildump");
        let info = create_backup(site.domain(), &[spec("pinmissing", "postgres")])
            .await
            .expect("backup still succeeds for the files");

        assert!(
            info.databases_included.is_empty(),
            "a database that could not be dumped must not be listed as included"
        );
        assert_eq!(info.databases_failed.len(), 1, "the failure must be reported");
        assert_eq!(info.databases_failed[0].db_name, "pinmissing");
        assert!(
            !info.databases_failed[0].error.is_empty(),
            "the report must say WHY the database is missing"
        );
    }

    /// A site that already owns the reserved path is refused rather than shadowed.
    #[tokio::test]
    async fn reserved_path_collision_refuses_the_payload() {
        let site = TestSite::new("collide");
        std::fs::create_dir_all(site.root().join(PAYLOAD_DIR)).expect("collide dir");

        let info = create_backup(site.domain(), &[spec("pincollide", "postgres")])
            .await
            .expect("backup");

        assert_eq!(info.databases_failed.len(), 1);
        assert!(
            info.databases_failed[0].error.contains("reserved"),
            "the collision must be named as the reason: {}",
            info.databases_failed[0].error
        );
    }

    /// Restoring a pre-v2.34.0 archive must still work, and report honestly that
    /// it carried no database.
    #[tokio::test]
    async fn restoring_a_files_only_archive_still_works() {
        let site = TestSite::new("oldarchive");
        let info = create_backup(site.domain(), &[]).await.expect("backup");
        std::fs::remove_file(site.root().join("index.html")).expect("delete marker");

        let report = restore_backup(site.domain(), &info.filename, &[])
            .await
            .expect("restore");

        assert!(report.files_restored);
        assert_eq!(report.databases_in_archive, 0);
        assert!(report.ok(), "a files-only archive restores cleanly");
        assert!(site.root().join("index.html").exists(), "the file marker must come back");
    }

    /// The payload must never be extracted into the document root — the dumps are
    /// the site's entire content in plaintext and the webroot is served publicly.
    /// It must also count as a failure when its database cannot be restored.
    #[tokio::test]
    async fn payload_never_lands_in_the_webroot_and_a_missing_target_fails() {
        let site = TestSite::new("payload");

        // Hand-build a v1 archive: site files plus a payload naming one database.
        let stage = std::env::temp_dir().join("dp-pin-payload-stage");
        let _ = std::fs::remove_dir_all(&stage);
        std::fs::create_dir_all(stage.join(PAYLOAD_DIR).join("db")).expect("stage");
        std::fs::write(stage.join(PAYLOAD_DIR).join("db").join("pinwp.sql.gz"), b"not-a-real-dump")
            .expect("dump");
        let manifest = serde_json::json!({
            "schema": 1, "domain": site.domain(), "created_at": "2026-07-26T00:00:00Z",
            "databases": [{
                "db_name": "pinwp", "db_type": "postgres",
                "file": "pinwp.sql.gz", "size_bytes": 15
            }]
        });
        std::fs::write(
            stage.join(PAYLOAD_DIR).join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        ).expect("manifest");

        std::fs::create_dir_all(backup_dir(site.domain())).expect("backup dir");
        let archive = backup_dir(site.domain()).join("handmade-20260726-000000.tar.gz");
        let status = std::process::Command::new("tar")
            .args([
                "czf", archive.to_str().unwrap(),
                "-C", site.root().to_str().unwrap(), ".",
                "-C", stage.to_str().unwrap(), PAYLOAD_DIR,
            ])
            .status()
            .expect("tar");
        assert!(status.success());
        let _ = std::fs::remove_dir_all(&stage);

        // Restore with NO matching database configured on the site.
        let report = restore_backup(site.domain(), "handmade-20260726-000000.tar.gz", &[])
            .await
            .expect("restore runs");

        assert!(report.files_restored, "files must still be restored");
        assert_eq!(report.databases_in_archive, 1, "the manifest must be read");
        assert_eq!(report.databases_failed.len(), 1, "an unrestorable database is a failure");
        assert!(
            !report.ok(),
            "a restore that could not put the database back is NOT a success"
        );
        assert!(
            !site.root().join(PAYLOAD_DIR).exists(),
            "database dumps must never be extracted into the document root"
        );
    }

    /// The single-file restore extracts an arbitrary member into the document
    /// root. It must refuse the database payload explicitly.
    #[tokio::test]
    async fn single_file_restore_refuses_the_database_payload() {
        let site = TestSite::new("singlefile");
        let info = create_backup(site.domain(), &[]).await.expect("backup");

        for attempt in [
            ".dockpanel-backup/db/x.sql.gz",
            "./.dockpanel-backup/db/x.sql.gz",
            ".dockpanel-backup",
        ] {
            let err = restore_single_file(site.domain(), &info.filename, attempt)
                .await
                .expect_err(&format!("must refuse '{attempt}'"));
            assert!(
                err.contains("database dumps"),
                "refusal must say why, got: {err}"
            );
        }

        // An ordinary file is still restorable.
        restore_single_file(site.domain(), &info.filename, "index.html")
            .await
            .expect("a normal file still restores");
    }

    /// `manifest.json`'s `file` field is attacker-controlled once an archive
    /// exists on disk (it's just JSON inside the tar, no symlink needed) — an
    /// absolute path makes `PathBuf::join` discard `db_dir` entirely and read
    /// straight from the named path. The guard must refuse it before ever
    /// touching that path, not merely fail later trying to read it.
    #[tokio::test]
    async fn restore_refuses_a_manifest_dump_file_that_escapes_db_dir() {
        let site = TestSite::new("unsafedumpfile");

        let stage = std::env::temp_dir().join("dp-pin-unsafefile-stage");
        let _ = std::fs::remove_dir_all(&stage);
        std::fs::create_dir_all(stage.join(PAYLOAD_DIR).join("db")).expect("stage");
        let manifest = serde_json::json!({
            "schema": 1, "domain": site.domain(), "created_at": "2026-07-26T00:00:00Z",
            "databases": [{
                "db_name": "pinunsafe", "db_type": "postgres",
                "file": "/etc/passwd", "size_bytes": 15
            }]
        });
        std::fs::write(
            stage.join(PAYLOAD_DIR).join("manifest.json"),
            serde_json::to_string(&manifest).unwrap(),
        ).expect("manifest");

        std::fs::create_dir_all(backup_dir(site.domain())).expect("backup dir");
        let archive = backup_dir(site.domain()).join("handmade-unsafefile.tar.gz");
        let status = std::process::Command::new("tar")
            .args([
                "czf", archive.to_str().unwrap(),
                "-C", site.root().to_str().unwrap(), ".",
                "-C", stage.to_str().unwrap(), PAYLOAD_DIR,
            ])
            .status()
            .expect("tar");
        assert!(status.success());
        let _ = std::fs::remove_dir_all(&stage);

        let report = restore_backup(site.domain(), "handmade-unsafefile.tar.gz", &[spec("pinunsafe", "postgres")])
            .await
            .expect("restore runs");

        assert!(report.files_restored, "files must still be restored");
        assert_eq!(report.databases_failed.len(), 1, "the unsafe path must be refused");
        assert!(
            report.databases_failed[0].error.contains("unsafe"),
            "refusal must name why, got: {}", report.databases_failed[0].error
        );
    }

    /// The archive's top-level PAYLOAD_DIR member can itself be a symlink —
    /// tar extracts it with no complaint (there is no write-through-an-
    /// obstruction for tar's own default protections to catch, since the
    /// requested member IS the symlink). Plain `std::fs` calls that follow
    /// would then read a manifest through it. `extract_payload` must refuse.
    #[tokio::test]
    async fn extract_payload_refuses_when_the_payload_member_is_a_symlink() {
        let tag = uuid::Uuid::new_v4();
        let outside = std::env::temp_dir().join(format!("dp-pin-payload-target-{tag}"));
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("manifest.json"), b"{}").unwrap();

        let archive_src = std::env::temp_dir().join(format!("dp-pin-payload-src-{tag}"));
        std::fs::create_dir_all(&archive_src).unwrap();
        std::os::unix::fs::symlink(&outside, archive_src.join(PAYLOAD_DIR)).unwrap();

        let archive = std::env::temp_dir().join(format!("dp-pin-payload-{tag}.tar.gz"));
        let status = std::process::Command::new("tar")
            .args(["czf", archive.to_str().unwrap(), "-C", archive_src.to_str().unwrap(), PAYLOAD_DIR])
            .status()
            .expect("tar");
        assert!(status.success());

        let stage = std::env::temp_dir().join(format!("dp-pin-payload-stage-{tag}"));
        std::fs::create_dir_all(&stage).unwrap();

        let result = extract_payload(archive.to_str().unwrap(), &stage).await;

        assert!(result.is_err(), "must refuse a symlinked payload member");
        assert!(
            result.as_ref().unwrap_err().contains("symlink"),
            "refusal must name why, got: {result:?}"
        );

        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&archive_src);
        let _ = std::fs::remove_file(&archive);
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[test]
    fn report_ok_requires_both_halves() {
        let mut r = RestoreReport { files_restored: true, ..Default::default() };
        assert!(r.ok());
        r.databases_failed.push(DbFailure { db_name: "x".into(), error: "boom".into() });
        assert!(!r.ok(), "files restored + database failed is a FAILURE");
        let r2 = RestoreReport { files_restored: false, ..Default::default() };
        assert!(!r2.ok());
    }

    /// A group-writable file came back from a restore as 640: `tar` filtered the
    /// archived mode through the agent's umask.
    #[tokio::test]
    async fn restore_keeps_group_write() {
        use std::os::unix::fs::PermissionsExt;
        let site = TestSite::new("restore-modes");
        let domain = site.domain();
        let file = site.root().join("public/shared.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "x").unwrap();
        let set = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
        let mode = || std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777;
        set(0o660);
        let backup = create_backup(domain, &[]).await.expect("backup");

        set(0o600);
        restore_backup(domain, &backup.filename, &[]).await.expect("restore");
        assert_eq!(mode(), 0o660);

        set(0o600);
        restore_single_file(domain, &backup.filename, "public/shared.txt").await.expect("single");
        assert_eq!(mode(), 0o660);
    }

    #[cfg(unix)]
    #[test]
    fn benign_tar_exit_one_accepts_logs_and_dirs_but_rejects_databases_and_fatal_errors() {
        use std::os::unix::process::ExitStatusExt;
        let root = std::env::temp_dir().join(format!("dp-tar-benign-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("data")).unwrap();
        let mut magic = SQLITE_MAGIC.to_vec();
        magic.extend_from_slice(&[0u8; 100]);
        std::fs::write(root.join("data/store"), &magic).unwrap();

        let exit1 = std::process::ExitStatus::from_raw(1 << 8);
        let exit2 = std::process::ExitStatus::from_raw(2 << 8);

        // Ordinary live logs, sessions, and directory mtime changes are benign
        assert!(is_benign_tar_exit_one(
            exit1,
            "tar: ./database: file changed as we read it\ntar: ./storage/logs/app.log: file changed as we read it\n",
            &root,
        ));
        assert!(is_benign_tar_exit_one(
            exit1,
            "tar: ./storage/sessions/abc: file removed before we read it\n",
            &root,
        ));
        // Any database file (.sqlite, .db, or extensionless magic-header DB) is NOT benign
        assert!(!is_benign_tar_exit_one(
            exit1,
            "tar: ./database/database.sqlite: file changed as we read it\n",
            &root,
        ));
        assert!(!is_benign_tar_exit_one(
            exit1,
            "tar: ./database/app.db: file changed as we read it\n",
            &root,
        ));
        assert!(!is_benign_tar_exit_one(
            exit1,
            "tar: ./data/store: file changed as we read it\n",
            &root,
        ));
        // Fatal errors, exit 2, and empty stderr are rejected
        assert!(!is_benign_tar_exit_one(exit1, "", &root));
        assert!(!is_benign_tar_exit_one(
            exit2,
            "tar: ./storage/logs/app.log: file changed as we read it\n",
            &root,
        ));
        assert!(!is_benign_tar_exit_one(
            exit1,
            "tar: ./storage/logs/app.log: file changed as we read it\ntar: ./secret: Cannot open: Permission denied\n",
            &root,
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn find_sqlite_files_detects_by_magic_header_including_db_and_skips_symlinks_and_vendor() {
        let root = std::env::temp_dir().join(format!("dp-sqlite-scan-{}", uuid::Uuid::new_v4()));
        let outside = std::env::temp_dir().join(format!("dp-sqlite-out-{}.db", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("database")).unwrap();
        std::fs::create_dir_all(root.join("vendor/pkg")).unwrap();

        let mut real_header = SQLITE_MAGIC.to_vec();
        real_header.extend_from_slice(&[0u8; 100]);
        std::fs::write(&outside, &real_header).unwrap();
        std::fs::write(root.join("database/database.sqlite"), &real_header).unwrap();
        std::fs::write(root.join("database/app.db"), &real_header).unwrap();
        std::fs::write(root.join("database/extensionless"), &real_header).unwrap();
        std::fs::write(root.join("database/app.db-wal"), &real_header).unwrap();
        std::fs::write(root.join("database/not-a-db.sqlite"), b"plain text longer than 100 bytes............................................................................................").unwrap();
        std::fs::write(root.join("vendor/pkg/test.db"), &real_header).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("database/link.db")).unwrap();

        let found: Vec<PathBuf> = find_sqlite_files(&root)
            .unwrap()
            .into_iter()
            .map(|t| t.rel)
            .collect();
        assert_eq!(
            found,
            vec![
                PathBuf::from("database/app.db"),
                PathBuf::from("database/database.sqlite"),
                PathBuf::from("database/extensionless"),
            ]
        );

        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn copy_untrusted_sqlite_nofollow_preserves_mode_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("dp-nofollow-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut magic = SQLITE_MAGIC.to_vec();
        magic.extend_from_slice(&[0u8; 100]);
        let real = root.join("real.db");
        std::fs::write(&real, &magic).unwrap();

        // Regular file copies cleanly and preserves 0660 mode
        let dst = root.join("trusted/app.db");
        copy_untrusted_sqlite_nofollow(&real, &dst, 0o660).unwrap();
        let mode = std::fs::symlink_metadata(&dst).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660, "original database mode 0660 must be preserved");

        // Symlink in untrusted stage is refused
        let link = root.join("evil.db");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = copy_untrusted_sqlite_nofollow(&link, &root.join("trusted/evil.db"), 0o600);
        assert!(err.is_err(), "symlinked snapshot output must be refused");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_snapshot_owner_refuses_root_and_foreign_uid() {
        // Must never run sqlite3 as root (no (0, 0) fallback).
        assert!(validate_snapshot_owner(0, 0, 0, "app.db").is_err());
        assert!(validate_snapshot_owner(33, 0, 0, "app.db").is_err());
        // Root-owned DB inside a site tree must be refused rather than run as root.
        assert!(validate_snapshot_owner(0, 33, 33, "app.db").is_err());
        // Foreign tenant UID (e.g. 999) must be refused instead of adopted.
        assert!(validate_snapshot_owner(999, 33, 33, "app.db").is_err());
        // Expected site owner is accepted.
        assert_eq!(validate_snapshot_owner(33, 33, 33, "app.db").unwrap(), (33, 33));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sqlite_snapshot_ignores_folder_swap_between_scan_and_snapshot() {
        use std::os::unix::fs::symlink;
        if std::process::Command::new("sqlite3")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "dockpanel-backup-swap-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let site = base.join("site");
        let real_dir = site.join("public/data");
        let outside_dir = base.join("outside-uid999");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let real_db = real_dir.join("app.db");
        let outside_db = outside_dir.join("app.db");
        assert!(std::process::Command::new("sqlite3")
            .args([real_db.to_str().unwrap(), "CREATE TABLE t(v TEXT); INSERT INTO t VALUES('REAL_SITE_DATA');"])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("sqlite3")
            .args([outside_db.to_str().unwrap(), "CREATE TABLE t(v TEXT); INSERT INTO t VALUES('FOREIGN_TENANT_SECRET');"])
            .status()
            .unwrap()
            .success());

        // 1. Scan captures open directory handles (O_NOFOLLOW | O_DIRECTORY).
        let targets = find_sqlite_files(&site).expect("scan should find real app.db");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].rel, PathBuf::from("public/data/app.db"));

        // 2. Swap `public/data` for a symlink pointing outside the site tree
        //    between scan and snapshot (exact TOCTOU folder-swap attack).
        let moved_away = base.join("moved-real-data");
        std::fs::rename(&real_dir, &moved_away).unwrap();
        symlink(&outside_dir, &real_dir).unwrap();

        // 3. Snapshot must anchor via the held parent_fd and capture REAL_SITE_DATA,
        //    never following the swapped symlink to FOREIGN_TENANT_SECRET.
        let stage = stage_sqlite_snapshots_with_bin(
            &site,
            &targets,
            &format!("swap-{}", uuid::Uuid::new_v4().simple()),
            "sqlite3",
        )
        .await
        .expect("handle-anchored snapshot should succeed against original inode");

        let staged_db = stage.join("public/data/app.db");
        let out = std::process::Command::new("sqlite3")
            .args([staged_db.to_str().unwrap(), "SELECT v FROM t;"])
            .output()
            .unwrap();
        let val = String::from_utf8_lossy(&out.stdout);
        assert_eq!(val.trim(), "REAL_SITE_DATA");
        assert!(!val.contains("FOREIGN_TENANT_SECRET"));

        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn stage_sqlite_snapshots_fails_loudly_when_sqlite3_is_missing() {
        let root = std::env::temp_dir().join(format!("dp-nosql-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("database")).unwrap();
        let mut magic = SQLITE_MAGIC.to_vec();
        magic.extend_from_slice(&[0u8; 100]);
        std::fs::write(root.join("database/app.db"), &magic).unwrap();

        let targets = find_sqlite_files(&root).unwrap();
        assert_eq!(targets.len(), 1);
        let res = stage_sqlite_snapshots_with_bin(
            &root,
            &targets,
            &format!("test-{}", uuid::Uuid::new_v4()),
            "definitely-nonexistent-sqlite3-binary",
        )
        .await;
        assert!(
            res.is_err(),
            "missing sqlite3 must fail the backup loudly rather than falling back to raw tar"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_scratch_dir_uses_on_disk_var_lib_dockpanel_with_0711_parent_and_0700_run_dir() {
        use std::os::unix::fs::PermissionsExt;

        assert!(
            SQLITE_SCRATCH_ROOT.starts_with("/var/lib/dockpanel/"),
            "production SQLite scratch root must live on disk under /var/lib/dockpanel"
        );
        assert!(
            !SQLITE_SCRATCH_ROOT.starts_with("/tmp"),
            "production SQLite scratch root must never live on /tmp tmpfs"
        );

        let base = std::env::temp_dir().join(format!("dp-scratch-mode-{}", uuid::Uuid::new_v4()));
        let parent = base.join("sqlite-snapshots");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let run_dir = prepare_unpriv_sqlite_scratch_dir(&parent, uid, gid)
            .expect("scratch dir creation should succeed");
        let parent_mode = std::fs::symlink_metadata(&parent).unwrap().permissions().mode() & 0o777;
        let run_mode = std::fs::symlink_metadata(&run_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o711, "scratch parent must be 0711 (traversable, non-listable)");
        assert_eq!(run_mode, 0o700, "per-run scratch dir must be 0700");

        // A symlinked scratch root must be refused.
        let link_root = base.join("symlink-root");
        std::os::unix::fs::symlink(&parent, &link_root).unwrap();
        assert!(
            prepare_unpriv_sqlite_scratch_dir(&link_root, uid, gid).is_err(),
            "symlinked scratch root must be refused"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sqlite_snapshot_handles_apostrophe_glob_chars_and_wal_journal_mode() {
        if std::process::Command::new("sqlite3")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "dockpanel-backup-names-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let data_dir = base.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        let apos_db = data_dir.join("it's.db");
        let glob_db = data_dir.join("a*[1]?.db");
        assert!(std::process::Command::new("sqlite3")
            .args([
                apos_db.to_str().unwrap(),
                "PRAGMA journal_mode=WAL; PRAGMA user_version=42; CREATE TABLE t(v TEXT); INSERT INTO t VALUES('apos_ok');",
            ])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("sqlite3")
            .args([
                glob_db.to_str().unwrap(),
                "CREATE TABLE t(v TEXT); INSERT INTO t VALUES('glob_ok');",
            ])
            .status()
            .unwrap()
            .success());

        let targets = find_sqlite_files(&base).expect("apostrophe and glob DB names should be accepted");
        assert_eq!(targets.len(), 2);

        let stage = stage_sqlite_snapshots_with_bin(
            &base,
            &targets,
            &format!("names-{}", uuid::Uuid::new_v4().simple()),
            "sqlite3",
        )
        .await
        .expect("snapshots for it's.db and a*[1]?.db should succeed");

        let out_apos = std::process::Command::new("sqlite3")
            .args([
                stage.join("data/it's.db").to_str().unwrap(),
                "SELECT v FROM t; PRAGMA user_version; PRAGMA journal_mode;",
            ])
            .output()
            .unwrap();
        let apos_txt = String::from_utf8_lossy(&out_apos.stdout);
        assert!(apos_txt.contains("apos_ok"), "unexpected apos output: {apos_txt}");
        assert!(apos_txt.contains("42"), "user_version must survive VACUUM INTO: {apos_txt}");
        assert!(apos_txt.contains("delete"), "VACUUM INTO writes journal_mode=delete: {apos_txt}");

        let out_glob = std::process::Command::new("sqlite3")
            .args([
                stage.join("data/a*[1]?.db").to_str().unwrap(),
                "SELECT v FROM t;",
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out_glob.stdout).trim(), "glob_ok");

        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn find_sqlite_files_and_open_nofollow_do_not_hang_on_fifo_swap() {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::time::{Duration, Instant};

        let base = std::env::temp_dir().join(format!("dp-fifo-swap-{}", uuid::Uuid::new_v4()));
        let site = base.join("site");
        std::fs::create_dir_all(&site).unwrap();

        let fifo_path = site.join("trap.db");
        let c_fifo = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        // 1. Direct FIFO checks must return immediately (never block for a writer).
        let start = Instant::now();
        assert!(!is_sqlite_file(&fifo_path), "FIFO must never be classified as SQLite");
        assert!(
            copy_untrusted_sqlite_nofollow(&fifo_path, &base.join("out.db"), 0o600).is_err(),
            "FIFO snapshot output must be refused immediately"
        );
        assert!(
            find_sqlite_files(&site).unwrap().is_empty(),
            "FIFO in site tree must be skipped without blocking"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "direct FIFO checks took too long: {:?}",
            start.elapsed()
        );

        // 2. Concurrent swap loop exchanging a real SQLite header file and a FIFO
        //    under the same filename while find_sqlite_files() scans repeatedly.
        let regular_path = base.join("real.db");
        let mut magic = SQLITE_MAGIC.to_vec();
        magic.extend_from_slice(&[0u8; 100]);
        std::fs::write(&regular_path, &magic).unwrap();

        let target_in_site = site.join("racing.db");
        let backup_fifo = base.join("swap.fifo");
        let c_swap_fifo = std::ffi::CString::new(backup_fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_swap_fifo.as_ptr(), 0o600) }, 0);
        std::fs::copy(&regular_path, &target_in_site).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let site_target_bg = target_in_site.clone();
        let fifo_bg = backup_fifo.clone();
        let swapper = std::thread::spawn(move || {
            let mut a = site_target_bg;
            let mut b = fifo_bg;
            let c_a = std::ffi::CString::new(a.as_os_str().as_bytes()).unwrap();
            let c_b = std::ffi::CString::new(b.as_os_str().as_bytes()).unwrap();
            while !stop_bg.load(Ordering::Relaxed) {
                // Use atomic RENAME_EXCHANGE on Linux when available, falling back
                // to two-step rename otherwise.
                #[cfg(target_os = "linux")]
                unsafe {
                    let rc = libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        c_a.as_ptr(),
                        libc::AT_FDCWD,
                        c_b.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    );
                    if rc != 0 {
                        std::mem::swap(&mut a, &mut b);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let tmp = a.with_extension("tmp");
                    let _ = std::fs::rename(&a, &tmp);
                    let _ = std::fs::rename(&b, &a);
                    let _ = std::fs::rename(&tmp, &b);
                }
            }
        });

        let loop_start = Instant::now();
        for _ in 0..200 {
            let _ = find_sqlite_files(&site);
            assert!(
                loop_start.elapsed() < Duration::from_secs(5),
                "find_sqlite_files hung during concurrent FIFO swap loop"
            );
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_stale_sqlite_staging_reclaims_orphans_and_preserves_other_entries() {
        let base = std::env::temp_dir().join(format!("dp-sweep-{}", uuid::Uuid::new_v4()));
        let scratch = base.join("sqlite-snapshots");
        let stage = base.join(".staging");
        std::fs::create_dir_all(scratch.join("dp-sqlite-u-orphaned-1")).unwrap();
        std::fs::write(scratch.join("dp-sqlite-u-orphaned-1/snap.sqlite"), b"stale").unwrap();
        std::fs::create_dir_all(scratch.join("keep-unrelated")).unwrap();

        std::fs::create_dir_all(stage.join("example.com-2026-sqlite")).unwrap();
        std::fs::write(stage.join("example.com-2026-sqlite/app.db"), b"stale").unwrap();
        std::fs::create_dir_all(stage.join("example.com-2026-mysql")).unwrap();

        // Symlink matching the pattern must never be followed or deleted target-side.
        let outside = base.join("outside-keep");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("precious.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, scratch.join("dp-sqlite-u-symlink")).unwrap();

        cleanup_stale_sqlite_staging_at(&scratch, &stage);

        assert!(!scratch.join("dp-sqlite-u-orphaned-1").exists());
        assert!(scratch.join("keep-unrelated").exists());
        assert!(!stage.join("example.com-2026-sqlite").exists());
        assert!(stage.join("example.com-2026-mysql").exists());
        assert!(outside.join("precious.txt").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn make_staging_returns_distinct_dirs_for_identical_tags() {
        let d1 = make_staging("same-second-sqlite").expect("first staging dir");
        let d2 = make_staging("same-second-sqlite").expect("second staging dir");
        assert_ne!(
            d1, d2,
            "identical tags in the same second must never share a staging dir"
        );
        assert!(d1.is_dir() && d2.is_dir());
        assert!(
            d1.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-sqlite"),
            "UUID prefix must preserve the -sqlite suffix for startup orphan cleanup: {}",
            d1.display()
        );
        assert!(
            d2.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-sqlite"),
            "UUID prefix must preserve the -sqlite suffix for startup orphan cleanup: {}",
            d2.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m1 = std::fs::metadata(&d1).unwrap().permissions().mode() & 0o777;
            let m2 = std::fs::metadata(&d2).unwrap().permissions().mode() & 0o777;
            assert_eq!(m1, 0o700);
            assert_eq!(m2, 0o700);
        }
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn next_available_backup_filename_disambiguates_same_second_collisions() {
        let dir = std::env::temp_dir().join(format!("dp-fname-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let first = next_available_backup_filename(&dir, "example.com", "20270101-030048");
        assert_eq!(first, "example.com-20270101-030048.tar.gz");
        assert!(is_safe_filename(&first));

        std::fs::write(dir.join(&first), b"archive-1").unwrap();
        let second = next_available_backup_filename(&dir, "example.com", "20270101-030048");
        assert_eq!(second, "example.com-20270101-030048-2.tar.gz");
        assert!(is_safe_filename(&second));

        std::fs::write(dir.join(&second), b"archive-2").unwrap();
        let third = next_available_backup_filename(&dir, "example.com", "20270101-030048");
        assert_eq!(third, "example.com-20270101-030048-3.tar.gz");
        assert!(is_safe_filename(&third));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_site_backups_serialize_and_produce_distinct_archives() {
        let site = TestSite::new("concurrent-plain");
        let domain = site.domain().to_string();

        let (r1, r2) = tokio::join!(create_backup(&domain, &[]), create_backup(&domain, &[]));
        let info1 = r1.expect("first concurrent backup must succeed");
        let info2 = r2.expect("second concurrent backup must succeed");

        assert_ne!(
            info1.filename, info2.filename,
            "same-second serialized backups must not overwrite each other's archive"
        );
        let a1 = backup_dir(&domain).join(&info1.filename);
        let a2 = backup_dir(&domain).join(&info2.filename);
        assert!(
            a1.is_file() && a2.is_file(),
            "both archives must exist on disk"
        );
        assert!(members(&a1).contains("./index.html"));
        assert!(members(&a2).contains("./index.html"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_site_backups_with_live_sqlite_both_succeed_with_distinct_archives() {
        if std::process::Command::new("sqlite3")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            return;
        }
        let site = TestSite::new("concurrent-sqlite");
        let db_dir = site.root().join("database");
        std::fs::create_dir_all(&db_dir).unwrap();
        let db_path = db_dir.join("database.sqlite");
        assert!(std::process::Command::new("sqlite3")
            .args([
                db_path.to_str().unwrap(),
                "PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items(name) VALUES('alpha'), ('beta');",
            ])
            .status()
            .expect("sqlite3")
            .success());

        let domain = site.domain().to_string();
        let (r1, r2) = tokio::join!(create_backup(&domain, &[]), create_backup(&domain, &[]));
        let info1 = r1.expect("first concurrent SQLite backup must succeed");
        let info2 = r2.expect("second concurrent SQLite backup must succeed");

        assert_ne!(
            info1.filename, info2.filename,
            "same-second serialized backups must not overwrite each other's archive"
        );
        let a1 = backup_dir(&domain).join(&info1.filename);
        let a2 = backup_dir(&domain).join(&info2.filename);
        assert!(
            a1.is_file() && a2.is_file(),
            "both archives must exist on disk"
        );
        assert!(members(&a1).contains("./database/database.sqlite"));
        assert!(members(&a2).contains("./database/database.sqlite"));
    }

    #[tokio::test]
    async fn create_backup_does_not_block_on_whole_site_lock() {
        let site = TestSite::new("nonblocking-site-lock");
        let domain = site.domain().to_string();

        // Simulate an unrelated whole-site operation (nginx/SSL/analytics/alias)
        // holding `lock_site(domain)`. `create_backup` must use its own
        // `backup:{domain}` namespace so neither stalls the other.
        let _site_guard = crate::site_lock::lock_site(&domain).await;
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            create_backup(&domain, &[]),
        )
        .await
        .expect("create_backup must not block on whole-site lock_site(domain)");
        let info = res.expect("backup must succeed while whole-site lock is held");
        assert!(backup_dir(&domain).join(&info.filename).is_file());
    }
}

/// Delete a backup file.
pub fn delete_backup(domain: &str, filename: &str) -> Result<(), String> {
    if !is_safe_filename(filename) {
        return Err("Invalid backup filename".into());
    }

    let filepath = backup_dir(domain).join(filename);
    if !filepath.exists() {
        return Err("Backup file not found".into());
    }

    std::fs::remove_file(&filepath)
        .map_err(|e| format!("Failed to delete backup: {e}"))?;

    tracing::info!("Backup deleted: {filename} for {domain}");
    Ok(())
}
