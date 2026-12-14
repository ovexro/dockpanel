//! Host-environment detection and cross-distro primitives shared across the agent.
//!
//! Debian/Ubuntu and RHEL-family systems (AlmaLinux, Rocky, CentOS Stream,
//! Fedora) disagree on five host facts that used to be hardcoded at individual
//! call sites:
//!
//! 1. **SELinux state and labelling** — `/sys/fs/selinux/enforce` exists in
//!    both Enforcing and Permissive modes, and files written outside their
//!    default directory or installed before relabelling need `semanage
//!    fcontext` + `restorecon -RF` (with `chcon` fallback).
//! 2. **CA certificate bundle path** — Debian ships
//!    `/etc/ssl/certs/ca-certificates.crt`, while RHEL-family ships
//!    `/etc/pki/tls/certs/ca-bundle.crt`.
//! 3. **Web / PHP-FPM service accounts and log groups** — `www-data` on
//!    Debian/Ubuntu vs `apache` / `nginx` on RHEL-family.
//! 4. **PHP `conf.d` / `php.d` drop-in directories** — Debian uses
//!    `/etc/php/{ver}/{fpm,cli}/conf.d`, system RPM PHP uses `/etc/php.d`, and
//!    Remi SCL installs use `/etc/opt/remi/php{XY}/php.d`. Writes run through
//!    the unsandboxed escape so the agent unit's `ReadWritePaths` never has to
//!    be widened for distro-specific PHP paths.

use crate::safe_cmd::{safe_command, safe_command_unsandboxed};
use crate::services::files::PinnedDir;
use base64::Engine;
use std::path::{Path, PathBuf};

/// Standard CA bundle paths in preference order across supported distros.
const CA_BUNDLE_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-bundle.crt",
];

/// Fallback CA bundle path when none of [`CA_BUNDLE_CANDIDATES`] exists.
const DEFAULT_CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Shell snippet used inside `systemd-run` to write a PHP ini drop-in
/// atomically to every discovered directory in a single transient unit.
///
/// Base64-encoded payload in `$1` avoids newlines, quotes, `$`, and `%`
/// specifier hazards inside `systemd-run`'s `ExecStart=` handling.
const WRITE_PHP_INI_SCRIPT: &str = r#"b64="$1"; shift; for p in "$@"; do base64 -d <<< "$b64" > "$p.tmp" && chmod 0644 "$p.tmp" && mv -f "$p.tmp" "$p"; done"#;

/// Returns `true` when SELinux is active on this host (both Enforcing and
/// Permissive modes expose `/sys/fs/selinux/enforce`).
pub fn is_selinux_enabled() -> bool {
    is_selinux_enabled_at(Path::new("/sys/fs/selinux/enforce"))
}

fn is_selinux_enabled_at(enforce_path: &Path) -> bool {
    enforce_path.exists()
}

/// Format a Docker bind mount `host:container[:opts]`, adding lowercase `z`
/// (shared `container_file_t` label — never private uppercase `Z`) when
/// SELinux is active. Merges cleanly into existing options (`:ro` -> `:ro,z`)
/// and leaves specs that already declare `z` or `Z` untouched.
pub fn format_docker_bind(host: &str, container_spec: &str) -> String {
    format_docker_bind_for(host, container_spec, is_selinux_enabled())
}

fn format_docker_bind_for(host: &str, container_spec: &str, selinux_enabled: bool) -> String {
    if !selinux_enabled {
        return format!("{host}:{container_spec}");
    }
    if let Some((target, opts)) = container_spec.split_once(':') {
        let has_label = opts.split(',').any(|o| o == "z" || o == "Z");
        if has_label {
            format!("{host}:{container_spec}")
        } else if opts.is_empty() {
            format!("{host}:{target}:z")
        } else {
            format!("{host}:{target}:{opts},z")
        }
    } else {
        format!("{host}:{container_spec}:z")
    }
}

/// Async SELinux check combining the fast `/sys/fs/selinux/enforce` probe with
/// a `selinuxenabled` binary fallback.
async fn selinux_active() -> bool {
    if is_selinux_enabled() {
        return true;
    }
    safe_command("selinuxenabled")
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Record a persistent SELinux `fcontext` rule for `path` (and everything
/// underneath it) and apply it immediately with `restorecon -RF`, falling back
/// to `chcon -R -t` if `semanage`/`restorecon` are unavailable.
///
/// No-op when SELinux is disabled (Debian/Ubuntu or `selinux=0`).
pub async fn selinux_label_path(path: &str, fcontext_type: &str) {
    if !selinux_active().await {
        return;
    }

    if safe_command("semanage")
        .arg("--help")
        .output()
        .await
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        let _ = crate::services::pkg::install_available(&["policycoreutils-python-utils"]).await;
    }

    let spec = format!("{path}(/.*)?");
    let add_out = safe_command_unsandboxed("semanage", &[])
        .args(["fcontext", "-a", "-t", fcontext_type, &spec])
        .output()
        .await;

    match add_out {
        Ok(o) if o.status.success() => {
            tracing::info!("SELinux: {path} recorded as {fcontext_type}");
        }
        Ok(o) => {
            let add_err = String::from_utf8_lossy(&o.stderr);
            // Rule may already exist (e.g. re-install or previous custom type);
            // try modifying it in place so the target type stays accurate.
            let mod_out = safe_command_unsandboxed("semanage", &[])
                .args(["fcontext", "-m", "-t", fcontext_type, &spec])
                .output()
                .await;
            match mod_out {
                Ok(mo) if mo.status.success() => {
                    tracing::info!("SELinux: {path} fcontext updated to {fcontext_type}");
                }
                Ok(mo) => {
                    let mod_err = String::from_utf8_lossy(&mo.stderr);
                    tracing::warn!(
                        "SELinux: could not set fcontext for {path} (-a: {}; -m: {})",
                        add_err.trim(),
                        mod_err.trim()
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "SELinux: semanage -m unavailable ({e}) after -a failed ({})",
                        add_err.trim()
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!("SELinux: semanage unavailable ({e}) — falling back to chcon");
        }
    }

    let restored = safe_command_unsandboxed("restorecon", &[])
        .args(["-RF", path])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !restored {
        let _ = safe_command_unsandboxed("chcon", &[])
            .args(["-R", "-t", fcontext_type, path])
            .output()
            .await;
    }
}

/// Restore default SELinux contexts on every existing path in `paths` via
/// `restorecon -RF`.
///
/// No-op when SELinux is disabled or none of the supplied paths exist.
pub async fn selinux_restorecon(paths: &[&str]) {
    if paths.is_empty() || !selinux_active().await {
        return;
    }

    let existing: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|p| Path::new(p).exists())
        .collect();
    if existing.is_empty() {
        return;
    }

    let out = safe_command_unsandboxed("restorecon", &[])
        .arg("-RF")
        .args(&existing)
        .output()
        .await;

    match out {
        Ok(o) if o.status.success() => {
            tracing::info!("SELinux: restored contexts for {}", existing.join(", "));
        }
        Ok(o) => {
            tracing::warn!(
                "SELinux: restorecon -RF failed for {}: {}",
                existing.join(", "),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Err(e) => {
            tracing::warn!("SELinux: restorecon unavailable ({e})");
        }
    }
}

/// Return the first CA certificate bundle present on this host, defaulting to
/// Debian's `/etc/ssl/certs/ca-certificates.crt`.
pub fn detect_ca_bundle() -> &'static str {
    detect_ca_bundle_from(CA_BUNDLE_CANDIDATES, |p| Path::new(p).exists())
}

fn detect_ca_bundle_from(
    candidates: &[&'static str],
    exists: impl Fn(&str) -> bool,
) -> &'static str {
    for &candidate in candidates {
        if exists(candidate) {
            return candidate;
        }
    }
    DEFAULT_CA_BUNDLE
}

fn user_exists(name: &str) -> bool {
    crate::services::accounts::user_ids(name).is_some()
}

fn group_exists(name: &str) -> bool {
    crate::services::accounts::group_id(name).is_some()
}

/// Resolve the `(user, group)` pair for PHP site trees (`storage/`, `wp-content/`,
/// `.env`, etc.).
///
/// On Debian/Ubuntu both PHP-FPM and Nginx run as `www-data:www-data`. On
/// RHEL-family hosts PHP-FPM runs as `apache` while Nginx runs as `nginx`, so
/// owning sites as `apache:nginx` gives PHP-FPM write access while letting
/// Nginx read/traverse `0640`/`0750` paths without world-readable modes.
pub fn php_site_owner() -> (&'static str, &'static str) {
    resolve_php_site_owner(user_exists, group_exists)
}

fn resolve_php_site_owner(
    has_user: impl Fn(&str) -> bool,
    has_group: impl Fn(&str) -> bool,
) -> (&'static str, &'static str) {
    if has_user("www-data") {
        ("www-data", "www-data")
    } else if has_user("apache") {
        if has_group("nginx") {
            ("apache", "nginx")
        } else {
            ("apache", "apache")
        }
    } else {
        ("nginx", "nginx")
    }
}

/// Resolve the `(user, group)` pair that runs Nginx workers on this host.
pub fn nginx_owner() -> (&'static str, &'static str) {
    resolve_nginx_owner(user_exists)
}

fn resolve_nginx_owner(has_user: impl Fn(&str) -> bool) -> (&'static str, &'static str) {
    if has_user("www-data") {
        ("www-data", "www-data")
    } else {
        ("nginx", "nginx")
    }
}

/// Standard PHP/CMS writable subdirectories relative to a site root that need
/// `httpd_sys_rw_content_t` under SELinux so PHP-FPM / Nginx can write caches,
/// logs, uploads, and SQLite databases without `EACCES`.
const PHP_WRITABLE_SUBDIRS: &[&str] = &[
    "storage",
    "bootstrap/cache",
    "database",
    "wp-content",
    "public/wp-content",
    // Symfony, CodeIgniter, Drupal, Joomla.
    "var",
    "writable",
    "public/sites/default/files",
    "public/administrator/cache",
    "public/administrator/logs",
    "public/cache",
    "public/images",
    "public/media",
    "public/tmp",
];

/// Return existing standard writable subdirectories under `site_dir` without
/// ever following symlinks at `site_dir` or any intermediate component, and
/// confirming each canonical target stays strictly inside `site_dir`.
fn existing_php_writable_dirs(site_dir: &Path) -> Vec<PathBuf> {
    let Ok(root_meta) = std::fs::symlink_metadata(site_dir) else {
        return Vec::new();
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Vec::new();
    }
    let Ok(canon_root) = std::fs::canonicalize(site_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for sub in PHP_WRITABLE_SUBDIRS {
        let mut cur = site_dir.to_path_buf();
        let mut ok = true;
        for comp in Path::new(sub).components() {
            cur.push(comp);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        if let Ok(canon_target) = std::fs::canonicalize(&cur)
            && canon_target.starts_with(&canon_root)
            && canon_target != canon_root
        {
            out.push(cur);
        }
    }
    out
}

const WEBROOT: &str = "/var/www";

/// Open `path`, which must lie under `base`, one folder at a time: a symlink
/// anywhere on the way is an error.
fn pin_under(base: &Path, path: &Path) -> std::io::Result<PinnedDir> {
    let relative = path
        .strip_prefix(base)
        .map_err(|_| std::io::Error::other("outside the web root"))?;
    let mut dir = PinnedDir::open(base)?;
    for part in relative.components() {
        dir = dir.child(part.as_os_str(), false)?;
    }
    Ok(dir)
}

/// Let PHP write a new site's document root where it is not `www-data` (the RHEL
/// family). Only that folder, never the site root, and never through a link: the
/// site's owner can put one in its place.
///
/// It goes to whoever the site's PHP runs as: the site's own account when it has
/// one. This runs on every vhost write, so naming the web user here took the
/// folder away from an SFTP account the moment it was enabled.
pub fn hand_docroot_to_php(docroot: &str) -> std::io::Result<()> {
    if crate::safe_cmd::web_user_name() == "www-data" {
        return Ok(());
    }
    let dir = pin_under(Path::new(WEBROOT), Path::new(docroot))?;
    let (uid, gid) = crate::services::site_user::of_path(Path::new(docroot))
        .ok_or_else(|| std::io::Error::other("no web user"))?
        .ids();
    std::os::unix::fs::chown(dir.proc_path(), Some(uid), Some(gid))
}

/// What [`hand_tree_except_git`] touches under `dir`: every entry except `.git`,
/// and whether a `.git` is there to be locked down. Split out so the rule that
/// matters (the app never receives `.git/config` or `.git/hooks`) is testable
/// without being root.
fn tree_handover_plan(dir: &Path) -> (Vec<PathBuf>, bool) {
    let children = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name() != std::ffi::OsStr::new(".git"))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    (children, dir.join(".git").exists())
}

/// Give a site tree the host's web identity (`www-data` on Debian/Ubuntu,
/// `apache:nginx` on the RHEL family) and keep `.git` root's.
///
/// `.git/config` and `.git/hooks/` are read and executed as root by the next Git
/// Deploy, so handing them to the application would let the application run
/// code as root. Every route that copies or restores a whole site (backup
/// restore, staging clone and sync, migration import, a node/python service
/// start) needs exactly this, and each used to carry its own copy with
/// `www-data:www-data` written in: on the RHEL family that user does not exist,
/// `chown` failed, the result was discarded, and the site came back root-owned.
///
/// Blocking: call from async code through [`hand_tree_except_git_async`].
pub fn hand_tree_except_git(dir: &str) {
    let dir = Path::new(dir.trim_end_matches('/'));
    let owner = match crate::services::site_user::of_path(dir) {
        Some(user) => user.owner(),
        None => {
            tracing::warn!("No user to hand {} to", dir.display());
            return;
        }
    };
    let (children, has_git) = tree_handover_plan(dir);
    for child in children {
        let out = crate::safe_cmd::safe_command_sync("chown")
            .args(["-R", &owner, &child.to_string_lossy()])
            .output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(
                "Could not hand {} to {owner}: {}",
                child.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => tracing::warn!("Could not run chown for {}: {e}", child.display()),
        }
    }
    if has_git {
        let git = dir.join(".git").to_string_lossy().into_owned();
        // The function returns (), so a failure here cannot reach the caller;
        // it must at least be visible: a `.git` still owned by the web user lets
        // that user plant hooks that root's git would run.
        for (cmd, args) in [("chown", ["-R", "root:root"]), ("chmod", ["-R", "go-rwx"])] {
            match crate::safe_cmd::safe_command_sync(cmd).args(args).arg(&git).output() {
                Ok(o) if o.status.success() => {}
                Ok(o) => tracing::warn!(
                    "{cmd} on {git} failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
                Err(e) => tracing::warn!("Could not run {cmd} on {git}: {e}"),
            }
        }
    }
}

/// [`hand_tree_except_git`] for async callers (recursive `chown` on a large site
/// must not hold a runtime worker).
pub async fn hand_tree_except_git_async(dir: &str) {
    let dir = dir.to_string();
    let _ = tokio::task::spawn_blocking(move || hand_tree_except_git(&dir)).await;
}

/// Label existing PHP/Laravel/WordPress writable subdirectories under
/// `site_dir` with `httpd_sys_rw_content_t` when SELinux is active.
///
/// Uses `chcon -R -P -h` directly on symlink-verified directories (milliseconds
/// per deploy, zero symlink traversal, and zero per-site `semanage fcontext`
/// policy-recompilation bloat; a single static wildcard fcontext rule in
/// `setup.sh`/`update.sh` covers full filesystem relabels).
pub async fn label_php_writable_dirs(site_dir: &str) {
    if !selinux_active().await {
        return;
    }

    // Held open until chcon is done: the site's owner can swap a folder for a
    // link between the check and the relabel.
    let pinned: Vec<_> = existing_php_writable_dirs(Path::new(site_dir))
        .iter()
        .filter_map(|d| pin_under(Path::new(WEBROOT), d).ok())
        .collect();
    if pinned.is_empty() {
        return;
    }

    let dir_args: Vec<String> = pinned
        .iter()
        .map(|d| format!("{}/.", d.proc_path().display()))
        .collect();
    let out = safe_command_unsandboxed("chcon", &[])
        .args(["-R", "-P", "-h", "-t", "httpd_sys_rw_content_t"])
        .args(&dir_args)
        .output()
        .await;
    if let Ok(o) = out
        && !o.status.success()
    {
        tracing::warn!(
            "SELinux: chcon httpd_sys_rw_content_t failed for {}: {}",
            dir_args.join(", "),
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
}

/// Resolve the group that web/PHP worker processes belong to for shared log
/// files such as `/var/log/msmtp.log`.
///
/// Prefers `www-data` (Debian/Ubuntu), then `apache` (RHEL-family PHP-FPM),
/// then `nginx`.
pub fn web_log_group() -> &'static str {
    resolve_web_log_group(group_exists)
}

fn resolve_web_log_group(has_group: impl Fn(&str) -> bool) -> &'static str {
    if has_group("www-data") {
        "www-data"
    } else if has_group("apache") {
        "apache"
    } else {
        "nginx"
    }
}

/// Validate a PHP ini drop-in filename (plain basename ending in `.ini`).
fn is_valid_ini_filename(filename: &str) -> bool {
    !filename.is_empty()
        && !filename.starts_with('.')
        && !filename.contains("..")
        && filename.ends_with(".ini")
        && filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Discover genuine PHP ini drop-in directories under `root`.
///
/// Never trusts a bare `/etc/php.d` existence check on its own (an empty
/// pre-created directory would look like an installed RPM PHP). Every family
/// is gated on its corresponding `php.ini` file actually existing:
///
/// - **Debian/Ubuntu**: `/etc/php/{ver}/fpm/conf.d` when `{ver}/fpm/php.ini`
///   exists, `/etc/php/{ver}/cli/conf.d` when `{ver}/cli/php.ini` exists, plus
///   `/etc/php/mods-available` when present as a directory.
/// - **System RPM**: `/etc/php.d` only when `/etc/php.ini` is a file and
///   `/etc/php.d` is a directory.
/// - **Remi SCL**: `/etc/opt/remi/php{XY}/php.d` only when
///   `/etc/opt/remi/php{XY}/php.ini` is a file and `php.d` is a directory.
fn discover_php_ini_dirs_from(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    // 1. Debian/Ubuntu layout under /etc/php
    let deb_php_root = root.join("etc/php");
    if let Ok(entries) = std::fs::read_dir(&deb_php_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "mods-available" {
                dirs.push(path);
                continue;
            }
            for sapi in ["fpm", "cli"] {
                let sapi_dir = path.join(sapi);
                let ini = sapi_dir.join("php.ini");
                let conf_d = sapi_dir.join("conf.d");
                if ini.is_file() && conf_d.is_dir() {
                    dirs.push(conf_d);
                }
            }
        }
    }

    // 2. System RPM PHP layout under /etc/php.d (gated on /etc/php.ini)
    let rpm_php_ini = root.join("etc/php.ini");
    let rpm_php_d = root.join("etc/php.d");
    if rpm_php_ini.is_file() && rpm_php_d.is_dir() {
        dirs.push(rpm_php_d);
    }

    // 3. Remi SCL layout under /etc/opt/remi/php{XY}/php.d (gated on php.ini)
    let remi_root = root.join("etc/opt/remi");
    if let Ok(entries) = std::fs::read_dir(&remi_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with("php") {
                continue;
            }
            let ini = path.join("php.ini");
            let php_d = path.join("php.d");
            if ini.is_file() && php_d.is_dir() {
                dirs.push(php_d);
            }
        }
    }

    dirs.sort();
    dirs.dedup();
    dirs
}

/// Build the `bash` argv (`-c <script> _ <base64> <targets...>`) and target
/// count for a validated PHP ini drop-in across all discovered directories.
fn php_ini_dropin_argv(filename: &str, content: &str) -> Option<(Vec<String>, usize)> {
    if !is_valid_ini_filename(filename) {
        tracing::warn!("Refusing invalid PHP ini drop-in filename: {filename:?}");
        return None;
    }
    if content.contains('\0') {
        tracing::warn!("Refusing PHP ini drop-in {filename} containing NUL byte");
        return None;
    }

    let dirs = discover_php_ini_dirs_from(Path::new("/"));
    if dirs.is_empty() {
        return None;
    }

    let count = dirs.len();
    let encoded = base64::engine::general_purpose::STANDARD.encode(content.as_bytes());
    let mut argv = Vec::with_capacity(count + 4);
    argv.push("-c".to_string());
    argv.push(WRITE_PHP_INI_SCRIPT.to_string());
    argv.push("_".to_string());
    argv.push(encoded);
    for dir in dirs {
        argv.push(dir.join(filename).to_string_lossy().into_owned());
    }
    Some((argv, count))
}

/// The drop-ins named `filename` that hold exactly `content`.
fn php_ini_dropins_matching(root: &Path, filename: &str, content: &str) -> Vec<PathBuf> {
    discover_php_ini_dirs_from(root)
        .into_iter()
        .map(|dir| dir.join(filename))
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|c| c == content))
        .collect()
}

/// Remove the drop-in `filename` from every PHP ini directory where it still
/// holds exactly `content`. Returns how many were removed.
pub async fn remove_php_ini_dropin(filename: &str, content: &str) -> usize {
    if !is_valid_ini_filename(filename) {
        return 0;
    }
    let paths = php_ini_dropins_matching(Path::new("/"), filename, content);
    if paths.is_empty() {
        return 0;
    }
    let mut cmd = safe_command_unsandboxed("rm", &[]);
    cmd.args(["-f", "--"]).args(&paths);
    match cmd.output().await {
        Ok(o) if o.status.success() => paths.len(),
        Ok(o) => {
            tracing::warn!(
                "Failed to remove PHP ini drop-in {filename}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            0
        }
        Err(e) => {
            tracing::warn!("Failed to run rm for PHP ini drop-in {filename}: {e}");
            0
        }
    }
}

fn log_php_ini_write_result(
    filename: &str,
    count: usize,
    result: std::io::Result<std::process::Output>,
) {
    match result {
        Ok(o) if o.status.success() => {
            tracing::info!("Wrote PHP ini drop-in {filename} to {count} director(ies)");
        }
        Ok(o) => {
            tracing::warn!(
                "Failed to write PHP ini drop-in {filename}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Err(e) => {
            tracing::warn!("Failed to execute PHP ini drop-in writer for {filename}: {e}");
        }
    }
}

/// Write a PHP ini drop-in file to every real PHP configuration directory
/// discovered on this host (Debian `/etc/php/*`, RPM `/etc/php.d`, and Remi
/// `/etc/opt/remi/php*/php.d`).
///
/// Runs through `safe_command_unsandboxed` so writing `/etc/php.d` or
/// `/etc/opt/remi/...` succeeds under `ProtectSystem=strict` without widening
/// `ReadWritePaths`.
pub async fn write_php_ini_dropin(filename: &str, content: &str) {
    let Some((argv, count)) = php_ini_dropin_argv(filename, content) else {
        return;
    };

    let mut cmd = safe_command_unsandboxed("bash", &[]);
    cmd.args(&argv);
    log_php_ini_write_result(filename, count, cmd.output().await);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_ca_bundle_picks_first_present_and_falls_back() {
        // Debian/Ubuntu path present
        assert_eq!(
            detect_ca_bundle_from(CA_BUNDLE_CANDIDATES, |p| {
                p == "/etc/ssl/certs/ca-certificates.crt"
            }),
            "/etc/ssl/certs/ca-certificates.crt"
        );
        // RHEL / EL10 path present
        assert_eq!(
            detect_ca_bundle_from(CA_BUNDLE_CANDIDATES, |p| {
                p == "/etc/pki/tls/certs/ca-bundle.crt"
            }),
            "/etc/pki/tls/certs/ca-bundle.crt"
        );
        // Generic third candidate present
        assert_eq!(
            detect_ca_bundle_from(CA_BUNDLE_CANDIDATES, |p| {
                p == "/etc/ssl/certs/ca-bundle.crt"
            }),
            "/etc/ssl/certs/ca-bundle.crt"
        );
        // Nothing present -> default Debian path
        assert_eq!(
            detect_ca_bundle_from(CA_BUNDLE_CANDIDATES, |_| false),
            "/etc/ssl/certs/ca-certificates.crt"
        );
    }

    #[test]
    fn resolve_php_site_owner_and_nginx_owner_follow_distro_precedence() {
        assert_eq!(
            resolve_php_site_owner(|u| u == "www-data", |g| g == "www-data"),
            ("www-data", "www-data")
        );
        assert_eq!(
            resolve_php_site_owner(|u| u == "apache", |g| g == "nginx"),
            ("apache", "nginx")
        );
        assert_eq!(
            resolve_php_site_owner(|u| u == "apache", |_| false),
            ("apache", "apache")
        );
        assert_eq!(
            resolve_php_site_owner(|_| false, |_| false),
            ("nginx", "nginx")
        );
        assert_eq!(resolve_nginx_owner(|u| u == "www-data"), ("www-data", "www-data"));
        assert_eq!(resolve_nginx_owner(|u| u == "apache"), ("nginx", "nginx"));
    }

    #[cfg(unix)]
    #[test]
    fn existing_php_writable_dirs_rejects_symlinks_and_files() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "dockpanel-host-env-php-rw-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let site = base.join("site");
        let outside = base.join("outside-secret");
        std::fs::create_dir_all(site.join("bootstrap/cache")).unwrap();
        std::fs::create_dir_all(site.join("public/wp-content")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // Plant a malicious symlink at `storage` pointing outside the site root.
        symlink(&outside, site.join("storage")).unwrap();
        // Regular file named `database` must be skipped.
        std::fs::write(site.join("database"), "not-a-dir").unwrap();

        let found = existing_php_writable_dirs(&site);
        assert_eq!(
            found,
            vec![site.join("bootstrap/cache"), site.join("public/wp-content")]
        );
        assert!(!found.contains(&site.join("storage")));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn pin_under_refuses_a_link_anywhere_on_the_way() {
        let base = std::env::temp_dir().join(format!("dp-pin-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(base.join("www/site/public")).unwrap();
        std::fs::create_dir_all(base.join("outside/public")).unwrap();
        let web = base.join("www");
        assert!(pin_under(&web, &web.join("site/public")).is_ok());
        assert!(pin_under(&web, &base.join("outside")).is_err());
        std::fs::remove_dir(web.join("site/public")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), web.join("site/public")).unwrap();
        assert!(pin_under(&web, &web.join("site/public")).is_err());
        std::fs::remove_dir(base.join("outside/public")).unwrap();
        std::os::unix::fs::symlink(base.join("outside"), web.join("other")).unwrap();
        assert!(pin_under(&web, &web.join("other")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_web_log_group_follows_distro_precedence() {
        assert_eq!(
            resolve_web_log_group(|g| g == "www-data" || g == "apache"),
            "www-data"
        );
        assert_eq!(resolve_web_log_group(|g| g == "apache"), "apache");
        assert_eq!(resolve_web_log_group(|_| false), "nginx");
    }

    #[test]
    fn ini_filename_validation_rejects_traversal_and_junk() {
        assert!(is_valid_ini_filename("99-msmtp.ini"));
        assert!(is_valid_ini_filename("dockpanel_limits.ini"));

        assert!(!is_valid_ini_filename(""));
        assert!(!is_valid_ini_filename(".hidden.ini"));
        assert!(!is_valid_ini_filename("../escape.ini"));
        assert!(!is_valid_ini_filename("a/b.ini"));
        assert!(!is_valid_ini_filename("a\\b.ini"));
        assert!(!is_valid_ini_filename("99-msmtp.conf"));
        assert!(!is_valid_ini_filename("99-msmtp.ini;rm -rf /"));
        assert!(!is_valid_ini_filename("99-msmtp.ini\n"));
    }

    #[test]
    fn format_docker_bind_merges_shared_z_option_cleanly() {
        assert_eq!(format_docker_bind_for("/h", "/data", false), "/h:/data");
        assert_eq!(format_docker_bind_for("/h", "/data:ro", false), "/h:/data:ro");
        assert_eq!(format_docker_bind_for("/h", "/data", true), "/h:/data:z");
        assert_eq!(format_docker_bind_for("/h", "/data:ro", true), "/h:/data:ro,z");
        assert_eq!(format_docker_bind_for("/h", "/data:ro,z", true), "/h:/data:ro,z");
        assert_eq!(format_docker_bind_for("/h", "/data:Z", true), "/h:/data:Z");
    }

    #[test]
    fn selinux_enabled_probe_tracks_enforce_file_existence() {
        let dir = std::env::temp_dir().join(format!(
            "dockpanel-host-env-selinux-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let enforce = dir.join("enforce");
        assert!(!is_selinux_enabled_at(&enforce));

        // Even "0" (Permissive mode) means SELinux is enabled and labelling matters.
        std::fs::write(&enforce, "0").unwrap();
        assert!(is_selinux_enabled_at(&enforce));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_php_ini_dirs_ignores_bare_dirs_without_php_ini() {
        let root = std::env::temp_dir().join(format!(
            "dockpanel-host-env-php-{}",
            uuid::Uuid::new_v4().simple()
        ));
        // Bare /etc/php.d WITHOUT /etc/php.ini must NOT be selected (pre-created dir trap).
        std::fs::create_dir_all(root.join("etc/php.d")).unwrap();
        // Debian conf.d WITHOUT fpm/php.ini must NOT be selected.
        std::fs::create_dir_all(root.join("etc/php/8.3/fpm/conf.d")).unwrap();
        // Remi php84/php.d WITHOUT php84/php.ini must NOT be selected.
        std::fs::create_dir_all(root.join("etc/opt/remi/php84/php.d")).unwrap();
        // Non-php dir under remi must be ignored even with php.ini.
        std::fs::create_dir_all(root.join("etc/opt/remi/other/php.d")).unwrap();
        std::fs::write(root.join("etc/opt/remi/other/php.ini"), "").unwrap();

        assert!(
            discover_php_ini_dirs_from(&root).is_empty(),
            "empty pre-created PHP dirs without php.ini must be ignored"
        );

        // Now place real php.ini files + Debian mods-available.
        std::fs::write(root.join("etc/php.ini"), "; rpm php").unwrap();
        std::fs::write(root.join("etc/php/8.3/fpm/php.ini"), "; deb fpm").unwrap();
        std::fs::create_dir_all(root.join("etc/php/8.3/cli/conf.d")).unwrap();
        std::fs::write(root.join("etc/php/8.3/cli/php.ini"), "; deb cli").unwrap();
        std::fs::create_dir_all(root.join("etc/php/mods-available")).unwrap();
        std::fs::write(root.join("etc/opt/remi/php84/php.ini"), "; remi 8.4").unwrap();

        let found = discover_php_ini_dirs_from(&root);
        let mut expected = vec![
            root.join("etc/opt/remi/php84/php.d"),
            root.join("etc/php.d"),
            root.join("etc/php/8.3/cli/conf.d"),
            root.join("etc/php/8.3/fpm/conf.d"),
            root.join("etc/php/mods-available"),
        ];
        expected.sort();
        assert_eq!(found, expected);

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod tree_handover_tests {
    use super::tree_handover_plan;

    #[test]
    fn git_is_never_in_the_set_handed_to_the_app() {
        let dir = std::env::temp_dir().join(format!("dockpanel-handover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(dir.join("public")).unwrap();
        std::fs::write(dir.join(".env"), "x").unwrap();
        let (mut kids, has_git) = tree_handover_plan(&dir);
        kids.sort();
        assert!(has_git);
        assert_eq!(kids, vec![dir.join(".env"), dir.join("public")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_directory_is_an_empty_plan() {
        let (kids, has_git) = tree_handover_plan(std::path::Path::new("/nonexistent/dockpanel-x"));
        assert!(kids.is_empty() && !has_git);
    }
}

#[cfg(test)]
mod dropin_removal_tests {
    use super::php_ini_dropins_matching;

    #[test]
    fn only_an_untouched_dropin_is_selected_for_removal() {
        let root = std::env::temp_dir().join(format!("dockpanel-dropin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (version, content) in [("8.2", "ours\n"), ("8.3", "ours\n; edited by hand\n")] {
            let sapi = root.join(format!("etc/php/{version}/fpm"));
            std::fs::create_dir_all(sapi.join("conf.d")).unwrap();
            std::fs::write(sapi.join("php.ini"), "").unwrap();
            std::fs::write(sapi.join("conf.d/99-x.ini"), content).unwrap();
        }
        let found = php_ini_dropins_matching(&root, "99-x.ini", "ours\n");
        assert_eq!(found, vec![root.join("etc/php/8.2/fpm/conf.d/99-x.ini")]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
