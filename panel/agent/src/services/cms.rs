use std::ffi::{OsStr, OsString};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use sha2::{Digest, Sha256};
use crate::safe_cmd::{safe_command, site_command};
use crate::services::files;
use crate::services::nginx::is_placeholder_page;

/// Composer as the Services page installs it, used when present.
const COMPOSER_GLOBAL: &str = "/usr/local/bin/composer";
/// The agent's own copy. Its sandbox cannot write `/usr`, and the web user has
/// to be able to read it without being able to replace it.
const COMPOSER_DIR: &str = "/var/www/.dockpanel-composer";
const SITE_ROOT: &str = "/var/www";
/// Unpack `$argv[1]` into `$argv[2]` with PHP's own ZipArchive: `unzip` is not
/// installed on a minimal server, PHP's zip extension is.
const PHP_UNZIP: &str = "$z = new ZipArchive; exit($z->open($argv[1]) === true && $z->extractTo($argv[2]) ? 0 : 1);";

/// `composer create-project`/`composer require`: full dependency resolution
/// plus a network fetch of every package. The heaviest operation this file runs.
const COMPOSER_TIMEOUT: Duration = Duration::from_secs(300);
/// A CLI installer that does DB writes/migrations (`drush site:install`,
/// Joomla's `installation/joomla.php install`).
const CLI_INSTALL_TIMEOUT: Duration = Duration::from_secs(180);
/// A single network fetch of a package archive.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// A quick local/PHP-CLI operation (`artisan key:generate`, a metadata `curl`).
const QUICK_TIMEOUT: Duration = Duration::from_secs(60);

/// Run a shell command, return stdout on success or stderr on failure.
///
/// `kill_on_drop` matters because of the `timeout` wrapper: without it, a
/// child that outlives `timeout` is not killed when the future is dropped —
/// it orphans, running to completion (or forever) unattended. Same class as
/// the `kill_on_drop`-missing bugs already fixed elsewhere in this project.
async fn run_cmd(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let fut = safe_command(program)
        .args(args)
        .env("HOME", "/root")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let out = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("{program} timed out after {}s", timeout.as_secs()))?
        .map_err(|e| format!("Failed to execute {program}: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        // Some tools (e.g. Joomla CLI) output errors to stdout
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Run a program FROM a site's or a new project's tree (Composer, artisan,
/// drush, Joomla's CLI), as the site's user: none of those files are root's.
async fn run_cmd_in(dir: &str, program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let fut = site_command(dir, program)
        .map_err(|e| format!("Failed to execute {program}: {e}"))?
        .args(args)
        .current_dir(dir)
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let out = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| format!("{program} timed out after {}s", timeout.as_secs()))?
        .map_err(|e| format!("Failed to execute {program}: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Split a `host:port` string into (host, port). Defaults to port 3306.
fn split_host_port(db_host: &str) -> (&str, &str) {
    match db_host.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => (db_host, "3306"),
    }
}

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.contains("..") || domain.contains('/')
        || domain.contains('\\') || domain.contains('\0')
        || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Invalid domain format".to_string());
    }
    Ok(())
}

/// Tighten a freshly written DB-credential file to 640, through the pinned
/// layer: the site's owner can put a link in its place. This closes reads from
/// other local accounts, not from other sites (they share the web user, #85).
async fn secure_credential_file(domain: &str, relative: &str) {
    let result = match files::resolve_safe_path(domain, relative) {
        Ok(file) => files::chmod_existing(&file, 0o640).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        tracing::warn!("Could not tighten {relative} for {domain}: {e}");
    }
}

/// Rewrite one of the new project's env files into `target`, never through a
/// link and keeping it the web user's.
async fn rewrite_env(
    domain: &str,
    source: &str,
    target: &str,
    edit: impl FnOnce(String) -> String,
) -> Result<(), String> {
    let from = files::resolve_safe_path(domain, source)?;
    let content = files::read_file(&from)
        .await
        .map_err(|e| format!("Failed to read {source}: {e}"))?
        .content;
    let to = files::resolve_safe_path(domain, target)?;
    let new_owner = crate::services::site_user::of(domain).map(|u| u.ids());
    let owner = files::WriteAs::Keep { new_owner };
    files::write_file_as(&to, &edit(content), owner)
        .await
        .map_err(|e| format!("Failed to write {target}: {e}"))
}

/// A private folder the web user builds a new project in. The new site's own
/// folder is not empty (Composer refuses it) and is not the web user's to write.
struct Stage(PathBuf);

impl Stage {
    fn new() -> Result<Self, String> {
        let dir = PathBuf::from(format!("{SITE_ROOT}/.dp-build-{:016x}", rand::random::<u64>()));
        let fail = |e: std::io::Error| format!("Failed to prepare the build folder: {e}");
        std::fs::create_dir(&dir).map_err(fail)?;
        let stage = Self(dir);
        let (uid, gid) = files::web_user().ok_or("no web user")?;
        std::fs::set_permissions(&stage.0, Permissions::from_mode(0o700)).map_err(fail)?;
        std::os::unix::fs::chown(&stage.0, Some(uid), Some(gid)).map_err(fail)?;
        Ok(stage)
    }

    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }

    /// Where the project is built.
    fn app(&self) -> String {
        format!("{}/app", self.path())
    }

    /// Run Composer, and with it every script a package brings, as the web user.
    async fn composer(&self, args: &[&str]) -> Result<(), String> {
        let composer = ensure_composer().await?;
        let home = format!("HOME={}", self.path());
        let composer_home = format!("COMPOSER_HOME={}/composer-home", self.path());
        let mut argv = vec![home.as_str(), composer_home.as_str(), "php", composer.as_str()];
        argv.extend_from_slice(args);
        argv.push("--no-interaction");
        run_cmd_in(&self.path(), "env", &argv, COMPOSER_TIMEOUT).await?;
        Ok(())
    }

    async fn create_project(&self, package: &str, extra: &[&str]) -> Result<(), String> {
        let app = self.app();
        let mut args = vec!["create-project", package, app.as_str(), "--prefer-dist"];
        args.extend_from_slice(extra);
        self.composer(&args).await
    }

    /// Move the built project into the site.
    fn publish(&self, domain: &str) -> Result<(), String> {
        let open = || -> std::io::Result<(files::PinnedDir, files::PinnedDir)> {
            let project = files::PinnedDir::open(&self.0)?.child("app", false)?;
            let site = files::PinnedDir::open(Path::new(SITE_ROOT))?.child(domain, true)?;
            Ok((project, site))
        };
        let (project, site) = open().map_err(|e| format!("Failed to open the site folder: {e}"))?;
        let owner = crate::services::site_user::of(domain).ok_or("no web user")?.ids();
        move_project(&project, &site, owner).map_err(|e| format!("Failed to move the project into the site: {e}"))
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!("Could not remove the build folder {}: {e}", self.0.display());
        }
    }
}

fn names_in(dir: &files::PinnedDir) -> std::io::Result<Vec<OsString>> {
    std::fs::read_dir(dir.proc_path())?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect()
}

fn exists(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Move every entry of a built project into the site, merging `public/` with
/// the one the new site already has. Nothing but the panel's own placeholder
/// page is ever replaced, and everything is checked before anything moves.
fn move_project(
    project: &files::PinnedDir,
    site: &files::PinnedDir,
    owner: (u32, u32),
) -> std::io::Result<()> {
    let taken = |name: &OsStr| {
        std::io::Error::other(format!("the site already has {}", name.to_string_lossy()))
    };
    let top: Vec<OsString> = names_in(project)?.into_iter().filter(|n| n != "public").collect();
    for name in &top {
        if exists(&site.entry(name)?)? {
            return Err(taken(name));
        }
    }

    let from = project.child("public", false)?;
    let to = site.child("public", true)?;
    let incoming = names_in(&from)?;
    let mut placeholder = false;
    for name in names_in(&to)? {
        let path = to.entry(&name)?;
        if name == "index.html"
            && std::fs::symlink_metadata(&path)?.is_file()
            && is_placeholder_page(&path)
        {
            placeholder = true;
        } else if name != ".well-known" || incoming.contains(&name) {
            return Err(taken(&Path::new("public").join(&name).into_os_string()));
        }
    }

    if placeholder {
        to.remove("index.html")?;
    }
    for name in &incoming {
        std::fs::rename(from.entry(name)?, to.entry(name)?)?;
    }
    for name in &top {
        std::fs::rename(project.entry(name)?, site.entry(name)?)?;
    }
    std::os::unix::fs::chown(to.proc_path(), Some(owner.0), Some(owner.1))
}

/// Extract the SHA-256 checksum GitHub Releases' own markdown notes publish
/// for one specific package file, from a release's `body` field.
///
/// GitHub does not publish a discrete checksum FILE for release assets the
/// way `getcomposer.org` does for `composer.phar` — Joomla instead documents
/// per-package SHA-256 hashes as a markdown table inside the free-text
/// release notes (stable across the 8 most recent releases sampled,
/// including betas/RCs, at the time this was written). Ties the extraction
/// directly to the exact filename about to be downloaded (rather than a
/// generic "ZIP Archive" label match) so it can't cross-match the sibling
/// "Update Packages" table's own same-labelled ZIP row for a different file.
/// Only the first backtick-delimited token on the SAME line as the filename
/// is considered, since each table row is one line.
fn extract_release_sha256(body: &str, filename: &str) -> Option<String> {
    let idx = body.find(filename)?;
    let after = &body[idx + filename.len()..];
    let line_end = after.find('\n').unwrap_or(after.len());
    let same_line = &after[..line_end];
    let start = same_line.find('`')? + 1;
    let rest = &same_line[start..];
    let end = rest.find('`')?;
    let candidate = &rest[..end];
    (candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| candidate.to_lowercase())
}

/// The Composer to run: the system's, or the agent's own verified copy.
///
/// Verifies the downloaded phar's sha256 against the sidecar Composer itself
/// publishes at the same path (`<url>.sha256`) before it is put in place —
/// a bare `curl` had no integrity check at all. Fails closed: any download,
/// checksum-fetch, or mismatch error removes the (possibly-tampered) phar
/// rather than leaving it in place for a retry to silently reuse.
pub async fn ensure_composer() -> Result<String, String> {
    if Path::new(COMPOSER_GLOBAL).exists() {
        return Ok(COMPOSER_GLOBAL.to_string());
    }
    let phar = format!("{COMPOSER_DIR}/composer.phar");
    if Path::new(&phar).exists() {
        return Ok(phar);
    }
    const COMPOSER_URL: &str = "https://getcomposer.org/download/latest-stable/composer.phar";
    let fail = |e: std::io::Error| format!("Failed to prepare {COMPOSER_DIR}: {e}");
    std::fs::create_dir_all(COMPOSER_DIR).map_err(fail)?;
    std::fs::set_permissions(COMPOSER_DIR, Permissions::from_mode(0o755)).map_err(fail)?;
    let download = format!("{phar}.{:016x}", rand::random::<u64>());

    let fut = safe_command("curl")
        .args(["-sSf", "-L", "-o", &download, COMPOSER_URL])
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(DOWNLOAD_TIMEOUT, fut)
        .await
        .map_err(|_| "Downloading Composer timed out".to_string())?
        .map_err(|e| format!("Download failed: {e}"))?;
    if !out.status.success() {
        tokio::fs::remove_file(&download).await.ok();
        return Err("Failed to download Composer".into());
    }

    let sha_fut = safe_command("curl")
        .args(["-sSf", "-L", &format!("{COMPOSER_URL}.sha256")])
        .kill_on_drop(true)
        .output();
    let sha_out = tokio::time::timeout(QUICK_TIMEOUT, sha_fut)
        .await
        .map_err(|_| "Fetching Composer's checksum timed out".to_string())?
        .map_err(|e| format!("Failed to fetch Composer's checksum: {e}"))?;
    if !sha_out.status.success() {
        tokio::fs::remove_file(&download).await.ok();
        return Err("Failed to fetch Composer's checksum".into());
    }
    let expected = String::from_utf8_lossy(&sha_out.stdout).trim().to_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        tokio::fs::remove_file(&download).await.ok();
        return Err("Composer's checksum response was not a valid sha256 digest".into());
    }

    let phar_bytes = tokio::fs::read(&download)
        .await
        .map_err(|e| format!("Failed to read downloaded Composer: {e}"))?;
    let actual = hex::encode(Sha256::digest(&phar_bytes));
    if actual != expected {
        tokio::fs::remove_file(&download).await.ok();
        return Err(format!(
            "Composer checksum mismatch: expected {expected}, got {actual}"
        ));
    }

    std::fs::set_permissions(&download, Permissions::from_mode(0o755)).map_err(fail)?;
    std::fs::rename(&download, &phar).map_err(fail)?;
    Ok(phar)
}

/// Install Laravel into /var/www/{domain}/.
pub async fn install_laravel(
    domain: &str,
    db_name: &str,
    db_user: &str,
    db_pass: &str,
    db_host: &str,
    title: &str,
) -> Result<String, String> {
    validate_domain(domain)?;
    let site_dir = format!("{SITE_ROOT}/{domain}");

    let stage = Stage::new()?;
    stage.create_project("laravel/laravel", &[]).await?;
    stage.publish(domain)?;

    let (host, port) = split_host_port(db_host);
    let url = format!("https://{domain}");
    rewrite_env(domain, ".env", ".env", |env| {
        [
            ("APP_NAME", title),
            // The example file is for a developer's machine: debug pages show
            // the whole environment to any visitor.
            ("APP_ENV", "production"),
            ("APP_DEBUG", "false"),
            ("APP_URL", url.as_str()),
            ("DB_CONNECTION", "mysql"),
            ("DB_HOST", host),
            ("DB_PORT", port),
            ("DB_DATABASE", db_name),
            ("DB_USERNAME", db_user),
            ("DB_PASSWORD", db_pass),
        ]
        .iter()
        .fold(env, |env, (key, value)| replace_env_line(&env, key, value))
    })
    .await?;
    secure_credential_file(domain, ".env").await;

    // The tree is the site owner's from here on, so artisan runs as the web user.
    run_cmd_in(&site_dir, "php", &["artisan", "migrate", "--force"], CLI_INSTALL_TIMEOUT).await?;

    Ok("Laravel installed successfully".into())
}

/// Install Drupal into /var/www/{domain}/.
pub async fn install_drupal(
    domain: &str,
    db_name: &str,
    db_user: &str,
    db_pass: &str,
    db_host: &str,
    title: &str,
    admin_user: &str,
    admin_pass: &str,
    admin_email: &str,
) -> Result<String, String> {
    validate_domain(domain)?;
    let site_dir = format!("{SITE_ROOT}/{domain}");

    let stage = Stage::new()?;
    stage.create_project("drupal/recommended-project", &["--no-install"]).await?;
    // nginx serves public/, the project template says web/.
    let app = stage.app();
    run_cmd_in(&app, "sed", &["-i", "s#web/#public/#g", "composer.json"], QUICK_TIMEOUT).await?;
    stage
        .composer(&["require", "drush/drush", &format!("--working-dir={app}")])
        .await?;
    stage.publish(domain)?;

    // Run drush site install
    //
    // db_user/db_pass/db_host are validated at the route layer
    // (routes/cms.rs) to reject '#', '/', '?' — the characters proven,
    // empirically against PHP's own parse_url() (which this URL eventually
    // goes through via Drupal's Connection::createConnectionOptionsFromUrl),
    // to either break parsing outright or — worse, for a '#' in the host —
    // silently truncate it into a URL fragment. Percent-encoding was
    // considered and rejected: Drupal's parser never calls
    // urldecode()/rawurldecode() on the parsed components, so an encoded
    // '#'/'/' would reach the database driver as a literal "%23"/"%2F"
    // instead of decoding back to the real credential.
    let db_url = format!("mysql://{db_user}:{db_pass}@{db_host}/{db_name}");
    run_cmd_in(
        &site_dir,
        "php",
        &[
            // Not `vendor/bin/drush`: that is a shell script, which `php` only
            // prints before exiting successfully.
            "vendor/drush/drush/drush.php",
            "site:install",
            "standard",
            &format!("--db-url={db_url}"),
            &format!("--account-name={admin_user}"),
            &format!("--account-pass={admin_pass}"),
            &format!("--account-mail={admin_email}"),
            &format!("--site-name={title}"),
            "-y",
        ],
        CLI_INSTALL_TIMEOUT,
    )
    .await?;

    if !Path::new(&format!("{site_dir}/public/sites/default/settings.php")).is_file() {
        return Err("drush finished without writing settings.php".into());
    }
    secure_credential_file(domain, "public/sites/default/settings.php").await;

    Ok("Drupal installed successfully".into())
}

/// Make `/var/www/{domain}/public` a folder the web user can fill. A symlink in
/// its place is an error, and the ownership change acts on the folder held open.
fn hand_docroot_to_web_user(domain: &str) -> std::io::Result<()> {
    let public = files::PinnedDir::open(std::path::Path::new(SITE_ROOT))?
        .child(domain, true)?
        .child("public", true)?;
    let (uid, gid) = crate::services::site_user::of(domain)
        .ok_or_else(|| std::io::Error::other("no web user"))?
        .ids();
    std::os::unix::fs::chown(public.proc_path(), Some(uid), Some(gid))
}

/// Install Joomla into /var/www/{domain}/public/.
pub async fn install_joomla(
    domain: &str,
    db_name: &str,
    db_user: &str,
    db_pass: &str,
    db_host: &str,
    title: &str,
    admin_user: &str,
    admin_pass: &str,
    admin_email: &str,
) -> Result<String, String> {
    validate_domain(domain)?;
    let public_dir = format!("{SITE_ROOT}/{domain}/public");

    // Create document root. The site's own user may be able to write in the
    // site folder, so `public` must be a real folder, held open while root hands
    // it over; everything after this runs as the web user.
    hand_docroot_to_web_user(domain).map_err(|e| format!("Failed to prepare {public_dir}: {e}"))?;

    // Resolve the latest release via GitHub's Releases API (not the old
    // `-sI` redirect-header trick): the same response carries both the tag
    // AND a SHA-256 table for each package in `body`, needed below since
    // GitHub does not publish a discrete checksum FILE for release assets
    // the way getcomposer.org does for composer.phar.
    let release_json = run_cmd(
        "curl",
        &[
            "-sS",
            "-L",
            "-H",
            "Accept: application/vnd.github+json",
            "https://api.github.com/repos/joomla/joomla-cms/releases/latest",
        ],
        QUICK_TIMEOUT,
    )
    .await?;

    let release: serde_json::Value = serde_json::from_str(&release_json)
        .map_err(|e| format!("Failed to parse Joomla release info: {e}"))?;
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Joomla release info missing tag_name".to_string())?;
    if tag.is_empty()
        || tag.len() > 64
        || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!("Unexpected Joomla release tag format: {tag}"));
    }
    let body = release.get("body").and_then(|v| v.as_str()).unwrap_or("");

    let zip_filename = format!("Joomla_{tag}-Stable-Full_Package.zip");
    let expected_sha = extract_release_sha256(body, &zip_filename).ok_or_else(|| {
        format!("Could not find a published SHA-256 checksum for {zip_filename} in the release notes")
    })?;

    // Download Joomla zip with random suffix to prevent symlink attacks
    let random_suffix: u64 = rand::random();
    let zip_path = format!("/tmp/joomla-{domain}-{random_suffix:016x}.zip");
    let download_url =
        format!("https://github.com/joomla/joomla-cms/releases/download/{tag}/{zip_filename}");
    run_cmd("curl", &["-sL", "-o", &zip_path, &download_url], DOWNLOAD_TIMEOUT).await?;

    // Verify BEFORE extracting — fail closed on any mismatch or read error.
    let zip_bytes = tokio::fs::read(&zip_path)
        .await
        .map_err(|e| format!("Failed to read downloaded Joomla package: {e}"))?;
    let actual_sha = hex::encode(Sha256::digest(&zip_bytes));
    if actual_sha != expected_sha {
        tokio::fs::remove_file(&zip_path).await.ok();
        return Err(format!(
            "Joomla package checksum mismatch: expected {expected_sha}, got {actual_sha}"
        ));
    }
    drop(zip_bytes);

    // Extract, as the web user: a symlink anywhere in the document root must
    // not steer a root write.
    std::fs::set_permissions(&zip_path, Permissions::from_mode(0o644))
        .map_err(|e| format!("Failed to open up the package for extraction: {e}"))?;
    let extracted =
        run_cmd_in(&public_dir, "php", &["-r", PHP_UNZIP, "--", &zip_path, &public_dir], DOWNLOAD_TIMEOUT).await;

    // Clean up zip, whether or not it extracted
    tokio::fs::remove_file(&zip_path).await.ok();
    extracted?;

    // Joomla's CLI runs from the site's tree, so as the web user.
    let install_php = format!("{public_dir}/installation/joomla.php");
    run_cmd_in(
        &public_dir,
        "php",
        &[
            &install_php,
            "install",
            &format!("--site-name={title}"),
            &format!("--admin-user={admin_user}"),
            &format!("--admin-username={admin_user}"),
            &format!("--admin-password={admin_pass}"),
            &format!("--admin-email={admin_email}"),
            "--db-type=mysqli",
            &format!("--db-host={db_host}"),
            &format!("--db-user={db_user}"),
            &format!("--db-pass={db_pass}"),
            &format!("--db-name={db_name}"),
            "--db-prefix=j_",
            "--db-encryption=0",
        ],
        CLI_INSTALL_TIMEOUT,
    )
    .await?;

    // Same as `secure_credential_file`, through the pinned layer.
    if let Ok(config) = files::resolve_safe_path(domain, "public/configuration.php") {
        if let Err(e) = files::chmod_existing(&config, 0o640).await {
            tracing::warn!("Could not tighten configuration.php for {domain}: {e}");
        }
    }

    Ok("Joomla installed successfully".into())
}

/// Install Symfony skeleton into /var/www/{domain}/.
pub async fn install_symfony(domain: &str, title: &str) -> Result<String, String> {
    validate_domain(domain)?;

    let stage = Stage::new()?;
    stage.create_project("symfony/skeleton", &[]).await?;
    stage.publish(domain)?;

    let secret = format!("{:032x}", rand::random::<u128>());
    rewrite_env(domain, ".env", ".env", |env| {
        let env = replace_env_line(&env, "APP_ENV", "prod");
        replace_env_line(&env, "APP_SECRET", &secret)
    })
    .await?;

    // Made on the first request otherwise, too late to be labelled for SELinux.
    let make_var = || -> std::io::Result<()> {
        let var = files::PinnedDir::open(Path::new(SITE_ROOT))?
            .child(domain, false)?
            .child("var", true)?;
        let (uid, gid) = crate::services::site_user::of(domain)
            .ok_or_else(|| std::io::Error::other("no web user"))?
            .ids();
        std::os::unix::fs::chown(var.proc_path(), Some(uid), Some(gid))
    };
    make_var().map_err(|e| format!("Failed to prepare var/: {e}"))?;

    let _ = title; // title noted for future use; Symfony skeleton has no site-name concept

    Ok("Symfony installed successfully".into())
}

/// Install CodeIgniter 4 into /var/www/{domain}/.
pub async fn install_codeigniter(
    domain: &str,
    db_name: &str,
    db_user: &str,
    db_pass: &str,
    db_host: &str,
    title: &str,
) -> Result<String, String> {
    validate_domain(domain)?;

    let stage = Stage::new()?;
    stage.create_project("codeigniter4/appstarter", &[]).await?;
    stage.publish(domain)?;

    let (host, port) = split_host_port(db_host);
    let url = format!("https://{domain}");
    // CodeIgniter ships `env`, with every setting commented out.
    rewrite_env(domain, "env", ".env", |env| {
        [
            ("CI_ENVIRONMENT", "production"),
            ("database.default.hostname", host),
            ("database.default.database", db_name),
            ("database.default.username", db_user),
            ("database.default.password", db_pass),
            ("database.default.DBDriver", "MySQLi"),
            ("database.default.port", port),
            ("app.baseURL", url.as_str()),
        ]
        .iter()
        .fold(env, |env, (key, value)| set_ci_env(&env, key, value))
    })
    .await?;
    secure_credential_file(domain, ".env").await;

    let _ = title; // CI4 has no site-title in env

    Ok("CodeIgniter installed successfully".into())
}

/// Quote a value for a Laravel-style (`vlucas/phpdotenv`) `.env` file so it
/// round-trips byte-for-byte regardless of content.
///
/// Unquoted values are unsafe here for more than the space case this used to
/// guard against: phpdotenv's parser treats a bare `#` as a comment-start
/// with NO whitespace precondition (`EntryParser::processToken`,
/// `UNQUOTED_STATE` → `COMMENT_STATE` on any `#` token), silently truncating
/// everything after it. Double-quoting alone is not sufficient either — a
/// `$` inside a double-quoted value starts variable *interpolation*
/// (`DOUBLE_QUOTED_STATE` → emits with `$var = true`), which phpdotenv
/// resolves against the process environment when the app loads. `\`, `"`,
/// and `$` must all be backslash-escaped for a double-quoted value to be
/// pure-literal in this parser — verified against the real library (`composer
/// require vlucas/phpdotenv`, round-tripping `#`, space, `"`, `'`, `\`, `$`,
/// and all of them combined in one value).
fn quote_laravel_env_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$");
    format!("\"{escaped}\"")
}

/// Replace or add a KEY=value line in a .env file (Laravel-style: KEY=value).
fn replace_env_line(content: &str, key: &str, value: &str) -> String {
    let prefix = format!("{key}=");
    let quoted = quote_laravel_env_value(value);
    let mut found = false;
    let mut lines: Vec<String> = content
        .lines()
        .map(|line| {
            if line.starts_with(&prefix) || line.starts_with(&format!("# {prefix}")) {
                found = true;
                format!("{key}={quoted}")
            } else {
                line.to_string()
            }
        })
        .collect();

    if !found {
        lines.push(format!("{key}={quoted}"));
    }
    let mut result = lines.join("\n");
    if content.ends_with('\n') {
        result.push('\n');
    }
    result
}

/// Quote a value for CodeIgniter 4's OWN `.env` parser (`system/Config/DotEnv.php`
/// — not phpdotenv; CI4 rolls its own, with different escaping rules).
///
/// `sanitizeValue()` accepts, inside a quoted value, only `\\` (a literal
/// backslash) and `\"` (a literal quote) as escapes — its unquoting regex
/// only recognizes those two backslash sequences, so escaping anything else
/// (in particular a `\$`, which phpdotenv WOULD want) desyncs that regex
/// instead of producing a literal `$`. So `$` is deliberately left
/// un-escaped here. That leaves one narrow, unfixable-from-this-side gap:
/// `resolveNestedVariables()` runs unconditionally after unquoting and
/// substitutes any literal `${SOME_VAR}` substring against the process
/// environment, with no way to escape it — CI4 itself provides none. A
/// value that happens to contain that exact substring, for an env var that
/// happens to be set at load time, would be silently rewritten. Given
/// `safe_command`'s child environment is a fixed, minimal set (PATH, HOME,
/// LANG, LC_ALL, DOCKER_CONFIG — nothing password-shaped), this is a
/// theoretical residual, not a practical one; documented rather than
/// silently left unmentioned. Verified against the real parser logic
/// (`sanitizeValue`/`resolveNestedVariables`, pulled from CodeIgniter4's own
/// source) round-tripping `#`, space, `"`, `'`, `\`, and `$`.
fn quote_ci4_env_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Set a CodeIgniter .env value, uncommenting if necessary.
/// CI4 .env lines look like `# database.default.hostname = localhost` (commented) or
/// `database.default.hostname = localhost` (active).
fn set_ci_env(content: &str, key: &str, value: &str) -> String {
    let quoted = quote_ci4_env_value(value);
    let mut found = false;
    let mut lines: Vec<String> = content
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            // Match both commented and uncommented forms
            if trimmed.starts_with(&format!("# {key}"))
                || trimmed.starts_with(&format!("#{key}"))
                || trimmed.starts_with(key)
            {
                // Only match if the key is followed by a space+= or just =
                let after_key = if trimmed.starts_with('#') {
                    trimmed.trim_start_matches('#').trim()
                } else {
                    trimmed
                };
                if after_key.starts_with(key)
                    && after_key[key.len()..]
                        .trim_start()
                        .starts_with('=')
                {
                    found = true;
                    return format!("{key} = {quoted}");
                }
            }
            line.to_string()
        })
        .collect();

    if !found {
        lines.push(format!("{key} = {quoted}"));
    }
    let mut result = lines.join("\n");
    if content.ends_with('\n') {
        result.push('\n');
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::nginx::placeholder_page;

    struct Tree(PathBuf);

    impl Tree {
        fn new(files: &[(&str, &str)]) -> Self {
            let root = std::env::temp_dir().join(format!("dp-cms-{}", uuid::Uuid::new_v4()));
            for dir in ["project/public", "site/public"] {
                std::fs::create_dir_all(root.join(dir)).unwrap();
            }
            for (path, body) in files {
                let path = root.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, body).unwrap();
            }
            Self(root)
        }

        fn publish(&self) -> std::io::Result<()> {
            let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&self.0)?);
            let group = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&self.0)?);
            move_project(
                &files::PinnedDir::open(&self.0.join("project"))?,
                &files::PinnedDir::open(&self.0.join("site"))?,
                (me, group),
            )
        }

        fn read(&self, path: &str) -> Option<String> {
            std::fs::read_to_string(self.0.join(path)).ok()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_new_site_receives_the_project_and_loses_only_the_placeholder() {
        let page = placeholder_page("a.example");
        let tree = Tree::new(&[
            ("project/.env", "A=1"),
            ("project/public/index.php", "<?php"),
            ("site/public/index.html", &page),
            ("site/public/.well-known/x", "token"),
        ]);
        tree.publish().unwrap();
        assert_eq!(tree.read("site/.env").as_deref(), Some("A=1"));
        assert_eq!(tree.read("site/public/index.php").as_deref(), Some("<?php"));
        assert_eq!(tree.read("site/public/.well-known/x").as_deref(), Some("token"));
        assert_eq!(tree.read("site/public/index.html"), None);
    }

    #[test]
    fn content_of_the_sites_own_stops_the_move_before_anything_changes() {
        let page = placeholder_page("a.example");
        for own in ["site/composer.json", "site/public/index.html", "site/public/app.js"] {
            let tree = Tree::new(&[
                ("project/composer.json", "new"),
                ("project/public/index.php", "<?php"),
                (own, "mine"),
            ]);
            if own != "site/public/index.html" {
                std::fs::write(tree.0.join("site/public/index.html"), &page).unwrap();
            }
            assert!(tree.publish().is_err(), "{own}");
            assert_eq!(tree.read(own).as_deref(), Some("mine"));
            assert_eq!(tree.read("site/public/index.php"), None);
            assert!(tree.read("project/composer.json").is_some());
        }
    }

    #[test]
    fn a_link_in_place_of_public_is_refused() {
        let tree = Tree::new(&[("project/public/index.php", "<?php"), ("other/keep", "k")]);
        std::fs::remove_dir(tree.0.join("site/public")).unwrap();
        std::os::unix::fs::symlink(tree.0.join("other"), tree.0.join("site/public")).unwrap();
        assert!(tree.publish().is_err());
        assert_eq!(tree.read("other/index.php"), None);
    }
}
