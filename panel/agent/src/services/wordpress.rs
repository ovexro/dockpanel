use std::process::Stdio;
use crate::services::crontab::{as_site_user, as_web_user};
use crate::safe_cmd::{safe_command, safe_command_sync, safe_command_unsandboxed, site_command};

const WP_CLI: &str = "/usr/local/bin/wp";
const WP_ROOT: &str = "/var/www";

fn site_path(domain: &str) -> Result<String, String> {
    if domain.is_empty() || domain.contains("..") || domain.contains('/')
        || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Invalid domain".to_string());
    }
    Ok(format!("{WP_ROOT}/{domain}/public"))
}

/// Ensure wp-cli is installed at /usr/local/bin/wp.
pub async fn ensure_cli() -> Result<(), String> {
    if std::path::Path::new(WP_CLI).exists() {
        return Ok(());
    }
    // curl writes to /usr/local/bin which isn't in the agent's ReadWritePaths
    // under ProtectSystem=strict — must run unsandboxed.
    let out = safe_command_unsandboxed("curl", &[])
        .args([
            "-sS",
            "-L",
            "-o",
            WP_CLI,
            "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar",
        ])
        .output()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Failed to download wp-cli: {}", stderr.trim()));
    }
    safe_command_unsandboxed("chmod", &[])
        .args(["+x", WP_CLI])
        .output()
        .await
        .ok();
    Ok(())
}

/// Run a wp-cli command, return stdout on success.
/// Uses --skip-plugins --skip-themes by default to prevent RCE from compromised
/// plugins loading PHP during admin operations. Pass skip_safety=false only for
/// commands that explicitly need to interact with plugins/themes (list, activate).
async fn wp(domain: &str, args: &[&str]) -> Result<String, String> {
    wp_inner(domain, args, true).await
}

/// Run a wp-cli command that needs plugin/theme loading (e.g., plugin list, theme list).
async fn wp_with_plugins(domain: &str, args: &[&str]) -> Result<String, String> {
    wp_inner(domain, args, false).await
}

async fn wp_inner(domain: &str, args: &[&str], skip_plugins: bool) -> Result<String, String> {
    let path = site_path(domain)?;
    wp_at_root(&path, args, skip_plugins).await
}

/// wp-cli as the user that owns the site at `root`: it loads the site's `wp-config.php` and, for some
/// verbs, its plugins and themes, all of which the site owner can write.
async fn wp_command(root: &str) -> Result<tokio::process::Command, String> {
    ensure_cli().await?;
    let mut cmd = site_command(root, WP_CLI).map_err(|e| format!("wp-cli: {e}"))?;
    cmd.env("WP_CLI_CACHE_DIR", "/nonexistent");
    Ok(cmd)
}

/// Give the docroot to the site's user before wp-cli writes into it as that user.
async fn hand_to_web_user(path: &str) {
    let _held = crate::services::site_user::hold_path(std::path::Path::new(path)).await;
    let Some(user) = crate::services::site_user::of_path(std::path::Path::new(path)) else {
        return;
    };
    safe_command("chown")
        .args(["-R", &user.owner(), path])
        .output()
        .await
        .ok();
}

/// Run a wp-cli command against an EXPLICIT filesystem root.
///
/// `wp_inner` derives the root from the domain and always lands on `public/`;
/// the vulnerability scanner resolves its own root because a WordPress install
/// is not always under `public/`. It therefore needs this same invocation with
/// a different path — and hand-rolling a second one is exactly what went wrong:
/// that copy shelled out to `php` against a phar under the agent's private
/// tmp — a file nothing in this tree ever writes, and which `PrivateTmp=yes`
/// puts out of reach of anyone who might place one there — and it
/// omitted `--allow-root`, which the agent needs because it runs as root and
/// wp-cli refuses outright without it. Both arms failed, and the scan reported
/// a clean site.
///
/// So: every wp-cli invocation in this crate goes through here. One place
/// decides the binary, `ensure_cli`, `--allow-root` and the skip policy.
pub(crate) async fn wp_at_root(
    root: &str,
    args: &[&str],
    skip_plugins: bool,
) -> Result<String, String> {
    let mut cmd = wp_command(root).await?;
    cmd.args(args)
        .arg("--allow-root")
        .arg(format!("--path={root}"));
    if skip_plugins {
        cmd.arg("--skip-plugins").arg("--skip-themes");
    }
    // This is the crate's single wp-cli choke point (see the doc comment above),
    // so it ran every plugin install, core update and db import unbounded — no
    // timeout at all, and no kill_on_drop either. A hang here (a stalled
    // download, a locked wp_options table) blocked the request forever, and even
    // an upstream cancellation (the connection closing, a future request-level
    // timeout) would have left the wp-cli child running orphaned rather than
    // stopped — the exact "timeout doesn't actually stop the thing" class fixed
    // elsewhere in the agent crate, just never reaching wordpress.rs's own only
    // subprocess entry point.
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "wp-cli timed out".to_string())?
    .map_err(|e| format!("wp-cli error: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(stderr.trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Check if WordPress is installed at the site's document root.
pub fn detect(domain: &str) -> bool {
    match site_path(domain) {
        Ok(path) => std::path::Path::new(&format!("{path}/wp-config.php")).exists(),
        Err(_) => false,
    }
}

/// Get WP version and update availability.
pub async fn info(domain: &str) -> Result<serde_json::Value, String> {
    let version = wp(domain, &["core", "version"]).await?;

    // Check for available updates
    let update_check = wp(domain, &["core", "check-update", "--format=json"])
        .await
        .unwrap_or_default();
    let updates: Vec<serde_json::Value> =
        serde_json::from_str(&update_check).unwrap_or_default();
    let update_available = updates
        .first()
        .and_then(|u| u.get("version").and_then(|v| v.as_str()))
        .map(String::from);

    Ok(serde_json::json!({
        "installed": true,
        "version": version,
        "update_available": update_available,
    }))
}

/// List plugins with status and update info.
/// Note: plugin list requires loading plugins to get accurate status.
pub async fn plugins(domain: &str) -> Result<serde_json::Value, String> {
    let out = wp_with_plugins(domain, &["plugin", "list", "--format=json"]).await?;
    serde_json::from_str(&out).map_err(|e| format!("Parse error: {e}"))
}

/// List themes with status and update info.
/// Note: theme list requires loading themes to get accurate status.
pub async fn themes(domain: &str) -> Result<serde_json::Value, String> {
    let out = wp_with_plugins(domain, &["theme", "list", "--format=json"]).await?;
    serde_json::from_str(&out).map_err(|e| format!("Parse error: {e}"))
}

/// Hand a WordPress tree to the host's PHP-FPM user/group and label standard
/// writable directories (`wp-content`) for SELinux.
async fn chown_wp_tree(path: &str) {
    hand_to_web_user(path).await;
    crate::services::host_env::label_php_writable_dirs(path).await;
}

/// Update WordPress core.
pub async fn update_core(domain: &str) -> Result<String, String> {
    hand_to_web_user(&site_path(domain)?).await;
    let result = wp(domain, &["core", "update"]).await?;
    // Fix ownership after update
    chown_wp_tree(&site_path(domain)?).await;
    Ok(result)
}

/// Update all plugins.
pub async fn update_all_plugins(domain: &str) -> Result<String, String> {
    hand_to_web_user(&site_path(domain)?).await;
    let result = wp(domain, &["plugin", "update", "--all"]).await?;
    chown_wp_tree(&site_path(domain)?).await;
    Ok(result)
}

/// Update all themes.
pub async fn update_all_themes(domain: &str) -> Result<String, String> {
    hand_to_web_user(&site_path(domain)?).await;
    let result = wp(domain, &["theme", "update", "--all"]).await?;
    chown_wp_tree(&site_path(domain)?).await;
    Ok(result)
}

/// Validate a WordPress plugin/theme slug: alphanumeric, hyphens, underscores only.
/// Rejects URLs, flags, and shell metacharacters.
fn is_valid_wp_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && !name.contains("://")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Plugin action: activate, deactivate, update, delete, install.
pub async fn plugin_action(domain: &str, name: &str, action: &str) -> Result<String, String> {
    if !is_valid_wp_slug(name) {
        return Err("Invalid plugin name. Only alphanumeric, hyphens, and underscores allowed.".into());
    }
    hand_to_web_user(&site_path(domain)?).await;
    let result = match action {
        "activate" | "deactivate" | "update" | "delete" => {
            wp(domain, &["plugin", action, name]).await?
        }
        "install" => wp(domain, &["plugin", "install", name]).await?,
        _ => return Err(format!("Unknown action: {action}")),
    };
    if matches!(action, "install" | "update") {
        chown_wp_tree(&site_path(domain)?).await;
    }
    Ok(result)
}

/// Theme action: activate, update, delete, install.
pub async fn theme_action(domain: &str, name: &str, action: &str) -> Result<String, String> {
    if !is_valid_wp_slug(name) {
        return Err("Invalid theme name. Only alphanumeric, hyphens, and underscores allowed.".into());
    }
    hand_to_web_user(&site_path(domain)?).await;
    let result = match action {
        "activate" | "update" | "delete" => wp(domain, &["theme", action, name]).await?,
        "install" => wp(domain, &["theme", "install", name]).await?,
        _ => return Err(format!("Unknown action: {action}")),
    };
    if matches!(action, "install" | "update") {
        chown_wp_tree(&site_path(domain)?).await;
    }
    Ok(result)
}

/// Install WordPress from scratch.
pub async fn install(
    domain: &str,
    url: &str,
    title: &str,
    admin_user: &str,
    admin_pass: &str,
    admin_email: &str,
    db_name: &str,
    db_user: &str,
    db_pass: &str,
    db_host: &str,
) -> Result<String, String> {
    ensure_cli().await?;
    let path = site_path(domain)?;

    // Ensure document root exists before wp-cli tries to write
    tokio::fs::create_dir_all(&path)
        .await
        .map_err(|e| format!("Failed to create site directory {path}: {e}"))?;

    // Download WordPress core files
    hand_to_web_user(&path).await;
    wp(domain, &["core", "download", "--force"]).await?;

    // Create wp-config.php (--skip-plugins --skip-themes for safety)
    //
    // These two calls predate `wp_at_root` — the file's own doc comment on that
    // function is what a hand-rolled second implementation already cost once —
    // and never got folded into it, so they kept its exact pre-fix shape: no
    // timeout, no kill_on_drop. Same fix, applied directly here rather than
    // rerouting through wp_at_root (whose signature assumes --skip-plugins
    // covers both plugins and themes together, which happens to match here, but
    // these two calls carry additional db-credential args wp_at_root's plain
    // `args: &[&str]` already accepts fine — kept separate only to avoid
    // widening this session's diff into a call-site migration).
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        wp_command(&path)
            .await?
            .args([
                "config",
                "create",
                &format!("--dbname={db_name}"),
                &format!("--dbuser={db_user}"),
                &format!("--dbpass={db_pass}"),
                &format!("--dbhost={db_host}"),
                "--skip-plugins",
                "--skip-themes",
                "--allow-root",
                &format!("--path={path}"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "wp config create timed out".to_string())?
    .map_err(|e| format!("wp config create: {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "Config create failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Install WordPress (--skip-plugins --skip-themes for safety)
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        wp_command(&path)
            .await?
            .args([
                "core",
                "install",
                &format!("--url={url}"),
                &format!("--title={title}"),
                &format!("--admin_user={admin_user}"),
                &format!("--admin_password={admin_pass}"),
                &format!("--admin_email={admin_email}"),
                "--skip-plugins",
                "--skip-themes",
                "--allow-root",
                &format!("--path={path}"),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "wp core install timed out".to_string())?
    .map_err(|e| format!("wp core install: {e}"))?;

    if !out.status.success() {
        return Err(format!(
            "Core install failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Fix ownership and SELinux labels
    chown_wp_tree(&path).await;

    // wp-cli's `config create` leaves wp-config.php at the process umask's default
    // (644 here) — tighten to 640, same fix wp_vulnerability.rs's "wp-config-perms"
    // hardening check already applies, but on a POST-INSTALL opt-in pass only.
    // This blocks reads from any OTHER local account on the box; it does not (and
    // via chmod alone cannot) isolate this site from another tenant's own PHP-FPM
    // pool or client-role shell, since every site currently shares the identical
    // www-data:www-data identity — that is the separate, already-tracked
    // per-site-OS-user architecture question (#85), unchanged by this fix.
    safe_command("chmod")
        .args(["640", &format!("{path}/wp-config.php")])
        .output()
        .await
        .ok();

    Ok("WordPress installed successfully".into())
}

/// What happened to a site's stored canonical URL when its certificate landed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalUrlOutcome {
    /// There is no WordPress at this vhost, or its URL is not ours to change.
    Untouched,
    /// `siteurl`/`home` moved from plain HTTP to HTTPS.
    Promoted,
    /// wp-cli refused. The certificate is live and nginx now redirects to it,
    /// but the site still tells every visitor to use HTTP.
    Failed(String),
}

impl CanonicalUrlOutcome {
    pub fn failure(&self) -> Option<&str> {
        match self {
            Self::Failed(e) => Some(e),
            _ => None,
        }
    }
}

/// Decide whether a stored canonical URL should be moved to HTTPS.
///
/// Returns the replacement only when the stored value is exactly the plain-HTTP
/// form of this vhost's own domain — the state DockPanel itself creates when it
/// installs a site before the certificate exists. Any other value (a different
/// host, a sub-path, an already-secure URL) was chosen by the operator and is
/// left alone: promoting it would silently repoint someone's site.
pub fn https_promotion_target(current: &str, domain: &str) -> Option<String> {
    let current = current.trim().trim_end_matches('/');
    let plain = format!("http://{domain}");
    if current.eq_ignore_ascii_case(&plain) {
        Some(format!("https://{domain}"))
    } else {
        None
    }
}

/// Move a WordPress site's canonical URL from HTTP to HTTPS.
///
/// Called once a certificate is in place. A site installed before its
/// certificate is reachable and correct on HTTP, but the moment nginx starts
/// redirecting to HTTPS the stored URL is the thing that decides what every
/// generated link, redirect and asset reference says — so this is what finishes
/// the job, not a cosmetic tidy-up.
pub async fn promote_site_url_to_https(domain: &str) -> CanonicalUrlOutcome {
    if !detect(domain) {
        return CanonicalUrlOutcome::Untouched;
    }
    let mut changed = false;
    for option in ["siteurl", "home"] {
        let current = match wp(domain, &["option", "get", option]).await {
            Ok(v) => v,
            Err(e) => return CanonicalUrlOutcome::Failed(format!("read {option}: {e}")),
        };
        let Some(target) = https_promotion_target(&current, domain) else {
            continue;
        };
        if let Err(e) = wp(domain, &["option", "update", option, &target]).await {
            return CanonicalUrlOutcome::Failed(format!("update {option}: {e}"));
        }
        changed = true;
    }
    if changed {
        CanonicalUrlOutcome::Promoted
    } else {
        CanonicalUrlOutcome::Untouched
    }
}

/// The comment a site's auto-update cron line ends with.
///
/// Compared with [`line_marked_for`], never with `contains`. The marker embeds a
/// domain and sits at the end of the line, so an unanchored test let one site
/// answer for another whose domain merely EXTENDS it: `# wp-auto-update-example.com`
/// is a substring of `# wp-auto-update-example.community`. Toggling auto-update
/// on `example.com`, or simply deleting that site, therefore stripped
/// `example.community`'s line — silently ending core, plugin and theme security
/// updates for a site the actor did not own, with nothing logged against it.
fn auto_update_marker(domain: &str) -> String {
    format!("# wp-auto-update-{domain}")
}

/// Whether `line` is the auto-update cron line carrying exactly `marker`.
fn line_marked_for(line: &str, marker: &str) -> bool {
    line.trim_end().ends_with(marker)
}

/// Set or remove auto-update cron.
pub async fn set_auto_update(domain: &str, enabled: bool) -> Result<(), String> {
    let path = site_path(domain)?;
    let marker = auto_update_marker(domain);
    let update = format!(
        "{WP_CLI} core update --skip-plugins --skip-themes --allow-root --path={path} > /dev/null 2>&1 && \
         {WP_CLI} plugin update --all --skip-plugins --skip-themes --allow-root --path={path} > /dev/null 2>&1 && \
         {WP_CLI} theme update --all --skip-plugins --skip-themes --allow-root --path={path} > /dev/null 2>&1"
    );
    let cron_line = format!("0 3 * * * {} {marker}", as_site_user(Some(domain), &update));
    if enabled {
        hand_to_web_user(&path).await;
    }

    // Get current crontab, FAIL-CLOSED.
    //
    // This used to be `.output().await.map(|o| …stdout…).unwrap_or_default()`,
    // which collapsed two different things into the same empty string: a spawn
    // failure (swallowed by `unwrap_or_default`) and a non-zero exit (the `map`
    // never looked at `o.status`). Either one produced `""`, and the twenty lines
    // below then hand `""` straight back to `crontab -` as root's COMPLETE new
    // content — so a transient failure here rewrote root's entire crontab, every
    // tenant's jobs and every system entry, down to at most this one WordPress
    // line. Reached from an ordinary authenticated request naming ONE site.
    let _crontab = crate::services::crontab::CRONTAB_LOCK.lock().await;
    let current = crate::services::crontab::read_crontab().await?;

    // Remove existing auto-update line for this domain — and ONLY this domain.
    let filtered: Vec<&str> = current
        .lines()
        .filter(|l| !line_marked_for(l, &marker))
        .collect();

    let mut new_crontab = filtered.join("\n");
    if !new_crontab.ends_with('\n') && !new_crontab.is_empty() {
        new_crontab.push('\n');
    }

    if enabled {
        new_crontab.push_str(&cron_line);
        new_crontab.push('\n');
    }

    crate::services::crontab::write_crontab(&new_crontab).await
}

/// An auto-update line written by an earlier version runs wp-cli as root.
/// `None` when the line is not one of those.
fn rewrapped_auto_update_line(line: &str) -> Option<String> {
    let (body, marker) = line.trim_end().split_once("# wp-auto-update-")?;
    if body.starts_with("0 3 * * * setpriv ") {
        return None;
    }
    let command = body.strip_prefix("0 3 * * * ")?.trim_end();
    command
        .starts_with(WP_CLI)
        .then(|| format!("0 3 * * * {} # wp-auto-update-{marker}", as_web_user(command)))
}

/// The same auto-update line, running as `domain`'s current user. `None` when
/// the line is not that site's, or already does.
fn auto_update_line_for(line: &str, domain: &str, user: &str, group: &str) -> Option<String> {
    if !line_marked_for(line, &auto_update_marker(domain)) {
        return None;
    }
    let (head, tail) = line.split_once("setpriv --reuid=")?;
    let (_, rest) = tail.split_once(" --clear-groups ")?;
    let new = format!("{head}setpriv --reuid={user} --regid={group} --clear-groups {rest}");
    (new != line).then_some(new)
}

/// An auto-update line renamed with its site: the marker and the `--path=`.
fn renamed_auto_update_line(line: &str, old: &str, new: &str) -> Option<String> {
    let marker = auto_update_marker(old);
    if !line_marked_for(line, &marker) {
        return None;
    }
    let body = line.trim_end().strip_suffix(&marker)?;
    let body = body.replace(&format!("/var/www/{old}/"), &format!("/var/www/{new}/"));
    Some(format!("{body}{}", auto_update_marker(new)))
}

async fn edit_crontab(edit: impl Fn(&str) -> Option<String>) -> Result<usize, String> {
    let _crontab = crate::services::crontab::CRONTAB_LOCK.lock().await;
    let current = crate::services::crontab::read_crontab().await?;
    let mut changed = 0;
    let lines: Vec<String> = current
        .lines()
        .map(|line| match edit(line) {
            Some(new) => {
                changed += 1;
                new
            }
            None => line.to_string(),
        })
        .collect();
    if changed > 0 {
        crate::services::crontab::write_crontab(&lines.join("\n")).await?;
    }
    Ok(changed)
}

/// Make `domain`'s auto-update line run as whoever owns the site now: called
/// when SFTP is switched on or off.
pub async fn resync_auto_update_user(domain: &str) -> Result<usize, String> {
    let Some(user) = crate::services::site_user::of(domain) else {
        return Ok(0);
    };
    edit_crontab(|line| auto_update_line_for(line, domain, &user.name, &user.group)).await
}

/// Carry a renamed site's auto-update line to its new name.
pub async fn rename_auto_update_line(old: &str, new: &str) -> Result<usize, String> {
    edit_crontab(|line| renamed_auto_update_line(line, old, new)).await
}

/// Run at agent start: move existing auto-update lines off root, and an SFTP
/// site's line onto its own account.
pub async fn migrate_auto_update_lines() -> Result<usize, String> {
    edit_crontab(|line| {
        let unrooted = rewrapped_auto_update_line(line);
        let current = unrooted.as_deref().unwrap_or(line);
        let owned = current
            .split_once("# wp-auto-update-")
            .map(|(_, domain)| domain.trim_end())
            .and_then(|domain| {
                let user = crate::services::site_user::of(domain).filter(|u| u.dedicated)?;
                auto_update_line_for(current, domain, &user.name, &user.group)
            });
        owned.or(unrooted)
    })
    .await
}

/// Check if auto-update cron is enabled for a domain.
///
/// Line-anchored for the same reason the removal is: the unanchored form
/// reported `example.com` as enabled off `example.community`'s line, and
/// `delete_site` used that answer to decide whether to run the strip — so the
/// mis-read and the destructive act were the same bug twice.
pub fn is_auto_update_enabled(domain: &str) -> bool {
    let marker = auto_update_marker(domain);
    safe_command_sync("crontab")
        .args(["-l", "-u", "root"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| line_marked_for(l, &marker))
        })
        .unwrap_or(false)
}

/// Create a pre-update snapshot (files + DB) for rollback.
pub async fn create_update_snapshot(domain: &str) -> Result<String, String> {
    let _path = site_path(domain)?;
    let snapshot_dir = format!("/var/backups/dockpanel/wp-snapshots/{domain}");
    std::fs::create_dir_all(&snapshot_dir)
        .map_err(|e| format!("Create snapshot dir: {e}"))?;

    let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let snapshot_path = format!("{snapshot_dir}/pre-update-{timestamp}.tar.gz");

    // Tar the site directory
    let tar = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        safe_command("tar")
            .args(["czf", &snapshot_path, "-C", "/var/www", &format!("{domain}/public")])
            .kill_on_drop(true)
            .output()
    ).await
        .map_err(|_| "Snapshot tar timed out".to_string())?
        .map_err(|e| format!("Snapshot tar: {e}"))?;

    if !tar.status.success() {
        let stderr = String::from_utf8_lossy(&tar.stderr);
        return Err(format!("Snapshot failed: {}", stderr.chars().take(200).collect::<String>()));
    }

    // DB dump if WordPress has a database
    let db_name_output = wp(domain, &["config", "get", "DB_NAME"]).await.unwrap_or_default();
    let db_name = db_name_output.trim();
    if !db_name.is_empty() {
        // The snapshot folder is root's: root opens the file, wp-cli only
        // writes to the descriptor.
        let db_path = format!("{snapshot_dir}/pre-update-{timestamp}.sql");
        if let Err(e) = export_database(domain, &db_path).await {
            tracing::warn!("WP snapshot for {domain}: database export failed: {e}");
            std::fs::remove_file(&db_path).ok();
        }
    }

    // Cleanup old snapshots (keep last 5)
    if let Ok(entries) = std::fs::read_dir(&snapshot_dir) {
        let mut files: Vec<_> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tar.gz"))
            .collect();
        files.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
        for old in files.iter().skip(5) {
            std::fs::remove_file(old.path()).ok();
            // Also remove matching .sql
            let sql = old.path().with_extension("").with_extension("sql");
            std::fs::remove_file(sql).ok();
        }
    }

    tracing::info!("WP update snapshot created for {domain}: {snapshot_path}");
    Ok(snapshot_path)
}

async fn export_database(domain: &str, dump: &str) -> Result<(), String> {
    let file = std::fs::File::create(dump).map_err(|e| e.to_string())?;
    run_web_stream(domain, &["db", "export", "-"], Stdio::null(), file.into()).await
}

async fn import_database(domain: &str, dump: &str) -> Result<(), String> {
    let file = std::fs::File::open(dump).map_err(|e| e.to_string())?;
    run_web_stream(domain, &["db", "import", "-"], file.into(), Stdio::null()).await
}

async fn run_web_stream(domain: &str, args: &[&str], stdin: Stdio, stdout: Stdio) -> Result<(), String> {
    let path = site_path(domain)?;
    let child = wp_command(&path)
        .await?
        .args(args)
        .args(["--allow-root", "--skip-plugins", "--skip-themes"])
        .arg(format!("--path={path}"))
        .stdin(stdin)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("wp-cli: {e}"))?;
    let out = tokio::time::timeout(std::time::Duration::from_secs(600), child.wait_with_output())
        .await
        .map_err(|_| "wp-cli timed out".to_string())?
        .map_err(|e| format!("wp-cli: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// Rollback a WordPress site to a snapshot.
pub async fn rollback_from_snapshot(domain: &str, snapshot_path: &str) -> Result<(), String> {
    if !std::path::Path::new(snapshot_path).exists() {
        return Err("Snapshot file not found".to_string());
    }

    // Extract as the site's user: the tree being written over is the tenant's, and
    // a folder swapped for a symlink must not steer a root write elsewhere.
    hand_to_web_user(&format!("/var/www/{domain}/public")).await;
    let archive = std::fs::File::open(snapshot_path).map_err(|e| format!("Rollback: {e}"))?;
    let restore = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        site_command(&format!("/var/www/{domain}"), "tar")
            .map_err(|e| format!("Rollback tar: {e}"))?
            .args(["xzf", "-", "-C", "/var/www"])
            .stdin(archive)
            .kill_on_drop(true)
            .output()
    ).await
        .map_err(|_| "Rollback timed out".to_string())?
        .map_err(|e| format!("Rollback tar: {e}"))?;

    if !restore.status.success() {
        return Err("Rollback tar extraction failed".to_string());
    }

    // Restore DB if SQL dump exists
    let sql_path = snapshot_path.replace(".tar.gz", ".sql");
    if std::path::Path::new(&sql_path).exists() {
        if let Err(e) = import_database(domain, &sql_path).await {
            return Err(format!("Files restored, but the database import failed: {e}"));
        }
    }

    // Fix ownership and SELinux labels
    chown_wp_tree(&format!("/var/www/{domain}/public")).await;

    tracing::info!("WP rollback completed for {domain} from {snapshot_path}");
    Ok(())
}

/// Run a health check on a WordPress site after update.
pub async fn health_check(domain: &str) -> bool {
    // Check if WordPress responds to wp-cli
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        async {
            wp_command(&site_path(domain)?)
                .await?
                .args(["eval", "echo 'OK';", "--skip-plugins", "--skip-themes", "--allow-root",
                       &format!("--path={}", site_path(domain).unwrap_or_default())])
                .kill_on_drop(true)
                .output()
                .await
                .map_err(|e| e.to_string())
        }
    ).await;

    match result {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            out.status.success() && stdout.contains("OK")
        }
        _ => false,
    }
}

/// Update WordPress with snapshot + rollback on failure.
pub async fn update_with_rollback(domain: &str) -> Result<serde_json::Value, String> {
    // Held for the whole snapshot→update→rollback sequence: the snapshot at
    // step 2 is a point-in-time copy of the docroot, and a rollback at step 6
    // restores it unconditionally. Anything else that writes into this
    // site's files while that window is open (hardening, a backup restore, a
    // staging sync) would otherwise be silently discarded by the rollback, or
    // itself discard the update — see site_lock's module doc.
    let _guard = crate::site_lock::lock_site(domain).await;

    let mut log: Vec<String> = Vec::new();

    // 1. Health check before update
    if !health_check(domain).await {
        return Err("Site failed pre-update health check — skipping update".to_string());
    }
    log.push("Pre-update health check: passed".into());

    // 2. Create snapshot
    let snapshot = create_update_snapshot(domain).await?;
    log.push("Snapshot created".into());

    // 3. Get current versions
    let core_before = wp(domain, &["core", "version"]).await.unwrap_or_default().trim().to_string();

    // 4. Run updates
    hand_to_web_user(&site_path(domain)?).await;
    let core_ok = wp(domain, &["core", "update"]).await.is_ok();
    let plugins_ok = wp(domain, &["plugin", "update", "--all"]).await.is_ok();
    let themes_ok = wp(domain, &["theme", "update", "--all"]).await.is_ok();
    log.push(format!("Updates: core={}, plugins={}, themes={}",
        if core_ok { "ok" } else { "failed" },
        if plugins_ok { "ok" } else { "failed" },
        if themes_ok { "ok" } else { "failed" }));

    // 5. Fix ownership and SELinux labels
    chown_wp_tree(&format!("/var/www/{domain}/public")).await;

    // 6. Post-update health check
    let healthy = health_check(domain).await;

    if !healthy {
        log.push("Post-update health check: FAILED — rolling back".into());
        match rollback_from_snapshot(domain, &snapshot).await {
            Ok(()) => {
                log.push("Rollback completed successfully".into());
                tracing::warn!("WP update for {domain} rolled back due to health check failure");
            }
            Err(e) => {
                log.push(format!("Rollback failed: {e}"));
                tracing::error!("WP rollback failed for {domain}: {e}");
            }
        }
    } else {
        log.push("Post-update health check: passed".into());
    }

    let core_after = wp(domain, &["core", "version"]).await.unwrap_or_default().trim().to_string();

    Ok(serde_json::json!({
        "domain": domain,
        "healthy": healthy,
        "rolled_back": !healthy,
        "core_before": core_before,
        "core_after": core_after,
        "snapshot": snapshot,
        "log": log,
    }))
}

#[cfg(test)]
mod canonical_url_tests {
    use super::{auto_update_marker, https_promotion_target, line_marked_for};

    #[test]
    fn promotes_this_vhost_own_plain_http_url() {
        assert_eq!(
            https_promotion_target("http://example.com", "example.com").as_deref(),
            Some("https://example.com")
        );
    }

    #[test]
    fn tolerates_a_trailing_slash_and_odd_casing() {
        // wp-cli prints what is stored, and what is stored has been through
        // however many admin screens and migrations.
        assert!(https_promotion_target("http://example.com/", "example.com").is_some());
        assert!(https_promotion_target("  http://example.com  ", "example.com").is_some());
        assert!(https_promotion_target("HTTP://EXAMPLE.COM", "example.com").is_some());
    }

    #[test]
    fn leaves_an_already_secure_url_alone() {
        assert_eq!(https_promotion_target("https://example.com", "example.com"), None);
    }

    #[test]
    fn never_repoints_a_url_the_operator_chose() {
        // Each of these is a working configuration somebody set on purpose.
        // Rewriting any of them would move a live site to an address the
        // operator never picked — a worse bug than the one being fixed.
        for stored in [
            "http://other-domain.com",       // headless / separate front end
            "http://example.com/blog",       // WordPress in a subdirectory
            "http://www.example.com",        // canonical host is the www one
            "http://sub.example.com",        // a different vhost entirely
            "",                              // nothing stored
        ] {
            assert_eq!(
                https_promotion_target(stored, "example.com"),
                None,
                "must not promote {stored:?}"
            );
        }
    }

    #[test]
    fn a_suffix_lookalike_is_not_this_domain() {
        // The comparison is whole-string, so a domain that merely starts with
        // ours cannot borrow the promotion.
        assert_eq!(
            https_promotion_target("http://example.com.attacker.net", "example.com"),
            None
        );
    }

    /// The prefix-collision that let one site strip another's security updates.
    /// `example.com` and `example.community` are separately registerable, and
    /// the marker sits at the END of the cron line, so the old `contains` test
    /// matched the longer domain's line from the shorter domain's marker.
    #[test]
    fn a_prefix_domain_cannot_match_a_longer_domains_cron_line() {
        let victim = format!(
            "0 3 * * * wp core update --path=/var/www/example.community/public {}",
            auto_update_marker("example.community")
        );
        assert!(line_marked_for(&victim, &auto_update_marker("example.community")));
        assert!(!line_marked_for(&victim, &auto_update_marker("example.com")));
        // The other direction is safe too: a longer marker cannot match a
        // shorter domain's line.
        let short = format!(
            "0 3 * * * wp core update --path=/var/www/a.co/public {}",
            auto_update_marker("a.co")
        );
        assert!(!line_marked_for(&short, &auto_update_marker("a.com")));
    }

    #[test]
    fn trailing_whitespace_does_not_hide_the_marker() {
        let line = format!("0 3 * * * wp core update {}   ", auto_update_marker("a.com"));
        assert!(line_marked_for(&line, &auto_update_marker("a.com")));
    }
}

#[cfg(test)]
mod auto_update_migration_tests {
    use super::*;

    #[test]
    fn only_old_auto_update_lines_are_rewrapped() {
        let old = format!("0 3 * * * {WP_CLI} core update --path=/var/www/a.test/public # wp-auto-update-a.test");
        let new = rewrapped_auto_update_line(&old).unwrap();
        assert!(new.starts_with("0 3 * * * setpriv --reuid=www-data "));
        assert!(new.ends_with("# wp-auto-update-a.test"));
        assert_eq!(rewrapped_auto_update_line(&new), None);
        assert_eq!(rewrapped_auto_update_line("0 3 * * * /root/backup.sh"), None);
    }
}

#[cfg(test)]
mod auto_update_owner_tests {
    use super::{as_web_user, auto_update_line_for, renamed_auto_update_line};

    fn line() -> String {
        let update = "wp core update --path=/var/www/a.test/public";
        format!("0 3 * * * {} # wp-auto-update-a.test", as_web_user(update))
    }

    #[test]
    fn the_line_moves_to_the_sites_user_once() {
        let moved = auto_update_line_for(&line(), "a.test", "sftp30001", "sftpg30001").unwrap();
        assert!(moved.starts_with("0 3 * * * setpriv --reuid=sftp30001 --regid=sftpg30001 --clear-groups -- "));
        assert!(moved.ends_with("--path=/var/www/a.test/public' # wp-auto-update-a.test"));
        assert_eq!(auto_update_line_for(&moved, "a.test", "sftp30001", "sftpg30001"), None);
        assert_eq!(auto_update_line_for(&line(), "test", "sftp30001", "sftpg30001"), None);
    }

    #[test]
    fn a_rename_carries_the_marker_and_the_path() {
        let renamed = renamed_auto_update_line(&line(), "a.test", "b.test").unwrap();
        assert!(renamed.ends_with("--path=/var/www/b.test/public' # wp-auto-update-b.test"));
        assert_eq!(renamed_auto_update_line(&line(), "test", "b.test"), None);
    }
}
