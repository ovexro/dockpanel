use crate::routes::nginx::SiteConfig;
use std::sync::Arc;
use tera::{Context, Tera};
use crate::safe_cmd::safe_command;

pub struct CmdOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// The directory nginx will actually serve for a site, given its runtime.
///
/// This is not the site directory. Every template renders
/// `root {{ root }}/{{ domain }}/public` for the static and PHP runtimes, and
/// only the runtimes that proxy to a process are served from the site directory
/// itself. It lives here because two callers need the same answer and used to
/// disagree: `put_site` created the `public` subdirectory, while the migration
/// importer copied the imported site's files one level above it and then
/// deleted `public` on its way past — so every import produced a vhost whose
/// document root did not exist.
/// The one sentence that identifies the filler page as ours.
///
/// It is a constant rather than a literal at each site because the page is
/// WRITTEN when a site is created and READ back when a git deploy has to decide
/// whether a document root holds a real site or only our own filler. A deploy
/// that adopted a page it merely guessed was ours would delete an operator's
/// file, so the writer and the reader have to be the same string by
/// construction rather than by anyone remembering to update both.
pub const PLACEHOLDER_MARKER: &str = "Site is ready. Upload your files to replace this page.";

/// The filler page written into a new site's document root.
pub fn placeholder_page(domain: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><title>{domain}</title></head>\
         <body><h1>Welcome to {domain}</h1>\
         <p>{PLACEHOLDER_MARKER}</p></body></html>"
    )
}

/// Whether `path` is a file the panel itself wrote as filler.
///
/// Keyed on content, never on the name. `index.html` is the most ordinary
/// filename there is and an operator's own upload must never be mistaken for
/// ours; a file that cannot be read is, deliberately, not ours.
pub fn is_placeholder_page(path: &std::path::Path) -> bool {
    std::fs::read_to_string(path)
        .map(|body| body.contains(PLACEHOLDER_MARKER))
        .unwrap_or(false)
}

pub fn document_root_for(site_dir: &str, runtime: &str) -> String {
    match runtime {
        "proxy" | "node" | "python" => site_dir.to_string(),
        _ => format!("{site_dir}/public"),
    }
}

/// The directory nginx actually reads site vhosts from, given which
/// convention this box's nginx package uses.
///
/// Debian/Ubuntu's nginx package ships `sites-available`/`sites-enabled`, and
/// `nginx.conf` includes only the latter. The RHEL family's nginx package has
/// **neither directory** — its `nginx.conf` includes `conf.d/*.conf` instead —
/// which `setup.sh::configure_nginx` already detects (`[ -d
/// /etc/nginx/sites-enabled ]`) when it places the PANEL's own vhost. Every
/// SITE vhost writer used to hardcode the Debian path independently instead of
/// sharing that same detection, so on a real RHEL box `/etc/nginx/sites-enabled`
/// never existed and every write failed `ENOENT` — no site of any runtime had
/// ever been creatable there.
///
/// Split from [`sites_dir`] the same way [`vhost_target_between`] is split
/// from [`vhost_target`]: the decision itself takes a plain bool, so a test
/// can exercise both conventions without needing nginx installed at all — a
/// bare `cargo test` runner has neither directory, which would make a version
/// that probed the filesystem directly pass or fail by accident of the
/// environment rather than by the code being right.
pub fn sites_dir_for(uses_sites_enabled: bool) -> &'static str {
    if uses_sites_enabled {
        "/etc/nginx/sites-enabled"
    } else {
        "/etc/nginx/conf.d"
    }
}

/// The directory nginx actually reads site vhosts from on THIS box.
pub fn sites_dir() -> &'static str {
    sites_dir_for(std::path::Path::new("/etc/nginx/sites-enabled").is_dir())
}

/// The directory a parked (disabled) site's vhost lives in, apart from the
/// live one — or the SAME directory as [`sites_dir_for`] when this box's
/// nginx has no separate one (the RHEL family). A caller scanning both
/// directories for a reference must skip the second scan when this returns
/// the same path as `sites_dir_for`, or it double-counts every match.
pub fn parked_dir_for(uses_sites_enabled: bool) -> &'static str {
    if uses_sites_enabled {
        "/etc/nginx/sites-available"
    } else {
        sites_dir_for(false)
    }
}

/// The directory a parked (disabled) site's vhost lives in on THIS box.
pub fn parked_dir() -> &'static str {
    parked_dir_for(std::path::Path::new("/etc/nginx/sites-enabled").is_dir())
}

/// Whether this box actually serves `domain` over HTTPS.
///
/// The panel used to assume it always did, and printed `https://` links and
/// monitor URLs on that assumption. That is wrong in two ordinary situations:
/// an operator terminating TLS at an external reverse proxy, whose origin
/// serves plain HTTP (issue #96), and any app or site whose certificate step
/// was skipped — including one where the deploy said so on screen.
///
/// The answer is not a guess. The agent wrote the vhost, and its own template
/// emits a `listen …443 ssl` line only when a certificate is in place, so the
/// file on disk is the record of what is being served.
pub fn domain_is_https(domain: &str) -> bool {
    let config_path = format!("{}/{domain}.conf", sites_dir());
    let Ok(config) = std::fs::read_to_string(&config_path) else {
        return false;
    };
    config.lines().any(|line| {
        let line = line.trim();
        line.starts_with("listen ") && line.contains("443") && line.contains("ssl")
    })
}

/// The two places a site's vhost can live, and which one a write reaches.
///
/// Disabling a site does not remove its vhost. It parks the real body beside the
/// live path and leaves a stub in its place, so nginx keeps answering on the
/// name while serving nothing. Only the live file is ever read by nginx, which
/// makes the choice between the two the difference between a site being on the
/// internet and not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VhostTarget {
    /// Nothing is parked for this domain, so the write goes into service.
    Live(String),
    /// The operator took this domain offline. Refresh the parked body and leave
    /// the stub serving; nginx never reads this path, so no reload is owed.
    Parked(String),
}

impl VhostTarget {
    pub fn path(&self) -> &str {
        match self {
            VhostTarget::Live(p) | VhostTarget::Parked(p) => p,
        }
    }

    /// True when the write reaches nginx — so a config test and a reload are
    /// owed, and only then may the caller say the site was configured.
    pub fn is_live(&self) -> bool {
        matches!(self, VhostTarget::Live(_))
    }
}

/// The listener and certificate directives of a rendered vhost, deduplicated and
/// indented ready to drop into another server block.
///
/// **The defect this closes, and it is the whole feature.** The maintenance
/// response written when a site is disabled hardcoded `listen 80;`, while every
/// template binds the server's own address whenever the panel knows it —
/// `listen 203.0.113.10:80;`. nginx attaches each server block to the listening
/// socket its directives name, and selects a name among the servers attached to
/// the socket a connection actually arrived on. So the maintenance block sat on
/// the wildcard socket and was never consulted for a request arriving on the
/// server's address: **the disabled site went on serving its own content, with
/// the panel reporting it disabled and the agent reporting success.**
///
/// Copying the addresses out of the body being parked, rather than naming them
/// here, means the response answers on exactly what the site answered on and
/// keeps doing so when the templates change. The certificate lines come too,
/// because a `listen …443 ssl` without them is a configuration nginx refuses —
/// and a site with a certificate has to be able to say it is disabled over
/// HTTPS, which is the only scheme its visitors are redirected to.
pub fn listener_lines(vhost: &str) -> String {
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::new();
    for line in vhost.lines() {
        let t = line.trim();
        let wanted = t.starts_with("listen ")
            || t.starts_with("ssl_certificate ")
            || t.starts_with("ssl_certificate_key ");
        if wanted && !seen.contains(&t) {
            seen.push(t);
            out.push_str("    ");
            out.push_str(t);
            out.push('\n');
        }
    }
    out
}

/// Decide between an in-service path and a parked one.
///
/// Split from the domain-to-paths half so the decision itself is reachable from
/// a test: everything it depends on arrives as an argument except the single
/// filesystem question it exists to ask.
///
/// **The defect this closes.** Five writers rendered a complete vhost and each
/// named the in-service path directly. So an ordinary settings change — PHP
/// version, WAF mode, CSP, cache toggle, custom nginx, a git deploy, exposing a
/// container, provisioning a certificate — replaced the stub with a working
/// vhost and reloaded, putting a site the operator had deliberately taken
/// offline back on the internet, while the panel went on displaying it as
/// disabled. The unattended certificate-renewal loop did the same with nobody
/// watching. None of the five is a choke point the others pass through, so the
/// decision lives here rather than in any one of them.
///
/// It also repairs a second defect by construction. Re-enabling restores the
/// body frozen at the moment the site went offline, so every setting changed in
/// between was silently reverted — and a site that gained a certificate while
/// offline came back on plain HTTP, because the frozen body has no TLS listener.
/// Keeping the parked copy current means what comes back is the site as it is.
pub fn vhost_target_between(in_service: &str, parked: &str) -> VhostTarget {
    if std::path::Path::new(parked).exists() {
        VhostTarget::Parked(parked.to_string())
    } else {
        VhostTarget::Live(in_service.to_string())
    }
}

/// The in-service path and the parked path for a domain, given which
/// convention this box's nginx package uses. Split out for the same
/// filesystem-independence reason as [`sites_dir_for`].
///
/// The parked path only has to satisfy one property: nginx must never include
/// it. On Debian that's `sites-available` (nginx only reads `sites-enabled`);
/// the RHEL family has no such second directory, so the live and parked paths
/// share `conf.d`, distinguished by the `.disabled` suffix — nginx's own
/// `include conf.d/*.conf` cannot match a name ending in `.disabled`.
pub fn vhost_paths_for(domain: &str, uses_sites_enabled: bool) -> (String, String) {
    let dir = sites_dir_for(uses_sites_enabled);
    if uses_sites_enabled {
        (
            format!("{dir}/{domain}.conf"),
            format!("/etc/nginx/sites-available/{domain}.conf.disabled"),
        )
    } else {
        (
            format!("{dir}/{domain}.conf"),
            format!("{dir}/{domain}.conf.disabled"),
        )
    }
}

/// The in-service path and the parked path for a domain, in that order.
///
/// One spelling, because three call sites building these names by hand is how
/// the parked file ended up with no reader outside the pair that wrote it.
pub fn vhost_paths(domain: &str) -> (String, String) {
    vhost_paths_for(domain, std::path::Path::new("/etc/nginx/sites-enabled").is_dir())
}

/// The files a site keeps outside its vhost that are found again by domain name
/// alone: the parked body of a disabled site, its redirect rules, its password
/// rule and its htpasswd file. Left behind, the parked body keeps a recreated
/// site offline, and the password file gives the new site the old one's users as
/// soon as protection is switched on.
pub fn domain_leftovers(domain: &str) -> [String; 4] {
    let (_, parked) = vhost_paths(domain);
    [
        parked,
        format!("/etc/nginx/redirects/{domain}.conf"),
        format!("/etc/nginx/auth/{domain}.conf"),
        format!("/etc/nginx/htpasswd/{domain}"),
    ]
}

/// Remove [`domain_leftovers`]. The caller has validated `domain`.
pub fn remove_domain_leftovers(domain: &str) -> Result<(), String> {
    remove_present(&domain_leftovers(domain))
}

/// Remove each file that exists. Every path is tried; the failures are named.
fn remove_present(paths: &[String]) -> Result<(), String> {
    let failed: Vec<String> = paths
        .iter()
        .filter_map(|path| match std::fs::remove_file(path) {
            Ok(()) => {
                tracing::info!("Removed {path}");
                None
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(format!("{path}: {e}")),
        })
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

/// Where a freshly rendered vhost for `domain` must be written on this box.
pub fn vhost_target(domain: &str) -> VhostTarget {
    let (in_service, parked) = vhost_paths(domain);
    vhost_target_between(&in_service, &parked)
}

/// Undo a vhost write: put `previous` back if there was one, otherwise remove the
/// file we just created. Returns whether a previous config was restored.
///
/// Every writer that replaces `/etc/nginx/sites-enabled/{domain}.conf` and then
/// validates must funnel its failure path through here. A bare `remove_file` is
/// only correct when the writer knows the path held nothing beforehand — and none
/// of the three writers knew that. `nginx -t` is a whole-server check, so an
/// unrelated broken vhost anywhere on the box fails it, and the site being edited
/// paid for it with its own configuration file.
pub fn restore_or_remove(config_path: &str, previous: Option<&str>) -> bool {
    match previous {
        Some(prev) => {
            // Restore through the same tmp+rename dance the write used, so a crash
            // mid-restore cannot leave a truncated vhost behind.
            let tmp_path = format!("{config_path}.restore");
            let ok = std::fs::write(&tmp_path, prev)
                .and_then(|_| std::fs::rename(&tmp_path, config_path))
                .is_ok();
            if !ok {
                std::fs::remove_file(&tmp_path).ok();
                tracing::error!(
                    "Failed to restore the previous nginx config at {config_path} \
                     ({} bytes) — this domain may now have no vhost",
                    prev.len()
                );
            }
            ok
        }
        None => {
            std::fs::remove_file(config_path).ok();
            false
        }
    }
}

/// Sentence appended to an error so the operator learns whether the previous
/// configuration survived. Saying nothing is what let the old behaviour stay
/// invisible for as long as it did.
pub fn restore_note(restored: bool) -> &'static str {
    if restored {
        " (the previous configuration for this domain was restored)"
    } else {
        ""
    }
}

/// The line that identifies the static branch, in BOTH templates. One constant,
/// because this string being written twice is what produced the v2.68.2 defect
/// below: the decision tested it one way and the insertion another.
const STATIC_INDEX: &str = "index index.html index.htm;";

/// The denies the static branch of both templates carries.
///
/// Each block is paired with the marker that proves it is ALREADY present, so a
/// vhost patched by an earlier version gains only what it lacks instead of a
/// duplicated block. v2.68.0/.1/.2 answered "what population does this fix reach"
/// wrongly three times in a row; this is that question asked of the retrofit's own
/// prior output, which is the one place it had not been asked.
///
/// The rendered layout is not byte-identical to a fresh render and does not need
/// to be: the template emits its denies after `location / { try_files … }` while
/// these land straight after the index line, and regex locations win over prefix
/// locations regardless of order. Order does not change what is served.
const STATIC_DENIES: &[(&str, &str)] = &[
    (
        "location ~ /\\.(?!well-known)",
        "\n\
        \x20   # Retrofitted: a site switched from php to static keeps its application\n\
        \x20   # source in the same docroot. Every deny here exists in the php presets.\n\
        \x20   location ~ /\\.(?!well-known) {\n\
        \x20       deny all;\n\
        \x20   }\n",
    ),
    (
        "location ~ \\.php$",
        "\n\
        \x20   location ~ \\.php$ {\n\
        \x20       deny all;\n\
        \x20   }\n",
    ),
    (
        "location ~ ^/sites/.*/private/",
        "\n\
        \x20   # drupal's private file store: no dot segment and no .php suffix, so\n\
        \x20   # neither deny above covers it.\n\
        \x20   location ~ ^/sites/.*/private/ {\n\
        \x20       deny all;\n\
        \x20   }\n",
    ),
];

/// Decide whether a vhost needs any deny it does not have, and return the patched
/// body if so.
///
/// Pure, so the decision is testable without a box: the caller does the I/O and
/// the `nginx -t` gate. A vhost qualifies when it renders the STATIC branch and
/// carries no FastCGI handler — a php vhost already has these denies inside its
/// preset branch. Returns `None` when nothing is missing, which is what makes the
/// migration idempotent.
///
/// ⚠ The candidacy test and the insertion test must be the SAME test. They were
/// not: candidacy asked `body.contains(STATIC_INDEX)` (a substring, anywhere) and
/// insertion asked `line.trim() == STATIC_INDEX` (a whole line). An index line
/// carrying a trailing comment satisfied the first and never the second, so the
/// file was rewritten with zero denies added — and the caller, which keys its
/// success log on the write rather than on the content, reported that vhost as
/// retrofitted. A false green on an unprotected site, repeating every restart.
pub fn patch_static_vhost(body: &str) -> Option<String> {
    if !body.lines().any(|line| line.trim() == STATIC_INDEX) || body.contains("fastcgi_pass") {
        return None;
    }
    let missing: String = STATIC_DENIES
        .iter()
        .filter(|(marker, _)| !body.contains(marker))
        .map(|(_, block)| *block)
        .collect();
    if missing.is_empty() {
        return None;
    }
    Some(
        body.lines()
            .map(|line| {
                if line.trim() == STATIC_INDEX {
                    format!("{line}\n{missing}")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Retrofit the static branch's denies onto site vhosts already on disk.
///
/// v2.68.0 fixed the TEMPLATE. A template reaches a site only when something
/// re-renders its vhost, and nothing re-renders on upgrade — so a site already
/// switched from php to static keeps serving `wp-config.php`, `.env` and
/// `.git/config` as plain text after its operator has updated. v2.68.1 put the
/// retrofit in `scripts/update.sh`, and that reaches the PANEL host only: the
/// script's own header records that an agent-only box never runs it (it syncs a
/// git repo, dumps a postgres container, replaces the API — an agent box has
/// none of that), so a fleet member's sites stayed exposed. The agent owns
/// `/etc/nginx/sites-enabled` on every box it runs on, panel and member alike,
/// which makes this the only place the fix reaches the whole population.
///
/// Scoped by what the vhost IS: the static branch's `index index.html
/// index.htm;` and no FastCGI handler. A php vhost already carries these denies
/// inside its preset branch. Idempotent, and it declines to run at all if the
/// server's config is ALREADY failing `nginx -t` — that check is whole-server,
/// so one unrelated broken vhost would otherwise make this revert edits it made
/// correctly and blame itself for a fault it did not cause.
pub async fn retrofit_static_denies() {
    retrofit_vhosts(
        &[sites_dir()],
        |body, _| patch_static_vhost(body),
        "static-vhost deny",
    )
    .await;
}

/// The site folder behind a `root` line that serves `domain`'s own files.
fn served_site_dir<'a>(line: &'a str, domain: &str) -> Option<&'a str> {
    let root = line.trim().strip_prefix("root ")?.strip_suffix(';')?.trim();
    let site = root.strip_suffix("/public").or_else(|| root.strip_suffix("/pub"))?;
    (site.strip_prefix("/var/www/") == Some(domain)).then_some(site)
}

/// Add the templates' symlink refusal to a vhost written before they had it.
/// `None` when nothing is missing, or when the file already states its own
/// `disable_symlinks`.
pub fn patch_symlink_guard(body: &str, domain: &str) -> Option<String> {
    if body.lines().any(|line| line.trim_start().starts_with("disable_symlinks ")) {
        return None;
    }
    let mut patched = String::with_capacity(body.len() + 128);
    let mut changed = false;
    for line in body.split_inclusive('\n') {
        patched.push_str(line);
        if let Some(site) = served_site_dir(line, domain) {
            let indent = &line[..line.len() - line.trim_start().len()];
            if !line.ends_with('\n') {
                patched.push('\n');
            }
            patched.push_str(&format!("{indent}disable_symlinks if_not_owner from={site};\n"));
            changed = true;
        }
    }
    changed.then_some(patched)
}

/// Retrofit [`patch_symlink_guard`] onto site vhosts already on disk. Without it
/// a site keeps serving, through a link its own user made, a file that user
/// cannot read (measured: another site's file, 200), until something re-renders
/// its vhost.
pub async fn retrofit_symlink_guard() {
    retrofit_vhosts(&live_and_parked_dirs(), patch_symlink_guard, "symlink guard").await;
}

/// What a JS Challenge vhost answered with before [`CHALLENGE_PAGE`].
const OLD_CHALLENGE: &str = "    if ($bot_challenge) {\n        return 200 '<!DOCTYPE html><html><head><title>Verifying</title><script>document.cookie=\"dp_verified=1;path=/;max-age=86400\";location.reload();</script></head><body>Verifying browser...</body></html>';\n    }\n";

/// The JS Challenge answer the three site templates include. It is a 202, not a
/// 200: the access log has to tell it from the page itself (`services::analytics`).
const CHALLENGE_PAGE: &str = include_str!("../templates/nginx/challenge.conf");

/// Give a vhost written before [`CHALLENGE_PAGE`] the current answer. The old
/// one was sent as `application/octet-stream` on a name without an extension,
/// and it also answered the certificate authority. 2.274.3 wrote the current one
/// with status 200.
pub fn patch_challenge_page(body: &str, _domain: &str) -> Option<String> {
    let with_200 = CHALLENGE_PAGE.replace("return 202 '", "return 200 '");
    [OLD_CHALLENGE, with_200.as_str()]
        .into_iter()
        .find(|old| body.contains(old))
        .map(|old| body.replace(old, CHALLENGE_PAGE))
}

/// Retrofit [`patch_challenge_page`] onto site vhosts already on disk: nothing
/// re-renders them on upgrade.
pub async fn retrofit_challenge_page() {
    retrofit_vhosts(&live_and_parked_dirs(), patch_challenge_page, "JS Challenge page").await;
}

/// Where site vhosts live, disabled sites' parked ones included: those come
/// back as they were.
fn live_and_parked_dirs() -> Vec<&'static str> {
    let uses_sites_enabled = std::path::Path::new("/etc/nginx/sites-enabled").is_dir();
    let mut dirs = vec![sites_dir_for(uses_sites_enabled)];
    let parked = parked_dir_for(uses_sites_enabled);
    if !dirs.contains(&parked) {
        dirs.push(parked);
    }
    dirs
}

/// Rewrite the site vhosts `patch` has something to add to, keeping the result
/// only if `nginx -t` accepts it.
async fn retrofit_vhosts(dirs: &[&str], patch: fn(&str, &str) -> Option<String>, what: &str) {
    let mut candidates: Vec<(std::path::PathBuf, String, String)> = Vec::new();
    for entry in dirs.iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let Some(domain) = name
            .strip_suffix(".conf")
            .or_else(|| name.strip_suffix(".conf.disabled"))
        else {
            continue;
        };
        if name == "dockpanel-panel.conf" {
            continue;
        }
        let Ok(body) = std::fs::read_to_string(&path) else { continue };
        let Some(patched) = patch(&body, domain) else { continue };
        candidates.push((path, body, patched));
    }

    if candidates.is_empty() {
        return;
    }

    // Refuse to touch anything on a box whose nginx is already unhappy.
    match test_config().await {
        Ok(out) if out.success => {}
        _ => {
            tracing::warn!(
                "Skipping the {what} retrofit on {} vhost(s): nginx -t already fails, \
                 so a post-edit check could not tell my change from the existing fault",
                candidates.len()
            );
            return;
        }
    }

    let mut written: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (path, previous, patched) in &candidates {
        let tmp = std::path::PathBuf::from(format!("{}.retrofit", path.display()));
        if std::fs::write(&tmp, patched)
            .and_then(|_| std::fs::rename(&tmp, path))
            .is_ok()
        {
            written.push((path.clone(), previous.clone()));
        } else {
            std::fs::remove_file(&tmp).ok();
            tracing::warn!("Could not retrofit the {what} onto {}", path.display());
        }
    }
    if written.is_empty() {
        return;
    }

    match test_config().await {
        Ok(out) if out.success => {
            let names: Vec<String> = written
                .iter()
                .map(|(p, _)| p.file_name().unwrap_or_default().to_string_lossy().to_string())
                .collect();
            tracing::info!(
                "Retrofitted the {what} onto {} vhost(s): {}",
                written.len(),
                names.join(", ")
            );
            reload().await.ok();
        }
        _ => {
            for (path, previous) in &written {
                restore_or_remove(&path.to_string_lossy(), Some(previous));
            }
            tracing::error!(
                "nginx -t rejected the {what} retrofit — all {} file(s) reverted, \
                 sites untouched",
                written.len()
            );
        }
    }
}

/// Global nginx `http`-level drop-in that suppresses upstream `X-Powered-By`
/// headers across every vhost on this host.
const NGINX_HARDENING_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-hardening.conf";
const NGINX_HARDENING_CONTENT: &str = "\
# Managed by DockPanel — hide runtime version headers
fastcgi_hide_header X-Powered-By;
proxy_hide_header X-Powered-By;
";

/// Its own file: Debian 13's `nginx.conf` already sets `server_tokens`, which
/// got the whole hardening drop-in above refused as long as they shared one.
const NGINX_TOKENS_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-server-tokens.conf";
const NGINX_TOKENS_CONTENT: &str = "\
# Managed by DockPanel — hide the nginx version
server_tokens off;
";

/// nginx's default bucket (32 to 128 bytes, by CPU) cannot hold a name longer
/// than a few dozen characters, so creating a site on a long subdomain failed
/// the config test (GH #264). 512 holds any legal domain name.
/// `scripts/setup.sh` writes the same file for a long panel domain (keep in step).
const NGINX_NAMES_HASH_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-names-hash.conf";
const NGINX_NAMES_HASH_CONTENT: &str = "\
# Managed by DockPanel — room for long domain names
server_names_hash_bucket_size 512;
";

/// A site's PHP may run for [`PHP_MAX_EXECUTION_SECS`]; nginx gave up after 60
/// and answered 504 while PHP kept working (GH #264). At `http` level so that
/// existing sites get it too.
const NGINX_PHP_TIMEOUT_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-php-timeout.conf";
const NGINX_PHP_TIMEOUT_CONTENT: &str = "\
# Managed by DockPanel — wait for PHP as long as PHP may run
fastcgi_read_timeout 300s;
";

/// `max_execution_time` of a site's own PHP-FPM pool.
const PHP_MAX_EXECUTION_SECS: u32 = 300;

/// The global nginx `http`-level drop-ins. One file per concern: nginx refuses a
/// directive given twice, so one the operator already set costs only its file.
///
/// Called at agent startup so both panel hosts and remote fleet members receive
/// them without waiting for vhost re-renders.
pub async fn ensure_hardening_conf() {
    for (path, content) in [
        // First: a config already failing on a long name would get every
        // later file refused. Hardening before tokens: an older hardening
        // file still holds `server_tokens`.
        (NGINX_NAMES_HASH_CONF, NGINX_NAMES_HASH_CONTENT),
        (NGINX_HARDENING_CONF, NGINX_HARDENING_CONTENT),
        (NGINX_TOKENS_CONF, NGINX_TOKENS_CONTENT),
        (NGINX_PHP_TIMEOUT_CONF, NGINX_PHP_TIMEOUT_CONTENT),
    ] {
        ensure_dropin(path, content).await;
    }
}

/// Write one drop-in atomically, validate with `nginx -t` (rolling back if
/// rejected), and reload nginx when changed. No-op when `/etc/nginx/conf.d`
/// does not exist or the file already matches.
async fn ensure_dropin(path: &str, content: &str) {
    let conf_dir = std::path::Path::new("/etc/nginx/conf.d");
    if !conf_dir.is_dir() {
        return;
    }

    let previous = std::fs::read_to_string(path).ok();
    if previous.as_deref() == Some(content) {
        return;
    }

    let tmp_path = format!("{path}.tmp");
    if let Err(e) = std::fs::write(&tmp_path, content)
        .and_then(|_| std::fs::rename(&tmp_path, path))
    {
        std::fs::remove_file(&tmp_path).ok();
        tracing::warn!("Could not write {path}: {e}");
        return;
    }

    match test_config().await {
        Ok(out) if out.success => {
            tracing::info!("Applied global nginx drop-in at {path}");
            reload().await.ok();
        }
        Ok(out) => {
            restore_or_remove(path, previous.as_deref());
            tracing::warn!(
                "nginx -t rejected {path} ({}) — reverted",
                out.stderr.trim()
            );
        }
        Err(e) => {
            restore_or_remove(path, previous.as_deref());
            tracing::warn!(
                "nginx -t unavailable after writing {path} ({e}) — reverted"
            );
        }
    }
}

/// Detect the server's primary (non-loopback, non-docker) interface IP for nginx listen directives.
/// Returns empty string if detection fails (templates fall back to wildcard listen).
fn detect_bind_ip() -> String {
    use std::net::UdpSocket;
    // Connect to a public IP (doesn't actually send data) to find the outbound interface
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:53").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip().to_string();
                if ip != "127.0.0.1" {
                    return ip;
                }
            }
        }
    }
    String::new()
}

/// Initialize Tera templates with embedded nginx templates.
pub fn init_templates() -> Arc<Tera> {
    let mut tera = Tera::default();

    tera.add_raw_template("challenge.conf", CHALLENGE_PAGE)
        .expect("Failed to load challenge.conf template");

    tera.add_raw_template("http.conf", include_str!("../templates/nginx/http.conf"))
        .expect("Failed to load http.conf template");

    tera.add_raw_template("https.conf", include_str!("../templates/nginx/https.conf"))
        .expect("Failed to load https.conf template");

    tera.add_raw_template("proxy.conf", include_str!("../templates/nginx/proxy.conf"))
        .expect("Failed to load proxy.conf template");

    Arc::new(tera)
}

/// Validate a filesystem path value used in nginx config (root, ssl_cert, ssl_key).
fn is_safe_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains("..")
        && !path.contains('\0')
        && path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/-_.".contains(c))
}

/// Allowed nginx directives that can appear in custom_nginx config.
const ALLOWED_NGINX_DIRECTIVES: &[&str] = &[
    "client_max_body_size",
    "gzip",
    "gzip_types",
    "gzip_min_length",
    "proxy_read_timeout",
    "proxy_connect_timeout",
    "proxy_send_timeout",
    "send_timeout",
    "keepalive_timeout",
    "server_tokens",
    "add_header",
    "expires",
    "tcp_nodelay",
    "tcp_nopush",
    "sendfile",
    "types_hash_max_size",
];

/// Dangerous nginx directive prefixes/keywords (case-insensitive).
const DANGEROUS_DIRECTIVES: &[&str] = &[
    "lua_",
    "perl_",
    "proxy_pass",
    "return",
    "rewrite",
    "access_log",
    "error_log",
    "load_module",
    "include",
    "alias",
];

/// Validate custom nginx directives. Rejects dangerous content and only allows whitelisted directives.
fn validate_custom_nginx(custom: &str) -> Result<(), String> {
    if custom.trim().is_empty() {
        return Ok(());
    }

    // Reject block-escape characters
    if custom.contains('{') || custom.contains('}') {
        return Err("Custom nginx config must not contain '{' or '}' (server block escape)".into());
    }

    for line in custom.lines() {
        let line_trimmed = line.trim();

        // Skip empty lines
        if line_trimmed.is_empty() {
            continue;
        }

        // Reject comment-only lines (comment injection)
        if line_trimmed.starts_with('#') {
            return Err("Custom nginx config must not contain comment lines starting with '#'".into());
        }

        // nginx separates statements with ';', so a single LINE can carry many
        // directives. Validating only the first token let an attacker smuggle a
        // dangerous directive past the whitelist, e.g.
        //   "sendfile on; access_log /var/www/victim/public/shell.php;"
        // (leading token 'sendfile' is allowed, the chained access_log was never
        // inspected → cross-tenant log-poisoning file-write/RCE). Split on ';'
        // and validate EVERY statement independently.
        for stmt in line_trimmed.split(';') {
            let trimmed = stmt.trim();

            if trimmed.is_empty() {
                continue;
            }

            // A statement must not start a comment either.
            if trimmed.starts_with('#') {
                return Err("Custom nginx config must not contain comment lines starting with '#'".into());
            }

            // Check for dangerous directives (case-insensitive)
            let lower = trimmed.to_lowercase();
            for dangerous in DANGEROUS_DIRECTIVES {
                if lower.starts_with(dangerous) {
                    return Err(format!(
                        "Custom nginx config contains forbidden directive: {dangerous}"
                    ));
                }
            }

            // Extract the directive name (first word of the statement)
            let directive = trimmed
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("")
                .to_lowercase();

            if directive.is_empty() {
                continue;
            }

            if !ALLOWED_NGINX_DIRECTIVES.contains(&directive.as_str()) {
                return Err(format!(
                    "Custom nginx directive '{}' is not in the allowed list. Allowed: {}",
                    directive,
                    ALLOWED_NGINX_DIRECTIVES.join(", ")
                ));
            }

            if let Some(reason) = ALREADY_SET_BY_THE_TEMPLATE
                .iter()
                .find(|(name, _)| *name == directive)
                .map(|(_, reason)| *reason)
            {
                return Err(format!(
                    "The site's own configuration already sets '{directive}' — nginx refuses a \
                     duplicate and the whole site would fail to load. {reason}"
                ));
            }
        }
    }

    Ok(())
}

/// Directives the site template already writes at SERVER level, which nginx
/// refuses to see twice in one context.
///
/// The custom block is injected into that same `server { … }`, so accepting one
/// of these produced a configuration nginx rejects — the save came back as a
/// bare `nginx -t` error naming a duplicate the operator could not see, on the
/// most obvious thing anyone types into this box. Worse, a unit test asserted
/// that `client_max_body_size 20m;` was valid input, so the validator was
/// pinned accepting exactly what breaks.
///
/// Derived rather than guessed, and the derivation matters: `add_header` and
/// `gzip_types` are also emitted there and do NOT collide (nginx appends both),
/// and `expires` is emitted only inside `location` blocks, which is a different
/// context. Measured against a real nginx — see the tests below, which assert
/// the whole set both ways.
const ALREADY_SET_BY_THE_TEMPLATE: &[(&str, &str)] = &[
    (
        "client_max_body_size",
        "Change the site's maximum upload size instead — that is the control that writes it.",
    ),
    ("gzip", "Compression is already enabled for every site."),
    (
        "gzip_min_length",
        "Compression is already enabled for every site, with a 256-byte floor.",
    ),
];

/// Defense-in-depth: strip characters that would break out of an
/// `add_header Name "<value>" always;` directive. The backend already rejects
/// these (routes/mod.rs::is_safe_header_value), but the agent renders the value
/// into a root-owned nginx config, so it sanitizes again at this render choke
/// point — any future/legacy caller that forwards an unvalidated CSP /
/// Permissions-Policy value cannot inject nginx directives.
fn sanitize_header_value(v: &str) -> String {
    v.chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\n' | '\r' | '\0' | '{' | '}'))
        .collect()
}

/// Validate a PHP-FPM socket path.
fn is_safe_php_socket(socket: &str) -> bool {
    socket.starts_with("unix:/")
        && socket.ends_with(".sock")
        && !socket.contains("..")
        && !socket.contains('\0')
        && socket[5..] // skip "unix:" prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/-_.".contains(c))
}

/// The PHP version named by the panel's wire form of a socket,
/// `unix:/run/php/php{version}-fpm.sock`. `None` for any other shape, a
/// per-site pool socket included.
pub fn wire_php_version(socket: &str) -> Option<&str> {
    let version = socket
        .strip_prefix("unix:/run/php/php")?
        .strip_suffix("-fpm.sock")?;
    (!version.is_empty() && version.chars().all(|c| c.is_ascii_digit() || c == '.'))
        .then_some(version)
}

/// The `fastcgi_pass` unix socket an existing vhost already names.
fn vhost_php_socket(vhost: &str) -> Option<String> {
    vhost.lines().find_map(|line| {
        let socket = line.trim().strip_prefix("fastcgi_pass ")?.strip_suffix(';')?.trim();
        socket.starts_with("unix:").then(|| socket.to_string())
    })
}

/// Whether `vhost` sends `domain`'s PHP to a pool other than the site's own.
pub fn runs_in_shared_php_pool(domain: &str, vhost: &str) -> bool {
    let own = format!("{}.sock", crate::services::fpm_pools::pool_name(domain));
    vhost_php_socket(vhost)
        .is_some_and(|s| !s.ends_with(&format!("-{own}")) && !s.ends_with(&format!("/{own}")))
}

/// The PHP socket a re-render must name for `domain` on THIS box.
///
/// The panel sends the Debian-shaped path as a version carrier on every distro.
/// `put_site` turns it into the real one; a writer that renders without going
/// through `put_site` (every certificate path) has to ask here, or it publishes
/// a socket that does not exist on RPM and drops the site's own pool elsewhere.
///
/// - wire form: the site's own pool if it exists, else the version's real socket
/// - no socket at all (the caller derived its config from the vhost): the one the
///   current vhost already names
/// - anything else is passed through unchanged
pub async fn live_php_socket(domain: &str, wire: Option<&str>) -> Option<String> {
    let Some(wire) = wire else {
        let (in_service, parked) = vhost_paths(domain);
        let path = if std::path::Path::new(&parked).exists() { parked } else { in_service };
        return vhost_php_socket(&tokio::fs::read_to_string(path).await.ok()?);
    };
    let Some(version) = wire_php_version(wire) else {
        return Some(wire.to_string());
    };
    if let Some(layout) = crate::services::fpm_pools::layout(version).await {
        let pool = layout.socket_path(domain);
        if std::path::Path::new(&pool).exists() {
            return Some(format!("unix:{pool}"));
        }
    }
    match crate::services::pkg::resolve_php_fpm_socket(version).await {
        Some(real) => Some(format!("unix:{real}")),
        None => Some(wire.to_string()),
    }
}

/// Per-domain additions a Git Deploy keeps across every re-render of its vhost
/// (#132): extra nginx directives and an upload limit.
///
/// A Git Deploy's vhost is rewritten from many places that know nothing about
/// these fields (certificate renewal, a TLS switch, a recreate, a rollback), and
/// a blue-green update only swaps the port in the live file. Keeping the values
/// beside the vhost, keyed by domain, is what lets all of them preserve the
/// operator's choice without each call site having to carry it.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct VhostExtras {
    #[serde(default)]
    pub custom_nginx: Option<String>,
    #[serde(default)]
    pub max_upload_mb: Option<u32>,
}

impl VhostExtras {
    fn normalised(self) -> Self {
        VhostExtras {
            custom_nginx: self.custom_nginx.filter(|c| !c.trim().is_empty()),
            max_upload_mb: self.max_upload_mb,
        }
    }
    fn is_empty(&self) -> bool {
        self.custom_nginx.is_none() && self.max_upload_mb.is_none()
    }
}

const EXTRAS_DIR: &str = "/etc/dockpanel/vhost-extras";

fn extras_path(domain: &str) -> Option<String> {
    // The domain becomes a file name: refuse anything that is not one.
    let ok = !domain.is_empty()
        && domain.len() <= 253
        && !domain.contains("..")
        && domain.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    ok.then(|| format!("{EXTRAS_DIR}/{domain}.json"))
}

pub fn load_extras(domain: &str) -> VhostExtras {
    extras_path(domain)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<VhostExtras>(&s).ok())
        .unwrap_or_default()
}

/// Validate and store (or, when empty, remove) a domain's extras.
pub fn save_extras(domain: &str, extras: VhostExtras) -> Result<VhostExtras, String> {
    let extras = extras.normalised();
    if let Some(ref c) = extras.custom_nginx {
        validate_custom_nginx(c)?;
    }
    if let Some(mb) = extras.max_upload_mb {
        if !(1..=10_240).contains(&mb) {
            return Err("Upload limit must be between 1 and 10240 MB".into());
        }
    }
    let path = extras_path(domain).ok_or("Invalid domain")?;
    if extras.is_empty() {
        std::fs::remove_file(&path).ok();
        return Ok(extras);
    }
    std::fs::create_dir_all(EXTRAS_DIR).map_err(|e| format!("Failed to create {EXTRAS_DIR}: {e}"))?;
    let tmp = format!("{path}.tmp");
    let body = serde_json::to_string(&extras).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, body)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            std::fs::remove_file(&tmp).ok();
            format!("Failed to store vhost extras: {e}")
        })?;
    Ok(extras)
}

pub fn remove_extras(domain: &str) {
    if let Some(p) = extras_path(domain) {
        std::fs::remove_file(p).ok();
    }
}

const CUSTOM_BEGIN: &str = "    # Custom directives";
const CUSTOM_END: &str = "    # End custom directives";

/// `body` with `extras` applied in place: the upload limit rewritten, and the
/// custom block replaced (or removed, or inserted above the access log).
/// `None` when the body is not a vhost this can patch.
pub fn patch_vhost_extras(body: &str, domain: &str, extras: &VhostExtras) -> Option<String> {
    let access = format!("    access_log /var/log/nginx/{domain}.access.log;");
    let lines: Vec<&str> = body.lines().collect();
    let acc_idx = lines.iter().rposition(|l| l.trim_end() == access)?;

    // Drop an existing custom block (markers, or the older marker-less form
    // that ran up to the blank line before the access log).
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 8);
    let mut i = 0;
    while i < lines.len() {
        if i < acc_idx && lines[i].trim_end() == CUSTOM_BEGIN {
            let mut j = i + 1;
            while j < acc_idx && lines[j].trim_end() != CUSTOM_END {
                j += 1;
            }
            i = if j < acc_idx { j + 1 } else { acc_idx };
            // the blank separator that followed the block goes with it
            if i < acc_idx && lines[i].trim().is_empty() {
                i += 1;
            }
            continue;
        }
        if i == acc_idx {
            if let Some(ref c) = extras.custom_nginx {
                out.push(CUSTOM_BEGIN.to_string());
                for l in c.lines() {
                    out.push(l.to_string());
                }
                out.push(CUSTOM_END.to_string());
                out.push(String::new());
            }
        }
        out.push(lines[i].to_string());
        i += 1;
    }
    let mut text = out.join("\n");
    if body.ends_with('\n') {
        text.push('\n');
    }

    {
        // Cleared means back to the template default, not "leave whatever the
        // last save wrote" (proved on a VPS: 700m stayed after clearing).
        let want = format!("client_max_body_size {}m;", extras.max_upload_mb.unwrap_or(64));
        text = text
            .lines()
            .map(|l| {
                if l.trim_start().starts_with("client_max_body_size ") {
                    let indent = &l[..l.len() - l.trim_start().len()];
                    format!("{indent}{want}")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + if body.ends_with('\n') { "\n" } else { "" };
    }
    Some(text)
}

/// Apply a domain's stored extras to its LIVE vhost: patch in place, `nginx -t`,
/// reload; restore the previous file when the test fails. A site the operator
/// took offline gets its parked body patched and nginx left alone.
pub async fn apply_vhost_extras(domain: &str) -> Result<(), String> {
    let _guard = crate::site_lock::lock_site(domain).await;
    let extras = load_extras(domain);
    let target = vhost_target(domain);
    let config_path = target.path().to_string();
    let previous = std::fs::read_to_string(&config_path)
        .map_err(|_| format!("No nginx configuration for {domain} yet"))?;
    let patched = patch_vhost_extras(&previous, domain, &extras)
        .ok_or_else(|| format!("The nginx configuration for {domain} cannot be patched"))?;
    if patched == previous {
        return Ok(());
    }
    let tmp = format!("{config_path}.tmp");
    std::fs::write(&tmp, &patched)
        .and_then(|_| std::fs::rename(&tmp, &config_path))
        .map_err(|e| {
            std::fs::remove_file(&tmp).ok();
            format!("Failed to write nginx config: {e}")
        })?;
    if !target.is_live() {
        return Ok(());
    }
    match test_config().await {
        Ok(out) if out.success => {
            reload().await.map_err(|e| format!("nginx reload failed: {e}"))?;
            Ok(())
        }
        Ok(out) => {
            let restored = restore_or_remove(&config_path, Some(&previous));
            Err(format!(
                "nginx rejected the new directives: {}{}",
                out.stderr.trim(),
                restore_note(restored)
            ))
        }
        Err(e) => {
            let restored = restore_or_remove(&config_path, Some(&previous));
            Err(format!("nginx test failed: {e}{}", restore_note(restored)))
        }
    }
}

/// Render the appropriate nginx config for a site.
/// The extra names on the first `server_name` line of a vhost body, when that
/// line is this domain's (its first name is `domain`). Names that are not valid
/// hostnames or `*.zone` wildcards are dropped: the result is written back into
/// nginx config, so a hand-edited line cannot smuggle anything through.
pub fn server_aliases_in(body: &str, domain: &str) -> Vec<String> {
    for line in body.lines() {
        let Some(rest) = line.trim().strip_prefix("server_name ") else { continue };
        let mut names = rest.trim_end_matches(';').split_whitespace();
        if names.next() != Some(domain) {
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        for n in names {
            if crate::routes::is_valid_server_alias(n) && n != domain && !out.iter().any(|o| o == n) {
                out.push(n.to_string());
            }
        }
        return out;
    }
    Vec::new()
}

/// `body` with its `server_name` lines naming `domain` followed by `aliases`.
/// Every such line is rewritten (a TLS vhost has one per server block); `None`
/// when no line names the domain.
pub fn with_server_aliases(body: &str, domain: &str, aliases: &[String]) -> Option<String> {
    let mut hit = false;
    let mut out: Vec<String> = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        let ours = t
            .strip_prefix("server_name ")
            .is_some_and(|r| r.trim_end_matches(';').split_whitespace().next() == Some(domain));
        if ours {
            hit = true;
            let indent = &line[..line.len() - line.trim_start().len()];
            let mut names = vec![domain.to_string()];
            names.extend(aliases.iter().cloned());
            out.push(format!("{indent}server_name {};", names.join(" ")));
        } else {
            out.push(line.to_string());
        }
    }
    hit.then(|| {
        let mut s = out.join("\n");
        if body.ends_with('\n') {
            s.push('\n');
        }
        s
    })
}

pub fn render_site_config(
    templates: &Tera,
    domain: &str,
    config: &SiteConfig,
) -> Result<String, tera::Error> {
    // The vhost this render replaces is the only record of the site's extra
    // names (aliases, wildcards). Every writer renders from a config that does
    // not mention them, so they are read back from the file about to be
    // overwritten; otherwise any settings change, certificate renewal or deploy
    // dropped them.
    let current = std::fs::read_to_string(vhost_target(domain).path()).unwrap_or_default();
    let aliases = server_aliases_in(&current, domain);
    let rendered = render_site_config_with(templates, domain, config, &aliases)?;
    // The analytics snippet is in the same position: no writer mentions it.
    if has_analytics_block(&current) {
        let limited = std::path::Path::new(ANALYTICS_ZONE_CONF).exists();
        return Ok(with_analytics_block(&rendered, domain, Some(limited)).unwrap_or(rendered));
    }
    Ok(rendered)
}

// ── Site analytics snippet ───────────────────────────────────────────────

const ANALYTICS_BEGIN: &str = "    # Site analytics";
const ANALYTICS_END: &str = "    # End site analytics";

/// `http`-level, because a zone cannot be declared in a server block and one per
/// site would cost each of them shared memory.
const ANALYTICS_ZONE_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-analytics.conf";
const ANALYTICS_ZONE_CONTENT: &str = "\
# Managed by DockPanel — rate limit for the site analytics snippet
limit_req_zone $binary_remote_addr zone=dockpanel_events:5m rate=5r/s;
";

/// What a page loads from `/_dockpanel/insights.js`. It is served from a
/// single-quoted nginx string, so it must hold no `'`, `$` or backslash.
/// No cookie, no storage: it reports the path and the referring host. The answer
/// is read: an unread one leaves the request pending for as long as the page lives.
const ANALYTICS_SCRIPT: &str = r#"(function(){var w=window,d=document,l=location,last=null;if(w.__dpInsights||navigator.webdriver)return;w.__dpInsights=1;function send(){var p=l.pathname;if(p===last)return;var r=last===null?(d.referrer.split("/")[2]||""):l.host;last=p;var u="/_dockpanel/e?p="+encodeURIComponent(p)+"&r="+encodeURIComponent(r)+"&t="+Date.now();if(w.fetch)fetch(u,{keepalive:true,cache:"no-store"}).then(function(r){return r.blob()}).catch(function(){});else new Image().src=u}["pushState","replaceState"].forEach(function(n){var f=history[n];history[n]=function(){var x=f.apply(this,arguments);send();return x}});w.addEventListener("popstate",send);send()})();"#;

pub fn has_analytics_block(body: &str) -> bool {
    body.lines().any(|l| l.trim_end() == ANALYTICS_BEGIN)
}

/// `body` with the snippet's two locations replaced, added or (`None`) removed.
/// `Some(limited)` says whether the rate-limit zone exists to refer to. `None`
/// is returned when the body has no access log line to anchor on.
///
/// The event location answers with `empty_gif` and not `return 204`: `return`
/// runs before `limit_req` is evaluated and would leave it unlimited.
pub fn with_analytics_block(body: &str, domain: &str, script: Option<bool>) -> Option<String> {
    let mut kept: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in body.lines() {
        match line.trim_end() {
            ANALYTICS_BEGIN => inside = true,
            ANALYTICS_END => inside = false,
            _ if !inside => kept.push(line),
            _ => {}
        }
    }
    let access = format!("access_log /var/log/nginx/{domain}.access.log;");
    let anchor = kept.iter().rposition(|l| l.trim() == access)?;
    let mut out: Vec<String> = kept[..=anchor].iter().map(|l| l.to_string()).collect();
    if let Some(limited) = script {
        let limit = if limited {
            "        limit_req zone=dockpanel_events burst=20 nodelay;\n"
        } else {
            ""
        };
        out.push(format!(
            "{ANALYTICS_BEGIN}\n    \
             location = /_dockpanel/insights.js {{\n        \
             access_log off;\n        \
             default_type application/javascript;\n        \
             add_header Cache-Control \"public, max-age=3600\";\n        \
             add_header X-Content-Type-Options \"nosniff\" always;\n        \
             return 200 '{ANALYTICS_SCRIPT}';\n    \
             }}\n    \
             location = /_dockpanel/e {{\n        \
             access_log /var/log/nginx/{domain}.events.log combined;\n\
             {limit}        \
             add_header Cache-Control \"no-store\";\n        \
             empty_gif;\n    \
             }}\n\
             {ANALYTICS_END}"
        ));
    }
    out.extend(kept[anchor + 1..].iter().map(|l| l.to_string()));
    let mut text = out.join("\n");
    if body.ends_with('\n') {
        text.push('\n');
    }
    Some(text)
}

/// Turn the snippet's locations on or off in a site's vhost: patch in place,
/// `nginx -t`, reload, and put the previous file back when the test fails.
/// A disabled site gets its parked body patched and nginx left alone.
pub async fn set_analytics_script(domain: &str, enabled: bool) -> Result<(), String> {
    let _guard = crate::site_lock::lock_site(domain).await;
    let limited = enabled && ensure_analytics_zone().await;
    let target = vhost_target(domain);
    let config_path = target.path().to_string();
    let previous = std::fs::read_to_string(&config_path)
        .map_err(|_| format!("No nginx configuration for {domain} yet"))?;
    let patched = with_analytics_block(&previous, domain, enabled.then_some(limited))
        .ok_or_else(|| format!("The nginx configuration for {domain} cannot be patched"))?;
    if patched == previous {
        return Ok(());
    }
    let tmp = format!("{config_path}.tmp");
    std::fs::write(&tmp, &patched)
        .and_then(|_| std::fs::rename(&tmp, &config_path))
        .map_err(|e| {
            std::fs::remove_file(&tmp).ok();
            format!("Failed to write nginx config: {e}")
        })?;
    if !target.is_live() {
        return Ok(());
    }
    let refusal = match test_config().await {
        Ok(out) if out.success => {
            return reload().await.map_err(|e| format!("nginx reload failed: {e}"));
        }
        Ok(out) => out.stderr.trim().to_string(),
        Err(e) => e.to_string(),
    };
    let restored = restore_or_remove(&config_path, Some(&previous));
    Err(format!("nginx rejected the change: {refusal}{}", restore_note(restored)))
}

/// Whether the rate-limit zone is in place, writing it when it is not. The file
/// is tested on its own first, so a problem with it cannot be taken for one
/// with the site.
async fn ensure_analytics_zone() -> bool {
    let previous = std::fs::read_to_string(ANALYTICS_ZONE_CONF).ok();
    if previous.as_deref() == Some(ANALYTICS_ZONE_CONTENT) {
        return true;
    }
    if let Err(e) = std::fs::write(ANALYTICS_ZONE_CONF, ANALYTICS_ZONE_CONTENT) {
        tracing::warn!("Could not write {ANALYTICS_ZONE_CONF}: {e}");
        return false;
    }
    if matches!(test_config().await, Ok(out) if out.success) {
        return true;
    }
    restore_or_remove(ANALYTICS_ZONE_CONF, previous.as_deref());
    tracing::warn!("nginx -t failed with {ANALYTICS_ZONE_CONF} in place — reverted");
    false
}

/// [`render_site_config`] with the extra `server_name`s given, not read from disk.
pub fn render_site_config_with(
    templates: &Tera,
    domain: &str,
    config: &SiteConfig,
    aliases: &[String],
) -> Result<String, tera::Error> {
    // Validate fields that get inserted into nginx config
    if let Some(ref root) = config.root {
        if !is_safe_path(root) {
            return Err(tera::Error::message("Invalid root path"));
        }
    }
    if let Some(ref socket) = config.php_socket {
        if !is_safe_php_socket(socket) {
            return Err(tera::Error::message("Invalid PHP socket path"));
        }
    }
    if let Some(ref cert) = config.ssl_cert {
        if !is_safe_path(cert) {
            return Err(tera::Error::message("Invalid SSL certificate path"));
        }
    }
    if let Some(ref key) = config.ssl_key {
        if !is_safe_path(key) {
            return Err(tera::Error::message("Invalid SSL key path"));
        }
    }

    let mut names = vec![domain.to_string()];
    for alias in aliases {
        // Written into an nginx config: a caller that did not validate must not
        // be able to put a `;` or a regex name on this line.
        if !crate::routes::is_valid_server_alias(alias) {
            return Err(tera::Error::message(format!("Invalid alias: {alias}")));
        }
        if !names.contains(alias) {
            names.push(alias.clone());
        }
    }
    let server_names = names.join(" ");

    let mut ctx = Context::new();
    ctx.insert("domain", domain);
    ctx.insert("server_names", &server_names);
    ctx.insert("root", config.root.as_deref().unwrap_or("/var/www"));
    ctx.insert("bind_ip", &detect_bind_ip());
    ctx.insert("runtime", &config.runtime);

    // Resource limits
    let rate_limit = config.rate_limit.unwrap_or(0);
    ctx.insert("rate_limit", &rate_limit);
    // A Git Deploy's stored additions fill in what the caller did not name, so
    // every re-render of its vhost keeps them (see `VhostExtras`).
    let extras = load_extras(domain);
    let max_upload_mb = config.max_upload_mb.or(extras.max_upload_mb).unwrap_or(64);
    ctx.insert("max_upload_mb", &max_upload_mb);

    // Custom nginx directives — validate before inserting
    let custom_nginx = config.custom_nginx.clone().or(extras.custom_nginx);
    if let Some(ref custom) = custom_nginx {
        validate_custom_nginx(custom).map_err(tera::Error::message)?;
    }
    ctx.insert("custom_nginx", &custom_nginx.as_deref().unwrap_or(""));

    // FastCGI cache (PHP sites only)
    let fastcgi_cache = config.fastcgi_cache.unwrap_or(false) && config.runtime == "php";
    ctx.insert("fastcgi_cache", &fastcgi_cache);

    // Redis object cache (PHP sites only)
    let redis_cache = config.redis_cache.unwrap_or(false) && config.runtime == "php";
    ctx.insert("redis_cache", &redis_cache);
    ctx.insert("redis_db", &config.redis_db.unwrap_or(0));

    // WAF (ModSecurity)
    let waf_enabled = config.waf_enabled.unwrap_or(false);
    ctx.insert("waf_enabled", &waf_enabled);
    ctx.insert("waf_mode", &config.waf_mode.as_deref().unwrap_or("detection"));

    // CSP and security headers
    // Rendered verbatim into `add_header ... "<value>" always;` — sanitize so a
    // stray `"`/`\`/brace cannot break out of the quoted argument and inject
    // directives (backend also validates via is_safe_header_value).
    let csp_safe = sanitize_header_value(config.csp_policy.as_deref().unwrap_or(""));
    let perms_safe = sanitize_header_value(
        config.permissions_policy.as_deref().unwrap_or("camera=(), microphone=(), geolocation=()"),
    );
    ctx.insert("csp_policy", &csp_safe);
    ctx.insert("permissions_policy", &perms_safe);

    // Bot protection
    ctx.insert("bot_protection", &config.bot_protection.as_deref().unwrap_or("off"));

    let ssl = config.ssl.unwrap_or(false);
    ctx.insert("ssl", &ssl);

    if ssl {
        ctx.insert(
            "ssl_cert",
            config
                .ssl_cert
                .as_deref()
                .unwrap_or(&format!("/etc/dockpanel/ssl/{domain}/fullchain.pem")),
        );
        ctx.insert(
            "ssl_key",
            config
                .ssl_key
                .as_deref()
                .unwrap_or(&format!("/etc/dockpanel/ssl/{domain}/privkey.pem")),
        );
    }

    match config.runtime.as_str() {
        "proxy" | "node" | "python" => {
            ctx.insert("proxy_port", &config.proxy_port.unwrap_or(3000));
            // Node/Python use same proxy template as "proxy" runtime
            ctx.insert("runtime", &"proxy");
            if ssl {
                templates.render("https.conf", &ctx)
            } else {
                templates.render("proxy.conf", &ctx)
            }
        }
        "php" => {
            ctx.insert(
                "php_socket",
                config
                    .php_socket
                    .as_deref()
                    .unwrap_or("unix:/run/php/php-fpm.sock"),
            );
            ctx.insert("php_preset", &config.php_preset.as_deref().unwrap_or("generic"));
            if ssl {
                templates.render("https.conf", &ctx)
            } else {
                templates.render("http.conf", &ctx)
            }
        }
        _ => {
            // Static site
            if ssl {
                templates.render("https.conf", &ctx)
            } else {
                templates.render("http.conf", &ctx)
            }
        }
    }
}

/// Write a per-site PHP-FPM pool config with resource limits, and answer with
/// the socket it will listen on.
///
/// `None` means this site gets no pool of its own here: no PHP of that version,
/// or a RHEL-family host and a site that runs as the shared web user (see
/// [`crate::services::fpm_pools`]).
pub async fn write_php_pool_config(
    domain: &str,
    php_version: &str,
    memory_mb: u32,
    max_workers: u32,
    pool_owner: Option<(&str, &str)>,
) -> Result<Option<String>, String> {
    use crate::services::fpm_pools::{self, Family};
    let Some(layout) = fpm_pools::layout(php_version).await else {
        return Ok(None);
    };
    if layout.family != Family::Debian && pool_owner.is_none() {
        return Ok(None);
    }

    let pool_name = fpm_pools::pool_name(domain);
    let socket = layout.socket_path(domain);

    // SFTP-enabled sites own their content under their own uid/gid (see
    // `services::sftp_accounts`), so the pool that reads/writes it must run as
    // that same identity — `www-data` would lose write access the moment the
    // site's directory is re-chowned. `None` (every non-SFTP site, the common
    // case) keeps the original shared identity.
    let (user, group) = pool_owner.unwrap_or(("www-data", "www-data"));
    // The socket is nginx's way in, so it is nginx's whoever the workers run
    // as. Owned by a site's account it answered every request with 502 from the
    // first full restart on (a reload keeps the old socket). On the RHEL family
    // it must not be `apache`'s either: that is the shared pool, whose PHP could
    // then talk FastCGI to this pool and run code as this site (GH #246).
    let (listen_owner, listen_group) = crate::services::host_env::nginx_owner();

    let config = format!(
        r#"[{pool_name}]
user = {user}
group = {group}
listen = {socket}
listen.owner = {listen_owner}
listen.group = {listen_group}
listen.mode = 0660

pm = dynamic
pm.max_children = {max_workers}
pm.start_servers = {start}
pm.min_spare_servers = 1
pm.max_spare_servers = {spare}
pm.max_requests = 500

php_admin_value[memory_limit] = {memory_mb}M
php_admin_value[upload_max_filesize] = 64M
php_admin_value[post_max_size] = 64M
php_admin_value[max_execution_time] = {PHP_MAX_EXECUTION_SECS}
{sessions}"#,
        start = std::cmp::min(2, max_workers),
        spare = std::cmp::min(3, max_workers),
        sessions = if layout.family == Family::Debian {
            String::new()
        } else {
            fpm_pools::session_lines(user)
        },
    );

    if layout.family != Family::Debian {
        fpm_pools::create_state_dirs(user, group).await?;
    }
    let pool_path = layout.config_path(domain);
    fpm_pools::write(&pool_path, &config).await?;

    tracing::info!("PHP-FPM pool config written: {pool_path} (user={user}, workers={max_workers}, memory={memory_mb}M)");
    Ok(Some(socket))
}

/// A site account's pool whose socket is not nginx's, rewritten so it is.
/// `None` when the pool needs no change, and always for a shared-user pool.
fn pool_with_nginx_socket(config: &str, owner: &str, group: &str) -> Option<String> {
    if !config.lines().any(|line| line.starts_with("user = sftp")) {
        return None;
    }
    let repaired: String = config
        .lines()
        .map(|line| {
            if line.starts_with("listen.owner = ") {
                format!("listen.owner = {owner}\n")
            } else if line.starts_with("listen.group = ") {
                format!("listen.group = {group}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    (repaired != config).then_some(repaired)
}

/// Repair site accounts' pools at agent start, which is how a socket fix
/// reaches an existing install: a socket owned by the account itself (nginx got
/// 502), or on the RHEL family by `apache` (the shared pool could use it). A
/// changed pool needs a full restart: a reload keeps the socket it already has.
pub async fn heal_sftp_pool_sockets() {
    use crate::services::fpm_pools::{self, Family};
    let (owner, group) = crate::services::host_env::nginx_owner();
    for layout in fpm_pools::layouts().await {
        let Ok(pools) = std::fs::read_dir(&layout.dir) else {
            continue;
        };
        let mut changed = false;
        for pool in pools.flatten() {
            let path = pool.path().to_string_lossy().into_owned();
            let Ok(config) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(repaired) = pool_with_nginx_socket(&config, owner, group) {
                match fpm_pools::write(&path, &repaired).await {
                    Ok(()) => changed = true,
                    Err(e) => tracing::warn!("Could not repair {path}: {e}"),
                }
            }
        }
        if changed {
            let service = match layout.family {
                Family::SystemRpm => "php-fpm".to_string(),
                _ => crate::services::pkg::php_fpm_unit_for(&layout.version).await,
            };
            match safe_command("systemctl").args(["restart", &service]).output().await {
                Ok(o) if o.status.success() => {
                    tracing::info!("Repaired site pool sockets and restarted {service}")
                }
                Ok(o) => tracing::warn!(
                    "Repaired site pool sockets, but restarting {service} failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
                Err(e) => tracing::warn!("Could not restart {service}: {e}"),
            }
        }
    }
}

/// Reload PHP-FPM for a given version.
pub async fn reload_php_fpm(php_version: &str) -> Result<(), String> {
    let service = crate::services::pkg::php_fpm_unit_for(php_version).await;
    let output = safe_command("systemctl")
        .args(["reload", &service])
        .output()
        .await
        .map_err(|e| format!("Failed to reload {service}: {e}"))?;

    if output.status.success() {
        tracing::info!("{service} reloaded");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Not fatal — pool config will apply on next restart
        tracing::warn!("{service} reload failed (will apply on restart): {stderr}");
        Ok(())
    }
}

/// Run `nginx -t` to test configuration.
pub async fn test_config() -> Result<CmdOutput, std::io::Error> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        safe_command("nginx").arg("-t").output(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "nginx -t timed out"))??;

    Ok(CmdOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

/// Reload nginx gracefully.
pub async fn reload() -> Result<(), String> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        safe_command("nginx").args(["-s", "reload"]).output(),
    )
    .await
    .map_err(|_| "Nginx reload timed out".to_string())?
    .map_err(|e| format!("Failed to execute nginx: {e}"))?;

    if output.status.success() {
        tracing::info!("Nginx reloaded successfully");
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::error!("Nginx reload failed: {stderr}");
        Err(format!("Nginx reload failed: {stderr}"))
    }
}

// ── keeping the vhost a site write is about to replace ──────────────────────
//
// `restore_or_remove` above is an IN-PROCESS rollback: the writer holds the
// previous body in a local and puts it back when `nginx -t` rejects whatever
// replaced it. That covers the failure it was written for and nothing else. It
// cannot help if the process dies between the rename and the test, and it does
// not fire at all for the likelier loss — a replacement that is syntactically
// valid, passes `nginx -t`, and is simply not what the operator meant. In both
// cases the only copy of the old body was the local that went out of scope.
//
// So a site write that finds a vhost already at its path leaves a copy on disk
// before replacing it. `put_site` is the one writer that does this today: it is
// the path a domain arrives on, and therefore the one where the body being
// replaced can belong to something nobody remembers putting there. The other
// vhost writers (Docker apps, git deploys, rename) keep the in-process rollback
// alone.

/// Where superseded vhost bodies are kept.
///
/// Deliberately NOT under `/etc/nginx`: nginx loads `sites-enabled/*.conf` by
/// glob, so a backup written beside the live file is a second `server` block
/// for the same `server_name`. Nginx still starts, silently picks one of them,
/// and warns about a conflicting server name into a log nobody reads.
///
/// Deliberately not `/var/backups/dockpanel/{domain}` either — that is already
/// the site-archive namespace, and `backup_verify` and `backup_drill` enumerate
/// it expecting restorable tarballs.
///
/// `/var/backups/dockpanel` IS in the agent unit's `ReadWritePaths`, and
/// `services::backups::secure_backup_tree` re-chmods that whole tree to 0700 on
/// every agent start, so this subtree inherits the root-only guarantee rather
/// than restating it. The explicit 0700 below covers the window before the
/// first such pass reaches a directory this created.
const VHOST_BACKUP_DIR: &str = "/var/backups/dockpanel/nginx-vhosts";

/// Superseded bodies kept per domain before the oldest is dropped.
const VHOST_BACKUP_KEEP: usize = 10;

// Indirected so the tests can run hermetically under a temp directory — the
// same reason and the same shape as `services::backups::backups_root`. The
// override exists only in `cfg(test)` builds; a release binary cannot relocate
// this.
#[cfg(not(test))]
fn vhost_backup_root() -> std::path::PathBuf {
    std::path::PathBuf::from(VHOST_BACKUP_DIR)
}
#[cfg(test)]
fn vhost_backup_root() -> std::path::PathBuf {
    std::env::temp_dir().join("dockpanel-vhost-backups")
}

/// Read the vhost a site write is about to replace, and keep a copy on disk.
///
/// Drop-in for the `std::fs::read_to_string(path).ok()` the writer opened with:
/// it returns the same `Option<String>` that goes to `restore_or_remove`, so
/// the in-process rollback is unchanged and this is purely additive.
///
/// `replacement` is the body about to be written. When it equals what is there,
/// nothing is being lost and nothing is copied: a certificate renewal re-renders
/// the vhost unchanged, and those copies would push real ones out of retention.
///
/// **Never fails the caller.** A backup that cannot be written is logged and
/// the write proceeds. Refusing to deploy a site because its backup directory
/// is full would turn a safety net into an outage, which is the opposite of
/// what this is for.
pub fn capture_previous(config_path: &str, domain: &str, replacement: &str) -> Option<String> {
    let previous = std::fs::read_to_string(config_path).ok()?;
    if previous == replacement {
        return Some(previous);
    }
    if let Err(e) = store_vhost_backup(domain, &previous) {
        tracing::warn!(
            "Could not back up the vhost for {domain} before replacing it \
             ({} bytes); proceeding with the write: {e}",
            previous.len()
        );
    }
    Some(previous)
}

/// Write one superseded body under `{root}/{domain}/`, then prune the oldest.
/// A body identical to the newest copy is not stored again: a write that
/// `nginx -t` rejects is rolled back, so each retry replaces the same body.
///
/// `domain` becomes a path segment, so it is checked here rather than trusted.
/// The caller reaches this through a route that already validated the domain,
/// but a directory of backups is the wrong place to depend on that staying true.
fn store_vhost_backup(domain: &str, body: &str) -> Result<(), String> {
    if !domain_is_safe_segment(domain) {
        return Err(format!("refusing to use {domain:?} as a directory name"));
    }

    use std::os::unix::fs::PermissionsExt;
    let dir = vhost_backup_root().join(domain);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok();

    if newest_vhost_backup(&dir)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|kept| kept == body)
    {
        return Ok(());
    }

    // Timestamp then counter, both fixed width, so filename order is age order
    // (the prune and the check above rely on it) even for two writes within one
    // millisecond.
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S.%3f");
    let mut n = 0;
    let mut path = dir.join(format!("{stamp}-{n:03}.conf"));
    while path.exists() {
        n += 1;
        if n > 999 {
            return Err("more than 999 backups within one millisecond".into());
        }
        path = dir.join(format!("{stamp}-{n:03}.conf"));
    }

    std::fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).ok();

    prune_vhost_backups(&dir);
    Ok(())
}

/// Is this safe to use as a single path segment?
///
/// Not a domain validator — `is_valid_domain` already guards the routes. This
/// asks only the narrower question a directory name needs answered, and answers
/// it without trusting the caller: no separators, no traversal, no absolute
/// path, nothing that is not plainly a domain character.
fn domain_is_safe_segment(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.starts_with('.')
        && domain != ".."
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn newest_vhost_backup(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "conf"))
        .max()
}

/// Keep the newest `VHOST_BACKUP_KEEP` bodies for one domain, drop the rest.
///
/// Ordering is by filename, which is why the timestamp is fixed-width and
/// leads: `read_dir` returns entries in whatever order the filesystem likes,
/// and mtime is the wrong key for files whose content is older than they are.
fn prune_vhost_backups(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<std::ffi::OsString> = entries
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().ends_with(".conf"))
        .collect();
    if names.len() <= VHOST_BACKUP_KEEP {
        return;
    }
    names.sort();
    for old in &names[..names.len() - VHOST_BACKUP_KEEP] {
        std::fs::remove_file(dir.join(old)).ok();
    }
}

#[cfg(test)]
mod php_socket_tests {
    use super::{runs_in_shared_php_pool, vhost_php_socket, wire_php_version};

    #[test]
    fn only_the_wire_form_carries_a_version() {
        assert_eq!(wire_php_version("unix:/run/php/php8.4-fpm.sock"), Some("8.4"));
        assert_eq!(wire_php_version("unix:/run/php/php8.4-fpm-a_example_test.sock"), None);
        assert_eq!(wire_php_version("unix:/run/php-fpm/www.sock"), None);
        assert_eq!(wire_php_version("unix:/var/opt/remi/php83/run/php-fpm/www.sock"), None);
    }

    #[test]
    fn the_current_socket_is_read_from_the_vhost() {
        let vhost = "server {\n    # fastcgi_pass unix:/old.sock;\n    location ~ \\.php$ {\n        fastcgi_pass unix:/run/php-fpm/www.sock;\n    }\n}\n";
        assert_eq!(vhost_php_socket(vhost).as_deref(), Some("unix:/run/php-fpm/www.sock"));
        assert_eq!(vhost_php_socket("location / { proxy_pass http://127.0.0.1:80; }"), None);
    }

    #[test]
    fn only_the_sites_own_socket_is_not_the_shared_pool() {
        let pass = |s: &str| format!("    fastcgi_pass unix:{s};\n");
        for own in [
            "/run/php/php8.3-fpm-a_test.sock",
            "/run/php-fpm/a_test.sock",
            "/var/opt/remi/php83/run/php-fpm/a_test.sock",
        ] {
            assert!(!runs_in_shared_php_pool("a.test", &pass(own)), "{own}");
        }
        for shared in ["/run/php/php8.3-fpm.sock", "/run/php-fpm/www.sock", "/run/php-fpm/xa_test.sock"] {
            assert!(runs_in_shared_php_pool("a.test", &pass(shared)), "{shared}");
        }
        assert!(!runs_in_shared_php_pool("a.test", "location / { try_files $uri =404; }"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── where a rendered vhost lands — s317 / v2.74.0 ───────────────────
    //
    // These exercise the DECISION, not the two names it chooses between. It was
    // extracted precisely so it could be reached from here: while it lived
    // inline in five writers there was nothing a test could hold.

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dockpanel-vhost-target-{name}"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn everything_a_site_leaves_behind_is_listed_under_its_own_name() {
        let listed = domain_leftovers("a.example");
        assert!(listed[0].ends_with("/a.example.conf.disabled"));
        assert_eq!(listed[1], "/etc/nginx/redirects/a.example.conf");
        assert_eq!(listed[2], "/etc/nginx/auth/a.example.conf");
        assert_eq!(listed[3], "/etc/nginx/htpasswd/a.example");
    }

    #[test]
    fn leftovers_are_removed_and_a_missing_one_is_not_a_failure() {
        let dir = scratch("leftovers");
        let present = dir.join("present").display().to_string();
        let missing = dir.join("missing").display().to_string();
        let stuck = dir.join("stuck").display().to_string();
        std::fs::write(&present, "x").unwrap();

        assert_eq!(remove_present(&[present.clone(), missing]), Ok(()));
        assert!(!std::path::Path::new(&present).exists());

        // A directory cannot be removed as a file: it is named, and the rest still go.
        std::fs::create_dir(&stuck).unwrap();
        std::fs::write(&present, "x").unwrap();
        let err = remove_present(&[stuck.clone(), present.clone()]).unwrap_err();
        assert!(err.contains(&stuck));
        assert!(!std::path::Path::new(&present).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_site_with_nothing_parked_is_written_into_service() {
        let dir = scratch("live");
        let in_service = dir.join("a.example.conf");
        let parked = dir.join("a.example.conf.disabled");
        std::fs::write(&in_service, "server {}").unwrap();

        let target = vhost_target_between(in_service.to_str().unwrap(), parked.to_str().unwrap());

        assert_eq!(target.path(), in_service.to_str().unwrap());
        assert!(target.is_live(), "a live site still owes nginx a test and a reload");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_parked_body_takes_the_write_and_the_site_stays_offline() {
        let dir = scratch("parked");
        let in_service = dir.join("b.example.conf");
        let parked = dir.join("b.example.conf.disabled");
        std::fs::write(&in_service, "return 503;").unwrap();
        std::fs::write(&parked, "server { listen 80; }").unwrap();

        let target = vhost_target_between(in_service.to_str().unwrap(), parked.to_str().unwrap());

        // The invariant the whole fix exists for: the render does not replace
        // whatever is answering for this name.
        assert_ne!(target.path(), in_service.to_str().unwrap());
        assert_eq!(target.path(), parked.to_str().unwrap());
        assert!(
            !target.is_live(),
            "nothing went into service, so no reload is owed and none may be claimed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_stub_is_left_alone_even_when_the_parked_body_is_empty() {
        // An empty file is still a parked body. Keying on content rather than
        // existence would have made a truncated backup look like a live site.
        let dir = scratch("empty");
        let in_service = dir.join("d.example.conf");
        let parked = dir.join("d.example.conf.disabled");
        std::fs::write(&in_service, "return 503;").unwrap();
        std::fs::write(&parked, "").unwrap();

        let target = vhost_target_between(in_service.to_str().unwrap(), parked.to_str().unwrap());

        assert!(!target.is_live());
        assert_eq!(target.path(), parked.to_str().unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_maintenance_response_answers_where_the_site_answered() {
        // The exact shape the templates emit when the panel knows its address.
        // A stub naming `listen 80` is attached to a different socket and is
        // never consulted, which is how disabling a site did nothing at all.
        let vhost = "server {\n    listen 203.0.113.10:80;\n    listen [::]:80;\n    server_name a.example;\n    root /var/www/a.example/public;\n}\n";
        let l = listener_lines(vhost);
        assert!(l.contains("listen 203.0.113.10:80;"), "the site's own address must come across: {l}");
        assert!(l.contains("listen [::]:80;"));
        assert!(!l.contains("server_name"), "only listeners and certificates travel");
        assert!(!l.contains("root "));
    }

    #[test]
    fn a_tls_site_can_still_say_it_is_disabled_over_https() {
        // `listen …443 ssl` without a certificate is a config nginx refuses, so
        // the certificate lines have to travel with the listener.
        let vhost = "server {\n    listen 203.0.113.10:80;\n    server_name a.example;\n}\nserver {\n    listen 203.0.113.10:443 ssl;\n    listen [::]:443 ssl;\n    ssl_certificate /etc/ssl/a/fullchain.pem;\n    ssl_certificate_key /etc/ssl/a/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n";
        let l = listener_lines(vhost);
        assert!(l.contains("listen 203.0.113.10:443 ssl;"));
        assert!(l.contains("ssl_certificate /etc/ssl/a/fullchain.pem;"));
        assert!(l.contains("ssl_certificate_key /etc/ssl/a/privkey.pem;"));
        // Everything else about TLS has a working default; carrying it would be
        // copying the site rather than its doorway.
        assert!(!l.contains("ssl_protocols"));
    }

    #[test]
    fn a_repeated_listener_is_emitted_once() {
        // Both server blocks of the https template carry `listen [::]:80`, and
        // nginx refuses a server block that names the same address twice.
        let vhost = "server {\n    listen [::]:80;\n}\nserver {\n    listen [::]:80;\n}\n";
        assert_eq!(listener_lines(vhost).matches("listen [::]:80;").count(), 1);
    }

    #[test]
    fn both_paths_come_from_one_function_so_they_cannot_drift() {
        // The writer that parks a body and every writer that has to notice it
        // read the same two names from here.
        let (in_service, parked) = vhost_paths_for("c.example", true);
        assert!(in_service.ends_with("/sites-enabled/c.example.conf"));
        assert!(parked.ends_with("/sites-available/c.example.conf.disabled"));
        assert_ne!(in_service, parked);
    }

    #[test]
    fn the_rhel_family_has_no_second_directory_so_both_paths_share_conf_d() {
        // RHEL's nginx package ships neither sites-available nor sites-enabled;
        // this is the branch that was missing entirely, and every site write on
        // that family failed ENOENT until it existed.
        let (in_service, parked) = vhost_paths_for("c.example", false);
        assert_eq!(in_service, "/etc/nginx/conf.d/c.example.conf");
        assert_eq!(parked, "/etc/nginx/conf.d/c.example.conf.disabled");
        assert_ne!(in_service, parked);
        // nginx's own `include conf.d/*.conf` cannot match the parked name.
        assert!(!parked.ends_with(".conf"), "the parked name must fall outside nginx's own glob");
    }

    // ── static-vhost deny retrofit — s311 / v2.68.2 ─────────────────────
    //
    // The defect these guard against is not "the denies are missing from the
    // template" (v2.68.0 fixed that and a pin suite covers it). It is that a
    // template fix does not reach a vhost already written, and the site that
    // most needs it — one switched from php to static — is exactly a vhost
    // already written.

    /// Both templates state it once per server block that serves a site folder,
    /// and a vhost from before them is brought to the same line.
    #[test]
    fn a_vhost_that_serves_a_site_refuses_a_foreign_link() {
        for template in [
            include_str!("../templates/nginx/http.conf"),
            include_str!("../templates/nginx/https.conf"),
        ] {
            let guard = "disable_symlinks if_not_owner from={{ root }}/{{ domain }};";
            assert_eq!(template.matches(guard).count(), 1);
        }

        let old = "server {\n    server_name a.example;\n    root /var/www/a.example/public;\n}\n";
        let patched = patch_symlink_guard(old, "a.example").expect("a candidate");
        assert_eq!(
            patched,
            "server {\n    server_name a.example;\n    root /var/www/a.example/public;\n    \
             disable_symlinks if_not_owner from=/var/www/a.example;\n}\n"
        );
        assert!(patch_symlink_guard(&patched, "a.example").is_none(), "idempotent");

        let magento = old.replace("/public;", "/pub;");
        assert!(patch_symlink_guard(&magento, "a.example").is_some());
        // Not a site's own folder: an operator's vhost, the ACME root, another
        // domain's folder, and a setting someone already made.
        for (body, domain) in [
            ("server {\n    root /var/www/acme;\n}\n", "a.example"),
            ("server {\n    root /srv/a.example/public;\n}\n", "a.example"),
            (old, "example"),
            (&*old.replace("server {\n", "server {\n    disable_symlinks off;\n"), "a.example"),
        ] {
            assert!(patch_symlink_guard(body, domain).is_none(), "{body}");
        }
    }

    const STATIC_VHOST: &str = "server {\n    listen 80;\n    server_name a.example;\n    root /var/www/a.example/public;\n    index index.html index.htm;\n\n    location / {\n        try_files $uri $uri/ =404;\n    }\n}\n";

    #[test]
    fn retrofit_patches_a_static_vhost_once_and_only_once() {
        let patched = patch_static_vhost(STATIC_VHOST).expect("a static vhost is a candidate");
        assert!(patched.contains("location ~ /\\.(?!well-known)"));
        assert!(patched.contains("location ~ \\.php$"));
        assert!(patched.contains("location ~ ^/sites/.*/private/"));
        // The site must keep working: the original serving block survives.
        assert!(patched.contains("try_files $uri $uri/ =404;"));
        assert!(patched.contains("root /var/www/a.example/public;"));
        // Idempotent — a second pass is not a candidate at all.
        assert!(patch_static_vhost(&patched).is_none());
        // Exactly one insertion, not one per line.
        assert_eq!(patched.matches("deny all;").count(), 3);
    }

    #[test]
    fn retrofit_adds_only_the_deny_an_earlier_version_missed() {
        // The reach question asked of this function's OWN prior output. A box
        // patched by v2.68.2 carries two denies; v2.68.3 adds a third. It must
        // gain exactly that one and duplicate neither of the others — the shape
        // that made a template fix, then a panel-only fix, each reach the wrong
        // population.
        let v2682 = patch_static_vhost(STATIC_VHOST).expect("candidate");
        let stale = v2682.replace(
            "\n    # drupal's private file store: no dot segment and no .php suffix, so\n    # neither deny above covers it.\n    location ~ ^/sites/.*/private/ {\n        deny all;\n    }\n",
            "",
        );
        assert!(!stale.contains("sites/.*/private"), "fixture must model a v2.68.2 body");
        assert_eq!(stale.matches("deny all;").count(), 2);

        let upgraded = patch_static_vhost(&stale).expect("a two-deny body is still a candidate");
        assert_eq!(upgraded.matches("deny all;").count(), 3);
        assert_eq!(upgraded.matches("location ~ /\\.(?!well-known)").count(), 1);
        assert_eq!(upgraded.matches("location ~ \\.php$").count(), 1);
        assert_eq!(upgraded.matches("location ~ ^/sites/.*/private/").count(), 1);
        assert!(patch_static_vhost(&upgraded).is_none());
    }

    #[test]
    fn retrofit_never_returns_a_body_it_added_nothing_to() {
        // The caller logs "Retrofitted … onto <file>" on any successful WRITE, not
        // on content. So a Some(_) carrying zero denies is a false green on an
        // unprotected vhost, repeating every restart. It happened: candidacy asked
        // `contains(index…)` (substring) and insertion asked `trim() ==` (whole
        // line), and a trailing comment satisfied one and never the other.
        let commented = STATIC_VHOST.replace(
            "    index index.html index.htm;\n",
            "    index index.html index.htm; # set by hand\n",
        );
        assert!(commented.contains("index index.html index.htm;"), "substring still present");
        assert!(
            !commented.lines().any(|l| l.trim() == "index index.html index.htm;"),
            "…but no whole line matches — the two predicates disagree on this input",
        );

        // Whatever the verdict, it may never be "changed, with nothing added".
        for body in [&commented, &STATIC_VHOST.to_string()] {
            if let Some(out) = patch_static_vhost(body) {
                assert!(
                    out.contains("deny all;"),
                    "returned a patched body with no deny in it",
                );
            }
        }
    }

    #[test]
    fn retrofit_skips_a_php_vhost() {
        // A php vhost carries the denies in its preset branch already, and its
        // `.php` location is a HANDLER — denying it would stop the site dead.
        let php = "server {\n    index index.html index.htm;\n    location ~ \\.php$ {\n        fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n    }\n}\n";
        assert!(patch_static_vhost(php).is_none());
    }

    #[test]
    fn retrofit_skips_a_vhost_that_is_not_static() {
        // A proxy vhost has no static index line; nothing to key on, nothing to do.
        let proxy = "server {\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}\n";
        assert!(patch_static_vhost(proxy).is_none());
    }

    // ── Git Deploy vhost extras (#132) ──────────────────────────────────

    const VHOST: &str = "server {\n    server_name a.example.com;\n    client_max_body_size 64m;\n\n    gzip on;\n\n{BLOCK}    access_log /var/log/nginx/a.example.com.access.log;\n    error_log /var/log/nginx/a.example.com.error.log;\n}\n";

    fn vhost(block: &str) -> String {
        VHOST.replace("{BLOCK}", block)
    }

    #[test]
    fn extras_insert_replace_remove_roundtrip() {
        let none = VhostExtras::default();
        let base = vhost("");
        assert_eq!(patch_vhost_extras(&base, "a.example.com", &none).unwrap(), base);

        let with = VhostExtras {
            custom_nginx: Some("proxy_read_timeout 120s;\nadd_header X-A 1;".into()),
            max_upload_mb: Some(512),
        };
        let p1 = patch_vhost_extras(&base, "a.example.com", &with).unwrap();
        assert!(p1.contains("    # Custom directives\nproxy_read_timeout 120s;\nadd_header X-A 1;\n    # End custom directives\n"));
        assert!(p1.contains("client_max_body_size 512m;"));
        assert!(!p1.contains("client_max_body_size 64m;"));
        // idempotent
        assert_eq!(patch_vhost_extras(&p1, "a.example.com", &with).unwrap(), p1);
        // replace
        let other = VhostExtras { custom_nginx: Some("expires 1d;".into()), max_upload_mb: Some(512) };
        let p2 = patch_vhost_extras(&p1, "a.example.com", &other).unwrap();
        assert!(p2.contains("expires 1d;") && !p2.contains("proxy_read_timeout"));
        assert_eq!(p2.matches("# Custom directives").count(), 1);
        // remove: custom gone, the upload limit back to the template default
        let off = VhostExtras { custom_nginx: None, max_upload_mb: None };
        let p3 = patch_vhost_extras(&p2, "a.example.com", &off).unwrap();
        assert!(!p3.contains("Custom directives") && !p3.contains("expires 1d"));
        assert!(p3.contains("client_max_body_size 64m;") && !p3.contains("512m"));
        assert_eq!(p3, base);
        assert!(p3.contains("access_log /var/log/nginx/a.example.com.access.log;"));
    }

    #[test]
    fn extras_patch_handles_the_marker_less_block_older_vhosts_carry() {
        let old = vhost("    # Custom directives\nexpires 1d;\n\n");
        let off = patch_vhost_extras(&old, "a.example.com", &VhostExtras::default()).unwrap();
        assert!(!off.contains("expires 1d") && !off.contains("Custom directives"));
        let on = VhostExtras { custom_nginx: Some("expires 2d;".into()), max_upload_mb: None };
        let p = patch_vhost_extras(&old, "a.example.com", &on).unwrap();
        assert!(p.contains("expires 2d;") && !p.contains("expires 1d"));
        assert!(p.contains("client_max_body_size 64m;"));
    }

    #[test]
    fn extras_patch_refuses_a_body_without_the_access_log() {
        assert!(patch_vhost_extras("server {}\n", "a.example.com", &VhostExtras::default()).is_none());
    }

    #[test]
    fn extras_path_refuses_anything_but_a_domain() {
        assert!(extras_path("a.example.com").is_some());
        assert!(extras_path("../etc/passwd").is_none());
        assert!(extras_path("a/b").is_none());
        assert!(extras_path("").is_none());
    }

    #[test]
    fn extras_validation_is_the_sites_validation() {
        let bad = VhostExtras { custom_nginx: Some("return 301 /x;".into()), max_upload_mb: None };
        assert!(save_extras("a.example.com", bad).is_err());
        let big = VhostExtras { custom_nginx: None, max_upload_mb: Some(0) };
        assert!(save_extras("a.example.com", big).is_err());
    }

    // ── custom_nginx per-statement validation — s241 C2 ─────────────────

    #[test]
    fn custom_nginx_blocks_semicolon_chained_directive() {
        // The whole-line-token bypass: a whitelisted leading directive must not
        // let a dangerous directive ride along after ';'.
        assert!(validate_custom_nginx("sendfile on; access_log /var/www/victim/public/shell.php;").is_err());
        assert!(validate_custom_nginx("gzip on; return 301 https://evil$request_uri;").is_err());
        assert!(validate_custom_nginx("add_header X y; proxy_pass http://169.254.169.254/;").is_err());
        assert!(validate_custom_nginx("client_max_body_size 10m; error_log /tmp/x;").is_err());
    }

    #[test]
    fn custom_nginx_allows_benign_statements() {
        assert!(validate_custom_nginx("proxy_read_timeout 120s;").is_ok());
        assert!(validate_custom_nginx("gzip_types text/css application/json;").is_ok());
        assert!(validate_custom_nginx("add_header X-Frame-Options SAMEORIGIN;").is_ok());
        assert!(validate_custom_nginx("").is_ok());
        // Block-escape and comment injection still rejected.
        assert!(validate_custom_nginx("location / { root /etc; }").is_err());
        assert!(validate_custom_nginx("# sneaky").is_err());
    }

    /// This test used to assert the OPPOSITE — that `client_max_body_size 20m;`
    /// is valid input — which pinned the validator accepting the single most
    /// obvious thing an operator types here, and nginx then refused the whole
    /// site with `"client_max_body_size" directive is duplicate`. The site
    /// template writes it at server level and the custom block lands in that
    /// same server block.
    #[test]
    fn custom_nginx_refuses_what_the_template_already_sets() {
        for stmt in [
            "client_max_body_size 20m;",
            "gzip on;",
            "gzip_min_length 512;",
            // Case and leading whitespace must not smuggle one past.
            "  Client_Max_Body_Size 50m;",
            // Nor may it ride behind a statement that is fine on its own.
            "proxy_read_timeout 60s; gzip off;",
        ] {
            let e = validate_custom_nginx(stmt).expect_err(stmt);
            assert!(e.contains("already sets"), "{stmt} -> {e}");
        }
    }

    /// The other half, and the reason the list is three names rather than the
    /// six the template emits: these ARE written by the template too, and nginx
    /// accepts them a second time — `add_header` and `gzip_types` append, and
    /// `expires` appears only inside `location` blocks, a different context.
    /// Refusing them would take away working configuration.
    #[test]
    fn custom_nginx_still_allows_what_the_template_emits_without_colliding() {
        assert!(validate_custom_nginx("add_header X-Extra 1;").is_ok());
        assert!(validate_custom_nginx("gzip_types application/wasm;").is_ok());
        assert!(validate_custom_nginx("expires 1d;").is_ok());
    }

    // ── header-value sanitization — s241 C1 (agent defense-in-depth) ────

    #[test]
    fn header_sanitize_strips_breakout_chars() {
        assert_eq!(sanitize_header_value("default-src 'self'; script-src 'self'"), "default-src 'self'; script-src 'self'");
        // Quote / backslash / braces removed so they can't close the add_header arg.
        assert_eq!(sanitize_header_value("x\" always; location /p { }"), "x always; location /p  ");
        assert!(!sanitize_header_value("a\"b\\c{d}").contains('"'));
        assert!(!sanitize_header_value("a\"b\\c{d}").contains('\\'));
    }

    // ── vhost backups ───────────────────────────────────────────────────
    //
    // These run against the `cfg(test)` backup root, so they touch a temp
    // directory rather than `/var/backups`. Each test owns a distinct domain
    // so they stay independent under the parallel test runner.

    fn backup_scratch(domain: &str) -> std::path::PathBuf {
        let dir = vhost_backup_root().join(domain);
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    fn conf_scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("dockpanel-vhost-backup-src-{name}"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn the_body_a_write_replaces_is_kept_on_disk() {
        let domain = "kept.example";
        let backups = backup_scratch(domain);
        let src = conf_scratch("kept");
        let conf = src.join("kept.example.conf");
        std::fs::write(&conf, "server { server_name kept.example; }").unwrap();

        let previous = capture_previous(conf.to_str().unwrap(), domain, "next");

        // The caller still gets exactly what it got before, for restore_or_remove.
        assert_eq!(
            previous.as_deref(),
            Some("server { server_name kept.example; }"),
            "capture_previous must stay a drop-in for read_to_string(..).ok()"
        );

        let kept: Vec<_> = std::fs::read_dir(&backups).unwrap().flatten().collect();
        assert_eq!(kept.len(), 1, "the replaced body should have been kept");
        assert_eq!(
            std::fs::read_to_string(kept[0].path()).unwrap(),
            "server { server_name kept.example; }"
        );

        std::fs::remove_dir_all(&backups).ok();
        std::fs::remove_dir_all(&src).ok();
    }

    #[test]
    fn a_first_write_has_nothing_to_keep() {
        let domain = "fresh.example";
        let backups = backup_scratch(domain);
        let src = conf_scratch("fresh");

        let previous = capture_previous(src.join("fresh.example.conf").to_str().unwrap(), domain, "next");

        assert!(previous.is_none(), "nothing was there to replace");
        assert!(
            !backups.exists(),
            "creating a site on a free domain must not leave an empty backup dir"
        );
        std::fs::remove_dir_all(&src).ok();
    }

    #[test]
    fn successive_writes_each_keep_their_own_body() {
        let domain = "successive.example";
        let backups = backup_scratch(domain);
        let src = conf_scratch("successive");
        let conf = src.join("successive.example.conf");

        // Two saves in a row: the first keeps what was there, the second keeps
        // what the first wrote. Neither may overwrite the other's copy — a
        // second save inside the same second is the ordinary case, not a rare one.
        std::fs::write(&conf, "one").unwrap();
        capture_previous(conf.to_str().unwrap(), domain, "next");
        std::fs::write(&conf, "two").unwrap();
        capture_previous(conf.to_str().unwrap(), domain, "next");

        let mut bodies: Vec<String> = std::fs::read_dir(&backups)
            .unwrap()
            .flatten()
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        bodies.sort();

        assert_eq!(bodies, vec!["one".to_string(), "two".to_string()]);

        std::fs::remove_dir_all(&backups).ok();
        std::fs::remove_dir_all(&src).ok();
    }

    #[test]
    fn retention_drops_the_oldest_and_keeps_the_newest() {
        let domain = "pruned.example";
        let dir = backup_scratch(domain);
        std::fs::create_dir_all(&dir).unwrap();

        // Names are what the prune orders by, so write them directly rather
        // than sleeping a real millisecond per file.
        for i in 0..(VHOST_BACKUP_KEEP + 5) {
            std::fs::write(dir.join(format!("20260101-000000.{i:03}.conf")), "x").unwrap();
        }
        // A stray non-backup file must survive: the prune owns *.conf, not the dir.
        std::fs::write(dir.join("notes.txt"), "x").unwrap();

        prune_vhost_backups(&dir);

        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".conf"))
            .collect();
        left.sort();

        assert_eq!(left.len(), VHOST_BACKUP_KEEP);
        assert_eq!(
            left[0], "20260101-000000.005.conf",
            "the five oldest should be the ones dropped"
        );
        assert!(
            dir.join("notes.txt").exists(),
            "prune must not touch non-backups"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_backup_that_cannot_be_written_never_fails_the_write() {
        let src = conf_scratch("unsafe-domain");
        let conf = src.join("x.conf");
        std::fs::write(&conf, "body").unwrap();

        // A domain that would escape its directory is refused by the store...
        assert!(store_vhost_backup("../../etc/nginx", "body").is_err());

        // ...and the caller is still handed the previous body, because a failed
        // backup must never be the reason a site does not deploy.
        let previous = capture_previous(conf.to_str().unwrap(), "../../etc/nginx", "next");
        assert_eq!(previous.as_deref(), Some("body"));

        std::fs::remove_dir_all(&src).ok();
    }

    fn kept_bodies(dir: &std::path::Path) -> Vec<String> {
        let mut paths: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
        paths.sort();
        paths.iter().map(|p| std::fs::read_to_string(p).unwrap()).collect()
    }

    /// Certificate renewals re-render the whole vhost, usually byte for byte.
    /// Each such write must not push an older, different body out of retention.
    #[test]
    fn rewrites_that_change_nothing_do_not_evict_the_original() {
        let domain = "unchanged.example";
        let backups = backup_scratch(domain);
        let src = conf_scratch("unchanged");
        let conf = src.join("unchanged.example.conf");

        std::fs::write(&conf, "hand written").unwrap();
        capture_previous(conf.to_str().unwrap(), domain, "rendered");
        std::fs::write(&conf, "rendered").unwrap();
        for _ in 0..(VHOST_BACKUP_KEEP * 2) {
            capture_previous(conf.to_str().unwrap(), domain, "rendered");
        }

        assert_eq!(kept_bodies(&backups), vec!["hand written".to_string()]);

        std::fs::remove_dir_all(&backups).ok();
        std::fs::remove_dir_all(&src).ok();
    }

    /// A write `nginx -t` rejects is rolled back, so every retry replaces the
    /// same body again. One copy of it is enough.
    #[test]
    fn retries_of_a_rolled_back_write_keep_one_copy() {
        let domain = "retried.example";
        let backups = backup_scratch(domain);
        let src = conf_scratch("retried");
        let conf = src.join("retried.example.conf");
        std::fs::write(&conf, "live").unwrap();

        for _ in 0..(VHOST_BACKUP_KEEP * 2) {
            capture_previous(conf.to_str().unwrap(), domain, "rejected");
        }

        assert_eq!(kept_bodies(&backups), vec!["live".to_string()]);

        std::fs::remove_dir_all(&backups).ok();
        std::fs::remove_dir_all(&src).ok();
    }

    /// Filename order is age order, including copies made in one millisecond:
    /// both the prune and the duplicate check rely on it.
    #[test]
    fn filename_order_is_write_order() {
        let domain = "ordered.example";
        let backups = backup_scratch(domain);
        let bodies: Vec<String> = (0..VHOST_BACKUP_KEEP).map(|i| format!("body {i}")).collect();
        for body in &bodies {
            store_vhost_backup(domain, body).unwrap();
        }

        assert_eq!(kept_bodies(&backups), bodies);

        std::fs::remove_dir_all(&backups).ok();
    }

    #[test]
    fn only_plain_domain_characters_may_name_a_directory() {
        assert!(domain_is_safe_segment("example.com"));
        assert!(domain_is_safe_segment("a-b_c.example.co.uk"));

        assert!(!domain_is_safe_segment(""));
        assert!(!domain_is_safe_segment(".."));
        assert!(!domain_is_safe_segment(".hidden"));
        assert!(!domain_is_safe_segment("a/b"));
        assert!(!domain_is_safe_segment(r"a\b"));
        assert!(!domain_is_safe_segment("/etc/nginx"));
        assert!(!domain_is_safe_segment(&"a".repeat(254)));
    }

    #[test]
    fn nginx_waits_as_long_as_a_site_pool_may_run() {
        assert!(NGINX_PHP_TIMEOUT_CONTENT
            .contains(&format!("fastcgi_read_timeout {PHP_MAX_EXECUTION_SECS}s;")));
    }

    #[test]
    fn hardening_dropin_and_templates_hide_version_headers() {
        assert!(NGINX_TOKENS_CONTENT.contains("server_tokens off;"));
        assert!(!NGINX_HARDENING_CONTENT.contains("server_tokens"));
        assert!(NGINX_HARDENING_CONTENT.contains("fastcgi_hide_header X-Powered-By;"));
        assert!(NGINX_HARDENING_CONTENT.contains("proxy_hide_header X-Powered-By;"));

        let templates = init_templates();
        let make_cfg = |val: serde_json::Value| -> SiteConfig {
            serde_json::from_value(val).expect("valid SiteConfig json")
        };

        let php_http = render_site_config(
            &templates,
            "php.example.com",
            &make_cfg(serde_json::json!({
                "runtime": "php",
                "php_socket": "unix:/run/php/php8.3-fpm.sock",
                "php_preset": "generic",
                "ssl": false
            })),
        )
        .unwrap();
        assert!(php_http.contains("server_tokens off;"));
        assert!(php_http.contains("fastcgi_hide_header X-Powered-By;"));

        let proxy_http = render_site_config(
            &templates,
            "app.example.com",
            &make_cfg(serde_json::json!({
                "runtime": "proxy",
                "proxy_port": 3000,
                "ssl": false
            })),
        )
        .unwrap();
        assert!(proxy_http.contains("server_tokens off;"));
        assert!(proxy_http.contains("proxy_hide_header X-Powered-By;"));

        let php_https = render_site_config(
            &templates,
            "secure.example.com",
            &make_cfg(serde_json::json!({
                "runtime": "php",
                "php_socket": "unix:/run/php/php8.3-fpm.sock",
                "php_preset": "generic",
                "ssl": true,
                "ssl_cert": "/etc/dockpanel/ssl/secure.example.com/fullchain.pem",
                "ssl_key": "/etc/dockpanel/ssl/secure.example.com/privkey.pem"
            })),
        )
        .unwrap();
        assert_eq!(php_https.matches("server_tokens off;").count(), 2);
        assert!(php_https.contains("fastcgi_hide_header X-Powered-By;"));

        let proxy_https = render_site_config(
            &templates,
            "secure-app.example.com",
            &make_cfg(serde_json::json!({
                "runtime": "proxy",
                "proxy_port": 3000,
                "ssl": true,
                "ssl_cert": "/etc/dockpanel/ssl/secure-app.example.com/fullchain.pem",
                "ssl_key": "/etc/dockpanel/ssl/secure-app.example.com/privkey.pem"
            })),
        )
        .unwrap();
        assert_eq!(proxy_https.matches("server_tokens off;").count(), 2);
        assert!(proxy_https.contains("proxy_hide_header X-Powered-By;"));
    }

    #[test]
    fn every_template_sends_the_challenge_as_a_page_and_old_vhosts_follow() {
        let templates = init_templates();
        for (runtime, ssl) in [("static", false), ("static", true), ("proxy", false)] {
            let config: SiteConfig = serde_json::from_value(serde_json::json!({
                "runtime": runtime, "ssl": ssl, "proxy_port": 3000,
                "bot_protection": "challenge"
            }))
            .unwrap();
            let body = render_site_config_with(&templates, "a.example", &config, &[]).unwrap();
            assert!(body.contains(CHALLENGE_PAGE), "{runtime} ssl={ssl}: {body}");
            assert!(!body.contains(OLD_CHALLENGE), "{runtime} ssl={ssl}");
            assert!(patch_challenge_page(&body, "a.example").is_none());

            // The retrofit gives an old vhost exactly what a fresh render has.
            let old = body.replace(CHALLENGE_PAGE, OLD_CHALLENGE);
            assert_eq!(patch_challenge_page(&old, "a.example").unwrap(), body);
            let with_200 = body.replace("return 202 '", "return 200 '");
            assert_ne!(with_200, body);
            assert_eq!(patch_challenge_page(&with_200, "a.example").unwrap(), body);
        }
    }

    #[test]
    fn an_account_pool_socket_is_handed_to_nginx() {
        let broken = "[a]\nuser = sftp30000\ngroup = sftpg30000\nlisten = /run/php/a.sock\nlisten.owner = sftp30000\nlisten.group = sftpg30000\nlisten.mode = 0660\n";
        let repaired = pool_with_nginx_socket(broken, "www-data", "www-data").unwrap();
        // The workers stay the site's own account; only the socket changes.
        assert_eq!(
            repaired,
            broken
                .replace("listen.owner = sftp30000", "listen.owner = www-data")
                .replace("listen.group = sftpg30000", "listen.group = www-data")
        );
        assert!(pool_with_nginx_socket(&repaired, "www-data", "www-data").is_none());

        // RHEL: a socket left to `apache` is open to the shared pool (GH #246).
        let apache = "[a]\nuser = sftp30000\ngroup = sftpg30000\nlisten.owner = apache\nlisten.group = nginx\n";
        assert_eq!(
            pool_with_nginx_socket(apache, "nginx", "nginx").unwrap(),
            apache.replace("listen.owner = apache", "listen.owner = nginx")
        );
        // A pool that runs as the shared user is not an account pool.
        let shared = "[www]\nuser = apache\nlisten.owner = apache\nlisten.group = apache\n";
        assert!(pool_with_nginx_socket(shared, "nginx", "nginx").is_none());
    }
}

#[cfg(test)]
mod analytics_block_tests {
    use super::*;

    const VHOST: &str = "server {\n    gzip on;\n\n    access_log /var/log/nginx/a.example.com.access.log;\n    error_log /var/log/nginx/a.example.com.error.log;\n}\n";

    #[test]
    fn the_script_survives_an_nginx_single_quoted_string() {
        assert!(!ANALYTICS_SCRIPT.contains(['\'', '$', '\\', '\n']));
        assert!(ANALYTICS_SCRIPT.contains("return r.blob()"), "the beacon's answer must be read");
    }

    #[test]
    fn adding_twice_is_adding_once_and_removing_restores_the_file() {
        let on = with_analytics_block(VHOST, "a.example.com", Some(true)).unwrap();
        assert!(has_analytics_block(&on));
        assert!(on.contains("access_log /var/log/nginx/a.example.com.events.log combined;"));
        assert!(on.contains("limit_req zone=dockpanel_events"));
        assert_eq!(with_analytics_block(&on, "a.example.com", Some(true)).unwrap(), on);
        assert_eq!(with_analytics_block(&on, "a.example.com", None).unwrap(), VHOST);
        let unlimited = with_analytics_block(VHOST, "a.example.com", Some(false)).unwrap();
        assert!(!unlimited.contains("limit_req"));
        assert!(with_analytics_block("server {}", "a.example.com", Some(true)).is_none());
    }

    #[test]
    fn a_change_of_custom_directives_keeps_the_block() {
        let on = with_analytics_block(VHOST, "a.example.com", Some(true)).unwrap();
        let extras = VhostExtras { custom_nginx: Some("    sendfile on;".into()), ..Default::default() };
        let patched = patch_vhost_extras(&on, "a.example.com", &extras).unwrap();
        assert!(has_analytics_block(&patched) && patched.contains("sendfile on;"));
    }

    #[test]
    fn every_template_can_carry_the_block() {
        let t = init_templates();
        for runtime in ["static", "php", "proxy"] {
            for ssl in [false, true] {
                let cfg: SiteConfig = serde_json::from_value(serde_json::json!({ "runtime": runtime, "ssl": ssl })).unwrap();
                let body = render_site_config_with(&t, "a.example.com", &cfg, &[]).unwrap();
                let on = with_analytics_block(&body, "a.example.com", Some(true)).unwrap();
                assert_eq!(on.matches("location = /_dockpanel/e ").count(), 1, "{runtime} ssl={ssl}");
            }
        }
    }
}
