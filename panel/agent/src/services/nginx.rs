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
        "proxy" | "node" | "python" | "rust" => site_dir.to_string(),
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

/// Whether `domain` is currently live (not parked/disabled via a `.disabled` vhost).
pub fn is_site_live(domain: &str) -> bool {
    vhost_target(domain).is_live()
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
/// rule, its htpasswd file, and its structured sub-path proxy routes. Left
/// behind, the parked body keeps a recreated site offline, and the password
/// file gives the new site the old one's users as soon as protection is
/// switched on.
pub fn domain_leftovers(domain: &str) -> [String; 5] {
    let (_, parked) = vhost_paths(domain);
    [
        parked,
        format!("/etc/nginx/redirects/{domain}.conf"),
        format!("/etc/nginx/auth/{domain}.conf"),
        format!("/etc/nginx/htpasswd/{domain}"),
        format!("/etc/nginx/proxy-routes/{domain}.conf"),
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
    let dir = std::path::Path::new(sites_dir());
    let Ok(entries) = std::fs::read_dir(dir) else { return };

    let mut candidates: Vec<(std::path::PathBuf, String, String)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("conf") {
            continue;
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("dockpanel-panel.conf") {
            continue;
        }
        let Ok(body) = std::fs::read_to_string(&path) else { continue };
        let Some(patched) = patch_static_vhost(&body) else { continue };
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
                "Skipping the static-vhost deny retrofit on {} vhost(s): nginx -t already fails, \
                 so a post-edit check could not tell my change from the existing fault",
                candidates.len()
            );
            return;
        }
    }

    let mut written: Vec<(std::path::PathBuf, String)> = Vec::new();
    for (path, previous, patched) in &candidates {
        let tmp = path.with_extension("conf.retrofit");
        if std::fs::write(&tmp, patched)
            .and_then(|_| std::fs::rename(&tmp, path))
            .is_ok()
        {
            written.push((path.clone(), previous.clone()));
        } else {
            std::fs::remove_file(&tmp).ok();
            tracing::warn!("Could not retrofit denies onto {}", path.display());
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
                "Retrofitted dotfile/.php denies onto {} static vhost(s): {}",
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
                "nginx -t rejected the static-vhost deny retrofit — all {} file(s) reverted, \
                 sites untouched",
                written.len()
            );
        }
    }
}

/// Global nginx `http`-level drop-in that suppresses nginx version numbers and
/// upstream `X-Powered-By` headers across every vhost on this host.
const NGINX_HARDENING_CONF: &str = "/etc/nginx/conf.d/00-dockpanel-hardening.conf";
const NGINX_HARDENING_CONTENT: &str = "\
# Managed by DockPanel — hide server and runtime version headers
server_tokens off;
fastcgi_hide_header X-Powered-By;
proxy_hide_header X-Powered-By;
";

/// Write the global nginx `http`-level hardening drop-in atomically, validate
/// with `nginx -t` (rolling back if rejected), and reload nginx when changed.
///
/// Called at agent startup so both panel hosts and remote fleet members receive
/// global version-disclosure hardening without waiting for vhost re-renders.
/// No-op when `/etc/nginx/conf.d` does not exist or the file already matches.
pub async fn ensure_hardening_conf() {
    let conf_dir = std::path::Path::new("/etc/nginx/conf.d");
    if !conf_dir.is_dir() {
        return;
    }

    let previous = std::fs::read_to_string(NGINX_HARDENING_CONF).ok();
    if previous.as_deref() == Some(NGINX_HARDENING_CONTENT) {
        return;
    }

    let tmp_path = format!("{NGINX_HARDENING_CONF}.tmp");
    if let Err(e) = std::fs::write(&tmp_path, NGINX_HARDENING_CONTENT)
        .and_then(|_| std::fs::rename(&tmp_path, NGINX_HARDENING_CONF))
    {
        std::fs::remove_file(&tmp_path).ok();
        tracing::warn!("Could not write {NGINX_HARDENING_CONF}: {e}");
        return;
    }

    match test_config().await {
        Ok(out) if out.success => {
            tracing::info!("Applied global nginx hardening drop-in at {NGINX_HARDENING_CONF}");
            reload().await.ok();
        }
        Ok(out) => {
            restore_or_remove(NGINX_HARDENING_CONF, previous.as_deref());
            tracing::warn!(
                "nginx -t rejected {NGINX_HARDENING_CONF} ({}) — reverted",
                out.stderr.trim()
            );
        }
        Err(e) => {
            restore_or_remove(NGINX_HARDENING_CONF, previous.as_deref());
            tracing::warn!(
                "nginx -t unavailable after writing {NGINX_HARDENING_CONF} ({e}) — reverted"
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
    "proxy_buffering",
    "proxy_request_buffering",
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

/// Sidecar include files present for a site (surviving every vhost re-render).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SiteIncludes {
    pub redirects: bool,
    pub auth: bool,
    pub proxy_routes: bool,
}

fn has_non_empty_file(path: &str) -> bool {
    std::fs::read_to_string(path)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

impl SiteIncludes {
    pub fn from_disk(domain: &str) -> Self {
        Self {
            redirects: has_non_empty_file(&format!("/etc/nginx/redirects/{domain}.conf")),
            auth: has_non_empty_file(&format!("/etc/nginx/auth/{domain}.conf")),
            proxy_routes: has_non_empty_file(&format!("/etc/nginx/proxy-routes/{domain}.conf")),
        }
    }
}

/// Structured same-origin sub-path reverse-proxy route for `/etc/nginx/proxy-routes/{domain}.conf`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ProxyRouteSpec {
    pub path_prefix: String,
    /// "unix" (site-local socket under `/var/www/{domain}/...`) or "tcp" (`127.0.0.1:<port>`).
    pub target_type: String,
    #[serde(default)]
    pub target_socket: Option<String>,
    #[serde(default)]
    pub target_port: Option<u16>,
    #[serde(default = "default_proxy_route_true")]
    pub websocket: bool,
    #[serde(default)]
    pub proxy_buffering: bool,
    #[serde(default)]
    pub no_logs: bool,
    #[serde(default)]
    pub no_store: bool,
    #[serde(default = "default_proxy_route_body_kb")]
    pub max_body_kb: u32,
    #[serde(default = "default_proxy_route_timeout")]
    pub read_timeout_secs: u32,
}

fn default_proxy_route_true() -> bool {
    true
}
fn default_proxy_route_body_kb() -> u32 {
    1024
}
fn default_proxy_route_timeout() -> u32 {
    75
}

/// Validate a same-origin sub-path prefix (e.g. `/peerjs/` or `/api/ws`).
/// Rejects `/` (owned by the site's main location), `/.well-known` (ACME),
/// traversal, whitespace, and nginx syntax characters.
pub fn validate_proxy_path_prefix(raw: &str) -> Result<String, String> {
    let p = raw.trim();
    if p.len() < 2 || p.len() > 128 {
        return Err("path_prefix must be 2-128 characters (e.g. /peerjs/)".into());
    }
    if !p.starts_with('/') || p == "/" {
        return Err("path_prefix must start with '/' and cannot be root '/'".into());
    }
    if p.starts_with("/.well-known") {
        return Err("path_prefix cannot override /.well-known".into());
    }
    if p.contains("..") || p.contains("//") || p.contains('\0') {
        return Err("path_prefix contains invalid path sequence".into());
    }
    if !p
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err("path_prefix may only contain letters, digits, '/', '-', '_', and '.'".into());
    }
    Ok(p.to_string())
}

fn is_safe_proxy_route_port(port: u16) -> bool {
    const RESERVED: [u16; 20] = [
        22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379,
        27017, 11211, 3080, 8443, 9443, 2019,
    ];
    port >= 1024 && !RESERVED.contains(&port)
}

/// Markers wrapping re-emitted server-level security headers inside `no_store` proxy route blocks.
const PROXY_SECURITY_HEADERS_START: &str = "# DockPanel-Security-Headers-Start";
const PROXY_SECURITY_HEADERS_END: &str = "# DockPanel-Security-Headers-End";

/// Extract the server-level `# Security headers` `add_header ...;` lines from a
/// rendered vhost so `location` blocks emitting their own `add_header` (such as
/// `Cache-Control "no-store"`) preserve framing policy, CSP, and HTTPS HSTS.
pub fn security_headers_in(vhost: &str) -> Vec<String> {
    let mut in_block = false;
    let mut headers = Vec::new();
    for line in vhost.lines() {
        let t = line.trim();
        if !in_block {
            if t == "# Security headers" {
                in_block = true;
            }
            continue;
        }
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') && !t.starts_with("# DockPanel-X-Frame-Options:") {
            break;
        }
        if t.starts_with("add_header ") && t.ends_with(';') {
            headers.push(t.to_string());
        } else if !t.starts_with('#') {
            break;
        }
    }
    headers
}

/// Replace every marked security-header block in a proxy-routes config with `security_headers`.
/// Returns `Some(updated)` only when the file content actually changes.
pub fn rewrite_proxy_routes_security_headers(
    existing_conf: &str,
    security_headers: &[String],
) -> Option<String> {
    let mut out = String::with_capacity(existing_conf.len() + security_headers.len() * 64);
    let mut skipping = false;
    let mut found = false;
    for line in existing_conf.split_inclusive('\n') {
        let t = line.trim();
        if skipping {
            if t == PROXY_SECURITY_HEADERS_END {
                skipping = false;
                out.push_str(line);
            }
            continue;
        }
        out.push_str(line);
        if t == PROXY_SECURITY_HEADERS_START {
            found = true;
            skipping = true;
            for hdr in security_headers {
                out.push_str(&format!("    {hdr}\n"));
            }
        }
    }
    if found && !skipping && out != existing_conf {
        Some(out)
    } else {
        None
    }
}

/// Keep `/etc/nginx/proxy-routes/{domain}.conf`'s embedded `no_store` security headers
/// synchronized with `vhost_body`. Returns `Some((path, previous_content))` if updated.
pub fn refresh_proxy_route_security_headers(
    domain: &str,
    vhost_body: &str,
) -> Result<Option<(String, String)>, String> {
    let path = format!("/etc/nginx/proxy-routes/{domain}.conf");
    let Ok(existing) = std::fs::read_to_string(&path) else {
        return Ok(None);
    };
    let headers = security_headers_in(vhost_body);
    let Some(updated) = rewrite_proxy_routes_security_headers(&existing, &headers) else {
        return Ok(None);
    };
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, &updated)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            std::fs::remove_file(&tmp).ok();
            format!("Failed to update proxy route security headers: {e}")
        })?;
    Ok(Some((path, existing)))
}

/// Validate and render the full `/etc/nginx/proxy-routes/{domain}.conf` body.
/// Returns an empty string when `routes` is empty.
#[allow(dead_code)]
pub fn render_proxy_routes_conf(domain: &str, routes: &[ProxyRouteSpec]) -> Result<String, String> {
    render_proxy_routes_conf_with_headers(domain, routes, &[])
}

/// Validate and render `/etc/nginx/proxy-routes/{domain}.conf`, re-emitting
/// `security_headers` inside any `no_store` location so nginx's `add_header`
/// inheritance rules do not drop server-level security headers.
pub fn render_proxy_routes_conf_with_headers(
    domain: &str,
    routes: &[ProxyRouteSpec],
    security_headers: &[String],
) -> Result<String, String> {
    if !crate::routes::is_valid_domain(domain) {
        return Err("Invalid domain".into());
    }
    if routes.len() > 32 {
        return Err("At most 32 proxy routes are allowed per site".into());
    }
    let mut seen_prefixes: Vec<String> = Vec::with_capacity(routes.len());
    let mut out = String::new();
    for route in routes {
        let prefix = validate_proxy_path_prefix(&route.path_prefix)?;
        if seen_prefixes.iter().any(|p| p == &prefix) {
            return Err(format!("Duplicate proxy route prefix: {prefix}"));
        }
        seen_prefixes.push(prefix.clone());

        if !(1..=1_048_576).contains(&route.max_body_kb) {
            return Err("max_body_kb must be between 1 and 1048576".into());
        }
        if !(5..=86_400).contains(&route.read_timeout_secs) {
            return Err("read_timeout_secs must be between 5 and 86400".into());
        }

        let upstream = match route.target_type.as_str() {
            "unix" => {
                let raw_sock = route
                    .target_socket
                    .as_deref()
                    .ok_or("target_socket is required for unix proxy routes")?;
                let rel = crate::services::site_workers::validate_socket_relpath(raw_sock)?;
                format!("http://unix:/var/www/{domain}/{rel}")
            }
            "tcp" => {
                let port = route
                    .target_port
                    .ok_or("target_port is required for tcp proxy routes")?;
                if !is_safe_proxy_route_port(port) {
                    return Err(
                        "target_port must be between 1024 and 65535 and not a reserved/system port"
                            .into(),
                    );
                }
                format!("http://127.0.0.1:{port}")
            }
            other => {
                return Err(format!("Unsupported proxy route target_type: {other}"));
            }
        };

        out.push_str(&format!("location ^~ {prefix} {{\n"));
        if route.no_logs {
            out.push_str("    access_log off;\n");
            out.push_str("    error_log /dev/null;\n");
        }
        out.push_str(&format!("    proxy_pass {upstream};\n"));
        out.push_str("    proxy_http_version 1.1;\n");
        if route.websocket {
            out.push_str("    proxy_set_header Upgrade $http_upgrade;\n");
            out.push_str("    proxy_set_header Connection \"upgrade\";\n");
        }
        out.push_str("    proxy_set_header Host $host;\n");
        out.push_str("    proxy_set_header X-Forwarded-Host \"\";\n");
        out.push_str("    proxy_set_header X-Real-IP $remote_addr;\n");
        out.push_str("    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
        out.push_str("    proxy_set_header X-Forwarded-Proto $scheme;\n");
        out.push_str("    proxy_set_header X-Forwarded-Port $server_port;\n");
        out.push_str("    proxy_hide_header X-Powered-By;\n");
        out.push_str(&format!("    proxy_read_timeout {}s;\n", route.read_timeout_secs));
        out.push_str(&format!("    proxy_send_timeout {}s;\n", route.read_timeout_secs));
        out.push_str(if route.proxy_buffering {
            "    proxy_buffering on;\n"
        } else {
            "    proxy_buffering off;\n"
        });
        out.push_str(&format!("    client_max_body_size {}k;\n", route.max_body_kb));
        if route.no_store {
            out.push_str("    add_header Cache-Control \"no-store\" always;\n");
            out.push_str(&format!("    {PROXY_SECURITY_HEADERS_START}\n"));
            for hdr in security_headers {
                out.push_str(&format!("    {hdr}\n"));
            }
            out.push_str(&format!("    {PROXY_SECURITY_HEADERS_END}\n"));
        }
        out.push_str("}\n");
    }
    Ok(out)
}

/// Normalize `x_frame_options`: `"SAMEORIGIN"` (default), `"DENY"`, or `"off"` (empty string).
fn normalize_x_frame_options(raw: Option<&str>) -> Result<String, String> {
    match raw.map(str::trim) {
        None | Some("") => Ok("SAMEORIGIN".to_string()),
        Some(v) if v.eq_ignore_ascii_case("SAMEORIGIN") => Ok("SAMEORIGIN".to_string()),
        Some(v) if v.eq_ignore_ascii_case("DENY") => Ok("DENY".to_string()),
        Some(v) if v.eq_ignore_ascii_case("off") => Ok(String::new()),
        Some(other) => Err(format!(
            "Invalid x_frame_options '{other}': must be SAMEORIGIN, DENY, or off"
        )),
    }
}

/// Extract the previously configured `x_frame_options` mode from an existing vhost
/// so unattended re-renders (e.g. SSL renewal) that do not send it preserve it.
pub fn x_frame_options_in(body: &str) -> Option<String> {
    for line in body.lines() {
        let t = line.trim();
        if t == "# DockPanel-X-Frame-Options: off" {
            return Some("off".to_string());
        }
        if let Some(rest) = t.strip_prefix("add_header X-Frame-Options ") {
            if rest.contains("\"DENY\"") {
                return Some("DENY".to_string());
            }
            if rest.contains("\"SAMEORIGIN\"") {
                return Some("SAMEORIGIN".to_string());
            }
        }
    }
    None
}

pub fn render_site_config(
    templates: &Tera,
    domain: &str,
    config: &SiteConfig,
) -> Result<String, tera::Error> {
    // The vhost this render replaces is the only record of the site's extra
    // names (aliases, wildcards) and its X-Frame-Options opt-out for callers
    // that render without the panel DB (e.g. unattended SSL renewals).
    let existing = std::fs::read_to_string(vhost_target(domain).path()).ok();
    let aliases = existing
        .as_deref()
        .map(|body| server_aliases_in(body, domain))
        .unwrap_or_default();
    let includes = SiteIncludes::from_disk(domain);
    let mut effective_xfo = config.x_frame_options.clone();
    if effective_xfo.is_none()
        && let Some(ref body) = existing
    {
        effective_xfo = x_frame_options_in(body);
    }
    render_site_config_with_options(templates, domain, config, &aliases, includes, effective_xfo.as_deref())
}

/// [`render_site_config`] with the extra `server_name`s given, not read from disk.
#[allow(dead_code)]
pub fn render_site_config_with(
    templates: &Tera,
    domain: &str,
    config: &SiteConfig,
    aliases: &[String],
) -> Result<String, tera::Error> {
    render_site_config_with_options(
        templates,
        domain,
        config,
        aliases,
        SiteIncludes::default(),
        config.x_frame_options.as_deref(),
    )
}

/// Pure vhost renderer with explicit aliases, sidecar include flags, and X-Frame-Options.
pub fn render_site_config_with_options(
    templates: &Tera,
    domain: &str,
    config: &SiteConfig,
    aliases: &[String],
    includes: SiteIncludes,
    x_frame_options_override: Option<&str>,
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
    let xfo_value = normalize_x_frame_options(x_frame_options_override)
        .map_err(tera::Error::message)?;
    ctx.insert("csp_policy", &csp_safe);
    ctx.insert("permissions_policy", &perms_safe);
    ctx.insert("x_frame_options", &xfo_value);
    ctx.insert("has_redirects", &includes.redirects);
    ctx.insert("has_auth", &includes.auth);
    ctx.insert("has_proxy_routes", &includes.proxy_routes);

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
        "proxy" | "node" | "python" | "rust" => {
            ctx.insert("proxy_port", &config.proxy_port.unwrap_or(3000));
            // Node/Python/Rust use same proxy template as "proxy" runtime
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
    // The socket is nginx's way in, so it stays the web user's whoever the
    // workers run as. Owned by an SFTP account it answered every request with
    // 502 from the first full restart on (a reload keeps the old socket).
    let (listen_owner, listen_group) = crate::services::host_env::php_site_owner();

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
php_admin_value[max_execution_time] = 300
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

/// A pool written before the socket was split from the workers' user, rewritten
/// so nginx can connect. `None` when the pool needs no change.
fn pool_with_reachable_socket(config: &str, owner: &str, group: &str) -> Option<String> {
    let sftp_socket = |line: &str| line.starts_with("listen.owner = sftp");
    if !config.lines().any(sftp_socket) {
        return None;
    }
    Some(
        config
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
            .collect(),
    )
}

/// Repair SFTP sites' pools at agent start, which is how the fix reaches an
/// existing install. A changed pool needs a full restart: a reload keeps the
/// socket it already has.
pub async fn heal_sftp_pool_sockets() {
    let (owner, group) = crate::services::host_env::php_site_owner();
    let Ok(versions) = std::fs::read_dir("/etc/php") else {
        return;
    };
    for version in versions.flatten() {
        let Ok(pools) = std::fs::read_dir(version.path().join("fpm/pool.d")) else {
            continue;
        };
        let mut changed = false;
        for pool in pools.flatten() {
            let path = pool.path();
            let Ok(config) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(repaired) = pool_with_reachable_socket(&config, owner, group) {
                match std::fs::write(&path, repaired) {
                    Ok(()) => changed = true,
                    Err(e) => tracing::warn!("Could not repair {}: {e}", path.display()),
                }
            }
        }
        if changed {
            let version = version.file_name().to_string_lossy().into_owned();
            let service = crate::services::pkg::php_fpm_unit_for(&version).await;
            match safe_command("systemctl").args(["restart", &service]).output().await {
                Ok(o) if o.status.success() => {
                    tracing::info!("Repaired SFTP pool sockets and restarted {service}")
                }
                Ok(o) => tracing::warn!(
                    "Repaired SFTP pool sockets, but restarting {service} failed: {}",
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
    use super::{vhost_php_socket, wire_php_version};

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
        assert_eq!(listed[4], "/etc/nginx/proxy-routes/a.example.conf");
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
        assert!(validate_custom_nginx("proxy_buffering off;").is_ok());
        assert!(validate_custom_nginx("proxy_request_buffering off;").is_ok());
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
    fn hardening_dropin_and_templates_hide_version_headers() {
        assert!(NGINX_HARDENING_CONTENT.contains("server_tokens off;"));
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
        assert!(proxy_http.contains("proxy_set_header X-Forwarded-Port $server_port;"));
        assert!(proxy_https.contains("proxy_set_header X-Forwarded-Port $server_port;"));

        let rust_https = render_site_config(
            &templates,
            "rust.example.com",
            &make_cfg(serde_json::json!({
                "runtime": "rust",
                "proxy_port": 5001,
                "ssl": true,
                "ssl_cert": "/etc/dockpanel/ssl/rust.example.com/fullchain.pem",
                "ssl_key": "/etc/dockpanel/ssl/rust.example.com/privkey.pem"
            })),
        )
        .unwrap();
        assert!(rust_https.contains("proxy_pass http://127.0.0.1:5001;"));
        assert!(rust_https.contains("proxy_set_header X-Forwarded-Port $server_port;"));
        assert_eq!(document_root_for("/var/www/rust.example.com", "rust"), "/var/www/rust.example.com");
    }

    #[test]
    fn an_sftp_pool_socket_is_handed_back_to_the_web_user() {
        let broken = "[a]\nuser = sftp30000\ngroup = sftpg30000\nlisten = /run/php/a.sock\nlisten.owner = sftp30000\nlisten.group = sftpg30000\nlisten.mode = 0660\n";
        let repaired = pool_with_reachable_socket(broken, "www-data", "www-data").unwrap();
        // The workers stay the site's own account; only the socket changes.
        assert_eq!(
            repaired,
            broken
                .replace("listen.owner = sftp30000", "listen.owner = www-data")
                .replace("listen.group = sftpg30000", "listen.group = www-data")
        );
        assert!(pool_with_reachable_socket(&repaired, "www-data", "www-data").is_none());
    }

    #[test]
    fn proxy_templates_clear_forwarded_host_and_honour_x_frame_options_and_includes() {
        let templates = init_templates();
        let make_cfg = |val: serde_json::Value| -> SiteConfig {
            serde_json::from_value(val).expect("valid SiteConfig json")
        };
        let cfg_off = make_cfg(serde_json::json!({
            "runtime": "rust",
            "proxy_port": 8080,
            "ssl": true,
            "ssl_cert": "/etc/dockpanel/ssl/otp.example.com/fullchain.pem",
            "ssl_key": "/etc/dockpanel/ssl/otp.example.com/privkey.pem",
            "x_frame_options": "off"
        }));
        let rendered = render_site_config_with_options(
            &templates,
            "otp.example.com",
            &cfg_off,
            &[],
            SiteIncludes {
                redirects: true,
                auth: true,
                proxy_routes: true,
            },
            cfg_off.x_frame_options.as_deref(),
        )
        .unwrap();
        assert!(rendered.contains("proxy_set_header X-Forwarded-Host \"\";"));
        assert!(!rendered.contains("add_header X-Frame-Options"));
        assert!(rendered.contains("# DockPanel-X-Frame-Options: off"));
        assert_eq!(x_frame_options_in(&rendered).as_deref(), Some("off"));
        assert!(rendered.contains("include /etc/nginx/proxy-routes/otp.example.com.conf;"));
        assert!(rendered.contains("include /etc/nginx/redirects/otp.example.com.conf;"));
        assert!(rendered.contains("include /etc/nginx/auth/otp.example.com.conf;"));

        let cfg_deny = make_cfg(serde_json::json!({
            "runtime": "proxy",
            "proxy_port": 8080,
            "ssl": false,
            "x_frame_options": "DENY"
        }));
        let rendered_deny = render_site_config_with(&templates, "otp.example.com", &cfg_deny, &[]).unwrap();
        assert!(rendered_deny.contains("add_header X-Frame-Options \"DENY\" always;"));
        assert!(rendered_deny.contains("proxy_set_header X-Forwarded-Host \"\";"));
        assert_eq!(x_frame_options_in(&rendered_deny).as_deref(), Some("DENY"));
        let deny_hdrs = security_headers_in(&rendered_deny);
        assert!(deny_hdrs.iter().any(|h| h.contains("X-Content-Type-Options \"nosniff\"")));
        assert!(deny_hdrs.iter().any(|h| h.contains("X-Frame-Options \"DENY\"")));
        assert!(deny_hdrs.iter().any(|h| h.contains("Referrer-Policy")));

        let cfg_bad = make_cfg(serde_json::json!({
            "runtime": "static",
            "ssl": false,
            "x_frame_options": "ALLOW-FROM https://evil.test"
        }));
        assert!(render_site_config_with(&templates, "otp.example.com", &cfg_bad, &[]).is_err());
    }

    #[test]
    fn render_proxy_routes_supports_private_peerjs_unix_socket_and_rejects_bad_inputs() {
        let routes = vec![ProxyRouteSpec {
            path_prefix: "/peerjs/".into(),
            target_type: "unix".into(),
            target_socket: Some("shared/run/peerjs.sock".into()),
            target_port: None,
            websocket: true,
            proxy_buffering: false,
            no_logs: true,
            no_store: true,
            max_body_kb: 64,
            read_timeout_secs: 75,
        }];
        let conf = render_proxy_routes_conf("app.example.com", &routes).unwrap();
        assert!(conf.contains("location ^~ /peerjs/ {"));
        assert!(conf.contains("access_log off;"));
        assert!(conf.contains("error_log /dev/null;"));
        assert!(conf.contains("proxy_pass http://unix:/var/www/app.example.com/shared/run/peerjs.sock;"));
        assert!(conf.contains("proxy_set_header Upgrade $http_upgrade;"));
        assert!(conf.contains("proxy_set_header Connection \"upgrade\";"));
        assert!(conf.contains("proxy_set_header X-Forwarded-Host \"\";"));
        assert!(conf.contains("proxy_buffering off;"));
        assert!(conf.contains("client_max_body_size 64k;"));
        assert!(conf.contains("proxy_read_timeout 75s;"));
        assert!(conf.contains("proxy_send_timeout 75s;"));
        assert!(conf.contains("add_header Cache-Control \"no-store\" always;"));

        // no_store routes preserve server-level security headers and refresh across TLS/policy changes.
        let http_vhost = "server {\n    # Security headers\n    add_header X-Content-Type-Options \"nosniff\" always;\n    # DockPanel-X-Frame-Options: off\n    add_header Content-Security-Policy \"default-src 'self'\" always;\n\n    gzip on;\n}\n";
        let https_vhost = "server {\n    # Security headers\n    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n    add_header X-Content-Type-Options \"nosniff\" always;\n    add_header X-Frame-Options \"DENY\" always;\n    add_header Content-Security-Policy \"default-src 'self'\" always;\n\n    gzip on;\n}\n";
        let with_http = render_proxy_routes_conf_with_headers(
            "app.example.com",
            &routes,
            &security_headers_in(http_vhost),
        )
        .unwrap();
        assert!(with_http.contains("add_header X-Content-Type-Options \"nosniff\" always;"));
        assert!(with_http.contains("add_header Content-Security-Policy \"default-src 'self'\" always;"));
        assert!(!with_http.contains("X-Frame-Options"));
        assert!(!with_http.contains("Strict-Transport-Security"));
        let refreshed = rewrite_proxy_routes_security_headers(
            &with_http,
            &security_headers_in(https_vhost),
        )
        .unwrap();
        assert!(refreshed.contains("add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;"));
        assert!(refreshed.contains("add_header X-Frame-Options \"DENY\" always;"));
        assert_eq!(
            rewrite_proxy_routes_security_headers(&refreshed, &security_headers_in(https_vhost)),
            None
        );

        // Reject root '/', ACME prefix, traversal, duplicate prefixes, privileged ports, and absolute sockets.
        for bad_prefix in ["/", "/.well-known/acme-challenge/", "/a/../b", "/bad;", "/a b"] {
            assert!(validate_proxy_path_prefix(bad_prefix).is_err(), "accepted {bad_prefix}");
        }
        let mut bad_sock = routes[0].clone();
        bad_sock.target_socket = Some("/run/peerjs/peerjs.sock".into());
        assert!(render_proxy_routes_conf("app.example.com", &[bad_sock]).is_err());

        let dup = vec![routes[0].clone(), routes[0].clone()];
        assert!(render_proxy_routes_conf("app.example.com", &dup).is_err());

        let bad_tcp = vec![ProxyRouteSpec {
            path_prefix: "/ws/".into(),
            target_type: "tcp".into(),
            target_socket: None,
            target_port: Some(80),
            websocket: true,
            proxy_buffering: false,
            no_logs: false,
            no_store: false,
            max_body_kb: 1024,
            read_timeout_secs: 75,
        }];
        assert!(render_proxy_routes_conf("app.example.com", &bad_tcp).is_err());

        let reserved_tcp = vec![ProxyRouteSpec {
            path_prefix: "/db/".into(),
            target_type: "tcp".into(),
            target_socket: None,
            target_port: Some(3306),
            websocket: false,
            proxy_buffering: false,
            no_logs: false,
            no_store: false,
            max_body_kb: 1024,
            read_timeout_secs: 75,
        }];
        assert!(render_proxy_routes_conf("app.example.com", &reserved_tcp).is_err());
    }
}
