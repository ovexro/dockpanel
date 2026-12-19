//! Systemd service management for Node.js/Python app processes.
//!
//! Creates a per-site systemd service that runs the app, proxied by nginx.

use crate::safe_cmd::{safe_command, safe_command_sync};

use super::command_filter;

const SERVICE_PREFIX: &str = "dockpanel-app-";

/// Service unit name for a domain.
fn service_name(domain: &str) -> String {
    format!("{SERVICE_PREFIX}{}", domain.replace('.', "-"))
}

/// The unit name to act on for `domain` — but only when the unit on disk says
/// it is the one running `domain`.
///
/// `service_name` collapses `.` to `-`, and `-` is legal inside a domain label,
/// so `a.b.com` and `a-b.com` are separately claimable domains that land on the
/// same unit. v2.53.0 guarded the create and remove paths with exactly this
/// question and left the *lifecycle* callers behind: disabling a site, enabling
/// it, or saving its `.env` each ran `systemctl stop`/`restart` on the collided
/// name. Stopping a neighbour's app is not as loud as deleting its unit file,
/// but it is the same outage, reachable by any tenant on their own site.
///
/// `None` when there is nothing to act on OR when the unit belongs to someone
/// else — the caller does nothing either way, which is why one return value
/// serves both.
pub fn owned_service_name(domain: &str) -> Option<String> {
    let svc = service_name(domain);
    let unit_path = format!("/etc/systemd/system/{svc}.service");
    if !std::path::Path::new(&unit_path).exists() {
        return None;
    }
    if !crate::services::ownership::systemd_unit(&unit_path, domain).may_delete() {
        tracing::warn!(
            "Not touching {svc}: {unit_path} does not run {domain}. The unit name collapses \
             '.' to '-', so this unit belongs to a different domain."
        );
        return None;
    }
    Some(svc)
}

/// Where every installer puts the agent; app units start through it.
const AGENT_BIN: &str = "/usr/local/bin/dockpanel-agent";

/// An old unit's text with `.env` loaded by the app's own user instead of PID1,
/// or `None` when there is nothing to change.
fn without_environment_file(unit: &str) -> Option<String> {
    let env_file = unit
        .lines()
        .find_map(|l| l.strip_prefix("EnvironmentFile=-"))
        .filter(|p| p.starts_with("/var/www/"))?
        .to_string();
    let flag = crate::services::env_exec::FLAG;
    let mut out = String::new();
    let web_user = crate::safe_cmd::web_user_name();
    for line in unit.lines() {
        if line.starts_with("EnvironmentFile=") {
            continue;
        }
        // Units written for the RHEL family named a user it does not have.
        if line == "User=www-data" || line == "Group=www-data" {
            let key = line.split('=').next().unwrap_or_default();
            out.push_str(&format!("{key}={web_user}\n"));
            continue;
        }
        match line.strip_prefix("ExecStart=") {
            Some(cmd) => out.push_str(&format!("ExecStart={AGENT_BIN} {flag} {env_file} -- {cmd}")),
            None => out.push_str(line),
        }
        out.push('\n');
    }
    Some(out)
}

/// `unit` with its `User=`/`Group=` lines naming `user`/`group`, or `None`
/// when it already runs as them (or has no such lines).
fn with_run_user(unit: &str, user: &str, group: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(unit.len());
    for line in unit.lines() {
        let want = match line.split_once('=') {
            Some(("User", v)) if v != user => Some(format!("User={user}")),
            Some(("Group", v)) if v != group => Some(format!("Group={group}")),
            _ => None,
        };
        match want {
            Some(l) => {
                changed = true;
                out.push_str(&l);
            }
            None => out.push_str(line),
        }
        out.push('\n');
    }
    changed.then_some(out)
}

/// Make `domain`'s running app use `user:group`, as `create_app_service` does
/// for a new one: SFTP enable/disable moves the site's files to another
/// account, and a unit left on the old one either cannot read them or, after
/// the account is deleted, crash-loops on `Restart=always`. Rewrites the unit
/// and restarts it only if it is running. `Ok(false)` when there is no unit of
/// this domain's or it already runs as `user:group`.
pub fn set_run_user(domain: &str, user: &str, group: &str) -> Result<bool, String> {
    let Some(svc) = owned_service_name(domain) else { return Ok(false) };
    let unit_path = format!("/etc/systemd/system/{svc}.service");
    let unit = std::fs::read_to_string(&unit_path).map_err(|e| format!("{unit_path}: {e}"))?;
    let Some(new) = with_run_user(&unit, user, group) else { return Ok(false) };
    std::fs::write(&unit_path, new).map_err(|e| format!("{unit_path}: {e}"))?;
    for args in [vec!["daemon-reload"], vec!["try-restart", svc.as_str()]] {
        let out = safe_command_sync("systemctl")
            .args(&args)
            .output()
            .map_err(|e| format!("systemctl {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemctl {args:?}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    tracing::info!("App service {svc} now runs as {user}:{group}");
    Ok(true)
}

/// A unit's text with every place it names `old`'s site spelled for `new`: the
/// paths under `/var/www`, the description and the journal identifier. A path is
/// only taken when `old` ends there, so renaming `a.com` leaves `/var/www/a.com.au`
/// alone.
fn with_domain(unit: &str, old: &str, new: &str) -> String {
    let (old_path, new_path) = (format!("/var/www/{old}"), format!("/var/www/{new}"));
    let (old_svc, new_svc) = (service_name(old), service_name(new));
    let mut out = String::with_capacity(unit.len() + 16);
    for line in unit.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        let eol = &line[bare.len()..];
        if bare == format!("Description=DockPanel App: {old}") {
            out.push_str(&format!("Description=DockPanel App: {new}{eol}"));
        } else if bare == format!("SyslogIdentifier={old_svc}") {
            out.push_str(&format!("SyslogIdentifier={new_svc}{eol}"));
        } else {
            let mut rest = bare;
            while let Some(at) = rest.find(&old_path) {
                let after = &rest[at + old_path.len()..];
                out.push_str(&rest[..at]);
                if after.is_empty() || after.starts_with(|c: char| c == '/' || c.is_whitespace()) {
                    out.push_str(&new_path);
                } else {
                    out.push_str(&old_path);
                }
                rest = after;
            }
            out.push_str(rest);
            out.push_str(eol);
        }
    }
    out
}

/// Is `domain`'s own app unit running now? Read it BEFORE anything that can kill
/// the app: moving an SFTP account kills every process of the account.
pub fn app_service_running(domain: &str) -> bool {
    let Some(svc) = owned_service_name(domain) else { return false };
    safe_command_sync("systemctl")
        .args(["is-active", "--quiet", &svc])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Move the app unit of a renamed site to its new name: the unit is named after
/// the domain and points at `/var/www/{domain}`, which the rename has just moved,
/// so left alone it crash-loops on a directory that is gone. Writes the new unit,
/// removes the old one and starts the new one only when `start` (the old one was
/// running when the rename began; a disabled site stays stopped). The old unit is
/// always stopped first: `Restart=always` may have brought it back after the
/// account move killed it. `Ok(false)` when `old` has no unit of its own.
pub fn rename_app_service(old: &str, new: &str, start: bool) -> Result<bool, String> {
    let Some(old_svc) = owned_service_name(old) else { return Ok(false) };
    let new_svc = service_name(new);
    let old_path = format!("/etc/systemd/system/{old_svc}.service");
    let new_path = format!("/etc/systemd/system/{new_svc}.service");
    // `a.b.com` and `a-b.com` share one unit name, and that is no collision when
    // it is this site's own unit being rewritten in place.
    if new_svc != old_svc
        && std::path::Path::new(&new_path).exists()
        && crate::services::ownership::systemd_unit(&new_path, new).may_delete() == false
    {
        return Err(format!("{new_path} already runs another domain"));
    }
    let unit = std::fs::read_to_string(&old_path).map_err(|e| format!("{old_path}: {e}"))?;
    let systemctl = |args: &[&str]| -> Result<std::process::Output, String> {
        safe_command_sync("systemctl")
            .args(args)
            .output()
            .map_err(|e| format!("systemctl {args:?}: {e}"))
    };
    systemctl(&["stop", &old_svc])?;
    std::fs::write(&new_path, with_domain(&unit, old, new))
        .map_err(|e| format!("{new_path}: {e}"))?;
    if new_svc != old_svc {
        systemctl(&["disable", &old_svc])?;
        std::fs::remove_file(&old_path).map_err(|e| format!("{old_path}: {e}"))?;
    }
    let out = systemctl(&["daemon-reload"])?;
    if !out.status.success() {
        return Err(format!("daemon-reload: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let start_args: &[&str] = if start { &["enable", "--now", &new_svc] } else { &["enable", &new_svc] };
    let out = systemctl(start_args)?;
    if !out.status.success() {
        return Err(format!("systemctl {start_args:?}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    tracing::info!("App service {old_svc} moved to {new_svc}");
    Ok(true)
}

/// Rewrite app units made by earlier versions, and restart the running ones:
/// a process started the old way still holds whatever PID1 loaded into it.
pub fn migrate_env_file_units() -> Result<usize, String> {
    let mut changed = Vec::new();
    let entries = std::fs::read_dir("/etc/systemd/system").map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(SERVICE_PREFIX) || !name.ends_with(".service") {
            continue;
        }
        let Ok(unit) = std::fs::read_to_string(entry.path()) else { continue };
        let Some(new) = without_environment_file(&unit) else { continue };
        std::fs::write(entry.path(), new).map_err(|e| format!("{name}: {e}"))?;
        changed.push(name);
    }
    if changed.is_empty() {
        return Ok(0);
    }
    for args in std::iter::once(vec!["daemon-reload"])
        .chain(changed.iter().map(|n| vec!["try-restart", n.as_str()]))
    {
        let out = safe_command_sync("systemctl")
            .args(&args)
            .output()
            .map_err(|e| format!("systemctl {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemctl {args:?}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(changed.len())
}

/// A python app's packages live in the venv its owner makes in the site folder,
/// so `gunicorn` and `python3` have to be looked up there first. A folder that
/// does not exist is skipped by the lookup.
fn unit_path_line(site_dir: &str, runtime: &str) -> String {
    if runtime != "python" {
        return String::new();
    }
    format!(
        "Environment=PATH={site_dir}/venv/bin:/usr/local/sbin:/usr/local/bin:\
         /usr/sbin:/usr/bin:/sbin:/bin\n"
    )
}

/// Default runtime environment lines written into the systemd unit.
///
/// A site's `.env` is loaded afterwards by `env_exec`, so explicit values in
/// `.env` override these defaults. Rust apps receive both `PORT`/`HOST` and
/// `SERVER_PORT`/`SERVER_HOST` bound to loopback so reverse-proxied frameworks
/// (including Axum/Laravel Rust) bind straight onto the allocated port without
/// exposing it on public interfaces.
fn unit_env_lines(runtime: &str, port: u16) -> String {
    if runtime == "rust" {
        format!(
            "Environment=PORT={port}\n\
             Environment=HOST=127.0.0.1\n\
             Environment=SERVER_PORT={port}\n\
             Environment=SERVER_HOST=127.0.0.1"
        )
    } else {
        format!(
            "Environment=PORT={port}\n\
             Environment=NODE_ENV=production\n\
             Environment=HOST=0.0.0.0"
        )
    }
}

/// Normalize the `ExecStart` command passed after `--` to `env_exec`.
fn resolve_exec_start(command: &str, runtime: &str) -> Result<String, String> {
    let trimmed = command.trim();
    match runtime {
        "node" => {
            if trimmed.starts_with("node ")
                || trimmed.starts_with("npm ")
                || trimmed.starts_with("npx ")
                || trimmed.starts_with("yarn ")
                || trimmed.starts_with("pnpm ")
                || trimmed.starts_with('/')
            {
                Ok(trimmed.to_string())
            } else {
                Ok(format!("node {trimmed}"))
            }
        }
        "python" => {
            if trimmed.starts_with("python")
                || trimmed.starts_with("gunicorn")
                || trimmed.starts_with("uvicorn")
                || trimmed.starts_with("flask")
                || trimmed.starts_with("django")
                || trimmed.starts_with('/')
            {
                Ok(trimmed.to_string())
            } else {
                Ok(format!("python3 {trimmed}"))
            }
        }
        "rust" => {
            let rel = command_filter::rust_binary_relpath(trimmed)?;
            let rest = trimmed
                .find(char::is_whitespace)
                .map(|i| trimmed[i..].trim_start())
                .unwrap_or("");
            if rest.is_empty() {
                Ok(format!("./{rel}"))
            } else {
                Ok(format!("./{rel} {rest}"))
            }
        }
        _ => Ok(trimmed.to_string()),
    }
}

/// Working directory for an app unit: prefers `/var/www/{domain}/current` once
/// an atomic release symlink exists so `./<binary>` resolves inside the active
/// release and reads that release's views, assets, and shared symlinks.
fn effective_working_dir(site_dir: &str, runtime: &str) -> String {
    if matches!(runtime, "node" | "python" | "rust") {
        let current = format!("{site_dir}/current");
        if std::path::Path::new(&current).exists() {
            return current;
        }
    }
    crate::services::nginx::document_root_for(site_dir, runtime)
}

/// A first atomic Rust activation may need to return both services to the flat site.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DeployLayout {
    Atomic,
    Flat,
}

impl DeployLayout {
    pub(super) fn rewrite(self, unit: &str, domain: &str) -> Option<String> {
        let flat = format!("WorkingDirectory=/var/www/{domain}");
        let atomic = format!("{flat}/current");
        let (from, to) = match self {
            Self::Atomic => (flat, atomic),
            Self::Flat => (atomic, flat),
        };
        let mut changed = false;
        let mut out = String::with_capacity(unit.len() + 16);
        for line in unit.lines() {
            if line == from {
                changed = true;
                out.push_str(&to);
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
        changed.then_some(out)
    }
}

/// Restart `domain`'s managed app service if it owns one.
///
/// When `/var/www/{domain}/current` exists (atomic git or release-upload deploy),
/// updates `WorkingDirectory` to `/current` first so the restarted binary runs
/// from the newly activated release directory.
pub fn restart_app_service(domain: &str) -> Result<bool, String> {
    restart_app_service_in(domain, DeployLayout::Atomic)
}

pub(super) fn restart_app_service_in(domain: &str, layout: DeployLayout) -> Result<bool, String> {
    if !crate::services::nginx::is_site_live(domain) {
        tracing::info!("Skipping app service restart for parked/disabled site {domain}");
        return Ok(false);
    }
    let Some(svc) = owned_service_name(domain) else {
        return Ok(false);
    };
    let unit_path = format!("/etc/systemd/system/{svc}.service");
    let current_path = format!("/var/www/{domain}/current");
    if layout == DeployLayout::Flat || std::path::Path::new(&current_path).exists() {
        let unit = std::fs::read_to_string(&unit_path)
            .map_err(|e| format!("{unit_path}: {e}"))?;
        if let Some(updated) = layout.rewrite(&unit, domain) {
            std::fs::write(&unit_path, updated)
                .map_err(|e| format!("{unit_path}: {e}"))?;
            let reload = safe_command_sync("systemctl")
                .args(["daemon-reload"])
                .output()
                .map_err(|e| format!("systemctl daemon-reload: {e}"))?;
            if !reload.status.success() {
                return Err(format!(
                    "systemctl daemon-reload: {}",
                    String::from_utf8_lossy(&reload.stderr).trim()
                ));
            }
        }
    }
    let out = safe_command_sync("systemctl")
        .args(["restart", &svc])
        .output()
        .map_err(|e| format!("systemctl restart {svc}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl restart {svc}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // `Type=simple` units return 0 from `systemctl restart` as soon as the
    // process spawns, before an immediate crash on startup. Wait briefly and
    // confirm it stayed active/running so deploy activation can roll back.
    std::thread::sleep(std::time::Duration::from_millis(500));
    if let Ok(state) = safe_command_sync("systemctl")
        .args(["show", "-p", "ActiveState", "-p", "SubState", &svc])
        .output()
        && state.status.success()
    {
        let text = String::from_utf8_lossy(&state.stdout);
        let mut active = "";
        let mut sub = "";
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("ActiveState=") {
                active = v.trim();
            } else if let Some(v) = line.strip_prefix("SubState=") {
                sub = v.trim();
            }
        }
        if active != "active" || sub != "running" {
            return Err(format!(
                "Service {svc} failed to stay running after restart ({active}/{sub})"
            ));
        }
    }
    tracing::info!("App service restarted: {svc}");
    Ok(true)
}

/// The folders the site's user needs to write in, directly under the site
/// folder: where a package install puts its files, and `data/` for what the app
/// itself keeps (a sqlite file, uploads). The folder stays root's, so these are
/// the only places the app and the site terminal can create files.
fn app_writable_dirs(runtime: &str) -> &'static [&'static str] {
    match runtime {
        "node" => &["node_modules", ".npm", "data"],
        "python" => &["venv", "data"],
        _ => &[],
    }
}

/// What a site's app is doing now, and what it has said since its unit was last
/// written.
#[derive(serde::Serialize)]
pub struct AppStatus {
    /// `none` (no unit), `running` (up and answering on its port),
    /// `not_listening` (up, nothing answers on the port) or `stopped`.
    pub state: &'static str,
    pub log: Vec<String>,
}

/// Longest `wait` in [`app_status`].
const STARTUP_WAIT: std::time::Duration = std::time::Duration::from_secs(8);

/// `Type=simple` reports a start as soon as the process is forked, so a command
/// that dies at once still "started". With `wait`, give the app time to answer
/// or to die before saying which it did.
pub async fn app_status(domain: &str, port: u16, wait: bool) -> AppStatus {
    let Some(svc) = owned_service_name(domain) else {
        return AppStatus { state: "none", log: Vec::new() };
    };
    let deadline = tokio::time::Instant::now() + if wait { STARTUP_WAIT } else { std::time::Duration::ZERO };
    let mut first = true;
    let state = loop {
        let active = safe_command("systemctl")
            .args(["is-active", &svc])
            .output()
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if active == "active" && port_answers(port).await {
            break "running";
        }
        // Past the first look, anything but `active` is a process that exited.
        let died = active != "active" && !first;
        if died || tokio::time::Instant::now() >= deadline {
            break if active == "active" { "not_listening" } else { "stopped" };
        }
        first = false;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    };
    AppStatus { state, log: app_log(&svc).await }
}

async fn port_answers(port: u16) -> bool {
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .is_ok_and(|r| r.is_ok())
}

/// The app's own output (not systemd's notes about it). Only since the unit was
/// written: a unit name outlives a site, and an earlier site's log is not this
/// owner's to read.
async fn app_log(svc: &str) -> Vec<String> {
    let since = std::fs::metadata(format!("/etc/systemd/system/{svc}.service"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    let Some(since) = since else { return Vec::new() };
    let since = format!("--since=@{}", since.as_secs());
    let out = safe_command("journalctl")
        .args(["-q", "--no-pager", "-o", "cat", "-n", "30", "-u", svc, "-t", svc, &since])
        .output()
        .await;
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.chars().take(500).collect())
            .collect(),
        Err(_) => Vec::new(),
    }
}

    /// Create and start a systemd service for an app.
pub fn create_app_service(
    domain: &str,
    command: &str,
    port: u16,
    runtime: &str,
    memory_mb: u32,
    cpu_quota: u32,
) -> Result<(), String> {
    // Validate the command before doing anything else
    command_filter::is_safe_exec_start(command, runtime)?;
    let memory_mb = memory_mb.clamp(64, 16_384);
    let cpu_quota = cpu_quota.clamp(10, 800);

    let svc = service_name(domain);
    let site_dir = format!("/var/www/{domain}");

    // A managed process has to start where its code is. `document_root_for` is the
    // one place that knows where that is per runtime — node/python/proxy keep the
    // site root, static and php nest under `public/` — and it is what the vhost,
    // the git clone and `EnvironmentFile` below all already agree on.
    //
    // This used to hardcode `{site_dir}/public` for every runtime, and this
    // function only ever runs for node and python (`routes/nginx.rs`, the
    // node|python branch). So every managed process was started in a directory the
    // panel itself created EMPTY two lines before `systemctl enable --now`.
    // `node server.js` (rc=1, MODULE_NOT_FOUND) and `python3 app.py` (rc=2) both
    // resolve their entry point against the cwd, and `Restart=always` below turns
    // that into a permanent crash loop. `npm start` is the exception that hid it
    // for so long: npm walks up to the nearest package.json and re-roots the cwd
    // there, and it is the first of the three examples the site form offers.
    let working_dir = effective_working_dir(&site_dir, runtime);
    let exec_start = resolve_exec_start(command, runtime)?;

    let web_user = crate::safe_cmd::web_user_name();
    // An SFTP site's tree is its own account's (see `site_user`), and so is the app.
    let (run_user, run_group) = match crate::services::site_user::of(domain) {
        Some(u) if u.name != web_user => (u.name, u.group),
        _ => (web_user.to_string(), web_user.to_string()),
    };
    let path_line = unit_path_line(&site_dir, runtime);
    let env_lines = unit_env_lines(runtime, port);
    let unit = format!(
        r#"[Unit]
Description=DockPanel App: {domain}
After=network.target

[Service]
Type=simple
User={run_user}
Group={run_group}
WorkingDirectory={working_dir}
ExecStart={AGENT_BIN} {env_flag} /var/www/{domain}/.env -- {exec_start}
Restart=always
RestartSec=5
{env_lines}
{path_line}
# Resource limits
MemoryMax={memory_mb}M
CPUQuota={cpu_quota}%
LimitNOFILE=65536
TasksMax=512

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/www/{domain}

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier={svc}

[Install]
WantedBy=multi-user.target
"#,
        env_flag = crate::services::env_exec::FLAG,
    );

    let unit_path = format!("/etc/systemd/system/{svc}.service");

    // The mirror of the delete-side collision: because `service_name` collapses
    // '.' to '-', writing this unit for `a-b.com` would silently replace the one
    // running `a.b.com` — pointing its ExecStart and WorkingDirectory at another
    // tenant's docroot. Latent rather than immediate (`enable --now` does not
    // restart an already-active unit), which is worse: it surfaces at the next
    // reboot, running the wrong process for the victim's vhost.
    if std::path::Path::new(&unit_path).exists()
        && crate::services::ownership::systemd_unit(&unit_path, domain)
            == crate::services::ownership::Owner::Theirs
    {
        return Err(format!(
            "The systemd unit name for {domain} is already taken by another domain \
             ({unit_path}). Unit names collapse '.' to '-', so these two domains \
             share one name; rename one of them."
        ));
    }

    std::fs::write(&unit_path, &unit)
        .map_err(|e| format!("Failed to write service unit: {e}"))?;

    // Create working directory if it doesn't exist
    std::fs::create_dir_all(&working_dir).ok();
    // The site folder itself stays root's (an SFTP chroot needs that, and it keeps
    // the app from moving a root-owned `.git`), so its owner cannot make these:
    // make them here and the handover below gives them away.
    for dir in app_writable_dirs(runtime) {
        if let Err(e) = std::fs::create_dir_all(format!("{site_dir}/{dir}")) {
            tracing::warn!("Could not create {site_dir}/{dir}: {e}");
        }
    }
    // Set ownership — everything except `.git`, which stays root's. A git-deployed
    // Node/Python app runs this on every (re)create; handing `.git` to www-data
    // gives the app `config`/`hooks/` that `deploy.rs::clone_or_pull` runs as root
    // on the next deploy. Mirrors `deploy.rs::hand_tree_to_web_user`.
    let site_dir = format!("/var/www/{domain}");
    crate::services::host_env::hand_tree_except_git(&site_dir);

    // Reload systemd and enable+start the service
    safe_command_sync("systemctl")
        .args(["daemon-reload"])
        .output()
        .map_err(|e| format!("daemon-reload failed: {e}"))?;

    // `restart`, not `enable --now`: the latter leaves a running unit alone, so a
    // changed start command or port would be written and never applied.
    for verb in ["enable", "restart"] {
        let out = safe_command_sync("systemctl")
            .args([verb, svc.as_str()])
            .output()
            .map_err(|e| format!("Failed to {verb} service: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "systemctl {verb} {svc}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    tracing::info!("App service created and started: {svc} (port={port}, runtime={runtime})");
    Ok(())
}

/// Stop and remove the systemd service for an app.
pub fn remove_app_service(domain: &str) -> Result<(), String> {
    let svc = service_name(domain);
    let unit_path = format!("/etc/systemd/system/{svc}.service");

    if !std::path::Path::new(&unit_path).exists() {
        return Ok(()); // No service to remove
    }

    // `service_name` maps `.` to `-`, and `-` is legal inside a domain label, so
    // it is NOT injective: `a.b.com` and `a-b.com` are separately claimable
    // domains that both land on `dockpanel-app-a-b-com`. Deleting a site used to
    // stop, disable and unlink the unit at that name whoever wrote it, and no
    // ordinary panel action re-sends `app_command`, so the victim's site stayed
    // down until it was deleted and recreated.
    //
    // Renaming the unit would strand every unit already on disk. The unit itself
    // records who it runs, so ask it.
    if !crate::services::ownership::systemd_unit(&unit_path, domain).may_delete() {
        tracing::warn!(
            "Leaving {unit_path} in place: it does not run {domain}. The unit name \
             collapses '.' to '-', so this file belongs to a different domain."
        );
        return Ok(());
    }

    // Stop and disable
    safe_command_sync("systemctl")
        .args(["stop", &svc])
        .output()
        .ok();
    safe_command_sync("systemctl")
        .args(["disable", &svc])
        .output()
        .ok();

    // Remove unit file
    std::fs::remove_file(&unit_path).ok();

    // Reload systemd
    safe_command_sync("systemctl")
        .args(["daemon-reload"])
        .output()
        .ok();

    tracing::info!("App service removed: {svc}");
    Ok(())
}


#[cfg(test)]
mod path_line_tests {
    use super::unit_path_line;

    #[test]
    fn only_python_looks_in_the_venv_first() {
        let line = unit_path_line("/var/www/a.test", "python");
        assert!(line.starts_with("Environment=PATH=/var/www/a.test/venv/bin:/usr/local/sbin:"));
        assert!(line.ends_with(":/bin\n"));
        // A space would split the line into a second variable.
        assert!(!line.contains(' '));
        assert_eq!(unit_path_line("/var/www/a.test", "node"), "");
    }
}

#[cfg(test)]
mod writable_dirs_tests {
    use super::app_writable_dirs;

    #[test]
    fn node_and_python_get_their_packages_dir_and_data() {
        assert_eq!(app_writable_dirs("node"), ["node_modules", ".npm", "data"]);
        assert_eq!(app_writable_dirs("python"), ["venv", "data"]);
        // A site that is not a managed process gets nothing made for it.
        for runtime in ["php", "static", "proxy"] {
            assert!(app_writable_dirs(runtime).is_empty(), "{runtime}");
        }
    }
}

#[cfg(test)]
mod env_file_migration_tests {
    use super::without_environment_file;

    #[test]
    fn an_old_unit_loses_environment_file_and_keeps_its_command() {
        let old = "[Service]\nUser=www-data\nExecStart=node server.js\nEnvironment=PORT=5000\n\
                   EnvironmentFile=-/var/www/a.test/.env\n";
        let new = without_environment_file(old).unwrap();
        assert!(!new.contains("EnvironmentFile"));
        assert!(new.contains(
            "ExecStart=/usr/local/bin/dockpanel-agent --env-exec /var/www/a.test/.env -- node server.js\n"
        ));
        assert!(new.contains("Environment=PORT=5000\n"));
        assert_eq!(without_environment_file(&new), None, "second run changes nothing");
    }
}

#[cfg(test)]
mod run_user_tests {
    use super::with_run_user;

    const UNIT: &str = "[Service]\nType=simple\nUser=www-data\nGroup=www-data\nExecStart=node a.js\nEnvironment=USER=x\n";

    #[test]
    fn user_and_group_lines_change_and_nothing_else() {
        let new = with_run_user(UNIT, "sftp30001", "sftpg30001").unwrap();
        assert_eq!(
            new,
            "[Service]\nType=simple\nUser=sftp30001\nGroup=sftpg30001\nExecStart=node a.js\nEnvironment=USER=x\n"
        );
    }

    #[test]
    fn a_unit_already_running_as_them_is_left_alone() {
        assert_eq!(with_run_user(UNIT, "www-data", "www-data"), None);
    }

    #[test]
    fn a_unit_without_user_lines_is_left_alone() {
        assert_eq!(with_run_user("[Service]\nExecStart=x\n", "a", "b"), None);
    }
}

#[cfg(test)]
mod rename_tests {
    use super::with_domain;

    const UNIT: &str = "[Unit]\nDescription=DockPanel App: a.com\n[Service]\nUser=sftp1\nWorkingDirectory=/var/www/a.com\nExecStart=/usr/local/bin/dockpanel-agent --env /var/www/a.com/.env -- node /var/www/a.com/server.js\nReadWritePaths=/var/www/a.com\nSyslogIdentifier=dockpanel-app-a-com\n";

    #[test]
    fn every_place_a_unit_names_its_site_follows_the_rename() {
        let out = with_domain(UNIT, "a.com", "b.org");
        assert!(out.contains("Description=DockPanel App: b.org\n"));
        assert!(out.contains("WorkingDirectory=/var/www/b.org\n"));
        assert!(out.contains("--env /var/www/b.org/.env -- node /var/www/b.org/server.js\n"));
        assert!(out.contains("ReadWritePaths=/var/www/b.org\n"));
        assert!(out.contains("SyslogIdentifier=dockpanel-app-b-org\n"));
        assert!(!out.contains("a.com") && !out.contains("a-com"));
        assert!(out.contains("User=sftp1\n"));
    }

    #[test]
    fn a_longer_domain_sharing_the_prefix_is_left_alone() {
        let unit = "ExecStart=x /var/www/a.com.au/f /var/www/a.com\n";
        assert_eq!(with_domain(unit, "a.com", "b.org"), "ExecStart=x /var/www/a.com.au/f /var/www/b.org\n");
    }

    #[test]
    fn atomic_current_working_dir_follows_rename() {
        let unit = "WorkingDirectory=/var/www/a.com/current\n";
        assert_eq!(with_domain(unit, "a.com", "b.org"), "WorkingDirectory=/var/www/b.org/current\n");
    }
}

#[cfg(test)]
mod rust_runtime_tests {
    use super::{DeployLayout, resolve_exec_start, unit_env_lines};

    #[test]
    fn flat_rollback_reverts_only_the_owned_working_directory() {
        let flat = "[Service]\nWorkingDirectory=/var/www/app.test\nExecStart=./app serve\n";
        let active = DeployLayout::Atomic.rewrite(flat, "app.test").unwrap();
        assert_eq!(DeployLayout::Flat.rewrite(&active, "app.test").as_deref(), Some(flat));
        assert_eq!(DeployLayout::Flat.rewrite(&active, "app"), None);
        assert_eq!(DeployLayout::Flat.rewrite(flat, "app.test"), None);
    }

    #[test]
    fn rust_env_lines_bind_loopback_and_set_server_port() {
        let env = unit_env_lines("rust", 5001);
        assert!(env.contains("Environment=PORT=5001"));
        assert!(env.contains("Environment=HOST=127.0.0.1"));
        assert!(env.contains("Environment=SERVER_PORT=5001"));
        assert!(env.contains("Environment=SERVER_HOST=127.0.0.1"));
        assert!(!env.contains("NODE_ENV"));

        let node_env = unit_env_lines("node", 5002);
        assert!(node_env.contains("Environment=NODE_ENV=production"));
        assert!(node_env.contains("Environment=HOST=0.0.0.0"));
    }

    #[test]
    fn rust_exec_start_normalizes_site_local_binary_paths() {
        assert_eq!(resolve_exec_start("sampleapp serve", "rust").unwrap(), "./sampleapp serve");
        assert_eq!(resolve_exec_start("./sampleapp serve", "rust").unwrap(), "./sampleapp serve");
        assert_eq!(resolve_exec_start("./bin/web --threads 4", "rust").unwrap(), "./bin/web --threads 4");
        assert_eq!(resolve_exec_start("mybin", "rust").unwrap(), "./mybin");
        assert!(resolve_exec_start("/bin/sh -c id", "rust").is_err());
    }

    #[test]
    fn atomic_working_dir_switches_once_and_is_idempotent() {
        let base = "[Service]\nWorkingDirectory=/var/www/app.test\nExecStart=./app serve\n";
        let moved = DeployLayout::Atomic.rewrite(base, "app.test").unwrap();
        assert_eq!(moved, "[Service]\nWorkingDirectory=/var/www/app.test/current\nExecStart=./app serve\n");
        assert_eq!(DeployLayout::Atomic.rewrite(&moved, "app.test"), None);
    }
}
