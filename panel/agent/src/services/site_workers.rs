//! Per-site managed background worker processes (hardened systemd units).
//!
//! Runs long-lived background workers attached to a site (queue workers,
//! schedulers, WebSocket daemons, signalling processes) as the site's own
//! unprivileged user, loading `/var/www/{domain}/.env` via `env_exec` (never
//! PID1 `EnvironmentFile=`) and running from `/var/www/{domain}/current` when
//! atomic releases exist.
//!
//! Unit naming is `dockpanel-worker-{worker_id}-{index}.service`, completely
//! disjoint from `dockpanel-app-*`. Every unit embeds exact ownership headers
//! (`# DockPanel-Domain: {domain}`, `# DockPanel-Worker-Id: {worker_id}`, etc.)
//! checked via `services::ownership::worker_unit` before any lifecycle action.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::safe_cmd::{safe_command, safe_command_sync};
use crate::services::ownership::{self, Owner};

use super::{app_process::DeployLayout, command_filter};

pub const WORKER_PREFIX: &str = "dockpanel-worker-";
const AGENT_BIN: &str = "/usr/local/bin/dockpanel-agent";
const SYSTEMD_DIR: &str = "/etc/systemd/system";

/// Validate a worker ID (UUID or lowercase slug, safe for systemd unit filenames).
pub fn is_valid_worker_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Validate a human worker name (unique per site, safe for labels and env vars).
pub fn is_valid_worker_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// Validate a site-local relative Unix socket path (e.g. `shared/run/peerjs.sock`).
/// Never allows absolute paths, traversal (`..`), hidden segments, or non-`.sock` files.
pub fn validate_socket_relpath(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.len() > 160 {
        return Err("socket_path must be 1-160 characters".into());
    }
    if trimmed.starts_with('/') || trimmed.contains("..") || trimmed.contains('\0') {
        return Err("socket_path must be a relative path under the site directory (no leading '/' or '..')".into());
    }
    if !trimmed.ends_with(".sock") {
        return Err("socket_path must end with '.sock'".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err("socket_path contains invalid characters".into());
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err("socket_path contains an invalid path segment".into());
        }
    }
    if !(trimmed.starts_with("run/") || trimmed.starts_with("shared/run/")) {
        return Err("socket_path must live under 'run/' or 'shared/run/' (e.g. 'shared/run/events.sock')".into());
    }
    Ok(trimmed.to_string())
}

/// Systemd unit name (without `.service`) for one worker process instance.
pub fn unit_name(worker_id: &str, index: u32) -> String {
    format!("{WORKER_PREFIX}{worker_id}-{index}")
}

fn unit_path(unit: &str) -> String {
    format!("{SYSTEMD_DIR}/{unit}.service")
}

#[derive(Debug, Clone, Deserialize)]
pub struct WorkerSpec {
    pub worker_id: String,
    pub domain: String,
    pub name: String,
    pub command: String,
    pub runtime: String,
    #[serde(default = "default_numprocs")]
    pub numprocs: u32,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u32,
    #[serde(default = "default_cpu_quota")]
    pub cpu_quota: u32,
    #[serde(default = "default_stop_grace_secs")]
    pub stop_grace_secs: u32,
    #[serde(default = "default_true")]
    pub restart_on_deploy: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// False when the parent site itself is disabled; unit is written/updated
    /// without starting processes.
    #[serde(default = "default_true")]
    pub start_now: bool,
    /// Optional site-local relative Unix socket path (e.g. `shared/run/peerjs.sock`).
    /// When set, enforces `numprocs == 1`, applies `UMask=0077`, creates the
    /// socket parent directory owned by the site user, and clears any stale
    /// socket via `env_exec` on each start.
    #[serde(default)]
    pub socket_path: Option<String>,
}

fn default_numprocs() -> u32 {
    1
}
fn default_memory_mb() -> u32 {
    512
}
fn default_cpu_quota() -> u32 {
    100
}
fn default_stop_grace_secs() -> u32 {
    30
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkerInstanceStatus {
    pub index: u32,
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub pid: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkerRuntimeStatus {
    pub worker_id: String,
    pub name: String,
    /// `running` (all instances active), `degraded` (some active),
    /// `stopped` (enabled but 0 active), `disabled` (disabled and 0 active),
    /// or `none` (no unit files on disk).
    pub state: &'static str,
    pub running_count: usize,
    pub total_count: usize,
    pub instances: Vec<WorkerInstanceStatus>,
}

#[derive(Debug, Clone)]
struct OwnedWorkerUnit {
    unit: String,
    path: String,
    worker_id: String,
    name: String,
    index: u32,
    restart_on_deploy: bool,
    enabled: bool,
}

/// Normalize the `ExecStart` command passed after `--` to `env_exec`.
fn resolve_worker_exec_start(command: &str, runtime: &str) -> Result<String, String> {
    let trimmed = command.trim();
    match runtime {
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
        "node" => {
            let lower = trimmed.to_lowercase();
            if lower.starts_with("node ")
                || lower.starts_with("npm ")
                || lower.starts_with("npx ")
                || lower.starts_with("yarn ")
                || lower.starts_with("pnpm ")
                || lower.starts_with("node\t")
                || lower.starts_with("npm\t")
                || lower.starts_with("npx\t")
                || lower.starts_with("yarn\t")
                || lower.starts_with("pnpm\t")
            {
                Ok(trimmed.to_string())
            } else {
                Ok(format!("node {trimmed}"))
            }
        }
        "python" => {
            let lower = trimmed.to_lowercase();
            let has_prefix = [
                "python ", "python3 ", "celery ", "rq ", "dramatiq ", "huey_consumer ",
                "gunicorn ", "uvicorn ", "flask ", "django",
                "python\t", "python3\t", "celery\t", "rq\t", "dramatiq\t", "huey_consumer\t",
                "gunicorn\t", "uvicorn\t", "flask\t",
            ]
            .iter()
            .any(|p| lower.starts_with(p));
            if has_prefix {
                Ok(trimmed.to_string())
            } else {
                Ok(format!("python3 {trimmed}"))
            }
        }
        "php" => Ok(trimmed.to_string()),
        other => Err(format!("Unsupported worker runtime: {other}")),
    }
}

/// Working directory for a site worker: `/var/www/{domain}/current` once
/// atomic releases exist, otherwise `/var/www/{domain}` (never `public/` so
/// Laravel `php artisan ...`, Rust `./binary`, Node, and Python all find the
/// app root).
fn effective_working_dir(site_dir: &str) -> String {
    let current = format!("{site_dir}/current");
    if Path::new(&current).exists() {
        return current;
    }
    site_dir.to_string()
}

fn runtime_env_lines(site_dir: &str, runtime: &str) -> String {
    match runtime {
        "node" => "Environment=NODE_ENV=production\n".to_string(),
        "python" => format!(
            "Environment=PATH={site_dir}/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        ),
        _ => String::new(),
    }
}

fn render_worker_unit(
    spec: &WorkerSpec,
    index: u32,
    run_user: &str,
    run_group: &str,
    working_dir: &str,
    exec_start: &str,
) -> String {
    let unit = unit_name(&spec.worker_id, index);
    let site_dir = format!("/var/www/{}", spec.domain);
    let extra_env = runtime_env_lines(&site_dir, &spec.runtime);
    let env_flag = crate::services::env_exec::FLAG;
    let (socket_header, socket_env, umask_line) = match spec
        .socket_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(rel) => {
            let rel = rel.trim_start_matches("./");
            let full = format!("{site_dir}/{rel}");
            let unlink_var = crate::services::env_exec::UNLINK_SOCKET_ENV;
            // Default shared web user (www-data/nginx) owns both the worker and
            // nginx, so UMask=0077 produces a 0600 socket readable only by that
            // uid. Isolated SFTP site users need group-access (0660) via the
            // setgid socket directory owned by `<site_user>:<web_user>`.
            let web_user = crate::safe_cmd::web_user_name();
            let umask = if run_user == web_user {
                "UMask=0077\n"
            } else {
                "UMask=0007\n"
            };
            (
                format!("# DockPanel-Worker-Socket: {rel}\n"),
                format!("Environment=WORKER_SOCKET={full}\nEnvironment={unlink_var}={full}\n"),
                umask,
            )
        }
        None => (String::new(), String::new(), ""),
    };
    format!(
        r#"[Unit]
Description=DockPanel Worker: {domain} ({name} #{index})
# DockPanel-Domain: {domain}
# DockPanel-Worker-Id: {worker_id}
# DockPanel-Worker-Name: {name}
# DockPanel-Worker-Index: {index}
# DockPanel-Restart-On-Deploy: {restart_on_deploy}
# DockPanel-Enabled: {enabled}
{socket_header}After=network.target

[Service]
Type=simple
User={run_user}
Group={run_group}
{umask_line}WorkingDirectory={working_dir}
ExecStart={AGENT_BIN} {env_flag} /var/www/{domain}/.env -- {exec_start}
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec={stop_grace_secs}
Environment=WORKER_NAME={name}
Environment=WORKER_INDEX={index}
{socket_env}{extra_env}# Resource limits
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
CapabilityBoundingSet=
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/www/{domain}

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier={unit}

[Install]
WantedBy=multi-user.target
"#,
        domain = spec.domain,
        name = spec.name,
        worker_id = spec.worker_id,
        restart_on_deploy = spec.restart_on_deploy,
        enabled = spec.enabled,
        stop_grace_secs = spec.stop_grace_secs,
        memory_mb = spec.memory_mb,
        cpu_quota = spec.cpu_quota,
    )
}

fn parse_unit_metadata(unit: &str, path: &str, content: &str) -> Option<OwnedWorkerUnit> {
    let mut worker_id = None;
    let mut name = None;
    let mut index = None;
    let mut restart_on_deploy = true;
    let mut enabled = true;

    for line in content.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("# DockPanel-Worker-Id:") {
            worker_id = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("# DockPanel-Worker-Name:") {
            name = Some(v.trim().to_string());
        } else if let Some(v) = t.strip_prefix("# DockPanel-Worker-Index:") {
            index = v.trim().parse::<u32>().ok();
        } else if let Some(v) = t.strip_prefix("# DockPanel-Restart-On-Deploy:") {
            restart_on_deploy = v.trim() != "false";
        } else if let Some(v) = t.strip_prefix("# DockPanel-Enabled:") {
            enabled = v.trim() != "false";
        }
    }

    Some(OwnedWorkerUnit {
        unit: unit.to_string(),
        path: path.to_string(),
        worker_id: worker_id?,
        name: name.unwrap_or_default(),
        index: index.unwrap_or(0),
        restart_on_deploy,
        enabled,
    })
}

/// Discover every systemd worker unit on disk owned by `domain`.
fn owned_units_for_domain(domain: &str) -> Vec<OwnedWorkerUnit> {
    let Ok(entries) = std::fs::read_dir(SYSTEMD_DIR) else {
        return Vec::new();
    };
    let mut units = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().into_owned();
        let Some(unit) = fname
            .strip_suffix(".service")
            .filter(|u| u.starts_with(WORKER_PREFIX))
        else {
            continue;
        };
        let path = entry.path().to_string_lossy().into_owned();
        if ownership::worker_unit(&path, domain) != Owner::Ours {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(meta) = parse_unit_metadata(unit, &path, &content) {
            units.push(meta);
        }
    }
    units.sort_by(|a, b| a.worker_id.cmp(&b.worker_id).then(a.index.cmp(&b.index)));
    units
}

fn owned_units_for_worker(domain: &str, worker_id: &str) -> Vec<OwnedWorkerUnit> {
    owned_units_for_domain(domain)
        .into_iter()
        .filter(|u| u.worker_id == worker_id)
        .collect()
}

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

fn with_enabled_header(unit: &str, enabled: bool) -> Option<String> {
    let want = format!("# DockPanel-Enabled: {enabled}");
    let mut changed = false;
    let mut out = String::with_capacity(unit.len());
    for line in unit.lines() {
        if line.starts_with("# DockPanel-Enabled:") && line != want {
            changed = true;
            out.push_str(&want);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    changed.then_some(out)
}

fn with_domain(unit: &str, old: &str, new: &str) -> String {
    let (old_path, new_path) = (format!("/var/www/{old}"), format!("/var/www/{new}"));
    let old_desc_prefix = format!("Description=DockPanel Worker: {old} (");
    let new_desc_prefix = format!("Description=DockPanel Worker: {new} (");
    let mut out = String::with_capacity(unit.len() + 32);
    for line in unit.split_inclusive('\n') {
        let bare = line.trim_end_matches('\n');
        let eol = &line[bare.len()..];
        if bare == format!("# DockPanel-Domain: {old}") {
            out.push_str(&format!("# DockPanel-Domain: {new}{eol}"));
        } else if let Some(rest) = bare.strip_prefix(&old_desc_prefix) {
            out.push_str(&format!("{new_desc_prefix}{rest}{eol}"));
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

fn systemctl_sync(args: &[&str]) -> Result<(), String> {
    let out = safe_command_sync("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("systemctl {args:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn validate_spec(spec: &WorkerSpec) -> Result<(), String> {
    if !crate::routes::is_valid_domain(&spec.domain) {
        return Err("Invalid domain".into());
    }
    if !is_valid_worker_id(&spec.worker_id) {
        return Err("Invalid worker ID".into());
    }
    if !is_valid_worker_name(&spec.name) {
        return Err("Worker name must be 1-48 lowercase letters, digits, hyphens, or underscores".into());
    }
    if !(1..=8).contains(&spec.numprocs) {
        return Err("numprocs must be between 1 and 8".into());
    }
    if !(64..=4096).contains(&spec.memory_mb) {
        return Err("memory_mb must be between 64 and 4096".into());
    }
    if !(10..=400).contains(&spec.cpu_quota) {
        return Err("cpu_quota must be between 10 and 400".into());
    }
    if !(5..=300).contains(&spec.stop_grace_secs) {
        return Err("stop_grace_secs must be between 5 and 300".into());
    }
    if let Some(ref sock) = spec.socket_path
        && !sock.trim().is_empty()
    {
        validate_socket_relpath(sock)?;
        if spec.numprocs != 1 {
            return Err("A worker with a Unix socket_path must use numprocs = 1".into());
        }
    }
    command_filter::is_safe_worker_command(&spec.command, &spec.runtime)?;
    Ok(())
}

/// Create or update all systemd units for a site worker and apply its desired state.
pub async fn sync_worker(spec: &WorkerSpec) -> Result<WorkerRuntimeStatus, String> {
    validate_spec(spec)?;
    let exec_start = resolve_worker_exec_start(&spec.command, &spec.runtime)?;
    let site_dir = format!("/var/www/{}", spec.domain);
    let working_dir = effective_working_dir(&site_dir);

    let web_user = crate::safe_cmd::web_user_name();
    let (run_user, run_group) = match crate::services::site_user::of(&spec.domain) {
        Some(u) if u.name != web_user => (u.name, u.group),
        _ => (web_user.to_string(), web_user.to_string()),
    };

    // Fail closed if any target unit path exists and cannot be proved ours.
    for idx in 0..spec.numprocs {
        let unit = unit_name(&spec.worker_id, idx);
        let path = unit_path(&unit);
        if Path::new(&path).exists() && !ownership::worker_unit(&path, &spec.domain).may_delete() {
            return Err(format!(
                "Worker unit {path} already exists and does not belong to {}",
                spec.domain
            ));
        }
    }

    // Write units 0..numprocs
    for idx in 0..spec.numprocs {
        let unit = unit_name(&spec.worker_id, idx);
        let path = unit_path(&unit);
        let body = render_worker_unit(spec, idx, &run_user, &run_group, &working_dir, &exec_start);
        std::fs::write(&path, body).map_err(|e| format!("Failed to write {path}: {e}"))?;
    }

    // Prune surplus instances if numprocs was lowered
    for existing in owned_units_for_worker(&spec.domain, &spec.worker_id) {
        if existing.index >= spec.numprocs {
            let _ = safe_command_sync("systemctl").args(["stop", &existing.unit]).output();
            let _ = safe_command_sync("systemctl").args(["disable", &existing.unit]).output();
            let _ = std::fs::remove_file(&existing.path);
        }
    }

    if !Path::new(&site_dir).exists() {
        std::fs::create_dir_all(&site_dir).ok();
        crate::services::host_env::hand_tree_except_git(&site_dir);
    }

    // Ensure the parent directory of a site-local Unix socket exists under the
    // dedicated `run/` or `shared/run/` directory without following symlinks,
    // and fail closed on ownership/permission errors.
    if let Some(ref raw_sock) = spec.socket_path
        && !raw_sock.trim().is_empty()
    {
        let rel_sock = validate_socket_relpath(raw_sock)?;
        let site_pin = crate::services::files::PinnedDir::open(Path::new(&site_dir))
            .map_err(|e| format!("Failed to open site dir {site_dir}: {e}"))?;
        let (parent_pin, _leaf) = site_pin
            .parent_of(&rel_sock, true)
            .map_err(|e| format!("Failed to prepare socket dir for {rel_sock}: {e}"))?;
        let (owner, mode) = if run_user == web_user {
            (format!("{run_user}:{run_group}"), 0o700)
        } else {
            // Isolated SFTP site user: give nginx's group setgid traversal
            // so newly bound sockets inherit the web group with 0660.
            (format!("{run_user}:{web_user}"), 0o2750)
        };
        let parent_proc = parent_pin.proc_path();
        let chown_out = safe_command_sync("chown")
            .args([owner.as_str(), parent_proc.to_string_lossy().as_ref()])
            .output()
            .map_err(|e| format!("Failed to chown socket dir for {rel_sock}: {e}"))?;
        if !chown_out.status.success() {
            return Err(format!(
                "Failed to chown socket dir for {rel_sock}: {}",
                String::from_utf8_lossy(&chown_out.stderr).trim()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&parent_proc, std::fs::Permissions::from_mode(mode))
                .map_err(|e| format!("Failed to chmod socket dir for {rel_sock}: {e}"))?;
        }
        drop(parent_pin);
        drop(site_pin);
    }

    systemctl_sync(&["daemon-reload"])?;

    let site_live = crate::services::nginx::is_site_live(&spec.domain);
    for idx in 0..spec.numprocs {
        let unit = unit_name(&spec.worker_id, idx);
        if spec.enabled && spec.start_now && site_live {
            systemctl_sync(&["enable", &unit])?;
            systemctl_sync(&["restart", &unit])?;
        } else {
            // Keep `# DockPanel-Enabled` in the unit file for re-enable, but leave
            // systemd boot activation off while the worker or parent site is disabled.
            let _ = safe_command_sync("systemctl").args(["stop", &unit]).output();
            let _ = safe_command_sync("systemctl").args(["disable", &unit]).output();
        }
    }

    tracing::info!(
        "Worker synced: domain={} name={} id={} procs={} enabled={} start_now={}",
        spec.domain,
        spec.name,
        spec.worker_id,
        spec.numprocs,
        spec.enabled,
        spec.start_now
    );

    Ok(worker_status(&spec.domain, &spec.worker_id).await)
}

/// Stop, disable, and delete every systemd unit for one worker.
pub fn remove_worker(domain: &str, worker_id: &str) -> Result<usize, String> {
    let units = owned_units_for_worker(domain, worker_id);
    if units.is_empty() {
        return Ok(0);
    }
    for u in &units {
        let _ = safe_command_sync("systemctl").args(["stop", &u.unit]).output();
        let _ = safe_command_sync("systemctl").args(["disable", &u.unit]).output();
        std::fs::remove_file(&u.path).map_err(|e| format!("Failed to remove {}: {e}", u.path))?;
    }
    let _ = safe_command_sync("systemctl").args(["daemon-reload"]).output();
    tracing::info!("Removed {} worker unit(s) for {domain} ({worker_id})", units.len());
    Ok(units.len())
}

/// Perform `start`, `stop`, or `restart` on all owned instances of one worker.
pub async fn action_worker(
    domain: &str,
    worker_id: &str,
    action: &str,
) -> Result<WorkerRuntimeStatus, String> {
    let units = owned_units_for_worker(domain, worker_id);
    if units.is_empty() {
        return Err(format!("Worker {worker_id} is not installed on this server"));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err("Action must be start, stop, or restart".into());
    }

    let mut need_reload = false;
    let current_exists = Path::new(&format!("/var/www/{domain}/current")).exists();
    for u in &units {
        let mut content = std::fs::read_to_string(&u.path)
            .map_err(|e| format!("{}: {e}", u.path))?;
        let mut dirty = false;
        if current_exists
            && matches!(action, "start" | "restart")
            && let Some(updated) = DeployLayout::Atomic.rewrite(&content, domain)
        {
            content = updated;
            dirty = true;
        }
        if action == "start"
            && let Some(updated) = with_enabled_header(&content, true)
        {
            content = updated;
            dirty = true;
        } else if action == "stop"
            && let Some(updated) = with_enabled_header(&content, false)
        {
            content = updated;
            dirty = true;
        }
        if dirty {
            std::fs::write(&u.path, &content).map_err(|e| format!("{}: {e}", u.path))?;
            need_reload = true;
        }
    }
    if need_reload {
        systemctl_sync(&["daemon-reload"])?;
    }

    for u in &units {
        match action {
            "start" => {
                systemctl_sync(&["enable", &u.unit])?;
                systemctl_sync(&["start", &u.unit])?;
            }
            "stop" => {
                systemctl_sync(&["stop", &u.unit])?;
                let _ = safe_command_sync("systemctl").args(["disable", &u.unit]).output();
            }
            "restart" => {
                systemctl_sync(&["restart", &u.unit])?;
            }
            _ => {}
        }
    }

    Ok(worker_status(domain, worker_id).await)
}

async fn inspect_instance(u: &OwnedWorkerUnit) -> WorkerInstanceStatus {
    let out = safe_command("systemctl")
        .args([
            "show",
            &u.unit,
            "--property=ActiveState,SubState,MainPID,MemoryCurrent,ActiveEnterTimestamp",
        ])
        .output()
        .await;
    let mut active_state = "unknown".to_string();
    let mut sub_state = "unknown".to_string();
    let mut pid = None;
    let mut memory_bytes = None;
    let mut started_at = None;

    if let Ok(o) = out {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim();
                match k {
                    "ActiveState" if !v.is_empty() => active_state = v.to_string(),
                    "SubState" if !v.is_empty() => sub_state = v.to_string(),
                    "MainPID" => {
                        if let Ok(p) = v.parse::<u32>() && p > 0 {
                            pid = Some(p);
                        }
                    }
                    "MemoryCurrent" => {
                        if let Ok(m) = v.parse::<u64>() && m < u64::MAX {
                            memory_bytes = Some(m);
                        }
                    }
                    "ActiveEnterTimestamp" if !v.is_empty() => started_at = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }

    WorkerInstanceStatus {
        index: u.index,
        unit: u.unit.clone(),
        active_state,
        sub_state,
        pid,
        memory_bytes,
        started_at,
    }
}

fn summarize_status(worker_id: String, name: String, enabled: bool, instances: Vec<WorkerInstanceStatus>) -> WorkerRuntimeStatus {
    let total_count = instances.len();
    let running_count = instances.iter().filter(|i| i.active_state == "active").count();
    let state = if total_count == 0 {
        "none"
    } else if running_count == total_count {
        "running"
    } else if running_count > 0 {
        "degraded"
    } else if !enabled {
        "disabled"
    } else {
        "stopped"
    };
    WorkerRuntimeStatus {
        worker_id,
        name,
        state,
        running_count,
        total_count,
        instances,
    }
}

/// Live status for a single worker of `domain`.
pub async fn worker_status(domain: &str, worker_id: &str) -> WorkerRuntimeStatus {
    let units = owned_units_for_worker(domain, worker_id);
    if units.is_empty() {
        return summarize_status(worker_id.to_string(), String::new(), false, Vec::new());
    }
    let name = units[0].name.clone();
    let enabled = units.iter().any(|u| u.enabled);
    let mut instances = Vec::with_capacity(units.len());
    for u in &units {
        instances.push(inspect_instance(u).await);
    }
    summarize_status(worker_id.to_string(), name, enabled, instances)
}

/// Live status for every worker of `domain`.
pub async fn worker_statuses_for_domain(domain: &str) -> Vec<WorkerRuntimeStatus> {
    let units = owned_units_for_domain(domain);
    let mut grouped: BTreeMap<String, Vec<OwnedWorkerUnit>> = BTreeMap::new();
    for u in units {
        grouped.entry(u.worker_id.clone()).or_default().push(u);
    }
    let mut out = Vec::with_capacity(grouped.len());
    for (worker_id, group) in grouped {
        let name = group[0].name.clone();
        let enabled = group.iter().any(|u| u.enabled);
        let mut instances = Vec::with_capacity(group.len());
        for u in &group {
            instances.push(inspect_instance(u).await);
        }
        out.push(summarize_status(worker_id, name, enabled, instances));
    }
    out
}

/// Read journal logs for a worker (or a single instance), bounded to entries
/// written since the unit file's mtime so recreated sites never read stale logs.
pub async fn worker_logs(
    domain: &str,
    worker_id: &str,
    instance: Option<u32>,
    lines: u32,
) -> Result<Vec<String>, String> {
    let units = owned_units_for_worker(domain, worker_id);
    if units.is_empty() {
        return Ok(Vec::new());
    }
    let selected: Vec<&OwnedWorkerUnit> = match instance {
        Some(idx) => units.iter().filter(|u| u.index == idx).collect(),
        None => units.iter().collect(),
    };
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let lines = lines.clamp(1, 500).to_string();
    let mut oldest_since: Option<u64> = None;
    for u in &selected {
        if let Some(secs) = std::fs::metadata(&u.path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
        {
            oldest_since = Some(match oldest_since {
                Some(prev) => prev.min(secs),
                None => secs,
            });
        }
    }

    let mut args = vec![
        "-q".to_string(),
        "--no-pager".to_string(),
        "-o".to_string(),
        "short-iso".to_string(),
        "-n".to_string(),
        lines,
    ];
    for u in &selected {
        args.push("-u".to_string());
        args.push(u.unit.clone());
    }
    if let Some(secs) = oldest_since {
        args.push(format!("--since=@{secs}"));
    }

    let out = safe_command("journalctl")
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("journalctl failed: {e}"))?;

    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.chars().take(500).collect())
        .collect())
}

// ── Site lifecycle hooks ─────────────────────────────────────────────────────

fn upgrade_atomic_working_dirs(domain: &str, units: &[OwnedWorkerUnit]) -> Result<(), String> {
    set_working_dirs(domain, units, DeployLayout::Atomic)
}

fn set_working_dirs(domain: &str, units: &[OwnedWorkerUnit], layout: DeployLayout) -> Result<(), String> {
    if layout == DeployLayout::Atomic && !Path::new(&format!("/var/www/{domain}/current")).exists() {
        return Ok(());
    }
    let mut changed = false;
    for u in units {
        let Ok(content) = std::fs::read_to_string(&u.path) else { continue };
        if let Some(updated) = layout.rewrite(&content, domain) {
            std::fs::write(&u.path, updated).map_err(|e| format!("{}: {e}", u.path))?;
            changed = true;
        }
    }
    if changed {
        systemctl_sync(&["daemon-reload"])?;
    }
    Ok(())
}

/// Restart every enabled worker of `domain` configured with `restart_on_deploy`.
/// Called after atomic deploys, prebuilt release uploads, git deploys, and rollbacks.
pub fn restart_deploy_workers(domain: &str) -> Result<usize, String> {
    restart_deploy_workers_in(domain, DeployLayout::Atomic)
}

fn worker_started(properties: &str) -> bool {
    ["ActiveState=active", "SubState=running", "NRestarts=0"]
        .iter()
        .all(|expected| properties.lines().any(|line| line == *expected))
}

pub(super) fn restart_deploy_workers_in(domain: &str, layout: DeployLayout) -> Result<usize, String> {
    if !crate::services::nginx::is_site_live(domain) {
        tracing::info!("Skipping deploy worker restart for parked/disabled site {domain}");
        return Ok(0);
    }
    let units: Vec<OwnedWorkerUnit> = owned_units_for_domain(domain)
        .into_iter()
        .filter(|u| u.enabled && u.restart_on_deploy)
        .collect();
    if units.is_empty() {
        return Ok(0);
    }
    set_working_dirs(domain, &units, layout)?;
    // Submit one batch: workers can each take up to 300s to stop.
    let mut args = vec!["restart"];
    args.extend(units.iter().map(|u| u.unit.as_str()));
    systemctl_sync(&args)?;

    // Type=simple reports success before startup finishes. Also catch workers
    // which already crashed and restarted while a slower peer was stopping.
    std::thread::sleep(std::time::Duration::from_millis(500));
    for u in &units {
        let state = safe_command_sync("systemctl")
            .args(["show", "-p", "ActiveState,SubState,NRestarts", &u.unit])
            .output()
            .map_err(|e| format!("Cannot check worker {}: {e}", u.unit))?;
        if !state.status.success() || !worker_started(&String::from_utf8_lossy(&state.stdout)) {
            return Err(format!("Worker {} failed to stay running after restart", u.unit));
        }
    }
    tracing::info!("Restarted {} deploy worker unit(s) for {domain}", units.len());
    Ok(units.len())
}

/// Restart every enabled worker of `domain` (manual restart-all or `.env` save).
pub fn restart_enabled_workers(domain: &str) -> Result<usize, String> {
    if !crate::services::nginx::is_site_live(domain) {
        tracing::info!("Skipping enabled worker restart for parked/disabled site {domain}");
        return Ok(0);
    }
    let units: Vec<OwnedWorkerUnit> = owned_units_for_domain(domain)
        .into_iter()
        .filter(|u| u.enabled)
        .collect();
    if units.is_empty() {
        return Ok(0);
    }
    upgrade_atomic_working_dirs(domain, &units)?;
    for u in &units {
        systemctl_sync(&["restart", &u.unit])?;
    }
    tracing::info!("Restarted {} enabled worker unit(s) for {domain}", units.len());
    Ok(units.len())
}

/// Stop and disable all workers of `domain` when the site is disabled so they
/// stay inactive across reboot while retaining `# DockPanel-Enabled:` headers.
pub fn stop_all_workers(domain: &str) -> Result<usize, String> {
    let units = owned_units_for_domain(domain);
    for u in &units {
        let _ = safe_command_sync("systemctl").args(["stop", &u.unit]).output();
        let _ = safe_command_sync("systemctl").args(["disable", &u.unit]).output();
    }
    Ok(units.len())
}

/// Re-enable and start/restart workers of `domain` marked `# DockPanel-Enabled: true`
/// when the site is re-enabled.
pub fn start_enabled_workers(domain: &str) -> Result<usize, String> {
    if !crate::services::nginx::is_site_live(domain) {
        return Ok(0);
    }
    let units: Vec<OwnedWorkerUnit> = owned_units_for_domain(domain)
        .into_iter()
        .filter(|u| u.enabled)
        .collect();
    if units.is_empty() {
        return Ok(0);
    }
    upgrade_atomic_working_dirs(domain, &units)?;
    for u in &units {
        systemctl_sync(&["enable", &u.unit])?;
        systemctl_sync(&["restart", &u.unit])?;
    }
    tracing::info!("Re-enabled and started {} worker unit(s) for {domain}", units.len());
    Ok(units.len())
}

/// Stop, disable, and delete all workers of `domain` when the site is deleted.
pub fn remove_all_workers(domain: &str) -> Result<usize, String> {
    let units = owned_units_for_domain(domain);
    if units.is_empty() {
        return Ok(0);
    }
    for u in &units {
        let _ = safe_command_sync("systemctl").args(["stop", &u.unit]).output();
        let _ = safe_command_sync("systemctl").args(["disable", &u.unit]).output();
        let _ = std::fs::remove_file(&u.path);
    }
    let _ = safe_command_sync("systemctl").args(["daemon-reload"]).output();
    tracing::info!("Removed {} worker unit(s) for deleted site {domain}", units.len());
    Ok(units.len())
}

/// Move every worker of `domain` to `user:group` when SFTP ownership changes.
pub fn set_run_user(domain: &str, user: &str, group: &str) -> Result<usize, String> {
    let units = owned_units_for_domain(domain);
    let mut changed = Vec::new();
    for u in &units {
        let content = std::fs::read_to_string(&u.path).map_err(|e| format!("{}: {e}", u.path))?;
        if let Some(updated) = with_run_user(&content, user, group) {
            std::fs::write(&u.path, updated).map_err(|e| format!("{}: {e}", u.path))?;
            changed.push(u.unit.clone());
        }
    }
    if changed.is_empty() {
        return Ok(0);
    }
    systemctl_sync(&["daemon-reload"])?;
    for unit in &changed {
        systemctl_sync(&["try-restart", unit])?;
    }
    tracing::info!("Moved {} worker unit(s) for {domain} to {user}:{group}", changed.len());
    Ok(changed.len())
}

/// Snapshot which owned worker units of `domain` are currently active (called
/// before SFTP account move on domain rename).
pub fn running_worker_units(domain: &str) -> Vec<String> {
    owned_units_for_domain(domain)
        .into_iter()
        .filter(|u| {
            safe_command_sync("systemctl")
                .args(["is-active", "--quiet", &u.unit])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
        .map(|u| u.unit)
        .collect()
}

/// Rewrite domain markers and `/var/www/{old}` paths on every owned worker unit
/// when a site is renamed, restarting those that were running before the rename.
pub fn rename_all_workers(old: &str, new: &str, running: &[String]) -> Result<usize, String> {
    let units = owned_units_for_domain(old);
    if units.is_empty() {
        return Ok(0);
    }
    for u in &units {
        let _ = safe_command_sync("systemctl").args(["stop", &u.unit]).output();
        let content = std::fs::read_to_string(&u.path).map_err(|e| format!("{}: {e}", u.path))?;
        let updated = with_domain(&content, old, new);
        std::fs::write(&u.path, updated).map_err(|e| format!("{}: {e}", u.path))?;
    }
    systemctl_sync(&["daemon-reload"])?;
    for u in &units {
        if running.iter().any(|r| r == &u.unit) {
            systemctl_sync(&["start", &u.unit])?;
        }
    }
    tracing::info!("Renamed {} worker unit(s) from {old} to {new}", units.len());
    Ok(units.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deploy_requires_a_running_worker_without_crash_restarts() {
        assert!(worker_started("ActiveState=active\nSubState=running\nNRestarts=0\n"));
        assert!(!worker_started("ActiveState=activating\nSubState=auto-restart\nNRestarts=0\n"));
        assert!(!worker_started("ActiveState=active\nSubState=running\nNRestarts=1\n"));
        assert!(!worker_started(""));
    }

    fn sample_spec() -> WorkerSpec {
        WorkerSpec {
            worker_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            domain: "old.example.test".into(),
            name: "queue".into(),
            command: "./sampleapp queue:work database --queue=default,webpush --sleep=3".into(),
            runtime: "rust".into(),
            numprocs: 2,
            memory_mb: 512,
            cpu_quota: 100,
            stop_grace_secs: 60,
            restart_on_deploy: true,
            enabled: true,
            start_now: true,
            socket_path: None,
        }
    }

    #[test]
    fn validates_worker_ids_and_names() {
        assert!(is_valid_worker_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(is_valid_worker_id("queue_1"));
        assert!(!is_valid_worker_id(""));
        assert!(!is_valid_worker_id("-queue"));
        assert!(!is_valid_worker_id("Queue"));
        assert!(!is_valid_worker_id("../evil"));

        assert!(is_valid_worker_name("queue"));
        assert!(is_valid_worker_name("peerjs-signal_1"));
        assert!(!is_valid_worker_name(""));
        assert!(!is_valid_worker_name("Queue"));
        assert!(!is_valid_worker_name("a b"));
    }

    #[test]
    fn socket_path_worker_sets_umask_unlink_env_and_enforces_single_proc() {
        assert_eq!(validate_socket_relpath("shared/run/peerjs.sock").unwrap(), "shared/run/peerjs.sock");
        assert_eq!(validate_socket_relpath("./run/peerjs.sock").unwrap(), "run/peerjs.sock");
        assert!(validate_socket_relpath("/run/peerjs/peerjs.sock").is_err());
        assert!(validate_socket_relpath("../other/peerjs.sock").is_err());
        assert!(validate_socket_relpath("shared/run/peerjs.txt").is_err());
        assert!(validate_socket_relpath(".hidden/peerjs.sock").is_err());
        assert!(validate_socket_relpath("peerjs.sock").is_err());
        assert!(validate_socket_relpath("public/peerjs.sock").is_err());
        assert!(validate_socket_relpath("shared/peerjs.sock").is_err());

        let mut spec = sample_spec();
        spec.name = "peerjs".into();
        spec.runtime = "node".into();
        spec.command = "node ops/peerjs/server.cjs".into();
        spec.socket_path = Some("shared/run/peerjs.sock".into());
        // numprocs = 2 must be rejected when socket_path is set
        assert!(validate_spec(&spec).is_err());
        spec.numprocs = 1;
        assert!(validate_spec(&spec).is_ok());

        let exec = resolve_worker_exec_start(&spec.command, &spec.runtime).unwrap();
        let web = crate::safe_cmd::web_user_name();
        let unit = render_worker_unit(&spec, 0, web, web, "/var/www/old.example.test/current", &exec);
        assert!(unit.contains("# DockPanel-Worker-Socket: shared/run/peerjs.sock\n"));
        assert!(unit.contains("UMask=0077\n"));
        assert!(unit.contains("Environment=WORKER_SOCKET=/var/www/old.example.test/shared/run/peerjs.sock\n"));
        assert!(unit.contains("Environment=DOCKPANEL_UNLINK_SOCKET=/var/www/old.example.test/shared/run/peerjs.sock\n"));
        assert!(unit.contains("ExecStart=/usr/local/bin/dockpanel-agent --env-exec /var/www/old.example.test/.env -- node ops/peerjs/server.cjs\n"));

        // Dedicated SFTP site user uses UMask=0007 so nginx group can connect via 02750 socket dir.
        let isolated = render_worker_unit(&spec, 0, "sftp30001", "sftpg30001", "/var/www/old.example.test/current", &exec);
        assert!(isolated.contains("UMask=0007\n"));
    }

    #[test]
    fn renders_hardened_rust_worker_unit_without_environment_file() {
        let spec = sample_spec();
        let exec = resolve_worker_exec_start(&spec.command, &spec.runtime).unwrap();
        let unit = render_worker_unit(&spec, 0, "www-data", "www-data", "/var/www/old.example.test/current", &exec);
        assert!(unit.contains("# DockPanel-Domain: old.example.test\n"));
        assert!(unit.contains("# DockPanel-Worker-Id: 550e8400-e29b-41d4-a716-446655440000\n"));
        assert!(unit.contains("# DockPanel-Worker-Name: queue\n"));
        assert!(unit.contains("# DockPanel-Worker-Index: 0\n"));
        assert!(unit.contains("# DockPanel-Restart-On-Deploy: true\n"));
        assert!(unit.contains("# DockPanel-Enabled: true\n"));
        assert!(unit.contains("WorkingDirectory=/var/www/old.example.test/current\n"));
        assert!(unit.contains("ExecStart=/usr/local/bin/dockpanel-agent --env-exec /var/www/old.example.test/.env -- ./sampleapp queue:work database --queue=default,webpush --sleep=3\n"));
        assert!(unit.contains("TimeoutStopSec=60\n"));
        assert!(unit.contains("KillSignal=SIGTERM\n"));
        assert!(unit.contains("CapabilityBoundingSet=\n"));
        assert!(unit.contains("NoNewPrivileges=true\n"));
        assert!(unit.contains("ReadWritePaths=/var/www/old.example.test\n"));
        assert!(!unit.contains("EnvironmentFile="));
        assert!(!unit.contains("Environment=PORT="));

        let meta = parse_unit_metadata("dockpanel-worker-550e8400-e29b-41d4-a716-446655440000-0", "/x", &unit).unwrap();
        assert_eq!(meta.worker_id, spec.worker_id);
        assert_eq!(meta.name, "queue");
        assert_eq!(meta.index, 0);
        assert!(meta.restart_on_deploy);
        assert!(meta.enabled);
    }

    #[test]
    fn resolves_exec_start_for_all_supported_runtimes() {
        assert_eq!(
            resolve_worker_exec_start("sampleapp schedule:work", "rust").unwrap(),
            "./sampleapp schedule:work"
        );
        assert_eq!(
            resolve_worker_exec_start("node ops/peerjs/server.cjs", "node").unwrap(),
            "node ops/peerjs/server.cjs"
        );
        assert_eq!(
            resolve_worker_exec_start("worker.js", "node").unwrap(),
            "node worker.js"
        );
        assert_eq!(
            resolve_worker_exec_start("celery -A app worker", "python").unwrap(),
            "celery -A app worker"
        );
        assert_eq!(
            resolve_worker_exec_start("worker.py", "python").unwrap(),
            "python3 worker.py"
        );
        assert_eq!(
            resolve_worker_exec_start("php artisan queue:work --sleep=3", "php").unwrap(),
            "php artisan queue:work --sleep=3"
        );
    }

    #[test]
    fn rename_and_atomic_dir_rewrites_stay_domain_exact() {
        let spec = sample_spec();
        let exec = resolve_worker_exec_start(&spec.command, &spec.runtime).unwrap();
        let unit = render_worker_unit(&spec, 0, "www-data", "www-data", "/var/www/old.example.test", &exec);

        let atomic = DeployLayout::Atomic.rewrite(&unit, "old.example.test").unwrap();
        assert!(atomic.contains("WorkingDirectory=/var/www/old.example.test/current\n"));
        assert_eq!(DeployLayout::Atomic.rewrite(&atomic, "old.example.test"), None);
        assert_eq!(DeployLayout::Flat.rewrite(&atomic, "old.example.test"), Some(unit));

        let renamed = with_domain(&atomic, "old.example.test", "new.example.test");
        assert!(renamed.contains("# DockPanel-Domain: new.example.test\n"));
        assert!(renamed.contains("Description=DockPanel Worker: new.example.test (queue #0)\n"));
        assert!(renamed.contains("WorkingDirectory=/var/www/new.example.test/current\n"));
        assert!(renamed.contains("ReadWritePaths=/var/www/new.example.test\n"));
        assert!(!renamed.contains("old.example.test"));

        let prefix_safe = with_domain("ReadWritePaths=/var/www/a.com.au\nReadWritePaths=/var/www/a.com\n", "a.com", "b.org");
        assert_eq!(prefix_safe, "ReadWritePaths=/var/www/a.com.au\nReadWritePaths=/var/www/b.org\n");
    }

    #[test]
    fn summarizes_worker_states_accurately() {
        let mk = |active: &str| WorkerInstanceStatus {
            index: 0,
            unit: "u".into(),
            active_state: active.into(),
            sub_state: active.into(),
            pid: None,
            memory_bytes: None,
            started_at: None,
        };
        assert_eq!(summarize_status("id".into(), "q".into(), true, vec![]).state, "none");
        assert_eq!(summarize_status("id".into(), "q".into(), true, vec![mk("active")]).state, "running");
        assert_eq!(summarize_status("id".into(), "q".into(), true, vec![mk("active"), mk("failed")]).state, "degraded");
        assert_eq!(summarize_status("id".into(), "q".into(), true, vec![mk("inactive")]).state, "stopped");
        assert_eq!(summarize_status("id".into(), "q".into(), false, vec![mk("inactive")]).state, "disabled");
    }
}
