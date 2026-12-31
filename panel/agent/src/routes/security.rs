use crate::safe_cmd::safe_command;
use axum::{
    extract::Path,
    http::StatusCode,
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use std::time::Duration;

use super::AppState;
use crate::services::security;
use crate::services::security_scanner;

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

#[derive(Deserialize)]
struct AddRuleRequest {
    port: u16,
    proto: String,
    action: String,
    from: Option<String>,
}

/// GET /security/overview
async fn overview() -> Result<Json<security::SecurityOverview>, ApiErr> {
    security::get_security_overview()
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

/// GET /security/firewall
async fn firewall_status() -> Result<Json<security::FirewallStatus>, ApiErr> {
    security::get_firewall_status()
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

/// Status for a firewall-service error: a refusal the caller can act on, or a
/// fault only an incident id should describe.
///
/// Both handlers used to sort these with their own substring test — `"Invalid"`
/// in one, `"must be"` in the other — and each test only ever recognised the
/// refusal its author had in mind. The package sentence matched neither, so on
/// every RHEL-family box (where the rules on screen come from firewalld and ufw
/// is never installed) both buttons answered 5xx, and the panel replaced the
/// reason with an incident reference. Matching a named constant instead means a
/// reworded sentence moves the constant and this follows it.
fn security_status(e: String) -> ApiErr {
    let status = if e == security::UFW_MISSING {
        StatusCode::FAILED_DEPENDENCY
    } else if e.starts_with("Invalid")
        || e.contains("must be")
        || e.starts_with("Can only")
        || e.starts_with("Unknown fix type")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    err(status, &e)
}

/// POST /security/firewall/rules
async fn add_rule(
    Json(body): Json<AddRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    security::add_firewall_rule(body.port, &body.proto, &body.action, body.from.as_deref())
        .await
        .map_err(security_status)?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// DELETE /security/firewall/rules/{number}
async fn delete_rule(Path(number): Path<usize>) -> Result<Json<serde_json::Value>, ApiErr> {
    security::remove_firewall_rule(number)
        .await
        .map_err(security_status)?;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// GET /security/fail2ban
async fn fail2ban_status() -> Result<Json<security::Fail2banStatus>, ApiErr> {
    security::get_fail2ban_status()
        .await
        .map(Json)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))
}

/// POST /security/scan — Run a full security scan.
async fn run_scan() -> Json<security_scanner::ScanResult> {
    Json(security_scanner::run_full_scan().await)
}

#[derive(Deserialize)]
struct SshPortRequest {
    port: u16,
}

/// POST /security/ssh/disable-password — Disable SSH password auth.
async fn ssh_disable_password() -> Result<Json<serde_json::Value>, ApiErr> {
    security::disable_ssh_password_auth().await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /security/ssh/enable-password — Enable SSH password auth.
async fn ssh_enable_password() -> Result<Json<serde_json::Value>, ApiErr> {
    security::enable_ssh_password_auth().await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /security/ssh/disable-root — Disable root SSH login.
async fn ssh_disable_root() -> Result<Json<serde_json::Value>, ApiErr> {
    security::disable_ssh_root_login().await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /security/ssh/change-port — Change SSH port.
async fn ssh_change_port(Json(body): Json<SshPortRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    security::change_ssh_port(body.port).await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

#[derive(Deserialize)]
struct BanRequest {
    jail: String,
    ip: String,
}

/// POST /security/fail2ban/unban
async fn fail2ban_unban(Json(body): Json<BanRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    security::fail2ban_unban(&body.jail, &body.ip).await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// POST /security/fail2ban/ban
async fn fail2ban_ban(Json(body): Json<BanRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    security::fail2ban_ban(&body.jail, &body.ip).await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// GET /security/fail2ban/{jail}/banned
async fn fail2ban_banned(Path(jail): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    let ips = security::fail2ban_banned_ips(&jail).await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ips": ips })))
}

#[derive(Deserialize)]
struct FixRequest {
    fix_type: String,
    target: String,
}

/// POST /security/fix — Apply a recommended security fix.
async fn apply_fix(Json(body): Json<FixRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    let result = security::apply_fix(&body.fix_type, &body.target).await
        .map_err(security_status)?;
    Ok(Json(serde_json::json!({ "success": true, "message": result })))
}

/// GET /security/login-audit — Recent SSH login attempts from auth.log.
async fn login_audit() -> Result<Json<serde_json::Value>, ApiErr> {
    let entries = security::get_login_audit()
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "entries": entries })))
}

/// POST /security/panel-jail/setup — Create DockPanel Fail2Ban jail.
async fn setup_panel_jail() -> Result<Json<serde_json::Value>, ApiErr> {
    security::setup_panel_jail().await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "success": true })))
}

/// GET /security/panel-jail/status — Check if panel jail exists.
async fn panel_jail_status() -> Json<serde_json::Value> {
    let active = security::panel_jail_status().await;
    Json(serde_json::json!({ "active": active }))
}

/// POST /security/kill-terminals — Kill all active terminal sessions (Feature 11: Panic).
async fn kill_terminals() -> Json<serde_json::Value> {
    // Kill the shells this agent actually started, from the registry, rather
    // than guessing at them by user and command name. `pkill -u www-data` alone
    // never reached a SERVER terminal, which runs as root on purpose — so the
    // one shell an intruder is most likely to be holding was the one the panic
    // button could not touch. Server terminals are counted separately because
    // "we killed the root shell" is the fact an operator needs during an
    // incident, and the old response could not tell them.
    let pids: Vec<(i32, bool)> = {
        let mut reg = super::terminal::TERMINAL_PIDS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reg.drain(..).collect()
    };

    let mut killed = 0u32;
    let mut root_killed = 0u32;
    for (pid, is_root) in &pids {
        // SIGKILL, not SIGTERM: this is the emergency control, and a shell that
        // ignores the polite signal is exactly the one worth worrying about.
        let hit = unsafe { libc::kill(*pid, libc::SIGKILL) } == 0;
        if hit {
            killed += 1;
            if *is_root {
                root_killed += 1;
            }
        }
    }

    // Backstop for anything spawned inside a site shell that outlived its
    // parent. Deliberately still scoped to bash: widening it to every web-user
    // process would take PHP-FPM down with it.
    // Isolated sites run as their own account, not the web user (GH #263).
    let mut users = vec![crate::safe_cmd::web_user_name().to_string()];
    users.extend(crate::services::sftp_accounts::account_names());
    for user in &users {
        let _ = safe_command("pkill")
            .args(["-KILL", "-u", user, "-f", "bash"])
            .output().await;
    }

    // Every registered shell is gone, so the slot count is zero by fact rather
    // than by decree. It used to be zeroed WITHOUT the kill, which handed an
    // attacker a fresh full quota of sessions.
    super::terminal::ACTIVE_TERMINALS.store(0, std::sync::atomic::Ordering::SeqCst);

    tracing::warn!(
        "PANIC: killed {killed} of {} registered terminal sessions ({root_killed} server/root)",
        pids.len()
    );
    Json(serde_json::json!({
        "killed": killed,
        "registered": pids.len(),
        "server_terminals_killed": root_killed,
    }))
}

/// GET /security/forensic-snapshot — Capture system state for forensics (Feature 10).
async fn forensic_snapshot() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::safe_cmd::safe_command;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let dir = format!("/var/lib/dockpanel/forensics/snapshot-{ts}");
    std::fs::create_dir_all(&dir)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Cannot create the snapshot directory: {e}")))?;
    // Names of the files that really landed: the response lists these, so a
    // snapshot that lost a file does not claim to hold it.
    let mut written: Vec<&str> = Vec::new();
    let mut snap = |name: &'static str, content: &[u8]| {
        match std::fs::write(format!("{dir}/{name}"), content) {
            Ok(()) => written.push(name),
            Err(e) => tracing::warn!("Forensic snapshot: could not write {name}: {e}"),
        }
    };

    // Capture running processes
    let ps = tokio::time::timeout(Duration::from_secs(15), safe_command("ps").args(["auxf"]).output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("processes.txt", ps.as_bytes());

    // Capture network connections
    let ss = tokio::time::timeout(Duration::from_secs(15), safe_command("ss").args(["-tulnp"]).output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("network.txt", ss.as_bytes());

    // Capture established connections
    let ss_est = tokio::time::timeout(Duration::from_secs(15), safe_command("ss").args(["-tnp"]).output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("connections.txt", ss_est.as_bytes());

    // Capture open files
    let lsof = tokio::time::timeout(Duration::from_secs(15), safe_command("lsof").args(["-nP", "+L1"]).output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("open_files.txt", lsof.as_bytes());

    // Capture recent journal
    let journal = tokio::time::timeout(Duration::from_secs(15),
        safe_command("journalctl")
            .args(["--since", "1 hour ago", "--no-pager", "-q"])
            .output()
    ).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("journal.txt", journal.as_bytes());

    // Capture who is logged in
    let who = tokio::time::timeout(Duration::from_secs(15), safe_command("who").output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("who.txt", who.as_bytes());

    // Capture last logins
    let last = tokio::time::timeout(Duration::from_secs(15), safe_command("last").args(["-20"]).output()).await
        .ok().and_then(|r| r.ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    snap("last.txt", last.as_bytes());

    // Capture /etc/passwd current state
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    snap("etc_passwd.txt", passwd.as_bytes());

    // Capture active terminal recordings
    let recordings = std::fs::read_dir("/var/lib/dockpanel/recordings")
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect::<Vec<_>>())
        .unwrap_or_default();
    snap("active_recordings.txt", recordings.join("\n").as_bytes());

    tracing::info!("Forensic snapshot captured at {dir}");

    Ok(Json(serde_json::json!({
        "snapshot_dir": dir,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "files": written,
    })))
}

/// POST /security/db-backup — Backup DockPanel's own PostgreSQL database (Feature 2).
async fn db_backup() -> Result<Json<serde_json::Value>, ApiErr> {
    use crate::safe_cmd::safe_command;

    let backup_dir = "/var/backups/dockpanel";
    std::fs::create_dir_all(backup_dir)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Cannot create the backup directory: {e}")))?;
    // This dump is the panel's entire database — users, sessions, api_keys and
    // `servers.agent_token` in cleartext. It must not be readable by anything
    // but root; `create_dir_all` leaves 0755 behind. A directory that cannot be
    // closed means no dump is taken.
    std::fs::set_permissions(backup_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Cannot restrict the backup directory to root: {e}")))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let filename = format!("{backup_dir}/dockpanel-db-{ts}.sql.gz");

    // pg_dump via Docker exec, capture output, then compress with gzip subprocess
    // No shell interpolation — all args passed directly
    let dump_output = safe_command("docker")
        .args(["exec", "dockpanel-postgres", "pg_dump", "-U", "dockpanel", "dockpanel"])
        .output()
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("pg_dump failed: {e}")))?;

    if !dump_output.status.success() {
        let stderr = String::from_utf8_lossy(&dump_output.stderr);
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, &format!("pg_dump failed: {stderr}")));
    }

    // Compress via gzip subprocess (stdin/stdout, no shell needed)
    let mut gzip_child = safe_command("gzip")
        .args(["-c"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("gzip spawn: {e}")))?;

    if let Some(mut stdin) = gzip_child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(&dump_output.stdout).await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("gzip write: {e}")))?;
        drop(stdin);
    }

    let gzip_output = gzip_child.wait_with_output().await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("gzip wait: {e}")))?;

    if !gzip_output.status.success() {
        return Err(err(StatusCode::INTERNAL_SERVER_ERROR, "gzip compression failed"));
    }

    // Created 0600 BEFORE a byte is written. `tokio::fs::write` would create it
    // 0666 & ~umask = 0644 and there would be a window — however short — in
    // which a full panel database dump sat world-readable on a box that also
    // serves other people's PHP.
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&filename)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("write backup: {e}")))?;
        f.write_all(&gzip_output.stdout)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("write backup: {e}")))?;
    }

    // Cleanup old backups (keep last 7 days)
    if let Ok(entries) = std::fs::read_dir(backup_dir) {
        let mut files: Vec<_> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("dockpanel-db-"))
            .collect();
        files.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
        for old in files.iter().skip(7) {
            let _ = std::fs::remove_file(old.path());
        }
    }

    let size = std::fs::metadata(&filename).map(|m| m.len()).unwrap_or(0);
    tracing::info!("DockPanel DB backup created: {filename} ({size} bytes)");

    Ok(Json(serde_json::json!({
        "filename": filename,
        "size_bytes": size,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    })))
}

// REMOVED: the one-shot security-hardening initialiser that used to sit here.
//
// It had no caller anywhere in the repository, and every directory it created is
// already created on demand by the code that needs it — the audit directory by the
// panel's audit writer and by the terminal handler below, the recordings directory
// by that same handler, the forensics directory by the snapshot route above (its
// create_dir_all makes the parents), and the backup directory by this binary's own
// startup and by the agent installer.
//
// The only thing it did that nothing else does was set the append-only attribute on
// the audit DIRECTORY, and measurement showed that is the wrong placement and an
// actively harmful one. On a directory the attribute denies unlink and rename but
// still permits opening a file inside with O_TRUNC — so the logs stayed rewritable in
// place, which is the exact tampering the guide claimed was prevented, while the
// panel's 365-day audit retention sweep would have been silently denied forever
// (unlink is refused even for root, and that sweep discarded its result until this
// release). The attribute is also not inherited by new files, and the log rolls to a
// new name daily, so a one-shot call could not have covered tomorrow's file anyway.
//
// ⚠ NEXT AUTHOR: a regression arm greps the shipped agent source for that route's
// path and requires zero hits, so do not write the literal here even to explain the
// removal — describing it, as above, is deliberate. See lesson #340.

/// Where a canary can actually be planted on a DockPanel host.
///
/// The four this endpoint used to advertise — `/etc`, `/root`, `/home`,
/// `/var/www` — were never a set this process could write. The unit runs under
/// `ProtectSystem=strict` with an explicit `ReadWritePaths=`, so every write
/// outside that list fails `EROFS`, and `ProtectHome=yes` replaces `/root` and
/// `/home` with an empty read-only mount on top of that. Measured under the
/// shipped unit rather than inferred from it: `/etc`, `/root` and `/home` all
/// refuse a `touch`; only `/var/www` accepts one. So three of the four writes
/// could never have succeeded — and the endpoint reported success anyway,
/// because each one was an `if …is_ok()` with no `else` and the response
/// listed only what worked.
///
/// These four are inside `ReadWritePaths` (so the agent can plant them) and
/// outside `ProtectHome=` (so the API process can still `stat` them on its own
/// two-minute tick — a file this agent can write but that process cannot see is
/// not a tripwire, it is a decoration). Three of them are also where this
/// product keeps its own secrets: the agent token, the panel database dumps and
/// the runtime state. That is where someone looking for credentials goes first,
/// which makes them better tripwires than a home directory nobody can watch.
pub const CANARY_PLANT_PATHS: [(&str, &str); 4] = [
    (
        "/etc/dockpanel/.dockpanel-canary",
        "Panel credential directory canary",
    ),
    (
        "/var/lib/dockpanel/.dockpanel-canary",
        "Panel state directory canary",
    ),
    (
        "/var/backups/dockpanel/.dockpanel-canary",
        "Panel database backup canary",
    ),
    ("/var/www/.dockpanel-canary", "Web root canary"),
];

/// POST /security/canary/setup — Create canary files in sensitive directories (Feature 12).
///
/// Answers per path. A refusal is reported, never swallowed: "armed 4 of 4" and
/// "armed 1 of 4 and said nothing about the other three" have to be
/// distinguishable by the caller, because the second one is the state this
/// endpoint shipped in.
async fn canary_setup() -> Result<Json<serde_json::Value>, ApiErr> {
    let mut created = Vec::new();
    let mut refused = Vec::new();

    for (path, desc) in &CANARY_PLANT_PATHS {
        let content = format!(
            "DOCKPANEL CANARY FILE — DO NOT TOUCH\n\
             Created: {}\n\
             Purpose: Intrusion detection tripwire\n\
             If you are reading this, security has been alerted.\n",
            chrono::Utc::now().to_rfc3339()
        );

        // The parent is inside ReadWritePaths but need not exist yet —
        // /var/backups/dockpanel is created by the database-backup task, which an
        // operator may never have run.
        if let Some(parent) = std::path::Path::new(path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        // Re-arming has to work: the previous canary is mode 0444, and replacing
        // it is how an operator recovers from a triggered or tampered tripwire.
        let _ = std::fs::remove_file(path);

        match std::fs::write(path, &content) {
            Ok(()) => {
                // Readable by all — an intruder must be able to read it, that is
                // the whole mechanism — but not writable by anyone.
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444));
                created.push(serde_json::json!({ "path": path, "description": desc }));
                tracing::info!("Canary file created: {path}");
            }
            Err(e) => {
                tracing::warn!("Canary file {path} could NOT be created: {e}");
                refused.push(serde_json::json!({
                    "path": path,
                    "description": desc,
                    "reason": e.to_string(),
                }));
            }
        }
    }

    Ok(Json(serde_json::json!({
        "created": created,
        "refused": refused,
        "armed": created.len(),
        "total": CANARY_PLANT_PATHS.len(),
    })))
}

use std::os::unix::fs::PermissionsExt;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/security/overview", get(overview))
        .route("/security/firewall", get(firewall_status))
        .route("/security/firewall/rules", post(add_rule))
        .route("/security/firewall/rules/{number}", delete(delete_rule))
        .route("/security/fail2ban", get(fail2ban_status))
        .route("/security/scan", post(run_scan))
        .route("/security/ssh/disable-password", post(ssh_disable_password))
        .route("/security/ssh/enable-password", post(ssh_enable_password))
        .route("/security/ssh/disable-root", post(ssh_disable_root))
        .route("/security/ssh/change-port", post(ssh_change_port))
        .route("/security/fail2ban/unban", post(fail2ban_unban))
        .route("/security/fail2ban/ban", post(fail2ban_ban))
        .route("/security/fail2ban/{jail}/banned", get(fail2ban_banned))
        .route("/security/fix", post(apply_fix))
        .route("/security/login-audit", get(login_audit))
        .route("/security/panel-jail/setup", post(setup_panel_jail))
        .route("/security/panel-jail/status", get(panel_jail_status))
        // Security Hardening (post-incident features)
        .route("/security/kill-terminals", post(kill_terminals))
        .route("/security/forensic-snapshot", get(forensic_snapshot))
        .route("/security/db-backup", post(db_backup))
        .route("/security/canary/setup", post(canary_setup))
}
