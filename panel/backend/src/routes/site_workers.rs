use std::collections::HashMap;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::{AuthUser, Claims};
use crate::error::{agent_error, err, internal_error, ApiError};
use crate::models::Site;
use crate::services::activity;
use crate::services::agent::AgentError;
use crate::AppState;

const MAX_WORKERS_PER_SITE: i64 = 16;
const MAX_TOTAL_PROCS_PER_SITE: i64 = 32;

static SITE_FOR_CALLER_ALL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!("SELECT s.* FROM sites s WHERE {}", crate::helpers::SITE_CALLER_PREDICATE)
});

#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct SiteWorker {
    pub id: Uuid,
    pub site_id: Uuid,
    pub name: String,
    pub command: String,
    pub runtime: String,
    pub numprocs: i32,
    pub memory_mb: i32,
    pub cpu_quota: i32,
    pub stop_grace_secs: i32,
    pub restart_on_deploy: bool,
    pub enabled: bool,
    pub socket_path: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WorkerInstanceStatus {
    pub index: u32,
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub pid: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub started_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SiteWorkerView {
    #[serde(flatten)]
    pub worker: SiteWorker,
    pub effective_runtime: String,
    pub state: String,
    pub running_count: usize,
    pub total_count: usize,
    pub instances: Vec<WorkerInstanceStatus>,
}

#[derive(serde::Deserialize)]
pub struct CreateWorkerRequest {
    pub name: String,
    pub command: String,
    #[serde(default = "default_runtime")]
    pub runtime: String,
    #[serde(default = "default_numprocs")]
    pub numprocs: i32,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: i32,
    #[serde(default = "default_cpu_quota")]
    pub cpu_quota: i32,
    #[serde(default = "default_stop_grace_secs")]
    pub stop_grace_secs: i32,
    #[serde(default = "default_true")]
    pub restart_on_deploy: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub socket_path: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct UpdateWorkerRequest {
    pub name: Option<String>,
    pub command: Option<String>,
    pub runtime: Option<String>,
    pub numprocs: Option<i32>,
    pub memory_mb: Option<i32>,
    pub cpu_quota: Option<i32>,
    pub stop_grace_secs: Option<i32>,
    pub restart_on_deploy: Option<bool>,
    pub enabled: Option<bool>,
    pub socket_path: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct WorkerActionRequest {
    pub action: String,
}

#[derive(serde::Deserialize)]
pub struct WorkerLogsQuery {
    pub lines: Option<u32>,
    pub instance: Option<u32>,
}

fn default_runtime() -> String {
    "site".to_string()
}
fn default_numprocs() -> i32 {
    1
}
fn default_memory_mb() -> i32 {
    512
}
fn default_cpu_quota() -> i32 {
    100
}
fn default_stop_grace_secs() -> i32 {
    30
}
fn default_true() -> bool {
    true
}

fn validate_worker_name(name: &str) -> Result<String, ApiError> {
    let trimmed = name.trim().to_ascii_lowercase();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 48
        && trimmed
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && trimmed
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !valid {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Worker name must be 1-48 lowercase letters, digits, hyphens, or underscores",
        ));
    }
    Ok(trimmed)
}

fn validate_worker_runtime_setting(runtime: &str) -> Result<String, ApiError> {
    let r = runtime.trim().to_ascii_lowercase();
    if !matches!(r.as_str(), "site" | "rust" | "node" | "python" | "php") {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Worker runtime must be site, rust, node, python, or php",
        ));
    }
    Ok(r)
}

fn effective_worker_runtime(site_runtime: &str, worker_runtime: &str) -> Result<String, ApiError> {
    let resolved = if worker_runtime == "site" {
        site_runtime
    } else {
        worker_runtime
    };
    if matches!(resolved, "rust" | "node" | "python" | "php") {
        Ok(resolved.to_string())
    } else {
        Err(err(
            StatusCode::BAD_REQUEST,
            "Select an explicit worker runtime (rust, node, python, or php) for static/proxy sites",
        ))
    }
}

/// Validate a site-local relative Unix socket path (e.g. `shared/run/peerjs.sock`).
/// Shared by both site workers and sub-path proxy routes.
pub(crate) fn validate_socket_relpath(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.len() > 160 {
        return Err(err(StatusCode::BAD_REQUEST, "socket_path must be 1-160 characters"));
    }
    if trimmed.starts_with('/') || trimmed.contains("..") || trimmed.contains('\0') {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "socket_path must be a relative path under the site directory (no leading '/' or '..')",
        ));
    }
    if !trimmed.ends_with(".sock") {
        return Err(err(StatusCode::BAD_REQUEST, "socket_path must end with '.sock'"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(err(StatusCode::BAD_REQUEST, "socket_path contains invalid characters"));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(err(StatusCode::BAD_REQUEST, "socket_path contains an invalid path segment"));
        }
    }
    if !(trimmed.starts_with("run/") || trimmed.starts_with("shared/run/")) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "socket_path must live under 'run/' or 'shared/run/' (e.g. 'shared/run/events.sock')",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_worker_limits(
    numprocs: i32,
    memory_mb: i32,
    cpu_quota: i32,
    stop_grace_secs: i32,
) -> Result<(), ApiError> {
    if !(1..=8).contains(&numprocs) {
        return Err(err(StatusCode::BAD_REQUEST, "Processes (numprocs) must be between 1 and 8"));
    }
    if !(64..=4096).contains(&memory_mb) {
        return Err(err(StatusCode::BAD_REQUEST, "Memory limit must be between 64 and 4096 MB"));
    }
    if !(10..=400).contains(&cpu_quota) {
        return Err(err(StatusCode::BAD_REQUEST, "CPU quota must be between 10 and 400%"));
    }
    if !(5..=300).contains(&stop_grace_secs) {
        return Err(err(StatusCode::BAD_REQUEST, "Stop grace period must be between 5 and 300 seconds"));
    }
    Ok(())
}

fn validate_worker_command(effective_runtime: &str, cmd: &str) -> Result<String, ApiError> {
    let cmd = cmd.trim();
    if cmd.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Worker command is required"));
    }
    if cmd.len() > 1024 {
        return Err(err(StatusCode::BAD_REQUEST, "Worker command is too long (max 1024 characters)"));
    }
    if cmd.contains('\n') || cmd.contains('\r') || cmd.contains('\0') {
        return Err(err(StatusCode::BAD_REQUEST, "Worker command must not contain newlines or null bytes"));
    }
    let forbidden = ['`', '$', '|', ';', '&', '<', '>', '\\', '!', '{', '}', '%'];
    if cmd.chars().any(|c| forbidden.contains(&c)) {
        return Err(err(StatusCode::BAD_REQUEST, "Worker command contains forbidden characters"));
    }
    if cmd.contains("..") {
        return Err(err(StatusCode::BAD_REQUEST, "Worker command must not contain '..'"));
    }

    match effective_runtime {
        "rust" => {
            let raw_bin = cmd.split_whitespace().next().unwrap_or("");
            if raw_bin.starts_with('-') {
                return Err(err(StatusCode::BAD_REQUEST, "Rust worker command must start with a binary path, not a flag"));
            }
            if raw_bin.starts_with('/') {
                return Err(err(StatusCode::BAD_REQUEST, "Rust worker command must be a site-local relative binary path (e.g. ./app queue:work)"));
            }
            let rel = raw_bin.strip_prefix("./").unwrap_or(raw_bin);
            if rel.is_empty() || rel.ends_with('/') {
                return Err(err(StatusCode::BAD_REQUEST, "Rust worker command must name an executable file inside the site directory"));
            }
            for seg in rel.split('/') {
                if seg.is_empty() || seg == "." || seg == ".." {
                    return Err(err(StatusCode::BAD_REQUEST, "Rust worker binary path contains an invalid path segment"));
                }
                if !seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                    return Err(err(StatusCode::BAD_REQUEST, "Rust worker binary path contains disallowed characters"));
                }
            }
        }
        "node" => {
            let lower = cmd.to_ascii_lowercase();
            let allowed = ["node ", "npm ", "npx ", "yarn ", "pnpm ", "node\t", "npm\t", "npx\t", "yarn\t", "pnpm\t"];
            let has_prefix = allowed.iter().any(|p| lower.starts_with(p));
            let is_bare = !cmd.contains(' ') && !cmd.contains('/') && !cmd.starts_with('-');
            if !has_prefix && !is_bare {
                return Err(err(StatusCode::BAD_REQUEST, "Node worker command must start with node/npm/npx/yarn/pnpm or be a bare filename"));
            }
        }
        "python" => {
            let lower = cmd.to_ascii_lowercase();
            let allowed = [
                "python ", "python3 ", "celery ", "rq ", "dramatiq ", "huey_consumer ",
                "gunicorn ", "uvicorn ", "flask ", "django",
                "python\t", "python3\t", "celery\t", "rq\t", "dramatiq\t", "huey_consumer\t",
                "gunicorn\t", "uvicorn\t", "flask\t",
            ];
            let has_prefix = allowed.iter().any(|p| lower.starts_with(p));
            let is_bare = !cmd.contains(' ') && !cmd.contains('/') && !cmd.starts_with('-');
            if !has_prefix && !is_bare {
                return Err(err(StatusCode::BAD_REQUEST, "Python worker command must start with python/python3/celery/rq/dramatiq or be a bare filename"));
            }
        }
        "php" => {
            let mut parts = cmd.split_whitespace();
            let bin = parts.next().unwrap_or("");
            let has_args = parts.next().is_some();
            let valid_php_bin = bin == "php"
                || bin
                    .strip_prefix("php")
                    .is_some_and(|v| !v.is_empty() && v.len() <= 5 && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
            if !valid_php_bin || !has_args {
                return Err(err(StatusCode::BAD_REQUEST, "PHP worker command must start with php (e.g. php artisan queue:work)"));
            }
        }
        _ => {
            return Err(err(StatusCode::BAD_REQUEST, "Unsupported worker runtime"));
        }
    }
    Ok(cmd.to_string())
}

async fn resolve_site(state: &AppState, site_id: Uuid, claims: &Claims) -> Result<Site, ApiError> {
    sqlx::query_as(SITE_FOR_CALLER_ALL.as_str())
        .bind(site_id)
        .bind(claims.sub)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("resolve site for workers", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))
}

fn parse_runtime_status(val: &serde_json::Value) -> (String, usize, usize, Vec<WorkerInstanceStatus>) {
    let state = val
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let running_count = val
        .get("running_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let total_count = val
        .get("total_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let instances: Vec<WorkerInstanceStatus> = val
        .get("instances")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    (state, running_count, total_count, instances)
}

fn build_view(site_runtime: &str, worker: SiteWorker, status_val: Option<&serde_json::Value>) -> SiteWorkerView {
    let effective_runtime = if worker.runtime == "site" {
        site_runtime.to_string()
    } else {
        worker.runtime.clone()
    };
    let (state, running_count, total_count, instances) = match status_val {
        Some(v) => parse_runtime_status(v),
        None => (
            if worker.enabled { "unknown".to_string() } else { "disabled".to_string() },
            0,
            worker.numprocs.max(0) as usize,
            Vec::new(),
        ),
    };
    SiteWorkerView {
        worker,
        effective_runtime,
        state,
        running_count,
        total_count,
        instances,
    }
}

fn sync_payload(worker: &SiteWorker, effective_runtime: &str, site_enabled: bool) -> serde_json::Value {
    serde_json::json!({
        "name": worker.name,
        "command": worker.command,
        "runtime": effective_runtime,
        "numprocs": worker.numprocs,
        "memory_mb": worker.memory_mb,
        "cpu_quota": worker.cpu_quota,
        "stop_grace_secs": worker.stop_grace_secs,
        "restart_on_deploy": worker.restart_on_deploy,
        "enabled": worker.enabled,
        "start_now": worker.enabled && site_enabled,
        "socket_path": worker.socket_path,
    })
}

/// GET /api/sites/{id}/workers — list configured workers merged with live systemd status.
pub async fn list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<SiteWorkerView>>, ApiError> {
    let site = resolve_site(&state, id, &claims).await?;
    let workers: Vec<SiteWorker> = sqlx::query_as(
        "SELECT * FROM site_workers WHERE site_id = $1 ORDER BY name ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list site workers", e))?;

    let mut live_by_id: HashMap<String, serde_json::Value> = HashMap::new();
    if !workers.is_empty()
        && let Ok(agent) = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await
        && let Ok(resp) = agent.get(&format!("/sites/{}/workers", site.domain)).await
        && let Some(arr) = resp.get("workers").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(wid) = item.get("worker_id").and_then(|v| v.as_str()) {
                live_by_id.insert(wid.to_string(), item.clone());
            }
        }
    }

    let views = workers
        .into_iter()
        .map(|w| {
            let key = w.id.to_string();
            build_view(&site.runtime, w, live_by_id.get(&key))
        })
        .collect();

    Ok(Json(views))
}

/// POST /api/sites/{id}/workers — create a background worker and sync its systemd unit(s).
pub async fn create(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<CreateWorkerRequest>,
) -> Result<(StatusCode, Json<SiteWorkerView>), ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let name = validate_worker_name(&body.name)?;
    let runtime = validate_worker_runtime_setting(&body.runtime)?;
    let eff_runtime = effective_worker_runtime(&site.runtime, &runtime)?;
    let command = validate_worker_command(&eff_runtime, &body.command)?;
    validate_worker_limits(body.numprocs, body.memory_mb, body.cpu_quota, body.stop_grace_secs)?;
    let socket_path = match body.socket_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if body.numprocs != 1 {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "A worker with a Unix socket_path must use numprocs = 1",
                ));
            }
            Some(validate_socket_relpath(raw)?)
        }
        None => None,
    };

    let (existing_count, existing_procs): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(numprocs), 0) FROM site_workers WHERE site_id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("count site workers", e))?;

    if existing_count >= MAX_WORKERS_PER_SITE {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Maximum {MAX_WORKERS_PER_SITE} workers per site reached"),
        ));
    }
    if existing_procs + body.numprocs as i64 > MAX_TOTAL_PROCS_PER_SITE {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Total worker processes per site cannot exceed {MAX_TOTAL_PROCS_PER_SITE}"),
        ));
    }

    let worker: SiteWorker = sqlx::query_as(
        "INSERT INTO site_workers (site_id, name, command, runtime, numprocs, memory_mb, cpu_quota, stop_grace_secs, restart_on_deploy, enabled, socket_path) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *",
    )
    .bind(id)
    .bind(&name)
    .bind(&command)
    .bind(&runtime)
    .bind(body.numprocs)
    .bind(body.memory_mb)
    .bind(body.cpu_quota)
    .bind(body.stop_grace_secs)
    .bind(body.restart_on_deploy)
    .bind(body.enabled)
    .bind(&socket_path)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(ref db_err) = e
            && db_err.code().as_deref() == Some("23505")
        {
            return err(StatusCode::CONFLICT, "A worker with this name already exists on this site");
        }
        internal_error("create site worker", e)
    })?;

    let payload = sync_payload(&worker, &eff_runtime, site.enabled);
    let resp = match agent
        .put(&format!("/sites/{}/workers/{}", site.domain, worker.id), payload)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            let _ = sqlx::query("DELETE FROM site_workers WHERE id = $1")
                .bind(worker.id)
                .execute(&state.db)
                .await;
            return Err(agent_error("Site worker sync", e));
        }
    };

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.worker_create",
        Some("site"),
        Some(&site.domain),
        Some(&format!("{}: {command}", worker.name)),
        None,
        claims.key_id,
    )
    .await;

    Ok((StatusCode::CREATED, Json(build_view(&site.runtime, worker, resp.get("status")))))
}

/// PUT /api/sites/{id}/workers/{worker_id} — update a background worker and re-sync systemd.
pub async fn update(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, worker_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<UpdateWorkerRequest>,
) -> Result<Json<SiteWorkerView>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let existing: SiteWorker = sqlx::query_as(
        "SELECT * FROM site_workers WHERE id = $1 AND site_id = $2",
    )
    .bind(worker_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load site worker", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Worker not found"))?;

    let name = match body.name {
        Some(ref n) => validate_worker_name(n)?,
        None => existing.name.clone(),
    };
    let runtime = match body.runtime {
        Some(ref r) => validate_worker_runtime_setting(r)?,
        None => existing.runtime.clone(),
    };
    let eff_runtime = effective_worker_runtime(&site.runtime, &runtime)?;
    let command = match body.command {
        Some(ref c) => validate_worker_command(&eff_runtime, c)?,
        None => validate_worker_command(&eff_runtime, &existing.command)?,
    };
    let numprocs = body.numprocs.unwrap_or(existing.numprocs);
    let memory_mb = body.memory_mb.unwrap_or(existing.memory_mb);
    let cpu_quota = body.cpu_quota.unwrap_or(existing.cpu_quota);
    let stop_grace_secs = body.stop_grace_secs.unwrap_or(existing.stop_grace_secs);
    let restart_on_deploy = body.restart_on_deploy.unwrap_or(existing.restart_on_deploy);
    let enabled = body.enabled.unwrap_or(existing.enabled);
    let socket_path = match body.socket_path.as_deref() {
        Some(s) if s.trim().is_empty() => None,
        Some(s) => Some(validate_socket_relpath(s)?),
        None => existing.socket_path.clone(),
    };

    validate_worker_limits(numprocs, memory_mb, cpu_quota, stop_grace_secs)?;
    if socket_path.is_some() && numprocs != 1 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "A worker with a Unix socket_path must use numprocs = 1",
        ));
    }

    let other_procs: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(numprocs), 0) FROM site_workers WHERE site_id = $1 AND id != $2",
    )
    .bind(id)
    .bind(worker_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("sum site worker procs", e))?;

    if other_procs + numprocs as i64 > MAX_TOTAL_PROCS_PER_SITE {
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Total worker processes per site cannot exceed {MAX_TOTAL_PROCS_PER_SITE}"),
        ));
    }

    let candidate = SiteWorker {
        name: name.clone(),
        command: command.clone(),
        runtime: runtime.clone(),
        numprocs,
        memory_mb,
        cpu_quota,
        stop_grace_secs,
        restart_on_deploy,
        enabled,
        socket_path: socket_path.clone(),
        ..existing.clone()
    };

    // Check duplicate name before calling agent so we never rewrite systemd on a name conflict.
    if name != existing.name {
        let clash: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM site_workers WHERE site_id = $1 AND name = $2 AND id != $3",
        )
        .bind(id)
        .bind(&name)
        .bind(worker_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| internal_error("check worker name", e))?;
        if clash > 0 {
            return Err(err(StatusCode::CONFLICT, "A worker with this name already exists on this site"));
        }
    }

    let payload = sync_payload(&candidate, &eff_runtime, site.enabled);
    let resp = agent
        .put(&format!("/sites/{}/workers/{}", site.domain, worker_id), payload)
        .await
        .map_err(|e| agent_error("Site worker sync", e))?;

    let updated: SiteWorker = sqlx::query_as(
        "UPDATE site_workers SET name = $1, command = $2, runtime = $3, numprocs = $4, \
         memory_mb = $5, cpu_quota = $6, stop_grace_secs = $7, restart_on_deploy = $8, \
         enabled = $9, socket_path = $10, updated_at = NOW() WHERE id = $11 AND site_id = $12 RETURNING *",
    )
    .bind(&name)
    .bind(&command)
    .bind(&runtime)
    .bind(numprocs)
    .bind(memory_mb)
    .bind(cpu_quota)
    .bind(stop_grace_secs)
    .bind(restart_on_deploy)
    .bind(enabled)
    .bind(&socket_path)
    .bind(worker_id)
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("update site worker", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.worker_update",
        Some("site"),
        Some(&site.domain),
        Some(&format!("{}: {command}", updated.name)),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(build_view(&site.runtime, updated, resp.get("status"))))
}

/// DELETE /api/sites/{id}/workers/{worker_id} — remove a background worker and its systemd unit(s).
pub async fn remove(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, worker_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let existing: Option<SiteWorker> = sqlx::query_as(
        "SELECT * FROM site_workers WHERE id = $1 AND site_id = $2",
    )
    .bind(worker_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load site worker", e))?;

    let Some(worker) = existing else {
        return Err(err(StatusCode::NOT_FOUND, "Worker not found"));
    };

    match agent
        .delete(&format!("/sites/{}/workers/{}", site.domain, worker_id))
        .await
    {
        Ok(_) | Err(AgentError::NotFound(_)) | Err(AgentError::Status(404 | 405, _)) => {}
        Err(e) => return Err(agent_error("Site worker removal", e)),
    }

    sqlx::query("DELETE FROM site_workers WHERE id = $1 AND site_id = $2")
        .bind(worker_id)
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("delete site worker", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.worker_delete",
        Some("site"),
        Some(&site.domain),
        Some(&worker.name),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/sites/{id}/workers/{worker_id}/action — start, stop, or restart a worker.
pub async fn action(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, worker_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<WorkerActionRequest>,
) -> Result<Json<SiteWorkerView>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let action_name = body.action.trim().to_ascii_lowercase();
    if !matches!(action_name.as_str(), "start" | "stop" | "restart") {
        return Err(err(StatusCode::BAD_REQUEST, "Action must be start, stop, or restart"));
    }

    let site = resolve_site(&state, id, &claims).await?;
    if !site.enabled && matches!(action_name.as_str(), "start" | "restart") {
        return Err(err(StatusCode::BAD_REQUEST, "Enable the site before starting or restarting its workers"));
    }
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    let mut worker: SiteWorker = sqlx::query_as(
        "SELECT * FROM site_workers WHERE id = $1 AND site_id = $2",
    )
    .bind(worker_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load site worker", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Worker not found"))?;

    if action_name == "restart" && !worker.enabled {
        return Err(err(StatusCode::BAD_REQUEST, "Worker is stopped; start it instead"));
    }

    let eff_runtime = effective_worker_runtime(&site.runtime, &worker.runtime)?;
    let resp = match action_name.as_str() {
        "start" => {
            worker.enabled = true;
            let payload = sync_payload(&worker, &eff_runtime, site.enabled);
            let v = agent
                .put(&format!("/sites/{}/workers/{}", site.domain, worker_id), payload)
                .await
                .map_err(|e| agent_error("Site worker start", e))?;
            sqlx::query("UPDATE site_workers SET enabled = true, updated_at = NOW() WHERE id = $1")
                .bind(worker_id)
                .execute(&state.db)
                .await
                .map_err(|e| internal_error("enable site worker", e))?;
            v
        }
        "stop" => {
            worker.enabled = false;
            let payload = sync_payload(&worker, &eff_runtime, site.enabled);
            let v = agent
                .put(&format!("/sites/{}/workers/{}", site.domain, worker_id), payload)
                .await
                .map_err(|e| agent_error("Site worker stop", e))?;
            sqlx::query("UPDATE site_workers SET enabled = false, updated_at = NOW() WHERE id = $1")
                .bind(worker_id)
                .execute(&state.db)
                .await
                .map_err(|e| internal_error("disable site worker", e))?;
            v
        }
        _ => agent
            .post(
                &format!("/sites/{}/workers/{}/action", site.domain, worker_id),
                Some(serde_json::json!({ "action": "restart" })),
            )
            .await
            .map_err(|e| agent_error("Site worker restart", e))?,
    };

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        &format!("site.worker_{action_name}"),
        Some("site"),
        Some(&site.domain),
        Some(&worker.name),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(build_view(&site.runtime, worker, resp.get("status"))))
}

/// GET /api/sites/{id}/workers/{worker_id}/logs — read journal logs for a worker.
pub async fn logs(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, worker_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<WorkerLogsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let site = resolve_site(&state, id, &claims).await?;
    let exists: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM site_workers WHERE id = $1 AND site_id = $2",
    )
    .bind(worker_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("check site worker", e))?;
    if exists.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "Worker not found"));
    }

    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;
    let lines = query.lines.unwrap_or(100).clamp(1, 500);
    let path = match query.instance {
        Some(idx) => format!("/sites/{}/workers/{}/logs?lines={lines}&instance={idx}", site.domain, worker_id),
        None => format!("/sites/{}/workers/{}/logs?lines={lines}", site.domain, worker_id),
    };
    let result = agent
        .get(&path)
        .await
        .map_err(|e| agent_error("Site worker logs", e))?;
    Ok(Json(result))
}

/// POST /api/sites/{id}/workers/restart-all — restart all enabled workers for a site.
pub async fn restart_all(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    let site = resolve_site(&state, id, &claims).await?;
    if !site.enabled {
        return Err(err(StatusCode::BAD_REQUEST, "Enable the site before restarting its workers"));
    }
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;
    let result = agent
        .post(&format!("/sites/{}/workers/restart-all", site.domain), None)
        .await
        .map_err(|e| agent_error("Site workers restart", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "site.workers_restart",
        Some("site"),
        Some(&site.domain),
        None,
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_name_validation_normalizes_and_rejects_bad_names() {
        assert_eq!(validate_worker_name("Queue").unwrap(), "queue");
        assert_eq!(validate_worker_name("peerjs-signal_1").unwrap(), "peerjs-signal_1");
        assert!(validate_worker_name("").is_err());
        assert!(validate_worker_name("-bad").is_err());
        assert!(validate_worker_name("has space").is_err());
        assert!(validate_worker_name("a/b").is_err());
    }

    #[test]
    fn effective_runtime_inherits_or_overrides_safely() {
        assert_eq!(effective_worker_runtime("rust", "site").unwrap(), "rust");
        assert_eq!(effective_worker_runtime("rust", "node").unwrap(), "node");
        assert_eq!(effective_worker_runtime("php", "site").unwrap(), "php");
        assert!(effective_worker_runtime("static", "site").is_err());
        assert_eq!(effective_worker_runtime("static", "rust").unwrap(), "rust");
    }

    #[test]
    fn worker_command_validation_covers_opentopeople_and_blocks_injection() {
        assert!(validate_worker_command("rust", "./opentopeople queue:work database --queue=default,webpush --sleep=3").is_ok());
        assert!(validate_worker_command("rust", "./opentopeople schedule:work").is_ok());
        assert!(validate_worker_command("rust", "./opentopeople reverb:start").is_ok());
        assert!(validate_worker_command("node", "node ops/peerjs/server.cjs").is_ok());
        assert!(validate_worker_command("php", "php artisan queue:work --sleep=3 --tries=3").is_ok());
        assert!(validate_worker_command("python", "celery -A app worker -l info").is_ok());

        assert!(validate_worker_command("rust", "/bin/sh -c id").is_err());
        assert!(validate_worker_command("rust", "././app queue:work").is_err());
        assert!(validate_worker_command("rust", "../other/app").is_err());
        assert!(validate_worker_command("rust", "./app; id").is_err());
        assert!(validate_worker_command("rust", "./app %h").is_err());
        assert!(validate_worker_command("php", "php").is_err());
        assert!(validate_worker_command("node", "bash -c id").is_err());
    }

    #[test]
    fn worker_limits_enforced() {
        assert!(validate_worker_limits(1, 512, 100, 60).is_ok());
        assert!(validate_worker_limits(0, 512, 100, 30).is_err());
        assert!(validate_worker_limits(9, 512, 100, 30).is_err());
        assert!(validate_worker_limits(1, 32, 100, 30).is_err());
        assert!(validate_worker_limits(1, 512, 500, 30).is_err());
        assert!(validate_worker_limits(1, 512, 100, 1).is_err());
    }

    #[test]
    fn socket_relpath_validation_allows_site_local_and_blocks_escapes() {
        assert_eq!(validate_socket_relpath("shared/run/peerjs.sock").unwrap(), "shared/run/peerjs.sock");
        assert_eq!(validate_socket_relpath("./run/peerjs.sock").unwrap(), "run/peerjs.sock");
        assert!(validate_socket_relpath("/run/peerjs/peerjs.sock").is_err());
        assert!(validate_socket_relpath("../other/peerjs.sock").is_err());
        assert!(validate_socket_relpath(".hidden/peerjs.sock").is_err());
        assert!(validate_socket_relpath("shared/run/peerjs.pid").is_err());
        assert!(validate_socket_relpath("peerjs.sock").is_err());
        assert!(validate_socket_relpath("public/peerjs.sock").is_err());
        assert!(validate_socket_relpath("shared/peerjs.sock").is_err());
    }
}
