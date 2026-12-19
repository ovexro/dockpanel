use axum::{
    extract::{Path, Query},
    http::StatusCode,
    routing::{get, post, put},
    Json,
    Router,
};
use serde::Deserialize;

use crate::routes::{is_valid_domain, AppState};
use crate::services::site_workers::{self, WorkerSpec};

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn api_err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

#[derive(Deserialize)]
struct SyncWorkerBody {
    name: String,
    command: String,
    runtime: String,
    #[serde(default = "default_numprocs")]
    numprocs: u32,
    #[serde(default = "default_memory_mb")]
    memory_mb: u32,
    #[serde(default = "default_cpu_quota")]
    cpu_quota: u32,
    #[serde(default = "default_stop_grace_secs")]
    stop_grace_secs: u32,
    #[serde(default = "default_true")]
    restart_on_deploy: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    start_now: bool,
    #[serde(default)]
    socket_path: Option<String>,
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

#[derive(Deserialize)]
struct WorkerActionBody {
    action: String,
}

#[derive(Deserialize)]
struct WorkerLogsQuery {
    #[serde(default = "default_lines")]
    lines: u32,
    instance: Option<u32>,
}

fn default_lines() -> u32 {
    100
}

/// GET /sites/{domain}/workers — live status of all owned workers for a site.
async fn list_workers(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    let workers = site_workers::worker_statuses_for_domain(&domain).await;
    Ok(Json(serde_json::json!({ "workers": workers })))
}

/// PUT /sites/{domain}/workers/{worker_id} — create or update worker systemd unit(s).
async fn sync_worker(
    Path((domain, worker_id)): Path<(String, String)>,
    Json(body): Json<SyncWorkerBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if !site_workers::is_valid_worker_id(&worker_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid worker ID"));
    }
    let spec = WorkerSpec {
        worker_id,
        domain,
        name: body.name,
        command: body.command,
        runtime: body.runtime,
        numprocs: body.numprocs,
        memory_mb: body.memory_mb,
        cpu_quota: body.cpu_quota,
        stop_grace_secs: body.stop_grace_secs,
        restart_on_deploy: body.restart_on_deploy,
        enabled: body.enabled,
        start_now: body.start_now,
        socket_path: body.socket_path,
    };
    let status = site_workers::sync_worker(&spec)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "status": status })))
}

/// DELETE /sites/{domain}/workers/{worker_id} — stop, disable, and delete worker unit(s).
async fn delete_worker(
    Path((domain, worker_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if !site_workers::is_valid_worker_id(&worker_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid worker ID"));
    }
    let removed = site_workers::remove_worker(&domain, &worker_id)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

/// POST /sites/{domain}/workers/{worker_id}/action — start, stop, or restart a worker.
async fn action_worker(
    Path((domain, worker_id)): Path<(String, String)>,
    Json(body): Json<WorkerActionBody>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if !site_workers::is_valid_worker_id(&worker_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid worker ID"));
    }
    let status = site_workers::action_worker(&domain, &worker_id, body.action.trim())
        .await
        .map_err(|e| {
            if e.contains("not installed") {
                api_err(StatusCode::NOT_FOUND, &e)
            } else {
                api_err(StatusCode::BAD_REQUEST, &e)
            }
        })?;
    Ok(Json(serde_json::json!({ "ok": true, "status": status })))
}

/// GET /sites/{domain}/workers/{worker_id}/logs — read journal logs for a worker.
async fn worker_logs(
    Path((domain, worker_id)): Path<(String, String)>,
    Query(query): Query<WorkerLogsQuery>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if !site_workers::is_valid_worker_id(&worker_id) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid worker ID"));
    }
    let lines = site_workers::worker_logs(&domain, &worker_id, query.instance, query.lines)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "lines": lines })))
}

/// POST /sites/{domain}/workers/restart-all — restart all enabled workers for a site.
async fn restart_all_workers(Path(domain): Path<String>) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    let restarted = site_workers::restart_enabled_workers(&domain)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "restarted": restarted })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sites/{domain}/workers", get(list_workers))
        .route("/sites/{domain}/workers/restart-all", post(restart_all_workers))
        .route(
            "/sites/{domain}/workers/{worker_id}",
            put(sync_worker).delete(delete_worker),
        )
        .route("/sites/{domain}/workers/{worker_id}/action", post(action_worker))
        .route("/sites/{domain}/workers/{worker_id}/logs", get(worker_logs))
}
