//! Agent-side endpoints for per-site SFTP accounts (GH #108). Thin: all the
//! actual provisioning/teardown logic lives in `services::sftp_accounts`, so
//! this file is only request validation + response shaping, matching every
//! other route module here.

use axum::{
    extract::Path,
    http::StatusCode,
    routing::{post, put},
    Json, Router,
};
use serde::Deserialize;

use super::{is_valid_domain, AppState};
use crate::services::{sftp_accounts, wordpress};

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn err(status: StatusCode, msg: &str) -> ApiErr {
    (status, Json(serde_json::json!({ "error": msg })))
}

#[derive(Deserialize)]
struct EnableRequest {
    uid: i32,
    gid: i32,
}

#[derive(Deserialize)]
struct DisableRequest {
    uid: i32,
    gid: i32,
    /// Whether this was the last SFTP-enabled site on the box — decided by
    /// the backend from the `sites` table, never re-derived here.
    last_sftp_site: bool,
}

#[derive(Deserialize)]
struct SetPasswordRequest {
    uid: i32,
    password: String,
}

/// The site changed owner, so its WordPress auto-update line must too.
async fn resync_auto_update(domain: &str) {
    if let Err(e) = wordpress::resync_auto_update_user(domain).await {
        tracing::warn!("Could not move the auto-update cron of {domain} to its new user: {e}");
    }
}

/// POST /sftp/sites/{domain}/enable
async fn enable(
    Path(domain): Path<String>,
    Json(body): Json<EnableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    sftp_accounts::provision(&domain, body.uid, body.gid)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    resync_auto_update(&domain).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /sftp/sites/{domain}/disable
async fn disable(
    Path(domain): Path<String>,
    Json(body): Json<DisableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    sftp_accounts::deprovision(&domain, body.uid, body.gid, body.last_sftp_site)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    resync_auto_update(&domain).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /sftp/sites/{domain}/password
async fn set_password(
    Path(domain): Path<String>,
    Json(body): Json<SetPasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if body.password.len() < 12 {
        return Err(err(StatusCode::BAD_REQUEST, "Password must be at least 12 characters"));
    }
    sftp_accounts::set_password(body.uid, &body.password)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SyncKeysRequest {
    uid: i32,
    keys: Vec<String>,
}

#[derive(Deserialize)]
struct ToggleShellRequest {
    uid: i32,
    enabled: bool,
}

/// PUT /sftp/sites/{domain}/keys — Sync the site owner's authorized SSH public keys.
async fn sync_keys(
    Path(domain): Path<String>,
    Json(body): Json<SyncKeysRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    let count = sftp_accounts::sync_authorized_keys(body.uid, &body.keys)
        .await
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "synced": count })))
}

/// POST /sftp/sites/{domain}/shell — Toggle restricted SSH shell access on an SFTP site.
async fn toggle_shell(
    Path(domain): Path<String>,
    Json(body): Json<ToggleShellRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    sftp_accounts::set_shell_access(&domain, body.uid, body.enabled)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "ssh_shell_enabled": body.enabled })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sftp/sites/{domain}/enable", post(enable))
        .route("/sftp/sites/{domain}/disable", post(disable))
        .route("/sftp/sites/{domain}/password", post(set_password))
        .route("/sftp/sites/{domain}/keys", put(sync_keys))
        .route("/sftp/sites/{domain}/shell", post(toggle_shell))
}
