//! Agent-side endpoints for per-site accounts and their SFTP login (GH #108, #246). Thin: all the
//! actual provisioning/teardown logic lives in `services::sftp_accounts`, so
//! this file is only request validation + response shaping, matching every
//! other route module here.

use axum::{
    extract::Path,
    http::StatusCode,
    routing::post,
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
    /// Switch SFTP off but keep the site's own account (files and PHP pool).
    #[serde(default)]
    keep_account: bool,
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

/// POST /sftp/sites/{domain}/account
///
/// Give the site its own account, without an SFTP login. A site that already has
/// this very account keeps it and gets its folder closed, so a retried request is
/// harmless and an account from an earlier version is brought up to date.
/// `isolated` says whether the folder is now shut to other accounts, `reason`
/// why not.
async fn create_account(
    Path(domain): Path<String>,
    Json(body): Json<EnableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    let failed = |e: String| err(StatusCode::INTERNAL_SERVER_ERROR, &e);
    match sftp_accounts::account_of(&domain) {
        Some(uid) if uid == body.uid => {
            sftp_accounts::close_existing_account(&domain).await.map_err(failed)?
        }
        Some(uid) => return Err(err(StatusCode::CONFLICT, &format!("{domain} already has account uid {uid}"))),
        None => sftp_accounts::provision_account(&domain, body.uid, body.gid)
            .await
            .map_err(failed)?,
    }
    resync_auto_update(&domain).await;
    let state = sftp_accounts::isolation(&domain).map_err(failed)?;
    Ok(Json(serde_json::json!({ "ok": true, "isolated": state.isolated, "reason": state.reason })))
}

/// POST /sftp/sites/{domain}/enable
///
/// Switch SFTP on. A site that has an account gets only the login; one that has
/// none gets both.
async fn enable(
    Path(domain): Path<String>,
    Json(body): Json<EnableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    match sftp_accounts::account_of(&domain) {
        Some(uid) if uid == body.uid => sftp_accounts::provision_jail(&domain, body.uid).await,
        Some(uid) => return Err(err(StatusCode::CONFLICT, &format!("{domain} already has account uid {uid}"))),
        None => sftp_accounts::provision(&domain, body.uid, body.gid).await,
    }
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    resync_auto_update(&domain).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /sftp/sites/{domain}/disable
///
/// Take the SFTP login away. The account goes with it unless `keep_account`; this
/// is also how a site's account is removed when the site is deleted.
async fn disable(
    Path(domain): Path<String>,
    Json(body): Json<DisableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    if body.keep_account {
        sftp_accounts::deprovision_jail(&domain, body.uid, body.last_sftp_site).await
    } else {
        sftp_accounts::deprovision(&domain, body.uid, body.gid, body.last_sftp_site).await
    }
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

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sftp/sites/{domain}/account", post(create_account))
        .route("/sftp/sites/{domain}/enable", post(enable))
        .route("/sftp/sites/{domain}/disable", post(disable))
        .route("/sftp/sites/{domain}/password", post(set_password))
}
