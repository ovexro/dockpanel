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
use std::collections::BTreeSet;
use std::sync::Mutex;

use super::{is_valid_domain, AppState};
use crate::services::{sftp_accounts, site_user, wordpress};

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

/// Domains an account is being made for right now.
static PROVISIONING: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Holds a domain in [`PROVISIONING`] until it is dropped. Two calls at once
/// would each see no account and each create one, then re-own the folder under
/// each other.
struct Provisioning(String);

impl Provisioning {
    fn claim(domain: &str) -> Option<Self> {
        let mut busy = PROVISIONING.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(domain.to_string()).then(|| Self(domain.to_string()))
    }
}

impl Drop for Provisioning {
    fn drop(&mut self) {
        PROVISIONING.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

/// Run account work for `domain`, one at a time, in a task of its own: a caller
/// that gives up (a timeout, a restarted panel) drops the request, and that must
/// not stop a `chown` half way through a site.
async fn provisioning<T: Send + 'static>(
    domain: &str,
    work: impl std::future::Future<Output = Result<T, ApiErr>> + Send + 'static,
) -> Result<T, ApiErr> {
    let claim = Provisioning::claim(domain).ok_or_else(|| {
        err(StatusCode::CONFLICT, &format!("{domain}: its account is being set up right now, try again shortly"))
    })?;
    tokio::spawn(async move {
        let _claim = claim;
        work.await
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("account task failed: {e}")))?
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
/// an account keeps it and gets its folder closed, so a retried request is
/// harmless and an account from an earlier version is brought up to date.
/// `uid`/`gid` name the account the site really has, which is not the requested
/// one when an earlier call made it and its answer never reached the panel.
/// `isolated` says whether the site is now shut to other accounts, `reason` why
/// not.
async fn create_account(
    Path(domain): Path<String>,
    Json(body): Json<EnableRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    if !is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }
    provisioning(&domain.clone(), async move {
        let failed = |e: String| err(StatusCode::INTERNAL_SERVER_ERROR, &e);
        {
            let _held = site_user::hold(&domain).await;
            if sftp_accounts::account_of(&domain).is_some() {
                sftp_accounts::close_existing_account(&domain).await.map_err(failed)?;
            } else {
                sftp_accounts::provision_account(&domain, body.uid, body.gid)
                    .await
                    .map_err(failed)?;
            }
        }
        resync_auto_update(&domain).await;
        let (uid, gid) = sftp_accounts::account_ids(&domain).map_err(failed)?;
        let state = sftp_accounts::isolation(&domain).map_err(failed)?;
        Ok(Json(serde_json::json!({
            "ok": true, "uid": uid, "gid": gid,
            "isolated": state.isolated, "reason": state.reason,
        })))
    })
    .await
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
    provisioning(&domain.clone(), async move {
        {
            let _held = site_user::hold(&domain).await;
            match sftp_accounts::account_of(&domain) {
                Some(uid) if uid == body.uid => sftp_accounts::provision_jail(&domain, body.uid).await,
                Some(uid) => return Err(err(StatusCode::CONFLICT, &format!("{domain} already has account uid {uid}"))),
                None => sftp_accounts::provision(&domain, body.uid, body.gid).await,
            }
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
        }
        resync_auto_update(&domain).await;
        Ok(Json(serde_json::json!({ "ok": true })))
    })
    .await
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
    {
        let _held = site_user::hold(&domain).await;
        if body.keep_account {
            sftp_accounts::deprovision_jail(&domain, body.uid, body.last_sftp_site).await
        } else {
            sftp_accounts::deprovision(&domain, body.uid, body.gid, body.last_sftp_site).await
        }
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_provisioned_by_one_call_at_a_time() {
        let first = Provisioning::claim("claim.test").expect("free");
        assert!(Provisioning::claim("claim.test").is_none());
        assert!(Provisioning::claim("other.claim.test").is_some());
        drop(first);
        assert!(Provisioning::claim("claim.test").is_some());
    }
}
