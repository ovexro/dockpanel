//! Isolating sites that already exist (GH #246): one site, by its owner or an
//! administrator, or every remaining site of a server, by an administrator. New
//! sites get their account when they are created (`sites::isolate_site`).

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use uuid::Uuid;

use crate::auth::{AdminUser, AuthUser, ServerScope};
use crate::error::{err, internal_error, ApiError};
use crate::models::Site;
use crate::routes::sites::isolate_site;
use crate::services::{activity, security_hardening};
use crate::AppState;

/// The bulk run of one server, as far as this process has got with it. What is
/// left to do is read from the `sites` table, so a run cut short by a restart is
/// resumed by starting it again.
#[derive(Clone, Default, serde::Serialize)]
pub struct IsolationRun {
    pub running: bool,
    pub total: usize,
    pub done: usize,
    pub failed: Vec<IsolationFailure>,
}

#[derive(Clone, serde::Serialize)]
pub struct IsolationFailure {
    pub domain: String,
    pub reason: String,
}

/// Bulk runs by server id.
pub type IsolationRuns = Arc<Mutex<HashMap<Uuid, IsolationRun>>>;

fn lock(runs: &IsolationRuns) -> MutexGuard<'_, HashMap<Uuid, IsolationRun>> {
    runs.lock().unwrap_or_else(|e| e.into_inner())
}

/// Start a run of `total` sites on `server_id`, unless one is going.
fn claim_run(runs: &IsolationRuns, server_id: Uuid, total: usize) -> bool {
    let mut runs = lock(runs);
    if runs.get(&server_id).is_some_and(|r| r.running) {
        return false;
    }
    runs.insert(server_id, IsolationRun { running: true, total, ..Default::default() });
    true
}

/// Marks the run over when the task ends, however it ends.
struct Running(IsolationRuns, Uuid);

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(run) = lock(&self.0).get_mut(&self.1) {
            run.running = false;
        }
    }
}

async fn refuse_in_lockdown(state: &AppState) -> Result<(), ApiError> {
    if security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }
    Ok(())
}

/// POST /api/sites/{id}/isolate — give one site its own account and close its folder.
pub async fn isolate(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    refuse_in_lockdown(&state).await?;
    let site: Site = sqlx::query_as(&format!(
        "SELECT s.* FROM sites s WHERE {}",
        crate::helpers::SITE_CALLER_PREDICATE
    ))
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("isolate site", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))?;
    if site.status != "active" {
        return Err(err(StatusCode::CONFLICT, "Only an active site can be isolated"));
    }
    let agent = crate::helpers::agent_for_site_server(&state, site.server_id, &site.domain).await?;

    // In a task of its own: a closed browser tab must not leave the account
    // made on the server and unknown to the panel.
    let (task_state, task_site) = (state.clone(), site.clone());
    let done = tokio::spawn(async move { isolate_site(&task_state, &agent, &task_site).await })
        .await
        .map_err(|e| internal_error("isolate site", e))??;

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "site.isolate",
        Some("site"), Some(&site.domain), None, ip.as_deref(),
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "isolated": done.isolated,
        "reason": done.isolation_note,
    })))
}

/// POST /api/admin/sites/isolate — isolate every active site of the server that
/// is not isolated yet, one after another, in the background. Admin only.
pub async fn isolate_all(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    ServerScope(server_id, agent): ServerScope,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    refuse_in_lockdown(&state).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM sites WHERE server_id = $1 AND status = 'active' AND NOT isolated ORDER BY created_at",
    )
    .bind(server_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("isolate sites", e))?;
    let total = ids.len();
    if !claim_run(&state.isolation_runs, server_id, total) {
        return Err(err(StatusCode::CONFLICT, "Sites on this server are already being isolated"));
    }

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "site.isolate_all",
        Some("server"), Some(&server_id.to_string()), Some(&total.to_string()), ip.as_deref(),
        claims.key_id,
    ).await;

    let running = Running(state.isolation_runs.clone(), server_id);
    let task_state = state.clone();
    tokio::spawn(async move {
        let _running = running;
        for id in ids {
            if security_hardening::is_locked_down(&task_state.db).await {
                break;
            }
            // Read again: the site may have been isolated or removed meanwhile.
            let site = sqlx::query_as::<_, Site>(
                "SELECT * FROM sites WHERE id = $1 AND server_id = $2 AND status = 'active' AND NOT isolated",
            )
            .bind(id)
            .bind(server_id)
            .fetch_optional(&task_state.db)
            .await;
            let failure = match site {
                Ok(None) => None,
                Ok(Some(site)) => match isolate_site(&task_state, &agent, &site).await {
                    Ok(done) if done.isolated => None,
                    Ok(done) => Some((site.domain, done.isolation_note.unwrap_or_default())),
                    Err((_, body)) => Some((
                        site.domain,
                        body.0["error"].as_str().unwrap_or("it failed, see the panel log").to_string(),
                    )),
                },
                Err(e) => {
                    tracing::warn!("Bulk isolation could not read site {id}: {e}");
                    Some((id.to_string(), "the site could not be read".to_string()))
                }
            };
            if let Some(run) = lock(&task_state.isolation_runs).get_mut(&server_id) {
                run.done += 1;
                if let Some((domain, reason)) = failure {
                    run.failed.push(IsolationFailure { domain, reason });
                }
            }
        }
    });

    Ok(Json(serde_json::json!({ "ok": true, "total": total })))
}

/// GET /api/admin/sites/isolate — the current or last run, and how many active
/// sites of the server are not isolated. Admin only.
pub async fn isolate_all_status(
    State(state): State<AppState>,
    AdminUser(_claims): AdminUser,
    ServerScope(server_id, _agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (remaining,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM sites WHERE server_id = $1 AND status = 'active' AND NOT isolated",
    )
    .bind(server_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("isolation status", e))?;
    let run = lock(&state.isolation_runs).get(&server_id).cloned().unwrap_or_default();
    Ok(Json(serde_json::json!({ "run": run, "remaining": remaining })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_has_one_bulk_run_at_a_time() {
        let runs = IsolationRuns::default();
        let server = Uuid::new_v4();
        assert!(claim_run(&runs, server, 3));
        assert!(!claim_run(&runs, server, 3));
        assert!(claim_run(&runs, Uuid::new_v4(), 1));
        drop(Running(runs.clone(), server));
        assert!(!lock(&runs)[&server].running);
        assert!(claim_run(&runs, server, 2));
    }
}
