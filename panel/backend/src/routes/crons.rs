use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::{AuthUser, Claims};
use crate::routes::deploy::site_owner_is_admin;
use crate::services::agent::AgentRegistry;
use crate::error::{internal_error, err, agent_error, paginate, ApiError};
use crate::services::activity;
use crate::services::agent::AgentHandle;
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct CronListQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(serde::Deserialize)]
pub struct CreateCronRequest {
    pub label: Option<String>,
    pub command: String,
    pub schedule: String,
    #[serde(default)]
    pub run_as_root: bool,
}

#[derive(serde::Deserialize)]
pub struct UpdateCronRequest {
    pub label: Option<String>,
    pub command: Option<String>,
    pub schedule: Option<String>,
    pub enabled: Option<bool>,
    pub run_as_root: Option<bool>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct Cron {
    pub id: Uuid,
    pub site_id: Uuid,
    pub label: String,
    pub command: String,
    pub schedule: String,
    pub enabled: bool,
    pub run_as_root: bool,
    pub last_run: Option<chrono::DateTime<chrono::Utc>>,
    pub last_status: Option<String>,
    pub last_output: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// A cron label is written into root's crontab after the `# dockpanel:<id>` marker,
/// so it must stay on that one line: no control characters (newline included), and
/// a bounded length. Mirrored by the agent, which is the sink and does not trust us.
fn validate_label(label: &str) -> Result<(), ApiError> {
    if label.chars().count() > 100 {
        return Err(err(StatusCode::BAD_REQUEST, "Label must be at most 100 characters"));
    }
    if label.chars().any(|c| c.is_control()) {
        return Err(err(StatusCode::BAD_REQUEST, "Label must not contain control characters or line breaks"));
    }
    Ok(())
}

/// Root is granted by an administrator, on an administrator's own site.
async fn require_root_grant(db: &sqlx::PgPool, site_id: Uuid, claims: &Claims) -> Result<(), ApiError> {
    if claims.role == "admin" && site_owner_is_admin(db, site_id).await {
        return Ok(());
    }
    Err(err(
        StatusCode::FORBIDDEN,
        "Only an administrator can run a job as root, and only on a site an administrator owns",
    ))
}

/// The stored root tick after an edit. It covers the command it was ticked for:
/// a new command, or an edit by anyone but an administrator, drops it unless the
/// request ticks it again.
fn root_after_edit(requested: Option<bool>, stored: bool, command_changed: bool, admin: bool) -> bool {
    requested.unwrap_or(stored && !command_changed && admin)
}

/// Helper: resolve a site this caller may act on, and return its domain.
///
/// One line over [`crate::helpers::site_domain_for_caller`], which is shared with
/// the five other modules that each carried their own copy of this query. The
/// rules — including why only the admin arm is scoped by server — live there.
/// Ask the agent whether it would schedule this job, so a job it would skip is
/// refused here instead of being saved, listed as enabled and never run. The
/// agent's command filter is not this panel's (`is_safe_shell_command`), and
/// only the agent knows which one decides what reaches the crontab.
///
/// An agent that predates `/crons/check` answers 404: the job is accepted as
/// before, since that agent has nothing to ask.
async fn require_agent_accepts(agent: &AgentHandle, command: &str, schedule: &str) -> Result<(), ApiError> {
    let body = serde_json::json!({ "command": command, "schedule": schedule });
    match agent.post("/crons/check", Some(body)).await {
        Ok(v) if v.get("ok").and_then(|o| o.as_bool()) == Some(false) => {
            let why = v.get("reason").and_then(|r| r.as_str()).unwrap_or("not allowed");
            Err(err(StatusCode::BAD_REQUEST, &format!("This server will not schedule that cron job: {why}")))
        }
        Ok(_) => Ok(()),
        Err(crate::services::agent::AgentError::NotFound(_))
        | Err(crate::services::agent::AgentError::Status(404 | 405, _)) => Ok(()),
        Err(e) => Err(agent_error("Cron check", e)),
    }
}

async fn get_site_domain(state: &AppState, site_id: Uuid, claims: &Claims) -> Result<String, ApiError> {
    crate::helpers::site_domain_for_caller(state, site_id, claims).await
}

/// Sync this site's crons to the agent's system crontab.
///
/// Sends EVERY cron of the site, disabled ones included, because the agent uses
/// the payload to decide which crontab lines this sync owns. Sending only the
/// enabled ones made the request indistinguishable from "this site has no
/// disabled crons", and the agent compensated by stripping every `# dockpanel:`
/// line on the box — every other site's jobs with them. The `enabled` flag now
/// carries that information explicitly, so the agent can remove exactly this
/// site's disabled lines and touch nothing else.
pub(crate) async fn sync_crons_to_agent(db: &sqlx::PgPool, agent: &AgentHandle, site_id: Uuid) -> Result<(), ApiError> {
    let crons: Vec<Cron> = sqlx::query_as(
        "SELECT * FROM crons WHERE site_id = $1",
    )
    .bind(site_id)
    .fetch_all(db)
    .await
    .map_err(|e| internal_error("unknown", e))?;

    // A cron line goes into root's crontab. A job runs as root only when it was
    // ticked for it AND an administrator still owns the site; every other job
    // runs as the site's own user.
    let owner_is_admin = site_owner_is_admin(db, site_id).await;
    // The agent picks a non-root line's user from the site it belongs to.
    let domain: String = sqlx::query_scalar("SELECT domain FROM sites WHERE id = $1")
        .bind(site_id)
        .fetch_one(db)
        .await
        .map_err(|e| internal_error("cron sync", e))?;

    let agent_crons: Vec<serde_json::Value> = crons
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id.to_string(),
                "command": c.command,
                "schedule": c.schedule,
                "label": c.label,
                "enabled": c.enabled,
                "run_as_root": c.run_as_root && owner_is_admin,
                "domain": domain,
            })
        })
        .collect();

    agent
        .post("/crons/sync", Some(serde_json::Value::Array(agent_crons)))
        .await
        .map_err(|e| agent_error("Cron sync", e))?;

    Ok(())
}

/// Rewrite the crontab lines of every site that has crons, so each carries the
/// identity its CURRENT owner is entitled to. This is what moves lines written
/// by an earlier version off root, and what catches a role change, a transfer,
/// or an agent that was updated or unreachable at the time.
pub async fn resync_all(db: &sqlx::PgPool, agents: &AgentRegistry) {
    let sites: Vec<(Uuid, Option<Uuid>, String)> = match sqlx::query_as(
        "SELECT id, server_id, domain FROM sites s \
         WHERE EXISTS (SELECT 1 FROM crons c WHERE c.site_id = s.id)",
    )
    .fetch_all(db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!("Cron resync: cannot list sites: {e}");
            return;
        }
    };

    for (site_id, server_id, domain) in sites {
        let Some(server_id) = server_id else { continue };
        let agent = match agents.for_server(server_id).await {
            Ok(agent) => agent,
            Err(e) => {
                tracing::warn!("Cron resync for {domain}: server unreachable: {e}");
                continue;
            }
        };
        if sync_crons_to_agent(db, &agent, site_id).await.is_err() {
            tracing::warn!("Cron resync for {domain} failed; will retry");
        }
    }
}

/// Periodic [`resync_all`]; the first pass runs at startup.
pub async fn run_resync(
    db: sqlx::PgPool,
    agents: AgentRegistry,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) {
    let mut every = tokio::time::interval(std::time::Duration::from_secs(600));
    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => return,
            _ = every.tick() => resync_all(&db, &agents).await,
        }
    }
}

/// GET /api/sites/{id}/crons — List crons for a site.
pub async fn list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(params): Query<CronListQuery>,
) -> Result<Json<Vec<Cron>>, ApiError> {
    get_site_domain(&state, id, &claims).await?;

    let (limit, offset) = paginate(params.limit, params.offset);

    let crons: Vec<Cron> = sqlx::query_as(
        "SELECT * FROM crons WHERE site_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list crons", e))?;

    Ok(Json(crons))
}

/// POST /api/sites/{id}/crons — Create a cron job.
pub async fn create(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<CreateCronRequest>,
) -> Result<(StatusCode, Json<Cron>), ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    // Validate command for injection
    if body.command.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Command is required"));
    }
    super::is_safe_shell_command(&body.command)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Cron command: {e}")))?;
    if body.schedule.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Schedule is required"));
    }
    let parts: Vec<&str> = body.schedule.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(err(StatusCode::BAD_REQUEST, "Schedule must have 5 fields (minute hour day month weekday)"));
    }

    require_agent_accepts(&agent, body.command.trim(), body.schedule.trim()).await?;

    let label = body.label.unwrap_or_default();
    validate_label(&label)?;
    if body.run_as_root {
        require_root_grant(&state.db, id, &claims).await?;
    }

    let cron: Cron = sqlx::query_as(
        "INSERT INTO crons (site_id, label, command, schedule, run_as_root) VALUES ($1, $2, $3, $4, $5) RETURNING *",
    )
    .bind(id)
    .bind(&label)
    .bind(body.command.trim())
    .bind(body.schedule.trim())
    .bind(body.run_as_root)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("create crons", e))?;

    // Sync to agent
    sync_crons_to_agent(&state.db, &agent, id).await?;

    tracing::info!("Cron created: {} for {domain}", cron.schedule);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "cron.create",
        Some("cron"), Some(&domain), Some(&label), None, claims.key_id,
    ).await;

    Ok((StatusCode::CREATED, Json(cron)))
}

/// PUT /api/sites/{id}/crons/{cron_id} — Update a cron job.
pub async fn update(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, cron_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<UpdateCronRequest>,
) -> Result<Json<Cron>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    // Verify cron belongs to this site
    let existing: Option<(String, bool, String)> =
        sqlx::query_as("SELECT command, run_as_root, schedule FROM crons WHERE id = $1 AND site_id = $2")
            .bind(cron_id)
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("update crons", e))?;

    let Some((old_command, old_root, old_schedule)) = existing else {
        return Err(err(StatusCode::NOT_FOUND, "Cron job not found"));
    };
    if body.run_as_root == Some(true) {
        require_root_grant(&state.db, id, &claims).await?;
    }
    let run_as_root = root_after_edit(
        body.run_as_root,
        old_root,
        body.command.as_ref().is_some_and(|c| *c != old_command),
        claims.role == "admin",
    );

    // Validate command for injection if provided
    if let Some(ref command) = body.command {
        if !command.trim().is_empty() {
            super::is_safe_shell_command(command)
                .map_err(|e| err(StatusCode::BAD_REQUEST, &format!("Cron command: {e}")))?;
        }
    }

    if let Some(ref label) = body.label {
        validate_label(label)?;
    }

    if body.command.is_some() || body.schedule.is_some() {
        let command = body.command.as_deref().unwrap_or(&old_command);
        let schedule = body.schedule.as_deref().unwrap_or(&old_schedule);
        require_agent_accepts(&agent, command.trim(), schedule.trim()).await?;
    }

    // Validate schedule if provided
    if let Some(ref schedule) = body.schedule {
        let parts: Vec<&str> = schedule.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(err(StatusCode::BAD_REQUEST, "Schedule must have 5 fields"));
        }
    }

    let cron: Cron = sqlx::query_as(
        "UPDATE crons SET \
         label = COALESCE($1, label), \
         command = COALESCE($2, command), \
         schedule = COALESCE($3, schedule), \
         enabled = COALESCE($4, enabled), \
         run_as_root = $6, \
         updated_at = NOW() \
         WHERE id = $5 RETURNING *",
    )
    .bind(body.label.as_deref())
    .bind(body.command.as_deref())
    .bind(body.schedule.as_deref())
    .bind(body.enabled)
    .bind(cron_id)
    .bind(run_as_root)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("update crons", e))?;

    // Sync to agent (re-syncs all enabled crons)
    sync_crons_to_agent(&state.db, &agent, id).await?;

    tracing::info!("Cron updated: {cron_id} for {domain}");
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "cron.update",
        Some("cron"), Some(&domain), Some(&cron.label), None, claims.key_id,
    ).await;

    Ok(Json(cron))
}

/// DELETE /api/sites/{id}/crons/{cron_id} — Delete a cron job.
pub async fn remove(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, cron_id)): Path<(Uuid, Uuid)>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let owned: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM crons WHERE id = $1 AND site_id = $2")
            .bind(cron_id)
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("remove crons", e))?;
    if owned.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "Cron job not found"));
    }

    // The crontab first: with the row gone and this failed, the job kept running
    // and nothing listed it any more (GH #263).
    agent
        .delete(&format!("/crons/remove/{cron_id}"))
        .await
        .map_err(|e| agent_error("Cron removal", e))?;

    sqlx::query("DELETE FROM crons WHERE id = $1 AND site_id = $2")
        .bind(cron_id)
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("remove crons", e))?;

    // Re-sync remaining crons
    sync_crons_to_agent(&state.db, &agent, id).await?;

    tracing::info!("Cron deleted: {cron_id} for {domain}");
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "cron.delete",
        Some("cron"), Some(&domain), None, ip.as_deref(), claims.key_id,
    ).await;

    crate::services::security_hardening::audit_log(
        &state.db, "cron.delete", Some(&claims.email), ip.as_deref(),
        Some("cron"), Some(&domain), None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/sites/{id}/crons/{cron_id}/run — Run a cron job immediately.
pub async fn run_now(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, cron_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let cron: Cron = sqlx::query_as(
        "SELECT * FROM crons WHERE id = $1 AND site_id = $2",
    )
    .bind(cron_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("run now", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Cron job not found"))?;

    // Execute via agent
    let result = agent
        .post(
            "/crons/run",
            Some(serde_json::json!({
                "id": cron.id.to_string(),
                "command": cron.command,
                "schedule": cron.schedule,
                "run_as_root": cron.run_as_root && site_owner_is_admin(&state.db, id).await,
                "domain": domain,
            })),
        )
        .await
        .map_err(|e| agent_error("Cron execution", e))?;

    let success = result.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let output = result.get("output").and_then(|v| v.as_str()).unwrap_or("");
    let status_str = if success { "success" } else { "failed" };

    // Update last_run info
    sqlx::query(
        "UPDATE crons SET last_run = NOW(), last_status = $1, last_output = $2, updated_at = NOW() WHERE id = $3",
    )
    .bind(status_str)
    .bind(output)
    .bind(cron_id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("run now", e))?;

    tracing::info!("Cron executed manually: {cron_id} for {domain} — {status_str}");
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "cron.run",
        Some("cron"), Some(&domain), Some(&cron.label), Some(status_str), claims.key_id,
    ).await;

    // GAP 30: Fire alert on cron job failure
    if !success {
        let exit_code = result.get("exit_code").and_then(|v| v.as_i64()).unwrap_or(-1);
        let alert_subject = format!("Cron failed: {} (exit {})", cron.label, exit_code);
        let alert_message = format!(
            "Cron job '{}' on {} failed with exit code {}.\nCommand: {}\nOutput: {}",
            cron.label, domain, exit_code, cron.command,
            crate::helpers::clip(output, 500)
        );

        // Fire alert via the existing system
        crate::services::notifications::fire_alert(
            &state.db,
            claims.sub,
            None,
            Some(id),
            "cron_failure",
            "",
            "warning",
            &alert_subject,
            &alert_message,
        ).await;

        crate::services::system_log::log_event(
            &state.db,
            "warning",
            "cron",
            &format!("Cron failed: {} on {}", cron.label, domain),
            Some(&format!("exit_code={}, command={}", exit_code, cron.command)),
        ).await;
    }

    Ok(Json(serde_json::json!({
        "ok": success,
        "output": output,
        "status": status_str,
    })))
}

#[cfg(test)]
mod tests {
    use super::root_after_edit;

    #[test]
    fn the_root_tick_covers_only_what_it_was_ticked_for() {
        assert!(root_after_edit(None, true, false, true));
        assert!(!root_after_edit(None, true, true, true));
        assert!(!root_after_edit(None, true, false, false));
        assert!(!root_after_edit(None, false, false, true));
        assert!(!root_after_edit(Some(false), true, false, true));
        assert!(root_after_edit(Some(true), false, true, true));
    }
}
