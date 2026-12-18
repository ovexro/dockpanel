use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::auth::Claims;
use crate::error::{internal_error, err, agent_error, paginate, ApiError};
use crate::routes::is_safe_shell_command;
use crate::routes::sites::ProvisionStep;
use crate::services::activity;
use crate::services::agent::AgentHandle;
use crate::services::notifications;
use crate::AppState;

mod rust_build;

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct DeployConfig {
    pub id: Uuid,
    pub site_id: Uuid,
    pub repo_url: String,
    pub branch: String,
    pub deploy_script: String,
    pub script_as_root: bool,
    pub auto_deploy: bool,
    pub webhook_secret: String,
    pub deploy_key_public: Option<String>,
    pub deploy_key_path: Option<String>,
    pub last_deploy: Option<chrono::DateTime<chrono::Utc>>,
    pub last_status: Option<String>,
    pub atomic_deploy: bool,
    pub keep_releases: i32,
    pub rust_build: bool,
    pub rust_bin: Option<String>,
    // Trigger-only snapshot, never part of the public deploy config.
    #[serde(skip)]
    #[sqlx(default)]
    build_server: Option<Uuid>,
    #[serde(skip)]
    #[sqlx(default)]
    build_owner: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct DeployLog {
    pub id: Uuid,
    pub site_id: Uuid,
    pub commit_hash: Option<String>,
    pub status: String,
    pub output: Option<String>,
    pub triggered_by: String,
    pub duration_ms: Option<i32>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Deserialize)]
pub struct SetDeployRequest {
    pub repo_url: String,
    pub branch: Option<String>,
    pub deploy_script: Option<String>,
    pub script_as_root: Option<bool>,
    pub auto_deploy: Option<bool>,
    pub atomic_deploy: Option<bool>,
    pub keep_releases: Option<i32>,
    #[serde(default)]
    pub rust_build: bool,
    pub rust_bin: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ReleaseInfo {
    pub id: String,
    pub active: bool,
    pub commit_hash: Option<String>,
    pub created_at: String,
}

#[derive(serde::Deserialize)]
pub struct LogsQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Helper: resolve a site this caller may act on, and return its domain.
///
/// One line over [`crate::helpers::site_domain_for_caller`] — the shared resolver
/// this module used to keep its own copy of.
async fn get_site(state: &AppState, site_id: Uuid, claims: &Claims) -> Result<String, ApiError> {
    crate::helpers::site_domain_for_caller(state, site_id, claims).await
}

/// Whether the site's OWNER is an administrator. Fails closed: a lookup error is "no".
///
/// A deploy script runs as root on the host (git and the script share one
/// privileged agent call), so it is only as trustworthy as the person who owns
/// the site. A regular account can own sites and could otherwise set a script
/// that reads root-only files or drives Docker. Keyed on the OWNER, not the
/// caller, so an administrator editing someone else's site cannot create a
/// script that the owner's own account then runs, and so the webhook path
/// (which has no caller) gets the same answer as a manual deploy.
pub(crate) async fn site_owner_is_admin(db: &sqlx::PgPool, site_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT u.role = 'admin' FROM sites s JOIN users u ON u.id = s.user_id WHERE s.id = $1",
    )
    .bind(site_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

/// GET /api/sites/{id}/deploy — Get deploy config.
pub async fn get_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Option<DeployConfig>>, ApiError> {
    get_site(&state, id, &claims).await?;

    let config: Option<DeployConfig> = sqlx::query_as(
        "SELECT * FROM deploy_configs WHERE site_id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("get config", e))?;

    // Deploy.tsx builds the webhook URL to paste into the git host from this
    // field on every load, so it must decrypt, not stay masked.
    let config = config.map(|mut c| {
        c.webhook_secret = crate::services::secrets_crypto::decrypt_credential_or_legacy(
            &c.webhook_secret,
            &state.config.jwt_secret,
        );
        c
    });

    Ok(Json(config))
}

/// PUT /api/sites/{id}/deploy — Set/update deploy config.
pub async fn set_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<SetDeployRequest>,
) -> Result<Json<DeployConfig>, ApiError> {
    let domain = get_site(&state, id, &claims).await?;

    if body.repo_url.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Repository URL is required"));
    }

    let branch = body.branch.as_deref().unwrap_or("main");
    let deploy_script = body.deploy_script.as_deref().unwrap_or("");
    let atomic_deploy = body.atomic_deploy.unwrap_or(false);
    if body.rust_build {
        rust_build::validate_mode(atomic_deploy, deploy_script, body.script_as_root.unwrap_or(false), branch)?;
        rust_build::load(&state.db, id, &domain, body.rust_bin.as_deref()).await?;
    } else if body.rust_bin.is_some() {
        return Err(err(StatusCode::BAD_REQUEST, "rust_bin requires rust_build"));
    }
    if !deploy_script.is_empty() {
        if !site_owner_is_admin(&state.db, id).await {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Only sites owned by an administrator can have a deploy script",
            ));
        }
        is_safe_shell_command(deploy_script)
            .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    }
    // This PUT replaces the whole config, so an omitted tick is no tick.
    let script_as_root = !deploy_script.is_empty() && body.script_as_root.unwrap_or(false);
    if script_as_root && claims.role != "admin" {
        return Err(err(StatusCode::FORBIDDEN, "Only an administrator can run a deploy script as root"));
    }
    let auto_deploy = body.auto_deploy.unwrap_or(false);
    let keep_releases = body.keep_releases.unwrap_or(5).clamp(2, 20);
    let webhook_secret = Uuid::new_v4().to_string().replace('-', "");
    // Only used on first INSERT — ON CONFLICT's DO UPDATE never touches this
    // column, so an existing config keeps its original secret (this mirrors
    // the pre-encryption behavior exactly; see the decrypt-what-came-back
    // below rather than trusting this local value for the returned struct).
    let encrypted_webhook_secret = crate::services::secrets_crypto::encrypt_credential(
        &webhook_secret,
        &state.config.jwt_secret,
    )
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    let mut config: DeployConfig = sqlx::query_as(
        "INSERT INTO deploy_configs (site_id, repo_url, branch, deploy_script, auto_deploy, webhook_secret, atomic_deploy, keep_releases, script_as_root, rust_build, rust_bin) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (site_id) DO UPDATE SET rust_build = EXCLUDED.rust_build, rust_bin = EXCLUDED.rust_bin, \
         repo_url = $2, branch = $3, deploy_script = $4, auto_deploy = $5, atomic_deploy = $7, keep_releases = $8, script_as_root = $9, updated_at = NOW() \
         RETURNING *",
    )
    .bind(id)
    .bind(body.repo_url.trim())
    .bind(branch)
    .bind(deploy_script)
    .bind(auto_deploy)
    .bind(&encrypted_webhook_secret)
    .bind(atomic_deploy)
    .bind(keep_releases)
    .bind(script_as_root)
    .bind(body.rust_build)
    .bind(&body.rust_bin)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("set config", e))?;

    // Decrypt whatever the row actually holds (freshly written on an INSERT,
    // or the pre-existing secret on an update-conflict) rather than assuming
    // the freshly-generated value above was ever stored.
    config.webhook_secret = crate::services::secrets_crypto::decrypt_credential_or_legacy(
        &config.webhook_secret,
        &state.config.jwt_secret,
    );

    tracing::info!("Deploy config set for {domain}");
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "deploy.config",
        Some("deploy"), Some(&domain), Some(&body.repo_url), None, claims.key_id,
    ).await;

    Ok(Json(config))
}

/// DELETE /api/sites/{id}/deploy — Remove deploy config.
pub async fn remove_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    get_site(&state, id, &claims).await?;

    sqlx::query("DELETE FROM deploy_configs WHERE site_id = $1")
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("remove config", e))?;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/sites/{id}/deploy/trigger — Trigger a deployment (async with SSE).
pub async fn trigger(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    // An open critical/major incident of this site's own monitor blocks the deploy
    if crate::helpers::site_has_open_incident(&state.db, id).await {
        return Err(err(StatusCode::CONFLICT,
            "Deploy blocked: active critical/major incident in progress. Resolve the incident first."));
    }

    // The same rule the webhook path below already follows: this clones a repository into
    // the site's webroot and runs its build script on whichever host it is handed.
    // The webhook was fixed because it has no caller to take a host from; this one had a
    // caller, took the host from them, and was left as it was. Both need the site's own row.
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let config: DeployConfig = sqlx::query_as(&format!(
        "SELECT d.*, s.server_id AS build_server, s.user_id AS build_owner \
         FROM deploy_configs d JOIN sites s ON d.site_id = s.id WHERE {}",
        crate::helpers::SITE_CALLER_PREDICATE,
    ))
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("trigger", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "No deploy config found"))?;

    let agent = if config.rust_build {
        rust_build::preflight(&state.db, &config, &domain).await?;
        crate::helpers::agent_for_site_server(&state, config.build_server, &domain).await?
    } else { agent };
    let deploy_id = Uuid::new_v4();

    crate::helpers::register_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        deploy_id,
        claims.sub,
        32,
    );

    let logs = state.provision_logs.clone();
    let db = state.db.clone();
    let user_id = claims.sub;
    let email = claims.email.clone();
    let domain_clone = domain.clone();
    let key_id = claims.key_id;

    tokio::spawn(async move {
        let emit = |step: &str, label: &str, status: &str, msg: Option<String>| {
            let ev = ProvisionStep {
                step: step.into(), label: label.into(), status: status.into(), message: msg,
            };
            if let Ok(mut map) = logs.lock() {
                if let Some((history, tx, _)) = map.get_mut(&deploy_id) {
                    history.push(ev.clone());
                    let _ = tx.send(ev);
                }
            }
        };

        emit("deploy", "Running deployment", "in_progress", None);

        match execute_deploy(&db, &agent, id, &domain_clone, &config, "manual").await {
            Ok(log) => {
                let ok = log.status == "success";
                emit("deploy", "Running deployment", if ok { "done" } else { "error" },
                    log.output.as_ref().map(|o| o.chars().take(500).collect()));
                emit("complete",
                    if ok { "Deployment complete" } else { "Deployment failed" },
                    if ok { "done" } else { "error" }, None);

                activity::log_activity(
                    &db, user_id, &email, "deploy.trigger",
                    Some("deploy"), Some(&domain_clone), log.commit_hash.as_deref(), Some(&log.status), key_id,
                ).await;
            }
            Err((_status, body)) => {
                let msg = body.0.get("error").and_then(|v| v.as_str())
                    .unwrap_or("Unknown error").to_string();
                emit("deploy", "Running deployment", "error", Some(msg));
                emit("complete", "Deployment failed", "error", None);
            }
        }

        tokio::time::sleep(Duration::from_secs(60)).await;
        logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&deploy_id);
    });

    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({
        "deploy_id": deploy_id,
        "message": "Deployment started",
    }))))
}

/// POST /api/sites/{id}/deploy/keygen — Generate deploy key.
pub async fn keygen(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let result = agent
        .post("/deploy/keygen", Some(serde_json::json!({ "domain": domain })))
        .await
        .map_err(|e| agent_error("Deploy key generation", e))?;

    let public_key = result.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
    let key_path = result.get("key_path").and_then(|v| v.as_str()).unwrap_or("");

    // Store in deploy config
    sqlx::query(
        "UPDATE deploy_configs SET deploy_key_public = $1, deploy_key_path = $2, updated_at = NOW() WHERE site_id = $3",
    )
    .bind(public_key)
    .bind(key_path)
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("keygen", e))?;

    Ok(Json(serde_json::json!({
        "public_key": public_key,
    })))
}

/// GET /api/sites/{id}/deploy/logs — List deploy logs.
pub async fn logs(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(params): Query<LogsQuery>,
) -> Result<Json<Vec<DeployLog>>, ApiError> {
    get_site(&state, id, &claims).await?;

    let (limit, offset) = paginate(params.limit, params.offset);

    let logs: Vec<DeployLog> = sqlx::query_as(
        "SELECT * FROM deploy_logs WHERE site_id = $1 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
    )
    .bind(id)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("logs", e))?;

    Ok(Json(logs))
}

/// POST /api/webhooks/deploy/{site_id}/{secret} — Webhook endpoint (no auth).
pub async fn webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((site_id, secret)): Path<(Uuid, String)>,
    body: Body,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Validate Content-Type
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.is_empty() && !content_type.contains("application/json") {
        return Err(err(StatusCode::BAD_REQUEST, "Content-Type must be application/json"));
    }

    // Rate limit: max 10 attempts per site per hour
    {
        let mut attempts = state.webhook_attempts.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let entry = attempts.entry(site_id).or_insert((0, now));
        if now.duration_since(entry.1).as_secs() >= 3600 {
            // Window expired, reset
            *entry = (0, now);
        }
        if entry.0 >= crate::routes::WEBHOOK_ATTEMPT_LIMIT {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded. Try again later."));
        }
    }

    // Fetch the deploy config by site_id only (we'll compare the secret in constant time)
    let config: DeployConfig = sqlx::query_as(
        "SELECT d.*, s.server_id AS build_server, s.user_id AS build_owner \
         FROM deploy_configs d JOIN sites s ON d.site_id = s.id WHERE site_id = $1 AND auto_deploy = true",
    )
    .bind(site_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("webhook", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Invalid webhook"))?;

    let stored_secret = crate::services::secrets_crypto::decrypt_credential_or_legacy(
        &config.webhook_secret,
        &state.config.jwt_secret,
    );

    // Constant-time secret comparison using subtle crate
    use subtle::ConstantTimeEq;
    if secret.as_bytes().ct_eq(stored_secret.as_bytes()).unwrap_u8() != 1 {
        // Record failed attempt
        {
            let mut attempts = state.webhook_attempts.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let entry = attempts.entry(site_id).or_insert((0, now));
            if now.duration_since(entry.1).as_secs() >= 3600 {
                *entry = (1, now);
            } else {
                entry.0 += 1;
            }
        }
        return Err(err(StatusCode::NOT_FOUND, "Invalid webhook"));
    }

    // Keep legacy (including empty-body) hooks untouched. Only buffer an
    // authenticated Rust delivery, and bound it like Axum's JSON extractor.
    if config.rust_build {
        let bytes = axum::body::to_bytes(body, 2 * 1024 * 1024).await
            .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid or oversized webhook body"))?;
        if !rust_build::matches_push(&headers, &bytes, &config.branch) {
            return Ok(Json(serde_json::json!({
                "ok": false, "message": "Ignored: expected a push to the configured branch"
            })));
        }
    }

    // Get domain AND the server the site lives on. `sites.server_id` is NOT NULL
    // (20260319000000_multi_server.sql:76), so the row always names its machine.
    let site_row: Option<(String, uuid::Uuid)> =
        sqlx::query_as("SELECT domain, server_id FROM sites WHERE id = $1")
            .bind(site_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("webhook", e))?;

    let (domain, site_server_id) = match site_row {
        Some((d, s)) => (d, Some(s)),
        None => (String::new(), None),
    };

    // An open critical/major incident of this site's own monitor skips the webhook deploy
    if crate::helpers::site_has_open_incident(&state.db, site_id).await {
        tracing::warn!("Deploy blocked for {domain}: active incident in progress");
        return Ok(Json(serde_json::json!({ "ok": false, "message": "Deploy skipped: active incident" })));
    }

    if config.rust_build {
        rust_build::preflight(&state.db, &config, &domain).await?;
    }
    // Resolve the agent for the server this SITE lives on. A webhook has no
    // authenticated caller and therefore no `ServerScope`, which is why this
    // used to take the local agent — but the site row names its server, and
    // deploying a remote tenant's site onto the panel host writes their files
    // and their vhost on the wrong machine.
    let site_server_id = match site_server_id {
        Some(s) => s,
        None => return Err(err(StatusCode::NOT_FOUND, "Invalid webhook")),
    };
    let agent = match state.agents.for_server(site_server_id).await {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(
                "Webhook deploy for {domain} refused: its server {site_server_id} is \
                 unreachable ({e}) — refusing to deploy on a different host"
            );
            return Err(err(StatusCode::BAD_GATEWAY, "Deploy target server is unreachable"));
        }
    };

    // Execute deploy in background (webhook should return quickly)
    let db = state.db.clone();
    let domain_clone = domain.clone();
    tokio::spawn(async move {
        if let Err((status, _)) = execute_deploy(&db, &agent, site_id, &domain_clone, &config, "webhook").await {
            tracing::error!(%site_id, %status, "Webhook deployment could not be recorded");
        }
    });

    Ok(Json(serde_json::json!({ "ok": true, "message": "Deployment triggered" })))
}

/// Execute a deployment: git clone/pull + run script.
async fn execute_deploy(
    db: &sqlx::PgPool,
    agent: &AgentHandle,
    site_id: Uuid,
    domain: &str,
    config: &DeployConfig,
    triggered_by: &str,
) -> Result<DeployLog, ApiError> {
    // Pre-deploy backup: snapshot before deploying (best-effort, don't block deploy on failure)
    let _ = agent.post_long(
        &format!("/backups/{}/create", domain),
        Some(serde_json::json!({"reason": "pre-deploy"})),
        crate::services::agent::BACKUP_OP_TIMEOUT_SECS,
    ).await;
    tracing::info!("Pre-deploy backup requested for {domain}");

    // A script saved before this rule existed (or by an owner who has since been
    // demoted) must not run as root either: the check at save time is not enough.
    let script_blocked = !config.deploy_script.is_empty() && !site_owner_is_admin(db, site_id).await;
    let deploy_script: Option<&String> = if config.deploy_script.is_empty() || script_blocked {
        None
    } else {
        Some(&config.deploy_script)
    };
    if script_blocked {
        tracing::warn!("Deploy script for {domain} skipped: the site is not owned by an administrator");
    }
    // `deploy_script` is already None unless an administrator owns the site.
    let script_as_root = config.script_as_root && deploy_script.is_some();

    let mut agent_body = serde_json::json!({
        "domain": domain,
        "repo_url": config.repo_url,
        "branch": config.branch,
        "deploy_script": deploy_script,
        "script_as_root": script_as_root,
        "key_path": config.deploy_key_path,
    });
    if config.atomic_deploy {
        agent_body["keep_releases"] = config.keep_releases.into();
    }
    let result = if config.rust_build {
        // Never retry on /deploy/atomic: old agents could activate unbuilt code.
        rust_build::dispatch(db, agent, domain, config, agent_body).await
    } else if config.atomic_deploy {
        let site_meta: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT runtime, php_preset FROM sites WHERE id = $1",
        )
        .bind(site_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
        if let Some((ref rt, ref preset)) = site_meta
            && (rt == "rust" || (rt == "php" && preset.as_deref() == Some("laravel")))
        {
            agent_body["shared_dirs"] = serde_json::json!(["storage", ".env"]);
        }
        agent
            .post("/deploy/atomic", Some(agent_body))
            .await
            .map_err(|e| agent_error("Atomic deploy execution", e))
    } else {
        agent
            .post("/deploy/run", Some(agent_body))
            .await
            .map_err(|e| agent_error("Deploy execution", e))
    };
    // Rust policy/transport refusals have no agent report, but still need a
    // failed log, last_status and notification on both background paths.
    let result = match result {
        Ok(result) => result,
        Err((status, body)) if config.rust_build => {
            tracing::warn!(%site_id, %status, "Rust build refused or agent unavailable");
            serde_json::json!({"success": false, "output": body.0["error"]})
        }
        Err(e) => return Err(e),
    };

    let success = result.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let blocked_note = if script_blocked {
        "==> Deploy script NOT run: only sites owned by an administrator may have one.\n"
    } else {
        ""
    };
    let output_owned = format!("{blocked_note}{}", result.get("output").and_then(|v| v.as_str()).unwrap_or(""));
    let output = output_owned.as_str();
    let commit_hash = result.get("commit_hash").and_then(|v| v.as_str());
    let duration_ms = result.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(0) as i32;
    let status = if success { "success" } else { "failed" };

    // GAP 26: Auto-rollback on failed deploy — restore from most recent pre-deploy backup
    // A staged Rust failure leaves the live release in place. Restoring an
    // unrelated backup here would overwrite that good release and shared data.
    if !success && !config.rust_build {
        let latest_backup: Option<(String,)> = sqlx::query_as(
            "SELECT filename FROM backups WHERE site_id = $1 ORDER BY created_at DESC LIMIT 1"
        )
        .bind(site_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();

        if let Some((filename,)) = latest_backup {
            // Validate filename has no path separators or traversal
            if filename.contains('/') || filename.contains("..") || filename.contains('\0') {
                tracing::warn!("Auto-rollback: suspicious backup filename '{filename}' for {domain}, skipping");
            } else {
                let restore_path = format!("/backups/{}/restore/{}", domain, filename);
                match agent.post_long(&restore_path, None::<serde_json::Value>, crate::services::agent::BACKUP_OP_TIMEOUT_SECS).await {
                    Ok(_) => tracing::info!("Auto-rollback: restored {filename} for {domain} after failed deploy"),
                    Err(e) => tracing::warn!("Auto-rollback failed for {domain}: {e}"),
                }
            }
        } else {
            tracing::warn!("Auto-rollback: no backup found for {domain}, skipping restore");
        }
    }

    // GAP 56: Auto-run database migrations for Laravel sites after successful deploy
    if success && !config.rust_build {
        let site_preset: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT php_preset FROM sites WHERE id = $1"
        )
        .bind(site_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();

        if let Some((Some(preset),)) = site_preset {
            if preset == "laravel" && crate::routes::is_valid_domain(&domain) {
                match agent.post(
                    &format!("/sites/{domain}/laravel-migrate"),
                    None,
                ).await {
                    Ok(_) => tracing::info!("Post-deploy: Laravel migrations run for {domain}"),
                    Err(e) => tracing::warn!("Post-deploy: Laravel migrations failed for {domain}: {e}"),
                }
            }
        }
    }

    // GAP 37: Post-deploy cache invalidation — clear nginx fastcgi cache for the domain
    if success {
        let _ = agent.post(
            "/diagnostics/fix",
            Some(serde_json::json!({ "fix_id": format!("clean-cache:{domain}") })),
        ).await;
        tracing::info!("Post-deploy cache invalidation requested for {domain}");
    }

    // Post-deploy health check: verify site is responding after successful deploy
    if success {
        let ssl_enabled: Option<(bool,)> = sqlx::query_as(
            "SELECT ssl_enabled FROM sites WHERE id = $1"
        ).bind(site_id).fetch_optional(db).await
            .map_err(|e| internal_error("deploy ssl check", e))?;
        let use_ssl = ssl_enabled.map(|(s,)| s).unwrap_or(false);

        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let check_url = if use_ssl { format!("https://{}", domain) } else { format!("http://{}", domain) };
        if let Ok(client) = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(10))
            .build()
        {
            match client.get(&check_url).send().await {
                Ok(resp) => {
                    let status_code = resp.status().as_u16();
                    if status_code >= 500 {
                        tracing::warn!("Post-deploy health check FAILED for {domain}: HTTP {status_code}");
                        let user_id_opt: Option<uuid::Uuid> = sqlx::query_scalar("SELECT user_id FROM sites WHERE id = $1")
                            .bind(site_id).fetch_optional(db).await
                            .map_err(|e| internal_error("deploy health check user lookup", e))?;
                        notifications::notify_panel(db, user_id_opt,
                            &format!("Deploy warning: {} returning HTTP {}", domain, status_code),
                            &format!("Deploy succeeded but the site is returning HTTP {}. Check your application logs.", status_code),
                            "warning", "deploy", Some(&format!("/sites/{site_id}"))).await;
                    } else {
                        tracing::info!("Post-deploy health check OK for {domain}: HTTP {status_code}");
                    }
                }
                Err(e) => {
                    tracing::warn!("Post-deploy health check FAILED for {domain}: {e}");
                    let user_id_opt: Option<uuid::Uuid> = sqlx::query_scalar("SELECT user_id FROM sites WHERE id = $1")
                        .bind(site_id).fetch_optional(db).await
                        .map_err(|e| internal_error("deploy health check user lookup", e))?;
                    notifications::notify_panel(db, user_id_opt,
                        &format!("Deploy warning: {} unreachable", domain),
                        &format!("Deploy succeeded but the site is not responding: {}", e),
                        "warning", "deploy", Some(&format!("/sites/{site_id}"))).await;
                }
            }
        }
    }

    // GAP 5: Auto-inject secrets from linked vault after successful deploy
    if success {
        let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_default();
        if !jwt_secret.is_empty() {
            // The vault is NOT encrypted under the JWT secret — it is encrypted
            // under the key derived from it. Every writer goes through the
            // derivation in `routes::secrets`, and so does the manual "Inject"
            // button beside it, which runs this same query against the same
            // rows and PUTs the same body to the same agent route. This path
            // passed the raw JWT secret instead, so every decrypt returned Err.
            //
            // Nothing could report that. AES-GCM authenticates, so a wrong key
            // cannot yield garbage — it yields an error, which `if let Ok` threw
            // away; `env_pairs` then stayed empty, and the agent call and the
            // only log line both sit inside `if !env_pairs.is_empty()`. A
            // feature on the README, in FEATURES.md, in the guide and behind a
            // UI checkbox was inert and silent at the same time.
            // Read path — `decrypt_vault` tries every source the value could have
            // been written under. Deriving ONE source and handing it to
            // `secrets_crypto::decrypt` is the shape that made adding
            // SECRETS_ENCRYPTION_KEY strand every vault secret; this call site
            // already carries the scar tissue from the last time it read with the
            // wrong key and could not say so.

            let inject_rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT s.key, s.encrypted_value FROM secrets s \
                 JOIN secret_vaults v ON v.id = s.vault_id AND v.site_id = $1 \
                 WHERE s.auto_inject = TRUE"
            )
            .bind(site_id)
            .fetch_all(db).await.unwrap_or_default();

            if !inject_rows.is_empty() {
                let mut env_pairs = Vec::new();
                let mut undecryptable = 0usize;
                for (key, encrypted_value) in &inject_rows {
                    match crate::services::secrets_crypto::decrypt_vault(encrypted_value, &jwt_secret) {
                        Ok(value) => {
                            env_pairs.push(serde_json::json!({ "key": key, "value": value }));
                        }
                        // The NAME is enough to act on; never the ciphertext and
                        // never the key. Skipping quietly is what hid the wrong
                        // key material here for four months.
                        Err(e) => {
                            undecryptable += 1;
                            tracing::warn!("Auto-inject: could not decrypt secret {key} for {domain}: {e}");
                        }
                    }
                }
                if !env_pairs.is_empty() {
                    let body = serde_json::json!({ "vars": env_pairs });
                    match agent.put(&format!("/nginx/env/{domain}"), body).await {
                        Ok(_) => tracing::info!(
                            "Auto-injected {} secrets into {domain} after deploy", env_pairs.len()
                        ),
                        Err(e) => tracing::warn!(
                            "Auto-inject: the agent refused the env write for {domain}: {e}"
                        ),
                    }
                } else if undecryptable > 0 {
                    tracing::warn!(
                        "Auto-inject: all {undecryptable} auto-inject secrets for {domain} \
                         failed to decrypt — nothing was injected"
                    );
                }
            }
        }
    }

    // Record log
    let log: DeployLog = sqlx::query_as(
        "INSERT INTO deploy_logs (site_id, commit_hash, status, output, triggered_by, duration_ms) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
    )
    .bind(site_id)
    .bind(commit_hash)
    .bind(status)
    .bind(output)
    .bind(triggered_by)
    .bind(duration_ms)
    .fetch_one(db)
    .await
    .map_err(|e| internal_error("webhook", e))?;

    // Update deploy config status
    sqlx::query(
        "UPDATE deploy_configs SET last_deploy = NOW(), last_status = $1, updated_at = NOW() WHERE site_id = $2",
    )
    .bind(status)
    .bind(site_id)
    .execute(db)
    .await
    .ok();

    tracing::info!("Deploy {status} for {domain} (commit: {:?}, trigger: {triggered_by})", commit_hash);

    // Panel notification center
    let user_id: Option<uuid::Uuid> = sqlx::query_scalar("SELECT user_id FROM sites WHERE id = $1")
        .bind(site_id).fetch_optional(db).await
        .map_err(|e| internal_error("deploy notification user lookup", e))?;
    if success {
        notifications::notify_panel(db, user_id, &format!("Deploy complete: {}", domain), "Site deployment completed successfully", "info", "deploy", Some(&format!("/sites/{site_id}"))).await;
    } else {
        notifications::notify_panel(db, user_id, &format!("Deploy failed: {}", domain), output, "critical", "deploy", Some(&format!("/sites/{site_id}"))).await;
    }

    Ok(log)
}

/// GET /api/sites/{id}/deploy/releases — List releases for atomic deploy site.
pub async fn list_releases(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<ReleaseInfo>>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let result = agent
        .get(&format!("/deploy/releases/{domain}"))
        .await
        .map_err(|e| agent_error("List releases", e))?;

    let releases: Vec<ReleaseInfo> = serde_json::from_value(result)
        .unwrap_or_default();

    Ok(Json(releases))
}

/// POST /api/sites/{id}/deploy/rollback/{release_id} — Rollback to a specific release.
pub async fn rollback_release(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, release_id)): Path<(Uuid, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;

    let result = agent
        .post("/deploy/activate", Some(serde_json::json!({
            "domain": domain,
            "release_id": release_id,
        })))
        .await
        .map_err(|e| agent_error("Rollback release", e))?;

    // Record rollback in deploy logs
    sqlx::query(
        "INSERT INTO deploy_logs (site_id, commit_hash, status, output, triggered_by, duration_ms) \
         VALUES ($1, $2, 'success', $3, 'rollback', 0)",
    )
    .bind(id)
    .bind(&release_id)
    .bind(format!("Rolled back to release {release_id}"))
    .execute(&state.db)
    .await
    .ok();

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "deploy.rollback",
        Some("deploy"), Some(&domain), Some(&release_id), Some("success"), claims.key_id,
    ).await;

    // Reload nginx to pick up any config changes
    let _ = agent.post("/nginx/reload", None::<serde_json::Value>).await;

    Ok(Json(result))
}

#[derive(serde::Deserialize)]
pub struct UploadReleaseQuery {
    pub commit: Option<String>,
    pub shared_dirs: Option<String>,
    #[serde(default)]
    pub migrate: bool,
}

/// POST /api/sites/{id}/deploy/upload — Stream a prebuilt `.tar.gz` release archive
/// directly to the site's agent and activate it atomically.
pub async fn upload_release(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(query): Query<UploadReleaseQuery>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<DeployLog>, ApiError> {
    if crate::services::security_hardening::is_locked_down(&state.db).await {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }

    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;
    if crate::helpers::site_has_open_incident(&state.db, id).await {
        return Err(err(
            StatusCode::CONFLICT,
            "Deploy blocked: active critical/major incident in progress. Resolve the incident first.",
        ));
    }

    let (runtime, app_command, ssl_enabled): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT runtime, app_command, ssl_enabled FROM sites WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("upload release site lookup", e))?;

    let keep_releases: i32 = sqlx::query_scalar(
        "SELECT keep_releases FROM deploy_configs WHERE site_id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or(5)
    .clamp(2, 20);

    let mut qs = vec![
        format!("runtime={}", urlencoding::encode(&runtime)),
        format!("keep_releases={keep_releases}"),
    ];
    if let Some(c) = query.commit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("commit={}", urlencoding::encode(c)));
    }
    if let Some(cmd) = app_command.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("app_command={}", urlencoding::encode(cmd)));
    }
    if let Some(sd) = query.shared_dirs.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("shared_dirs={}", urlencoding::encode(sd)));
    }
    if query.migrate {
        qs.push("migrate=true".to_string());
    }
    let agent_path = format!("/deploy/upload/{domain}?{}", qs.join("&"));

    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("application/gzip");

    let result = agent
        .post_stream(&agent_path, body, content_type, crate::services::agent::DB_RESTORE_TIMEOUT_SECS)
        .await
        .map_err(|e| agent_error("Release upload deploy", e))?;

    let success = result.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    let output = result.get("output").and_then(|v| v.as_str()).unwrap_or("");
    let commit_hash = result.get("commit_hash").and_then(|v| v.as_str());
    let duration_ms = result.get("duration_ms").and_then(|v| v.as_u64()).unwrap_or(0) as i32;
    let status = if success { "success" } else { "failed" };

    let log: DeployLog = sqlx::query_as(
        "INSERT INTO deploy_logs (site_id, commit_hash, status, output, triggered_by, duration_ms) \
         VALUES ($1, $2, $3, $4, 'upload', $5) RETURNING *",
    )
    .bind(id)
    .bind(commit_hash)
    .bind(status)
    .bind(output)
    .bind(duration_ms)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("upload release log", e))?;

    sqlx::query(
        "UPDATE deploy_configs SET last_deploy = NOW(), last_status = $1, updated_at = NOW() WHERE site_id = $2",
    )
    .bind(status)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "deploy.upload",
        Some("deploy"),
        Some(&domain),
        commit_hash,
        Some(status),
        claims.key_id,
    )
    .await;

    if success {
        notifications::notify_panel(
            &state.db,
            Some(claims.sub),
            &format!("Release deployed: {domain}"),
            "Uploaded release archive activated successfully",
            "info",
            "deploy",
            Some(&format!("/sites/{id}")),
        )
        .await;
        // Non-blocking post-deploy health check.
        let db = state.db.clone();
        let check_domain = domain.clone();
        let uid = claims.sub;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let check_url = if ssl_enabled {
                format!("https://{check_domain}")
            } else {
                format!("http://{check_domain}")
            };
            if let Ok(client) = reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(Duration::from_secs(10))
                .build()
                && let Ok(resp) = client.get(&check_url).send().await
            {
                let code = resp.status().as_u16();
                if code >= 500 {
                    notifications::notify_panel(
                        &db,
                        Some(uid),
                        &format!("Deploy warning: {check_domain} returning HTTP {code}"),
                        "Uploaded release activated, but the site returned a 5xx response. Check app logs.",
                        "warning",
                        "deploy",
                        Some(&format!("/sites/{id}")),
                    )
                    .await;
                }
            }
        });
    } else {
        notifications::notify_panel(
            &state.db,
            Some(claims.sub),
            &format!("Release deploy failed: {domain}"),
            output,
            "critical",
            "deploy",
            Some(&format!("/sites/{id}")),
        )
        .await;
    }

    Ok(Json(log))
}

#[cfg(test)]
mod tests;
