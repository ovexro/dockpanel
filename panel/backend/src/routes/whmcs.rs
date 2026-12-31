use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::Deserialize;

use argon2::{Argon2, PasswordHasher};

use crate::auth::AuthUser;
use crate::error::{internal_error, err, require_admin, ApiError};
use crate::services::activity;
use crate::AppState;

// ─── WHMCS Configuration ───────────────────────────────────────

#[derive(Deserialize)]
pub struct WhmcsConfigRequest {
    pub api_url: String,
    pub api_identifier: String,
    pub api_secret: String,
    pub auto_provision: Option<bool>,
    pub auto_suspend: Option<bool>,
    pub auto_terminate: Option<bool>,
}

/// GET /api/whmcs/config — Get WHMCS integration configuration.
pub async fn get_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let config: Option<(String, String, bool, bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT api_url, api_identifier, auto_provision, auto_suspend, auto_terminate, webhook_secret \
         FROM whmcs_config LIMIT 1"
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("whmcs config", e))?;

    match config {
        Some((url, ident, prov, susp, term, webhook)) => {
            // Mask API identifier (show only first 4 + last 4 chars)
            let masked_ident = if ident.len() > 8 {
                let head: String = ident.chars().take(4).collect();
                let tail: Vec<char> = ident.chars().rev().take(4).collect();
                format!("{head}...{}", tail.into_iter().rev().collect::<String>())
            } else {
                "*".repeat(ident.len())
            };
            // Integrations.tsx builds the webhook URL to paste into WHMCS from
            // this field on every load, so it must decrypt, not stay masked.
            let webhook = webhook.map(|w| {
                crate::services::secrets_crypto::decrypt_credential_or_legacy(&w, &state.config.jwt_secret)
            });
            Ok(Json(serde_json::json!({
                "configured": true,
                "api_url": url,
                "api_identifier": masked_ident,
                "auto_provision": prov,
                "auto_suspend": susp,
                "auto_terminate": term,
                "webhook_secret": webhook,
            })))
        }
        None => Ok(Json(serde_json::json!({ "configured": false }))),
    }
}

/// PUT /api/whmcs/config — Configure WHMCS integration.
pub async fn update_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: axum::http::HeaderMap,
    Json(body): Json<WhmcsConfigRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    if body.api_url.is_empty() || body.api_url.len() > 512 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid API URL"));
    }
    if body.api_identifier.is_empty() || body.api_identifier.len() > 255 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid API identifier"));
    }
    if body.api_secret.is_empty() || body.api_secret.len() > 1024 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid API secret"));
    }

    // Encrypt the API secret
    let encrypted_secret = crate::services::secrets_crypto::encrypt_credential(&body.api_secret, &state.config.jwt_secret)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    // An omitted flag means "leave it as it is", not "true"; and the webhook
    // secret an operator has already wired into WHMCS must survive a save.
    //
    // The panel's own WHMCS form posts only the three API fields, so a save that
    // defaulted the flags would silently re-enable billing-driven suspension for
    // an operator who had turned it off through the API. A setting that will not
    // stay set is worse than one that does not exist, and it would make the
    // `auto_suspend` gate on the webhook's suspend/unsuspend arms unreliable in
    // exactly the case it was added for.
    //
    // ⚠ Both halves of that reasoning were UNOBSERVABLE until now, and the note
    // that used to stand here described the reset as something operators had
    // seen. They had not: the statement below could never execute (no arbiter
    // matched its ON CONFLICT target), so no save ever succeeded and no row ever
    // existed. `20260809120000_whmcs_config_singleton.sql` supplies the missing
    // constraint; this read is what makes the first real save preserve rather
    // than clobber.
    //
    // The read is REQUIRED to succeed. Falling back to defaults when the
    // database is merely unreachable would reintroduce the clobber it exists to
    // prevent, at the one moment we cannot tell a fresh install from a blip.
    let current: Option<(bool, bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT auto_provision, auto_suspend, auto_terminate, webhook_secret \
         FROM whmcs_config LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("read current whmcs config", e))?;

    let (cur_provision, cur_suspend, cur_terminate, cur_secret) = match current {
        Some((p, s, t, secret)) => (p, s, t, secret),
        None => (true, true, false, None),
    };
    // The column now holds ciphertext; decrypt what "already have one" reads
    // back so the preserve-vs-mint decision below compares plaintext, and so
    // an operator's already-configured WHMCS hook keeps matching.
    let cur_secret = cur_secret
        .map(|s| crate::services::secrets_crypto::decrypt_credential_or_legacy(&s, &state.config.jwt_secret));

    // Mint a webhook secret only when there is not one already. Regenerating it
    // on every save would silently break the hook the operator had configured in
    // WHMCS — and the old statement did exactly that in its VALUES list while
    // omitting the column from its DO UPDATE SET, so it would have returned a
    // secret it never stored.
    let webhook_secret =
        cur_secret.unwrap_or_else(|| uuid::Uuid::new_v4().to_string().replace('-', ""));
    let encrypted_webhook_secret = crate::services::secrets_crypto::encrypt_credential(
        &webhook_secret,
        &state.config.jwt_secret,
    )
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Encryption failed: {e}")))?;

    sqlx::query(
        "INSERT INTO whmcs_config (id, api_url, api_identifier, api_secret_encrypted, auto_provision, auto_suspend, auto_terminate, webhook_secret) \
         VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT ((true)) DO UPDATE SET \
         api_url = $1, api_identifier = $2, api_secret_encrypted = $3, \
         auto_provision = $4, auto_suspend = $5, auto_terminate = $6, \
         webhook_secret = $7, updated_at = NOW()"
    )
    .bind(&body.api_url)
    .bind(&body.api_identifier)
    .bind(&encrypted_secret)
    .bind(body.auto_provision.unwrap_or(cur_provision))
    .bind(body.auto_suspend.unwrap_or(cur_suspend))
    .bind(body.auto_terminate.unwrap_or(cur_terminate))
    .bind(&encrypted_webhook_secret)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("save whmcs config", e))?;

    let ip = crate::routes::client_ip(&headers);

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "whmcs.configured",
        Some("settings"), None, None, ip.as_deref(), claims.key_id,
    ).await;

    crate::services::security_hardening::audit_log(
        &state.db, "whmcs.configured", Some(&claims.email), ip.as_deref(),
        Some("settings"), None, None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true, "webhook_secret": webhook_secret })))
}

/// DELETE /api/whmcs/config — Remove WHMCS integration.
pub async fn delete_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    sqlx::query("DELETE FROM whmcs_config").execute(&state.db).await.ok();

    let ip = crate::routes::client_ip(&headers);

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "whmcs.removed",
        Some("settings"), None, None, ip.as_deref(), claims.key_id,
    ).await;

    crate::services::security_hardening::audit_log(
        &state.db, "whmcs.removed", Some(&claims.email), ip.as_deref(),
        Some("settings"), None, None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

// ─── WHMCS Webhook Receiver ───────────────────────────────────

#[derive(Deserialize)]
pub struct WhmcsWebhookPayload {
    pub action: String,
    pub service_id: Option<i32>,
    pub client_email: Option<String>,
    pub domain: Option<String>,
    pub plan: Option<String>,
    pub secret: Option<String>,
}

/// The secret may also arrive in the query string.
///
/// The panel has always PRINTED the hook URL with the secret as a query
/// parameter (`Integrations.tsx`), but this handler only ever read it from the
/// JSON body — so the address the operator was told to paste into WHMCS
/// authenticated nothing and answered 401. Accepting both makes the advertised
/// URL work without dropping the body form, which is what a caller that can
/// shape its own payload should still prefer.
#[derive(Deserialize)]
pub struct WhmcsWebhookQuery {
    pub secret: Option<String>,
}

/// POST /api/whmcs/webhook — Receive provisioning hooks from WHMCS.
///
/// ⚠ `Json` consumes the request body, so it must stay LAST in this argument
/// list; `Query` has to precede it.
pub async fn webhook(
    State(state): State<AppState>,
    Query(q): Query<WhmcsWebhookQuery>,
    Json(body): Json<WhmcsWebhookPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Verify webhook secret
    let config: Option<(Option<String>, bool, bool, bool)> = sqlx::query_as(
        "SELECT webhook_secret, auto_provision, auto_suspend, auto_terminate FROM whmcs_config LIMIT 1"
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("whmcs webhook", e))?;

    let (secret, auto_provision, auto_suspend, auto_terminate) = config
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "WHMCS not configured"))?;
    let secret = secret.map(|s| {
        crate::services::secrets_crypto::decrypt_credential_or_legacy(&s, &state.config.jwt_secret)
    });

    match secret {
        Some(ref expected) => {
            // Body first, query string second — see `WhmcsWebhookQuery`.
            let provided = body
                .secret
                .as_deref()
                .or(q.secret.as_deref())
                .unwrap_or("");
            // Constant-time comparison to prevent timing attacks
            use subtle::ConstantTimeEq;
            if provided.as_bytes().ct_eq(expected.as_bytes()).unwrap_u8() != 1 {
                return Err(err(StatusCode::UNAUTHORIZED, "Invalid webhook secret"));
            }
        }
        None => {
            // Reject webhooks when no secret is configured (prevents open-access window)
            return Err(err(StatusCode::UNAUTHORIZED, "Webhook secret not configured"));
        }
    }

    let service_id = body.service_id.unwrap_or(0);

    match body.action.as_str() {
        "provision" | "CreateAccount" if auto_provision => {
            // The account and the service mapping; the site itself is created
            // in the panel. Incomplete requests are refused: a missing address
            // used to make an account for a made-up one (GH #263).
            let email = body
                .client_email
                .as_deref()
                .map(str::trim)
                .filter(|e| e.contains('@'))
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "client_email is required"))?;
            if service_id <= 0 {
                return Err(err(StatusCode::BAD_REQUEST, "service_id is required"));
            }

            // Check if user already exists
            let existing: Option<(uuid::Uuid,)> = sqlx::query_as(
                crate::helpers::USER_ID_BY_EMAIL
            )
            .bind(email)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("whmcs provision", e))?;

            let user_id = if let Some((uid,)) = existing {
                uid
            } else {
                // Create user with random password (they'll use password reset)
                let temp_pass = uuid::Uuid::new_v4().to_string();
                let salt = argon2::password_hash::SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
                let hash = Argon2::default()
                    .hash_password(temp_pass.as_bytes(), &salt)
                    .map_err(|e| internal_error("whmcs provision", e))?
                    .to_string();

                let row: (uuid::Uuid,) = sqlx::query_as(
                    "INSERT INTO users (email, password_hash, role, email_verified, approved) \
                     VALUES ($1, $2, 'user', true, true) RETURNING id"
                )
                .bind(email)
                .bind(&hash)
                .fetch_one(&state.db)
                .await
                .map_err(|e| internal_error("whmcs create user", e))?;
                row.0
            };

            // Map service. `users.plan` was withdrawn with the Stripe billing
            // routes it existed to serve (routes/billing.rs) — the WHMCS plan
            // name lives only here, in `whmcs_service_map.plan`, which is what
            // Integrations.tsx actually reads.
            sqlx::query(
                "INSERT INTO whmcs_service_map (whmcs_service_id, user_id, plan, status) \
                 VALUES ($1, $2, COALESCE($3, 'basic'), 'active') \
                 ON CONFLICT (whmcs_service_id) DO UPDATE SET user_id = EXCLUDED.user_id, \
                 plan = COALESCE($3, whmcs_service_map.plan), status = 'active'"
            )
            .bind(service_id)
            .bind(user_id)
            .bind(body.plan.as_deref())
            .execute(&state.db)
            .await
            .map_err(|e| internal_error("whmcs service map", e))?;

            tracing::info!("WHMCS provisioned service {service_id} for {email}");
            Ok(Json(serde_json::json!({ "ok": true, "action": "provisioned", "user_id": user_id })))
        }

        "suspend" | "SuspendAccount" if auto_suspend => {
            // Suspend user account
            let mapping: Option<(Option<uuid::Uuid>,)> = sqlx::query_as(
                "SELECT user_id FROM whmcs_service_map WHERE whmcs_service_id = $1"
            ).bind(service_id).fetch_optional(&state.db).await.ok().flatten();

            if let Some((Some(user_id),)) = mapping {
                // `role` doubles as the status column, so suspending OVERWRITES the only
                // record of what the account was. This path used to have no stash at all,
                // and the unsuspend arm below restored everyone to 'user' — so an account
                // round-tripped through billing came back a plain user whatever it had
                // been. It compensated with the deny-list below, which was complete when
                // written and then silently holed: it names roles one by one, so it did
                // not grow when `client` was added to ASSIGNABLE_ROLES, and a `client`
                // round trip escalated into the `user` that may claim new domains.
                //
                // Now it stashes, through the same helper the panel uses, so the deny-list
                // no longer has to carry that weight alone. It is KEPT regardless, because
                // it guards a different hazard the stash does not touch: a lapsed invoice
                // must never suspend the operator out of their own panel. Reachable — the
                // provision arm above adopts an EXISTING user by email with no role filter,
                // so the operator's own account maps here the moment their address is also
                // a billing contact.
                let changed = crate::helpers::suspend_account(
                    &state,
                    user_id,
                    " AND role NOT IN ('admin', 'reseller')",
                )
                .await
                .unwrap_or(0);

                sqlx::query("UPDATE whmcs_service_map SET status = 'suspended' WHERE whmcs_service_id = $1")
                    .bind(service_id).execute(&state.db).await.ok();

                if changed == 0 {
                    tracing::warn!(
                        "WHMCS suspend for service {service_id} changed no user row — the mapped \
                         account is already suspended or holds a privileged role"
                    );
                } else {
                    tracing::info!("WHMCS suspended service {service_id}");
                }
            }
            Ok(Json(serde_json::json!({ "ok": true, "action": "suspended" })))
        }

        // Gated on `auto_suspend`, like its twin above. It was the only arm of the
        // three with no flag test, so an operator who deliberately turned
        // billing-driven suspension OFF still got billing-driven UN-suspension —
        // and since un-suspending rewrites the role, that was the half that could
        // change a privilege. Suspend and unsuspend are one setting's two
        // directions; honouring one and not the other is not a safe default.
        "unsuspend" | "UnsuspendAccount" if auto_suspend => {
            let mapping: Option<(Option<uuid::Uuid>,)> = sqlx::query_as(
                "SELECT user_id FROM whmcs_service_map WHERE whmcs_service_id = $1"
            ).bind(service_id).fetch_optional(&state.db).await.ok().flatten();

            if let Some((Some(user_id),)) = mapping {
                // Gives back the role recorded when the account was suspended,
                // instead of the hardcoded 'user' that used to promote a `client`
                // and demote an `admin` in the same statement.
                //
                // ⚠ The deny-list is not symmetry for its own sake. The suspend arm
                // above refuses to touch a privileged account — but the panel can
                // suspend one, and then this arm would have handed `admin` straight
                // back, turning a webhook secret into a privilege-restoration
                // primitive that leaves no activity-log row. Billing may return an
                // ordinary account to service; it may not re-grant an operator role.
                match crate::helpers::unsuspend_account(&state, user_id, &["admin", "reseller"]).await {
                    Ok(Some(role)) => {
                        sqlx::query("UPDATE whmcs_service_map SET status = 'active' WHERE whmcs_service_id = $1")
                            .bind(service_id).execute(&state.db).await.ok();
                        tracing::info!("WHMCS unsuspended service {service_id} as {role}");
                    }
                    // The service map is deliberately NOT marked active here: the
                    // account is still suspended, and saying otherwise would leave
                    // billing and the panel disagreeing with nothing to reconcile them.
                    Ok(None) => tracing::warn!(
                        "WHMCS unsuspend for service {service_id} left the account suspended — \
                         either no previous role was recorded, or it is one billing may not restore"
                    ),
                    Err(_) => tracing::warn!(
                        "WHMCS unsuspend for service {service_id} failed to read or write the role"
                    ),
                }
            }
            Ok(Json(serde_json::json!({ "ok": true, "action": "unsuspended" })))
        }

        "terminate" | "TerminateAccount" if auto_terminate => {
            let mapping: Option<(Option<uuid::Uuid>,)> = sqlx::query_as(
                "SELECT user_id FROM whmcs_service_map WHERE whmcs_service_id = $1"
            ).bind(service_id).fetch_optional(&state.db).await.ok().flatten();

            if let Some((Some(_user_id),)) = mapping {
                // Don't delete user — just mark terminated
                sqlx::query("UPDATE whmcs_service_map SET status = 'terminated' WHERE whmcs_service_id = $1")
                    .bind(service_id).execute(&state.db).await.ok();

                tracing::info!("WHMCS terminated service {service_id}");
            }
            Ok(Json(serde_json::json!({ "ok": true, "action": "terminated" })))
        }

        _ => Ok(Json(serde_json::json!({ "ok": true, "action": "ignored" }))),
    }
}

/// GET /api/whmcs/services — List WHMCS service mappings.
pub async fn list_services(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let services: Vec<(i32, Option<uuid::Uuid>, Option<uuid::Uuid>, String, String, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as(
            "SELECT whmcs_service_id, user_id, site_id, plan, status, created_at \
             FROM whmcs_service_map ORDER BY created_at DESC LIMIT 100"
        )
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("list whmcs services", e))?;

    let items: Vec<serde_json::Value> = services.iter().map(|(sid, uid, site_id, plan, status, created)| {
        serde_json::json!({
            "whmcs_service_id": sid,
            "user_id": uid,
            "site_id": site_id,
            "plan": plan,
            "status": status,
            "created_at": created,
        })
    }).collect();

    Ok(Json(serde_json::json!({ "services": items })))
}

// ─── App Migration Between Servers ─────────────────────────────

#[derive(Deserialize)]
pub struct MigrateRequest {
    pub container_id: String,
    pub container_name: String,
    pub target_server_id: uuid::Uuid,
}

/// POST /api/migrations/apps — Start migrating a container to another server.
pub async fn start_migration(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(body): Json<MigrateRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_admin(&claims.role)?;

    if body.container_id.is_empty() || body.container_id.len() > 64 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    // Verify target server exists and user owns it
    let target: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM servers WHERE id = $1"
    ).bind(body.target_server_id).fetch_optional(&state.db).await
    .map_err(|e| internal_error("verify target server", e))?;

    if target.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "Target server not found"));
    }

    // Get source server (local)
    let source_id: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM servers WHERE is_local = true LIMIT 1"
    ).fetch_optional(&state.db).await
    .map_err(|e| internal_error("get local server", e))?;

    // Guarded like `target` above, rather than laundered into a sentinel. This
    // used to be `.unwrap_or_else(uuid::Uuid::nil)`, and `app_migrations.
    // source_server_id` is NOT NULL with a foreign key to `servers(id)`, so a
    // panel with no local server row answered a migration request with an opaque
    // 500 from a constraint violation three statements later instead of saying
    // what was wrong. (It also hid from the obvious audit: `Uuid::nil()` greps
    // find the call with parentheses, not this one without them.)
    let source_server_id = match source_id {
        Some((id,)) => id,
        None => {
            return Err(err(
                StatusCode::CONFLICT,
                "This panel has no local server registered, so there is nothing to migrate from",
            ))
        }
    };

    if source_server_id == body.target_server_id {
        return Err(err(StatusCode::BAD_REQUEST, "Source and target servers are the same"));
    }

    let mig_id: (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO app_migrations (container_id, container_name, source_server_id, target_server_id, status, started_at) \
         VALUES ($1, $2, $3, $4, 'in_progress', NOW()) RETURNING id"
    )
    .bind(&body.container_id)
    .bind(&body.container_name)
    .bind(source_server_id)
    .bind(body.target_server_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("create migration", e))?;

    // No background task exists anywhere in the tree to do the actual container
    // export/transfer/import this would need — the row above is written once
    // and never updated again (confirmed by the loose-ends audit: zero writers
    // touch `app_migrations` besides this INSERT). It is permanently stuck at
    // `status='in_progress'`. See FEATURES.md §Withdrawn Claims ("App Migration").

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "migration.started",
        Some("container"), Some(&body.container_name),
        Some(&format!("to server {}", body.target_server_id)), None, claims.key_id,
    ).await;

    Ok((StatusCode::CREATED, Json(serde_json::json!({
        "ok": true,
        "migration_id": mig_id.0,
        "status": "in_progress",
    }))))
}

/// GET /api/migrations/apps — List all app migrations.
pub async fn list_migrations(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let migrations: Vec<(uuid::Uuid, String, String, uuid::Uuid, uuid::Uuid, String, i32, Option<String>, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as(
            "SELECT id, container_id, container_name, source_server_id, target_server_id, \
             status, progress_pct, error_message, started_at, completed_at \
             FROM app_migrations ORDER BY created_at DESC LIMIT 50"
        )
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("list migrations", e))?;

    let items: Vec<serde_json::Value> = migrations.iter().map(|(id, cid, name, src, tgt, status, pct, err_msg, started, completed)| {
        serde_json::json!({
            "id": id,
            "container_id": cid,
            "container_name": name,
            "source_server_id": src,
            "target_server_id": tgt,
            "status": status,
            "progress_pct": pct,
            "error_message": err_msg,
            "started_at": started,
            "completed_at": completed,
        })
    }).collect();

    Ok(Json(serde_json::json!({ "migrations": items })))
}

/// GET /api/migrations/apps/{id} — Get migration status.
pub async fn migration_status(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let mig: Option<(String, String, String, i32, Option<String>)> = sqlx::query_as(
        "SELECT container_name, status, COALESCE(error_message, ''), progress_pct, \
         CASE WHEN completed_at IS NOT NULL THEN to_char(completed_at, 'YYYY-MM-DD HH24:MI:SS') END \
         FROM app_migrations WHERE id = $1"
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("migration status", e))?;

    match mig {
        Some((name, status, err_msg, pct, completed)) => {
            Ok(Json(serde_json::json!({
                "container_name": name,
                "status": status,
                "error_message": if err_msg.is_empty() { None } else { Some(err_msg) },
                "progress_pct": pct,
                "completed_at": completed,
            })))
        }
        None => Err(err(StatusCode::NOT_FOUND, "Migration not found")),
    }
}
