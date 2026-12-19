//! Full Account Backup & Selective Restore (cPanel-style).
//!
//! Packages all resources belonging to one DockPanel user account on a server
//! — sites, attached databases (container or native/external), mail domains &
//! Maildir archives, DNS zones/records metadata, and cron jobs — into a single
//! downloadable `.tar.gz` archive with manifest inspection and selective
//! restore.

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::Response,
    Json,
};
use std::time::Duration;
use uuid::Uuid;

use crate::auth::{AuthUser, Claims};
use crate::error::{agent_error, err, internal_error, paginate, ApiError};
use crate::routes::backups::site_database_specs;
use crate::routes::sites::ProvisionStep;
use crate::services::activity;
use crate::AppState;

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct AccountBackupRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub owner_email: Option<String>,
    pub created_by: Option<Uuid>,
    pub server_id: Option<Uuid>,
    pub account_slug: String,
    pub filename: String,
    pub size_bytes: i64,
    pub sha256_hash: Option<String>,
    pub sites_count: i32,
    pub databases_count: i32,
    pub mail_domains_count: i32,
    pub dns_zones_count: i32,
    pub crons_count: i32,
    pub status: String,
    pub error_message: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Deserialize)]
pub struct ListQuery {
    pub user_id: Option<Uuid>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(serde::Deserialize, Default)]
pub struct CreateAccountBackupBody {
    /// Admin-only: target user to back up. Non-admins always back up themselves.
    pub user_id: Option<Uuid>,
    /// Optional server to target (defaults to local server).
    pub server_id: Option<Uuid>,
}

#[derive(serde::Deserialize)]
pub struct RestoreAccountBackupBody {
    #[serde(default = "default_true")]
    pub restore_sites: bool,
    #[serde(default = "default_true")]
    pub restore_databases: bool,
    #[serde(default = "default_true")]
    pub restore_mail: bool,
    #[serde(default = "default_true")]
    pub restore_crons: bool,
}

fn default_true() -> bool {
    true
}

impl Default for RestoreAccountBackupBody {
    fn default() -> Self {
        Self {
            restore_sites: true,
            restore_databases: true,
            restore_mail: true,
            restore_crons: true,
        }
    }
}

/// Deterministic, filesystem-safe slug for an account's backup directory.
pub fn make_account_slug(email: &str, user_id: Uuid) -> String {
    let local: String = email
        .split('@')
        .next()
        .unwrap_or("user")
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = local.trim_matches('-');
    let prefix = if trimmed.is_empty() {
        "user"
    } else if trimmed.len() > 24 {
        &trimmed[..24]
    } else {
        trimmed
    };
    let short_id = &user_id.simple().to_string()[..8];
    format!("{prefix}_{short_id}")
}

fn can_access_account_backup(claims: &Claims, owner_id: Uuid) -> bool {
    claims.role == "admin" || claims.sub == owner_id
}

/// GET /api/account-backups — List full account backups.
pub async fn list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Query(params): Query<ListQuery>,
) -> Result<Json<Vec<AccountBackupRow>>, ApiError> {
    let (limit, offset) = paginate(params.limit, params.offset);
    let filter_user = if claims.role == "admin" {
        params.user_id
    } else {
        Some(claims.sub)
    };

    let rows: Vec<AccountBackupRow> = sqlx::query_as(
        "SELECT ab.id, ab.user_id, u.email AS owner_email, ab.created_by, ab.server_id, \
                ab.account_slug, ab.filename, ab.size_bytes, ab.sha256_hash, \
                ab.sites_count, ab.databases_count, ab.mail_domains_count, \
                ab.dns_zones_count, ab.crons_count, ab.status, ab.error_message, ab.created_at \
           FROM account_backups ab \
           LEFT JOIN users u ON u.id = ab.user_id \
          WHERE ($1::uuid IS NULL OR ab.user_id = $1) \
          ORDER BY ab.created_at DESC \
          LIMIT $2 OFFSET $3",
    )
    .bind(filter_user)
    .bind(limit)
    .bind(offset)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list account backups", e))?;

    Ok(Json(rows))
}

/// POST /api/account-backups — Start an asynchronous full account backup (SSE).
pub async fn create(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    body: Option<Json<CreateAccountBackupBody>>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let target_user_id = match body.user_id {
        Some(uid) if uid != claims.sub && claims.role != "admin" => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Only administrators can back up another user's account",
            ));
        }
        Some(uid) => uid,
        None => claims.sub,
    };

    let (target_email, target_role): (String, String) = sqlx::query_as(
        "SELECT email, role FROM users WHERE id = $1",
    )
    .bind(target_user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("lookup target user", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Account not found"))?;

    let server_id = match body.server_id {
        Some(sid) => Some(sid),
        None => state.agents.local_server_id().await,
    };
    let agent = state
        .agents
        .for_server_or_local(server_id)
        .await
        .map_err(|e| agent_error("Agent lookup", e))?;

    // Gather account inventory scoped to this user (and server when known).
    let sites: Vec<(Uuid, String, String, Option<String>, Option<i32>, Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT id, domain, runtime, php_version, proxy_port, app_command, ssl_enabled, enabled \
           FROM sites \
          WHERE user_id = $1 AND ($2::uuid IS NULL OR server_id IS NULL OR server_id = $2) \
          ORDER BY domain",
    )
    .bind(target_user_id)
    .bind(server_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("account backup sites", e))?;

    let site_domains: Vec<String> = sites.iter().map(|s| s.1.clone()).collect();
    let site_ids: Vec<Uuid> = sites.iter().map(|s| s.0).collect();

    let mut all_db_specs: Vec<serde_json::Value> = Vec::new();
    let mut db_summary: Vec<serde_json::Value> = Vec::new();
    for (site_id, domain, ..) in &sites {
        let dbs = site_database_specs(&state.db, &state.config.jwt_secret, *site_id).await;
        for spec in dbs.specs {
            if let Some(name) = spec.get("db_name").and_then(|v| v.as_str()) {
                db_summary.push(serde_json::json!({
                    "db_name": name,
                    "db_type": spec.get("db_type").and_then(|v| v.as_str()).unwrap_or("unknown"),
                    "site_domain": domain,
                    "external": spec.get("remote").is_some(),
                }));
            }
            all_db_specs.push(spec);
        }
    }

    // Cron jobs belonging to the user's sites.
    let crons: Vec<(Uuid, String, String, String, String, bool)> = if site_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT c.id, s.domain, c.label, c.command, c.schedule, c.enabled \
               FROM cron_jobs c JOIN sites s ON s.id = c.site_id \
              WHERE c.site_id = ANY($1) ORDER BY s.domain, c.label",
        )
        .bind(&site_ids)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };

    // Mail domains matching the user's sites on this server.
    let mail_domains: Vec<(Uuid, String, bool, Option<String>)> = if site_domains.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT id, domain, enabled, catch_all FROM mail_domains \
              WHERE domain = ANY($1) ORDER BY domain",
        )
        .bind(&site_domains)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };
    let mail_domain_ids: Vec<Uuid> = mail_domains.iter().map(|m| m.0).collect();
    let mail_domain_names: Vec<String> = mail_domains.iter().map(|m| m.1.clone()).collect();

    let mail_accounts: Vec<(Uuid, String, i64, bool)> = if mail_domain_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT domain_id, email, quota_mb, enabled FROM mail_accounts \
              WHERE domain_id = ANY($1) ORDER BY email",
        )
        .bind(&mail_domain_ids)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };

    let mail_aliases: Vec<(Uuid, String, String)> = if mail_domain_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT domain_id, source, destination FROM mail_aliases \
              WHERE domain_id = ANY($1) ORDER BY source",
        )
        .bind(&mail_domain_ids)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };

    // DNS zones owned by this account (no API tokens exported).
    let dns_zones: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT id, domain, provider FROM dns_zones WHERE user_id = $1 ORDER BY domain",
    )
    .bind(target_user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let manifest = serde_json::json!({
        "format": "dockpanel-account-backup-v1",
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "account": {
            "user_id": target_user_id,
            "email": target_email,
            "role": target_role,
        },
        "sites": sites.iter().map(|(sid, dom, rt, php, port, cmd, ssl, enabled)| serde_json::json!({
            "id": sid,
            "domain": dom,
            "runtime": rt,
            "php_version": php,
            "proxy_port": port,
            "app_command": cmd,
            "ssl_enabled": ssl,
            "enabled": enabled,
        })).collect::<Vec<_>>(),
        "databases": db_summary,
        "mail_domains": mail_domains.iter().map(|(mid, dom, enabled, catch_all)| {
            let accts: Vec<_> = mail_accounts.iter().filter(|a| a.0 == *mid).map(|a| serde_json::json!({
                "email": a.1,
                "quota_mb": a.2,
                "enabled": a.3,
            })).collect();
            let aliases: Vec<_> = mail_aliases.iter().filter(|a| a.0 == *mid).map(|a| serde_json::json!({
                "source": a.1,
                "destination": a.2,
            })).collect();
            serde_json::json!({
                "domain": dom,
                "enabled": enabled,
                "catch_all": catch_all,
                "accounts": accts,
                "aliases": aliases,
            })
        }).collect::<Vec<_>>(),
        "dns_zones": dns_zones.iter().map(|(_, dom, prov)| serde_json::json!({
            "domain": dom,
            "provider": prov,
        })).collect::<Vec<_>>(),
        "crons": crons.iter().map(|(_, dom, label, cmd, sched, enabled)| serde_json::json!({
            "site_domain": dom,
            "label": label,
            "command": cmd,
            "schedule": sched,
            "enabled": enabled,
        })).collect::<Vec<_>>(),
    });

    let slug = make_account_slug(&target_email, target_user_id);
    let backup_job_id = Uuid::new_v4();
    crate::helpers::register_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        backup_job_id,
        claims.sub,
        32,
    );

    let agent_body = serde_json::json!({
        "manifest": manifest,
        "site_domains": site_domains,
        "databases": all_db_specs,
        "mail_domains": mail_domain_names,
    });

    let logs = state.provision_logs.clone();
    let db = state.db.clone();
    let actor_id = claims.sub;
    let actor_email = claims.email.clone();
    let key_id = claims.key_id;
    let dns_count = dns_zones.len() as i32;
    let crons_count = crons.len() as i32;

    tokio::spawn(async move {
        let emit = |step: &str, label: &str, status: &str, msg: Option<String>| {
            let ev = ProvisionStep {
                step: step.into(),
                label: label.into(),
                status: status.into(),
                message: msg,
            };
            if let Ok(mut map) = logs.lock() {
                if let Some((history, tx, _)) = map.get_mut(&backup_job_id) {
                    history.push(ev.clone());
                    let _ = tx.send(ev);
                }
            }
        };

        emit(
            "account_backup",
            &format!("Packaging full account archive for {target_email}"),
            "in_progress",
            None,
        );

        let agent_path = format!("/backups/accounts/{slug}/create");
        match agent
            .post_long(&agent_path, Some(agent_body), crate::services::agent::BACKUP_OP_TIMEOUT_SECS)
            .await
        {
            Ok(result) => {
                let filename = result
                    .get("filename")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let size_bytes = result
                    .get("size_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as i64;
                let sha256 = result
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let sites_inc = result
                    .get("sites_included")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as i32)
                    .unwrap_or(0);
                let dbs_inc = result
                    .get("databases_included")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as i32)
                    .unwrap_or(0);
                let mail_inc = result
                    .get("mail_included")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as i32)
                    .unwrap_or(0);

                let mut stored_manifest = manifest;
                if let Some(obj) = stored_manifest.as_object_mut() {
                    obj.insert("agent_result".into(), result.clone());
                }

                let failed_count = result
                    .get("sites_failed")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0)
                    + result
                        .get("databases_failed")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0)
                    + result
                        .get("mail_failed")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                let status = if failed_count == 0 { "completed" } else { "partial" };
                let error_msg = if failed_count > 0 {
                    Some(format!("{failed_count} item(s) could not be archived — inspect manifest for details"))
                } else {
                    None
                };

                let ins = sqlx::query(
                    "INSERT INTO account_backups \
                        (user_id, created_by, server_id, account_slug, filename, size_bytes, \
                         sha256_hash, sites_count, databases_count, mail_domains_count, \
                         dns_zones_count, crons_count, manifest, status, error_message) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
                )
                .bind(target_user_id)
                .bind(actor_id)
                .bind(server_id)
                .bind(&slug)
                .bind(&filename)
                .bind(size_bytes)
                .bind(sha256.as_deref())
                .bind(sites_inc)
                .bind(dbs_inc)
                .bind(mail_inc)
                .bind(dns_count)
                .bind(crons_count)
                .bind(&stored_manifest)
                .bind(status)
                .bind(error_msg.as_deref())
                .execute(&db)
                .await;

                if let Err(e) = ins {
                    tracing::error!("Account backup created but DB record failed: {e}");
                    emit(
                        "account_backup",
                        "Archive created but could not be recorded",
                        "error",
                        Some(e.to_string()),
                    );
                    emit("complete", "Account backup not recorded", "error", None);
                } else {
                    emit(
                        "account_backup",
                        &format!(
                            "Archived {sites_inc} site(s), {dbs_inc} database(s), {mail_inc} mail domain(s)"
                        ),
                        "done",
                        None,
                    );
                    emit(
                        "complete",
                        if status == "completed" {
                            "Full account backup created"
                        } else {
                            "Full account backup completed with warnings"
                        },
                        if status == "completed" { "done" } else { "error" },
                        Some(filename.clone()),
                    );
                    activity::log_activity(
                        &db,
                        actor_id,
                        &actor_email,
                        "account_backup.create",
                        Some("account_backup"),
                        Some(&target_email),
                        Some(&filename),
                        None,
                        key_id,
                    )
                    .await;
                }
            }
            Err(e) => {
                emit("account_backup", "Account backup failed", "error", Some(e.to_string()));
                emit("complete", "Account backup failed", "error", None);
            }
        }

        tokio::time::sleep(Duration::from_secs(60)).await;
        logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&backup_job_id);
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "backup_id": backup_job_id,
            "message": "Full account backup started",
        })),
    ))
}

/// GET /api/account-backups/{id}/manifest — Inspect archive contents.
pub async fn get_manifest(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row: (Uuid, serde_json::Value) = sqlx::query_as(
        "SELECT user_id, manifest FROM account_backups WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("account backup manifest", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Account backup not found"))?;

    if !can_access_account_backup(&claims, row.0) {
        return Err(err(StatusCode::NOT_FOUND, "Account backup not found"));
    }
    Ok(Json(row.1))
}

/// GET /api/account-backups/{id}/download — Download the `.tar.gz` archive.
pub async fn download(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let row: (Uuid, Option<Uuid>, String, String) = sqlx::query_as(
        "SELECT user_id, server_id, account_slug, filename FROM account_backups WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("account backup download", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Account backup not found"))?;

    if !can_access_account_backup(&claims, row.0) {
        return Err(err(StatusCode::NOT_FOUND, "Account backup not found"));
    }

    let agent = state
        .agents
        .for_server_or_local(row.1)
        .await
        .map_err(|e| agent_error("Agent lookup", e))?;
    let agent_path = format!("/backups/accounts/{}/download/{}", row.2, row.3);
    let (bytes, _ct) = agent
        .get_bytes(&agent_path)
        .await
        .map_err(|e| agent_error("Account backup download", e))?;

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/gzip")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", row.3),
        )
        .body(Body::from(bytes))
        .map_err(|e| internal_error("account backup download response", e))
}

/// POST /api/account-backups/{id}/restore — Selective restore from an account archive.
pub async fn restore(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    body: Option<Json<RestoreAccountBackupBody>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let opts = body.map(|Json(b)| b).unwrap_or_default();
    let row: (Uuid, Option<Uuid>, String, String, serde_json::Value) = sqlx::query_as(
        "SELECT user_id, server_id, account_slug, filename, manifest FROM account_backups WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("account backup restore", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Account backup not found"))?;

    let (owner_id, server_id, slug, filename, manifest) = row;
    if !can_access_account_backup(&claims, owner_id) {
        return Err(err(StatusCode::NOT_FOUND, "Account backup not found"));
    }

    let agent = state
        .agents
        .for_server_or_local(server_id)
        .await
        .map_err(|e| agent_error("Agent lookup", e))?;

    // Only restore into sites currently owned by this account (prevents cross-tenant
    // overwrite if a domain was transferred away since the backup was taken).
    let owned_sites: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, domain FROM sites WHERE user_id = $1 AND ($2::uuid IS NULL OR server_id IS NULL OR server_id = $2)",
    )
    .bind(owner_id)
    .bind(server_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("account backup restore sites", e))?;

    let site_domains: Vec<String> = owned_sites.iter().map(|(_, d)| d.clone()).collect();
    let mut db_specs = Vec::new();
    if opts.restore_databases {
        for (sid, _) in &owned_sites {
            let dbs = site_database_specs(&state.db, &state.config.jwt_secret, *sid).await;
            db_specs.extend(dbs.specs);
        }
    }

    let mail_domains: Vec<String> = if opts.restore_mail && !site_domains.is_empty() {
        sqlx::query_scalar("SELECT domain FROM mail_domains WHERE domain = ANY($1)")
            .bind(&site_domains)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let agent_req = serde_json::json!({
        "restore_sites": opts.restore_sites,
        "restore_databases": opts.restore_databases,
        "restore_mail": opts.restore_mail,
        "site_domains": site_domains,
        "databases": db_specs,
        "mail_domains": mail_domains,
    });
    let agent_path = format!("/backups/accounts/{slug}/restore/{filename}");
    let mut report = agent
        .post_long(&agent_path, Some(agent_req), crate::services::agent::BACKUP_OP_TIMEOUT_SECS)
        .await
        .map_err(|e| agent_error("Account backup restore", e))?;

    // Optionally recreate missing cron jobs recorded in the manifest for owned sites.
    let mut crons_restored = 0usize;
    if opts.restore_crons {
        let domain_to_site: std::collections::HashMap<&str, Uuid> = owned_sites
            .iter()
            .map(|(sid, dom)| (dom.as_str(), *sid))
            .collect();
        if let Some(crons) = manifest.get("crons").and_then(|v| v.as_array()) {
            for c in crons {
                let Some(dom) = c.get("site_domain").and_then(|v| v.as_str()) else { continue };
                let Some(&sid) = domain_to_site.get(dom) else { continue };
                let Some(cmd) = c.get("command").and_then(|v| v.as_str()) else { continue };
                let Some(sched) = c.get("schedule").and_then(|v| v.as_str()) else { continue };
                let label = c.get("label").and_then(|v| v.as_str()).unwrap_or("Restored cron");
                let enabled = c.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                let exists: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT id FROM cron_jobs WHERE site_id = $1 AND command = $2 AND schedule = $3 LIMIT 1",
                )
                .bind(sid)
                .bind(cmd)
                .bind(sched)
                .fetch_optional(&state.db)
                .await
                .unwrap_or(None);
                if exists.is_none() {
                    if sqlx::query(
                        "INSERT INTO cron_jobs (site_id, label, command, schedule, enabled, run_as_root) \
                         VALUES ($1, $2, $3, $4, $5, FALSE)",
                    )
                    .bind(sid)
                    .bind(label)
                    .bind(cmd)
                    .bind(sched)
                    .bind(enabled)
                    .execute(&state.db)
                    .await
                    .is_ok()
                    {
                        crons_restored += 1;
                    }
                }
            }
        }
    }

    if let Some(obj) = report.as_object_mut() {
        obj.insert("crons_restored".into(), serde_json::json!(crons_restored));
    }

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "account_backup.restore",
        Some("account_backup"),
        Some(&filename),
        Some(&format!("crons_restored={crons_restored}")),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(report))
}

/// DELETE /api/account-backups/{id} — Delete an account backup archive + record.
pub async fn remove(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row: (Uuid, Option<Uuid>, String, String) = sqlx::query_as(
        "SELECT user_id, server_id, account_slug, filename FROM account_backups WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("delete account backup", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Account backup not found"))?;

    if !can_access_account_backup(&claims, row.0) {
        return Err(err(StatusCode::NOT_FOUND, "Account backup not found"));
    }

    let agent = state
        .agents
        .for_server_or_local(row.1)
        .await
        .map_err(|e| agent_error("Agent lookup", e))?;
    let agent_path = format!("/backups/accounts/{}/{}", row.2, row.3);
    agent
        .delete(&agent_path)
        .await
        .map_err(|e| agent_error("Account backup delete", e))?;

    sqlx::query("DELETE FROM account_backups WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("delete account backup row", e))?;

    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "account_backup.delete",
        Some("account_backup"),
        Some(&row.3),
        None,
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_slug_is_safe_and_deterministic() {
        let id = Uuid::parse_str("2f6c9b4f-43d8-4ddc-819e-d609e4c717a4").unwrap();
        let s = make_account_slug("Geral.User+Ops@Duplanet.PT", id);
        assert_eq!(s, "geral-user-ops_2f6c9b4f");
        assert!(s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'));

        let weird = make_account_slug("@@@example.com", id);
        assert_eq!(weird, "user_2f6c9b4f");
    }

    #[test]
    fn access_guard_allows_admin_and_owner_only() {
        let owner = Uuid::new_v4();
        let other = Uuid::new_v4();
        let admin_claims = Claims {
            sub: other,
            email: "admin@example.com".into(),
            role: "admin".into(),
            iat: 0,
            exp: 0,
            jti: None,
            key_id: None,
        };
        let owner_claims = Claims {
            sub: owner,
            email: "owner@example.com".into(),
            role: "user".into(),
            iat: 0,
            exp: 0,
            jti: None,
            key_id: None,
        };
        let stranger_claims = Claims {
            sub: other,
            email: "stranger@example.com".into(),
            role: "user".into(),
            iat: 0,
            exp: 0,
            jti: None,
            key_id: None,
        };
        assert!(can_access_account_backup(&admin_claims, owner));
        assert!(can_access_account_backup(&owner_claims, owner));
        assert!(!can_access_account_backup(&stranger_claims, owner));
    }
}
