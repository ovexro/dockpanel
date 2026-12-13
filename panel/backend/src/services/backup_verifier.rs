use sqlx::PgPool;
use uuid::Uuid;

use crate::services::agent::{AgentError, AgentRegistry, DRILL_TIMEOUT_SECS};
use crate::services::backup_policy_executor::database_check_body;
use crate::services::notifications;

/// Backups fetched per query, and how many such batches one tick may drain per type.
/// A tick used to take a fixed 3 + 3 + 2 newest archives, so a policy that writes more
/// than that per 6 h grew an unverified backlog without bound (#192). It now drains
/// every unverified backup of the last 7 days, newest first, capped at
/// `MAX_BATCHES_PER_TICK * BATCH_SIZE` per type so a first tick after a long outage
/// cannot run for hours. IDs already tried this tick are excluded: an unreachable
/// server leaves its row unverified (eligible next tick) and must not be re-fetched
/// forever inside this one.
const BATCH_SIZE: i64 = 10;
const MAX_BATCHES_PER_TICK: usize = 20;

/// Run the backup verifier — every 6 hours, verifies every unverified backup of the last 7 days (bounded per tick).
///
/// Every driving query is fleet-wide, so the verifier gets the REGISTRY: an archive is
/// read on the host that wrote it. Verifying a member's backup against the panel's disk
/// finds nothing, marks a good archive `failed`, and — because the driving queries skip
/// any backup that already has a verification row — never looks at it again.
pub async fn run(db: PgPool, agents: AgentRegistry, jwt_secret: String, mut shutdown_rx: tokio::sync::broadcast::Receiver<()>) {
    tracing::info!("Backup verifier started");

    // Initial delay: 5 minutes after startup
    tokio::select! {
        _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {}
        _ = shutdown_rx.recv() => {
            tracing::info!("Backup verifier shutting down (initial delay)");
            return;
        }
    }

    let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 3600)); // 6 hours

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Err(e) = tick(&db, &agents, &jwt_secret).await {
                    tracing::error!("Backup verifier error: {e}");
                }
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("Backup verifier shutting down gracefully");
                break;
            }
        }
    }
}

async fn tick(db: &PgPool, agents: &AgentRegistry, jwt_secret: &str) -> Result<(), String> {
    // Find policies that have verify_after_backup enabled
    let policies_exist: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM backup_policies WHERE verify_after_backup = TRUE AND enabled = TRUE"
    )
    .fetch_one(db).await.map_err(|e| e.to_string())?;

    if policies_exist.0 == 0 {
        return Ok(());
    }

    // Pick up to 3 unverified site backups (created in last 7 days, not yet verified).
    // `s.server_id` rides the JOIN this query already makes — the same shape
    // `preview_cleanup` uses, and the reason no migration is needed for `backups`.
    // It is NOT NULL (20260319000000_multi_server.sql:76) and a site never moves
    // hosts: nothing in the codebase issues `UPDATE sites SET server_id`.
    let mut site_seen: Vec<Uuid> = Vec::new();
    for _ in 0..MAX_BATCHES_PER_TICK {
        let site_backups: Vec<(Uuid, String, String, Uuid)> = sqlx::query_as(
            "SELECT b.id, s.domain, b.filename, s.server_id FROM backups b \
             JOIN sites s ON s.id = b.site_id \
             LEFT JOIN backup_verifications bv ON bv.backup_type = 'site' AND bv.backup_id = b.id \
             WHERE bv.id IS NULL AND b.created_at > NOW() - INTERVAL '7 days' \
             AND b.id <> ALL($1) \
             ORDER BY b.created_at DESC LIMIT $2"
        )
        .bind(&site_seen).bind(BATCH_SIZE)
        .fetch_all(db).await.map_err(|e| e.to_string())?;
        if site_backups.is_empty() { break; }

        for (backup_id, domain, filename, server_id) in &site_backups {
            site_seen.push(*backup_id);
            verify_one(db, agents, jwt_secret, *server_id, "site", *backup_id, domain, filename).await;
        }
    }

    // Database backups resolve their server through the site that owns the database,
    // not through `database_backups.server_id`: that column is nullable and a policy
    // with no server writes NULL into it. `sites.server_id` and `docker_stacks.server_id` are
    // NOT NULL and a database has exactly one owner (chk_databases_owner), so this
    // join cannot produce an ambiguous host. Same join `create_db_backup` already makes.
    let mut db_seen: Vec<Uuid> = Vec::new();
    for _ in 0..MAX_BATCHES_PER_TICK {
        let db_backups: Vec<(Uuid, String, String, Uuid)> = sqlx::query_as(
            "SELECT db.id, db.db_name, db.filename, COALESCE(s.server_id, st.server_id) FROM database_backups db \
             JOIN databases d ON d.id = db.database_id \
             LEFT JOIN sites s ON s.id = d.site_id \
             LEFT JOIN docker_stacks st ON st.id = d.stack_id \
             LEFT JOIN backup_verifications bv ON bv.backup_type = 'database' AND bv.backup_id = db.id \
             WHERE bv.id IS NULL AND db.created_at > NOW() - INTERVAL '7 days' \
             AND db.id <> ALL($1) \
             ORDER BY db.created_at DESC LIMIT $2"
        )
        .bind(&db_seen).bind(BATCH_SIZE)
        .fetch_all(db).await.map_err(|e| e.to_string())?;
        if db_backups.is_empty() { break; }

        for (backup_id, db_name, filename, server_id) in &db_backups {
            db_seen.push(*backup_id);
            verify_one(db, agents, jwt_secret, *server_id, "database", *backup_id, db_name, filename).await;
        }
    }

    // A volume backup has no site to join through, so `vb.server_id` is the only
    // handle — which is why `create_volume_backup` had to stop stamping it from
    // "some online server". Rows written before that fix may still carry a wrong or
    // NULL id; NULL ones are skipped below rather than silently verified here.
    let mut vol_seen: Vec<Uuid> = Vec::new();
    for _ in 0..MAX_BATCHES_PER_TICK {
        let vol_backups: Vec<(Uuid, String, String, Option<Uuid>)> = sqlx::query_as(
            "SELECT vb.id, vb.container_name, vb.filename, vb.server_id FROM volume_backups vb \
             LEFT JOIN backup_verifications bv ON bv.backup_type = 'volume' AND bv.backup_id = vb.id \
             WHERE bv.id IS NULL AND vb.created_at > NOW() - INTERVAL '7 days' \
             AND vb.id <> ALL($1) \
             ORDER BY vb.created_at DESC LIMIT $2"
        )
        .bind(&vol_seen).bind(BATCH_SIZE)
        .fetch_all(db).await.map_err(|e| e.to_string())?;
        if vol_backups.is_empty() { break; }

        for (backup_id, container_name, filename, server_id) in &vol_backups {
            vol_seen.push(*backup_id);
            let Some(sid) = server_id else {
                // Deliberately NOT `for_server_or_local`. An unscoped volume backup is a
                // row we cannot place, and defaulting it to this host is exactly the
                // wrong-host read being removed. Leaving it unverified keeps it eligible.
                tracing::warn!(
                    "Volume backup {backup_id} ({filename}) has no server_id — leaving it \
                     unverified rather than reading this host's disk for it."
                );
                continue;
            };
            verify_one(db, agents, jwt_secret, *sid, "volume", *backup_id, container_name, filename).await;
        }
    }

    // "considered", not "verified": a row whose server is unreachable is skipped
    // above, and the old wording printed the same line whether every backup passed
    // or every one errored.
    let total = site_seen.len() + db_seen.len() + vol_seen.len();
    if total > 0 {
        tracing::info!("Backup verifier: considered {total} backups");
    }

    Ok(())
}

async fn notify_verification_failed(db: &PgPool, name: &str, message: &str) {
    if let Ok(Some((user_id,))) = sqlx::query_as::<_, (Uuid,)>(
        "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
    ).fetch_optional(db).await {
        notifications::fire_alert(
            db, user_id, None, None,
            "backup_verification_failed", "", "warning",
            &format!("Backup verification failed: {name}"),
            message,
        ).await;
    }
}

async fn verify_one(
    db: &PgPool,
    agents: &AgentRegistry,
    jwt_secret: &str,
    server_id: Uuid,
    backup_type: &str,
    backup_id: Uuid,
    name: &str,
    filename: &str,
) {
    // Resolve BEFORE inserting the record. A verification row is written 'running'
    // and the driving queries skip any backup that already has one, so a row created
    // for a server we then decline to reach would burn this backup's only chance of
    // ever being verified.
    let agent = match agents.for_server(server_id).await {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(
                "Not verifying {backup_type} backup {filename} ({backup_id}): its server \
                 {server_id} is unreachable ({e}). Leaving it unverified so a later tick \
                 can retry, rather than reading this host's disk for another host's archive."
            );
            return;
        }
    };

    // `server_id` is bound: the row records which host actually read the archive.
    let verif_id: Uuid = match sqlx::query_scalar(
        "INSERT INTO backup_verifications (backup_type, backup_id, server_id, status, started_at) \
         VALUES ($1, $2, $3, 'running', NOW()) RETURNING id"
    )
    .bind(backup_type).bind(backup_id).bind(server_id)
    .fetch_one(db).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!("Failed to create verification record: {e}");
            return;
        }
    };

    let result = match backup_type {
        "site" => {
            let body = serde_json::json!({ "domain": name, "filename": filename });
            agent.post_long("/backups/verify/site", Some(body), crate::services::agent::BACKUP_OP_TIMEOUT_SECS).await
        }
        "database" => match database_check_body(db, jwt_secret, backup_id).await {
            Ok(body) => {
                agent.post_long("/backups/verify/database", Some(body), DRILL_TIMEOUT_SECS).await
            }
            Err(e) => Err(AgentError::Request(e)),
        },
        "volume" => {
            let body = serde_json::json!({ "container_name": name, "filename": filename });
            agent.post_long("/backups/verify/volume", Some(body), crate::services::agent::BACKUP_OP_TIMEOUT_SECS).await
        }
        _ => return,
    };

    match result {
        Ok(data) => {
            let passed = data.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
            let checks_run = data.get("checks_run").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let checks_passed = data.get("checks_passed").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let duration_ms = data.get("duration_ms").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let details = data.get("details").cloned().unwrap_or(serde_json::json!([]));
            let status = if passed { "passed" } else { "failed" };

            let _ = sqlx::query(
                "UPDATE backup_verifications SET \
                 status = $2, checks_run = $3, checks_passed = $4, \
                 details = $5, duration_ms = $6, completed_at = NOW() \
                 WHERE id = $1"
            )
            .bind(verif_id).bind(status)
            .bind(checks_run).bind(checks_passed)
            .bind(details).bind(duration_ms)
            .execute(db).await;

            if !passed {
                notify_verification_failed(
                    db, name,
                    &format!("The {backup_type} backup '{filename}' for {name} failed verification ({checks_passed}/{checks_run} checks passed)."),
                ).await;
            }

            tracing::info!("Verification {status}: {backup_type} backup {filename} for {name}");
        }
        Err(e) => {
            let err_msg = e.to_string();
            let _ = sqlx::query(
                "UPDATE backup_verifications SET status = 'failed', error_message = $2, completed_at = NOW() WHERE id = $1"
            ).bind(verif_id).bind(&err_msg).execute(db).await;

            tracing::error!("Verification failed for {backup_type} {filename}: {err_msg}");
            // An errored run (agent timeout, restore refused) is recorded 'failed' and the
            // backup is never re-picked, so it needs the same alert as a failed check.
            notify_verification_failed(
                db, name,
                &format!("The {backup_type} backup '{filename}' for {name} could not be verified: {err_msg}"),
            ).await;
        }
    }
}
