use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use std::collections::HashMap;
use uuid::Uuid;

use crate::auth::{AuthUser, ServerScope};
use crate::error::{err, internal_error, ApiError};
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct AccountUsageQuery {
    /// Optional target user (admins only; non-admins always see their own account).
    pub user_id: Option<Uuid>,
}

#[derive(serde::Deserialize)]
pub struct HistoryQuery {
    /// Lookback window in hours (1..=168, default 24).
    pub hours: Option<i64>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct SiteMetricPoint {
    pub unit_name: String,
    pub unit_kind: String,
    pub cpu_pct: f32,
    pub mem_bytes: i64,
    pub tasks: i32,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Clamp the history lookback window to 1..=168 hours (default 24).
pub fn clamp_history_hours(hours: Option<i64>) -> i64 {
    hours.unwrap_or(24).clamp(1, 168)
}

/// GET /api/usage/account — Tenant disk breakdown (files vs databases vs mail)
/// plus live per-site/worker CPU & RAM metrics for the account owner.
pub async fn account_usage(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Query(q): Query<AccountUsageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let target_user_id = if claims.role == "admin" {
        q.user_id.unwrap_or(claims.sub)
    } else {
        if let Some(requested) = q.user_id {
            if requested != claims.sub {
                return Err(err(StatusCode::FORBIDDEN, "Cannot inspect another user's usage"));
            }
        }
        claims.sub
    };

    // 1. Sites owned by target user on this server
    let sites: Vec<(Uuid, String, String, bool, Option<i32>)> = sqlx::query_as(
        "SELECT id, domain, runtime, enabled, bandwidth_quota_mb \
         FROM sites WHERE user_id = $1 AND server_id = $2 ORDER BY domain ASC",
    )
    .bind(target_user_id)
    .bind(server_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("account usage sites", e))?;

    let site_domains: Vec<String> = sites.iter().map(|(_, d, _, _, _)| d.clone()).collect();
    let site_ids: Vec<Uuid> = sites.iter().map(|(id, _, _, _, _)| *id).collect();

    // 2. Databases attached to those sites (or owned stacks for admins)
    let databases: Vec<(Uuid, String, String, Option<String>, Option<Uuid>)> = if site_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT d.id, d.name, d.engine, d.container_id, d.site_id \
             FROM databases d \
             WHERE d.site_id = ANY($1) \
             ORDER BY d.name ASC",
        )
        .bind(&site_ids)
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("account usage databases", e))?
    };

    // 3. Mail domains matching the user's site domains (or all mail domains if admin inspecting self without filter)
    let mail_domains: Vec<(Uuid, String)> = if site_domains.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT id, domain FROM mail_domains WHERE domain = ANY($1) ORDER BY domain ASC",
        )
        .bind(&site_domains)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };
    let mail_domain_names: Vec<String> = mail_domains.iter().map(|(_, d)| d.clone()).collect();

    // 4. Current-month bandwidth usage per site
    let ym = chrono::Utc::now().format("%Y-%m").to_string();
    let bw_rows: Vec<(Uuid, i64)> = if site_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT site_id, bytes_total FROM site_traffic_usage \
             WHERE site_id = ANY($1) AND year_month = $2",
        )
        .bind(&site_ids)
        .bind(&ym)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    };
    let bw_map: HashMap<Uuid, i64> = bw_rows.into_iter().collect();

    // 5. Ask agent for real disk sizes & live unit CPU/RAM in parallel
    let db_queries: Vec<serde_json::Value> = databases
        .iter()
        .map(|(_, name, engine, cid, _)| {
            serde_json::json!({
                "name": name,
                "engine": engine,
                "container_id": cid,
            })
        })
        .collect();

    let (disk_res, metrics_res) = tokio::join!(
        agent.post(
            "/usage/tenant-disk",
            Some(serde_json::json!({
                "site_domains": &site_domains,
                "mail_domains": &mail_domain_names,
                "databases": db_queries,
            })),
        ),
        agent.post(
            "/usage/site-metrics",
            Some(serde_json::json!({
                "domains": &site_domains,
            })),
        ),
    );

    let disk_json = disk_res.unwrap_or_else(|_| serde_json::json!({}));
    let metrics_json = metrics_res.unwrap_or_else(|_| serde_json::json!({}));

    let mut site_disk_map: HashMap<String, u64> = HashMap::new();
    if let Some(arr) = disk_json.get("sites").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(d), Some(b)) = (
                item.get("domain").and_then(|v| v.as_str()),
                item.get("bytes").and_then(|v| v.as_u64()),
            ) {
                site_disk_map.insert(d.to_string(), b);
            }
        }
    }
    let mut db_disk_map: HashMap<String, u64> = HashMap::new();
    if let Some(arr) = disk_json.get("databases").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(n), Some(b)) = (
                item.get("name").and_then(|v| v.as_str()),
                item.get("bytes").and_then(|v| v.as_u64()),
            ) {
                db_disk_map.insert(n.to_string(), b);
            }
        }
    }
    let mut mail_disk_map: HashMap<String, u64> = HashMap::new();
    if let Some(arr) = disk_json.get("mail_domains").and_then(|v| v.as_array()) {
        for item in arr {
            if let (Some(d), Some(b)) = (
                item.get("domain").and_then(|v| v.as_str()),
                item.get("bytes").and_then(|v| v.as_u64()),
            ) {
                mail_disk_map.insert(d.to_string(), b);
            }
        }
    }

    let mut units_by_domain: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    if let Some(arr) = metrics_json.get("units").and_then(|v| v.as_array()) {
        for u in arr {
            if let Some(d) = u.get("domain").and_then(|v| v.as_str()) {
                units_by_domain.entry(d.to_string()).or_default().push(u.clone());
            }
        }
    }

    let files_bytes = disk_json.get("files_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let databases_bytes = disk_json.get("databases_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let mail_bytes = disk_json.get("mail_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let total_bytes = files_bytes
        .saturating_add(databases_bytes)
        .saturating_add(mail_bytes);

    // Optional reseller quota if this user belongs to a reseller
    let reseller_quota_mb: Option<i32> = sqlx::query_scalar(
        "SELECT rp.max_disk_mb FROM reseller_profiles rp \
         JOIN users u ON u.reseller_id = rp.id WHERE u.id = $1",
    )
    .bind(target_user_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let site_rows: Vec<serde_json::Value> = sites
        .into_iter()
        .map(|(id, domain, runtime, enabled, bw_quota)| {
            let units = units_by_domain.remove(&domain).unwrap_or_default();
            let live_cpu_pct: f64 = units
                .iter()
                .filter_map(|u| u.get("cpu_pct").and_then(|v| v.as_f64()))
                .sum();
            let live_mem_bytes: u64 = units
                .iter()
                .filter_map(|u| u.get("mem_bytes").and_then(|v| v.as_u64()))
                .sum();
            let live_tasks: i64 = units
                .iter()
                .filter_map(|u| u.get("tasks").and_then(|v| v.as_i64()))
                .sum();
            serde_json::json!({
                "site_id": id,
                "domain": domain,
                "runtime": runtime,
                "enabled": enabled,
                "files_bytes": site_disk_map.get(&domain).copied().unwrap_or(0),
                "bandwidth_bytes": bw_map.get(&id).copied().unwrap_or(0),
                "bandwidth_quota_mb": bw_quota,
                "live_cpu_pct": (live_cpu_pct * 10.0).round() / 10.0,
                "live_mem_bytes": live_mem_bytes,
                "live_tasks": live_tasks,
                "units": units,
            })
        })
        .collect();

    let db_rows: Vec<serde_json::Value> = databases
        .into_iter()
        .map(|(id, name, engine, _, site_id)| {
            serde_json::json!({
                "id": id,
                "name": name,
                "engine": engine,
                "site_id": site_id,
                "bytes": db_disk_map.get(&name).copied().unwrap_or(0),
            })
        })
        .collect();

    let mail_rows: Vec<serde_json::Value> = mail_domains
        .into_iter()
        .map(|(id, domain)| {
            serde_json::json!({
                "id": id,
                "domain": domain,
                "bytes": mail_disk_map.get(&domain).copied().unwrap_or(0),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "user_id": target_user_id,
        "year_month": ym,
        "summary": {
            "files_bytes": files_bytes,
            "databases_bytes": databases_bytes,
            "mail_bytes": mail_bytes,
            "total_bytes": total_bytes,
            "quota_disk_mb": reseller_quota_mb,
        },
        "sites": site_rows,
        "databases": db_rows,
        "mail_domains": mail_rows,
    })))
}

/// GET /api/sites/{id}/resource-history?hours=24 — Per-site/worker CPU & RAM history
/// plus live systemd cgroup snapshot, accessible to the site owner and admins.
pub async fn site_resource_history(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = crate::helpers::site_agent_for_caller(&state, id, &claims).await?;
    let hours = clamp_history_hours(q.hours);

    let points: Vec<SiteMetricPoint> = sqlx::query_as(
        "SELECT unit_name, unit_kind, cpu_pct, mem_bytes, tasks, created_at \
         FROM site_resource_metrics \
         WHERE site_id = $1 AND created_at >= NOW() - ($2 * INTERVAL '1 hour') \
         ORDER BY created_at ASC LIMIT 2000",
    )
    .bind(id)
    .bind(hours)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("site resource history", e))?;

    let live = agent
        .post(
            "/usage/site-metrics",
            Some(serde_json::json!({ "domains": [&domain] })),
        )
        .await
        .ok()
        .and_then(|v| v.get("units").cloned())
        .unwrap_or_else(|| serde_json::json!([]));

    Ok(Json(serde_json::json!({
        "site_id": id,
        "domain": domain,
        "hours": hours,
        "live": live,
        "history": points,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_history_hours_bounds_window() {
        assert_eq!(clamp_history_hours(None), 24);
        assert_eq!(clamp_history_hours(Some(0)), 1);
        assert_eq!(clamp_history_hours(Some(-5)), 1);
        assert_eq!(clamp_history_hours(Some(72)), 72);
        assert_eq!(clamp_history_hours(Some(999)), 168);
    }
}
