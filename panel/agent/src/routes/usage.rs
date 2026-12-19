//! Agent endpoints for tenant disk usage breakdown and per-site/worker live metrics.

use axum::{http::StatusCode, routing::post, Json, Router};
use serde::Deserialize;

use super::AppState;
use crate::services::usage;

type ApiErr = (StatusCode, Json<serde_json::Value>);

#[derive(Deserialize)]
struct TenantDiskRequest {
    #[serde(default)]
    site_domains: Vec<String>,
    #[serde(default)]
    mail_domains: Vec<String>,
    #[serde(default)]
    databases: Vec<usage::DbDiskQuery>,
}

#[derive(Deserialize)]
struct SiteMetricsRequest {
    #[serde(default)]
    domains: Vec<String>,
}

/// POST /usage/tenant-disk — Measure disk usage for a tenant's sites, maildirs, and databases.
async fn tenant_disk(
    Json(body): Json<TenantDiskRequest>,
) -> Result<Json<usage::TenantDiskReport>, ApiErr> {
    let report = usage::measure_tenant_disk(
        &body.site_domains,
        &body.mail_domains,
        &body.databases,
    )
    .await;
    Ok(Json(report))
}

/// POST /usage/site-metrics — Collect live systemd cgroup CPU/RAM/task stats per site & worker.
async fn site_metrics(
    Json(body): Json<SiteMetricsRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let units = usage::collect_site_unit_metrics(&body.domains).await;
    Ok(Json(serde_json::json!({ "units": units })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/usage/tenant-disk", post(tenant_disk))
        .route("/usage/site-metrics", post(site_metrics))
}
