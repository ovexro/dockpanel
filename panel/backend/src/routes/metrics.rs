use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{internal_error, err, ApiError};
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct MetricsQuery {
    pub metric_type: Option<String>,
    pub hours: Option<i32>,
}

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct MetricPoint {
    pub value: f64,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
}

/// The `metrics_history` expression a `metric_type` names, or `None` for a type
/// nothing records.
fn series_expression(metric_type: &str) -> Option<&'static str> {
    match metric_type {
        "cpu" => Some("m.cpu_pct::float8"),
        "mem_pct" => Some("m.mem_pct::float8"),
        "memory_mb" => Some("m.mem_pct::float8 * s.ram_mb::float8 / 100"),
        "disk_pct" => Some("m.disk_pct::float8"),
        _ => None,
    }
}

/// Average, minimum and maximum to one decimal; all `null` for an empty series.
fn summarize(values: &[f64]) -> serde_json::Value {
    let round = |v: f64| (v * 10.0).round() / 10.0;
    let some = !values.is_empty();
    serde_json::json!({
        "avg": some.then(|| round(values.iter().sum::<f64>() / values.len() as f64)),
        "min": values.iter().copied().reduce(f64::min).map(round),
        "max": values.iter().copied().reduce(f64::max).map(round),
        "count": values.len(),
    })
}

/// GET /api/servers/{id}/metrics — Get performance metrics history.
///
/// Reads `metrics_history`, which the metrics collector writes for every server,
/// the panel's own included. The older `metrics` table was written only by a
/// remote agent's check-in, so "This Server" never had a row in it (GH #261).
pub async fn server_metrics(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(server_id): Path<Uuid>,
    Query(params): Query<MetricsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // An administrator sees every machine; anybody else the ones they hold.
    let exists: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM servers WHERE id = $1 AND ($3 OR user_id = $2)",
    )
    .bind(server_id)
    .bind(claims.sub)
    .bind(claims.role == "admin")
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("server metrics", e))?;

    if exists.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "Server not found"));
    }

    let hours = params.hours.unwrap_or(24).min(168).max(1);
    let metric_type = params.metric_type.as_deref().unwrap_or("cpu");
    let Some(value) = series_expression(metric_type) else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "metric_type must be cpu, mem_pct, memory_mb or disk_pct",
        ));
    };

    // `value` is one of the fixed expressions above, never the caller's text.
    // `memory_mb` is NULL until the server has reported its RAM size.
    let points: Vec<MetricPoint> = sqlx::query_as(&format!(
        "SELECT {value} AS value, m.created_at AS recorded_at \
         FROM metrics_history m JOIN servers s ON s.id = m.server_id \
         WHERE m.server_id = $1 AND m.created_at > NOW() - make_interval(hours => $2) \
         AND {value} IS NOT NULL \
         ORDER BY m.created_at ASC"
    ))
    .bind(server_id)
    .bind(hours)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("server metrics", e))?;

    let values: Vec<f64> = points.iter().map(|p| p.value).collect();

    Ok(Json(serde_json::json!({
        "metric_type": metric_type,
        "hours": hours,
        "points": points,
        "summary": summarize(&values),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_series_summarizes_to_nulls_not_an_error_or_zeroes() {
        let s = summarize(&[]);
        assert!(s["avg"].is_null() && s["min"].is_null() && s["max"].is_null());
        assert_eq!(s["count"], 0);
    }

    #[test]
    fn a_series_summarizes_to_one_decimal() {
        let s = summarize(&[1.0, 2.0, 2.05]);
        assert_eq!((s["avg"].as_f64(), s["min"].as_f64(), s["max"].as_f64()),
                   (Some(1.7), Some(1.0), Some(2.1)));
    }

    #[test]
    fn a_type_nothing_records_is_refused() {
        assert!(series_expression("memory").is_none());
        assert!(series_expression("cpu; DROP TABLE servers").is_none());
    }
}
