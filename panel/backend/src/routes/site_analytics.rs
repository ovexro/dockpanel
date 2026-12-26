//! Site analytics: what `services::analytics_collector` stored, aggregated for
//! one site and one period.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Duration, DurationRound, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{agent_error, err, internal_error, ApiError};
use crate::helpers::{site_agent_for_caller, site_domain_for_caller};
use crate::services::activity;
use crate::AppState;

const TOP: i64 = 10;

#[derive(Deserialize, Default)]
pub struct AnalyticsQuery {
    range: Option<String>,
    source: Option<String>,
    path: Option<String>,
    /// `""` is a direct visit.
    referrer: Option<String>,
    /// `""` is an unknown country.
    country: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    device: Option<String>,
}

impl AnalyticsQuery {
    fn is_filtered(&self) -> bool {
        [&self.path, &self.referrer, &self.country, &self.browser, &self.os, &self.device].iter().any(|f| f.is_some())
    }
}

/// A period of whole buckets ending with the one in progress.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Period {
    start: DateTime<Utc>,
    now: DateTime<Utc>,
    bucket: Duration,
    buckets: i32,
}

impl Period {
    fn parse(range: &str, now: DateTime<Utc>) -> Option<Self> {
        let (bucket, buckets) = match range {
            "24h" => (Duration::hours(1), 24),
            "7d" => (Duration::days(1), 7),
            "30d" => (Duration::days(1), 30),
            "90d" => (Duration::days(1), 90),
            _ => return None,
        };
        let start = now.duration_trunc(bucket).ok()? - bucket * (buckets - 1);
        Some(Self { start, now, bucket, buckets })
    }

    fn length(&self) -> Duration {
        self.bucket * self.buckets
    }

    /// The period before, cut at the same point: comparing a day in progress to
    /// a finished one would always show a drop.
    fn previous(&self) -> Self {
        Self { start: self.start - self.length(), now: self.now - self.length(), ..*self }
    }

    fn end(&self) -> DateTime<Utc> {
        self.start + self.length()
    }

    fn index(&self, t: DateTime<Utc>) -> Option<usize> {
        let i = (t - self.start).num_seconds().div_euclid(self.bucket.num_seconds());
        (0..self.buckets as i64).contains(&i).then_some(i as usize)
    }
}

#[derive(Serialize, Default, Debug, sqlx::FromRow)]
struct Totals {
    visitors: i64,
    views: i64,
    #[sqlx(default)]
    requests: i64,
    #[sqlx(default)]
    bytes: i64,
}

#[derive(Serialize, Clone)]
struct Point {
    t: DateTime<Utc>,
    visitors: i64,
    views: i64,
    requests: i64,
}

#[derive(Serialize, sqlx::FromRow)]
struct Row {
    value: String,
    visitors: i64,
    views: i64,
}

/// The rows a query is about. Every value is a bind; the text is constant.
const MATCHING: &str = "site_id = $1 AND source = $2 AND ts >= $3 AND ts < $4 \
    AND ($5::text IS NULL OR path = $5) AND ($6::text IS NULL OR referrer = $6) \
    AND ($7::text IS NULL OR COALESCE(country, '') = $7) AND ($8::text IS NULL OR browser = $8) \
    AND ($9::text IS NULL OR os = $9) AND ($10::text IS NULL OR device = $10)";

struct Reader<'a> {
    db: &'a PgPool,
    site_id: Uuid,
    source: &'static str,
    filter: &'a AnalyticsQuery,
    /// Read whole days from `site_pageviews_daily`: possible when nothing is
    /// filtered, and what keeps 90 days of a busy site fast.
    daily: bool,
}

macro_rules! bind_matching {
    ($query:expr, $r:expr, $from:expr, $to:expr) => {
        $query
            .bind($r.site_id)
            .bind($r.source)
            .bind($from)
            .bind($to)
            .bind(&$r.filter.path)
            .bind(&$r.filter.referrer)
            .bind(&$r.filter.country)
            .bind(&$r.filter.browser)
            .bind(&$r.filter.os)
            .bind(&$r.filter.device)
    };
}

impl Reader<'_> {
    /// A visitor's hash changes every UTC day, so over several days this is the
    /// sum of each day's visitors.
    async fn totals(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Result<Totals, sqlx::Error> {
        // `to` may fall within a day, and that day has to come from the rows.
        let whole_until = if self.daily { to.duration_trunc(Duration::days(1)).unwrap_or(from) } else { from };
        let sql = format!("SELECT COUNT(DISTINCT visitor) AS visitors, COUNT(*) AS views FROM site_pageviews WHERE {MATCHING}");
        let mut totals: Totals = bind_matching!(sqlx::query_as(&sql), self, whole_until, to).fetch_one(self.db).await?;
        if self.daily {
            let (visitors, views): (i64, i64) = sqlx::query_as(
                "SELECT COALESCE(SUM(visitors), 0)::bigint, COALESCE(SUM(views), 0)::bigint FROM site_pageviews_daily \
                 WHERE site_id = $1 AND source = $2 AND dimension = 'total' AND day >= $3 AND day < $4",
            )
            .bind(self.site_id)
            .bind(self.source)
            .bind(from.date_naive())
            .bind(whole_until.date_naive())
            .fetch_one(self.db)
            .await?;
            totals.visitors += visitors;
            totals.views += views;
        }
        (totals.requests, totals.bytes) = sqlx::query_as(
            "SELECT COALESCE(SUM(requests), 0)::bigint, COALESCE(SUM(bytes), 0)::bigint \
             FROM site_requests_hourly WHERE site_id = $1 AND hour >= $2 AND hour < $3",
        )
        .bind(self.site_id)
        .bind(from)
        .bind(to)
        .fetch_one(self.db)
        .await?;
        Ok(totals)
    }

    /// Every bucket of the period, zeros included.
    async fn series(&self, p: Period) -> Result<Vec<Point>, sqlx::Error> {
        let mut points: Vec<Point> = (0..p.buckets)
            .map(|i| Point { t: p.start + p.bucket * i, visitors: 0, views: 0, requests: 0 })
            .collect();
        let secs = p.bucket.num_seconds() as f64;
        let views: Vec<(DateTime<Utc>, i64, i64)> = if self.daily {
            let days: Vec<(NaiveDate, i64, i64)> = sqlx::query_as(
                "SELECT day, visitors, views FROM site_pageviews_daily \
                 WHERE site_id = $1 AND source = $2 AND dimension = 'total' AND day >= $3 AND day < $4",
            )
            .bind(self.site_id)
            .bind(self.source)
            .bind(p.start.date_naive())
            .bind(p.end().date_naive())
            .fetch_all(self.db)
            .await?;
            days.into_iter().map(|(d, a, b)| (d.and_time(chrono::NaiveTime::MIN).and_utc(), a, b)).collect()
        } else {
            let sql = format!(
                "SELECT date_bin(make_interval(secs => $11), ts, $3), COUNT(DISTINCT visitor), COUNT(*) \
                 FROM site_pageviews WHERE {MATCHING} GROUP BY 1"
            );
            bind_matching!(sqlx::query_as(&sql), self, p.start, p.end()).bind(secs).fetch_all(self.db).await?
        };
        for (t, visitors, count) in views {
            if let Some(i) = p.index(t) {
                (points[i].visitors, points[i].views) = (visitors, count);
            }
        }
        let requests: Vec<(DateTime<Utc>, i64)> = sqlx::query_as(
            "SELECT date_bin(make_interval(secs => $4), hour, $2), SUM(requests)::bigint \
             FROM site_requests_hourly WHERE site_id = $1 AND hour >= $2 AND hour < $3 GROUP BY 1",
        )
        .bind(self.site_id)
        .bind(p.start)
        .bind(p.end())
        .bind(secs)
        .fetch_all(self.db)
        .await?;
        for (t, count) in requests {
            if let Some(i) = p.index(t) {
                points[i].requests = count;
            }
        }
        Ok(points)
    }

    /// `column` is one of the literals below, never input.
    async fn top(&self, column: &'static str, p: Period) -> Result<Vec<Row>, sqlx::Error> {
        if self.daily {
            return sqlx::query_as(
                "SELECT value, SUM(visitors)::bigint AS visitors, SUM(views)::bigint AS views FROM site_pageviews_daily \
                 WHERE site_id = $1 AND source = $2 AND dimension = $3 AND day >= $4 AND day < $5 \
                 GROUP BY 1 ORDER BY 2 DESC, 3 DESC, 1 LIMIT $6",
            )
            .bind(self.site_id)
            .bind(self.source)
            .bind(column)
            .bind(p.start.date_naive())
            .bind(p.end().date_naive())
            .bind(TOP)
            .fetch_all(self.db)
            .await;
        }
        let value = if column == "country" { "COALESCE(country, '')" } else { column };
        // Grouped by visitor first: COUNT(DISTINCT) would sort every row.
        let sql = format!(
            "SELECT value, COUNT(*) AS visitors, SUM(n)::bigint AS views FROM (\
                SELECT {value} AS value, visitor, COUNT(*) AS n FROM site_pageviews \
                WHERE {MATCHING} AND {value} IS NOT NULL GROUP BY 1, 2) v \
             GROUP BY 1 ORDER BY 2 DESC, 3 DESC, 1 LIMIT {TOP}"
        );
        bind_matching!(sqlx::query_as(&sql), self, p.start, p.end()).fetch_all(self.db).await
    }

    async fn statuses(&self, p: Period) -> Result<(i64, i64, i64, i64), sqlx::Error> {
        sqlx::query_as(
            "SELECT COALESCE(SUM(s2xx), 0)::bigint, COALESCE(SUM(s3xx), 0)::bigint, \
                    COALESCE(SUM(s4xx), 0)::bigint, COALESCE(SUM(s5xx), 0)::bigint \
             FROM site_requests_hourly WHERE site_id = $1 AND hour >= $2 AND hour < $3",
        )
        .bind(self.site_id)
        .bind(p.start)
        .bind(p.end())
        .fetch_one(self.db)
        .await
    }
}

#[derive(sqlx::FromRow)]
struct Collection {
    source: String,
    since: DateTime<Utc>,
    collected_at: Option<DateTime<Utc>>,
    problem: Option<String>,
}

/// GET /api/sites/{id}/analytics — visitors, page views and requests of a site.
pub async fn get_analytics(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Query(q): Query<AnalyticsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    site_domain_for_caller(&state, id, &claims).await?;
    let fail = |e| internal_error("site analytics", e);

    let range = q.range.as_deref().unwrap_or("7d");
    let period = Period::parse(range, Utc::now())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "range must be 24h, 7d, 30d or 90d"))?;

    let (script_enabled, script_last_seen): (bool, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT s.analytics_script_enabled, \
                (SELECT MAX(ts) FROM site_pageviews p WHERE p.site_id = s.id AND p.source = 'script') \
         FROM sites s WHERE s.id = $1",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(fail)?;

    let source = match q.source.as_deref() {
        Some("log") => "log",
        Some("script") => "script",
        None if script_enabled && script_last_seen.is_some_and(|t| t >= period.start) => "script",
        None => "log",
        Some(_) => return Err(err(StatusCode::BAD_REQUEST, "source must be log or script")),
    };

    let collections: Vec<Collection> = sqlx::query_as(
        "SELECT source, since, collected_at, problem FROM site_analytics_offsets WHERE site_id = $1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .map_err(fail)?;
    let collection = collections.iter().find(|c| c.source == source);

    let r = Reader { db: &state.db, site_id: id, source, filter: &q, daily: period.bucket == Duration::days(1) && !q.is_filtered() };
    let prev = period.previous();
    // Without a full earlier period there is nothing honest to compare with.
    let comparable = range != "90d" && collection.is_some_and(|c| c.since <= prev.start);

    let (totals, series, statuses) =
        tokio::try_join!(r.totals(period.start, period.end()), r.series(period), r.statuses(period)).map_err(fail)?;
    let (pages, referrers, countries) =
        tokio::try_join!(r.top("path", period), r.top("referrer", period), r.top("country", period))
            .map_err(fail)?;
    let (browsers, systems, devices) =
        tokio::try_join!(r.top("browser", period), r.top("os", period), r.top("device", period)).map_err(fail)?;
    let (previous, previous_series) = if comparable {
        let (t, s) = tokio::try_join!(r.totals(prev.start, prev.now), r.series(prev)).map_err(fail)?;
        (Some(t), Some(s))
    } else {
        (None, None)
    };

    Ok(Json(serde_json::json!({
        "range": range,
        "source": source,
        "bucket": if period.bucket == Duration::hours(1) { "hour" } else { "day" },
        "totals": totals,
        "previous": previous,
        "series": series,
        "previous_series": previous_series,
        "pages": pages,
        "referrers": referrers,
        "countries": countries,
        "browsers": browsers,
        "systems": systems,
        "devices": devices,
        "statuses": { "2xx": statuses.0, "3xx": statuses.1, "4xx": statuses.2, "5xx": statuses.3 },
        "collected_at": collection.and_then(|c| c.collected_at),
        "problem": collection.and_then(|c| c.problem.as_deref()),
        "script": { "enabled": script_enabled, "last_seen": script_last_seen },
    })))
}

#[derive(Deserialize)]
pub struct ScriptBody {
    enabled: bool,
}

/// PUT /api/sites/{id}/analytics/script — serve the snippet from the site, or stop.
pub async fn set_script(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<ScriptBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (domain, agent) = site_agent_for_caller(&state, id, &claims).await?;
    agent
        .put(&format!("/nginx/site-analytics-script/{domain}"), serde_json::json!({ "enabled": body.enabled }))
        .await
        .map_err(|e| agent_error("Site analytics", e))?;
    sqlx::query("UPDATE sites SET analytics_script_enabled = $2, updated_at = NOW() WHERE id = $1")
        .bind(id)
        .bind(body.enabled)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("site analytics script", e))?;
    let action = if body.enabled { "site.analytics_script_enabled" } else { "site.analytics_script_disabled" };
    activity::log_activity(&state.db, claims.sub, &claims.email, action, Some("site"), Some(&domain), None, None, claims.key_id).await;
    Ok(Json(serde_json::json!({ "enabled": body.enabled })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn periods_are_whole_buckets_ending_now() {
        let p = Period::parse("7d", at("2026-12-26T15:30:00Z")).unwrap();
        assert_eq!((p.start, p.end()), (at("2026-12-20T00:00:00Z"), at("2026-12-27T00:00:00Z")));
        let h = Period::parse("24h", at("2026-12-26T15:30:00Z")).unwrap();
        assert_eq!((h.start, h.end()), (at("2026-12-25T16:00:00Z"), at("2026-12-26T16:00:00Z")));
        assert!(Period::parse("1y", Utc::now()).is_none());
    }

    #[test]
    fn the_previous_period_is_cut_at_the_same_point() {
        let p = Period::parse("7d", at("2026-12-26T15:30:00Z")).unwrap().previous();
        assert_eq!((p.start, p.now), (at("2026-12-13T00:00:00Z"), at("2026-12-19T15:30:00Z")));
    }

    #[test]
    fn a_time_lands_in_its_bucket() {
        let p = Period::parse("7d", at("2026-12-26T15:30:00Z")).unwrap();
        assert_eq!(p.index(at("2026-12-20T00:00:00Z")), Some(0));
        assert_eq!(p.index(at("2026-12-26T23:59:59Z")), Some(6));
        assert_eq!(p.index(at("2026-12-27T00:00:00Z")), None);
        assert_eq!(p.index(at("2026-12-19T23:59:59Z")), None);
    }
}
