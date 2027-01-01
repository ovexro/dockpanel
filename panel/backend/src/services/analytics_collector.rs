//! Site analytics collection: every five minutes, asks the agent of each site that
//! has analytics switched on for the page views and request totals logged since
//! the last checkpoint. Other sites are never asked about.
//!
//! The logs live on the server that owns the site, so this takes the registry,
//! like `traffic_accounting_scheduler`. Each site is independent.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Days, NaiveDate, Utc};
use futures::StreamExt;
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::services::agent::{AgentError, AgentRegistry};

const PAGEVIEW_RETENTION_DAYS: i32 = 90;
const HOURLY_RETENTION_MONTHS: i32 = 13;
/// Chunks (4 MB of log each) per site, source and tick: a busy site catches up
/// over several ticks instead of holding up the rest.
const MAX_CHUNKS: usize = 16;
const SERVERS_AT_ONCE: usize = 8;
/// Calls in a row a server may leave unanswered before its tick is over.
const UNANSWERED_LIMIT: u32 = 2;
const PRUNE_BATCH: i64 = 20_000;

#[derive(sqlx::FromRow)]
struct CollectSite {
    id: Uuid,
    domain: String,
    server_id: Uuid,
    enabled_at: DateTime<Utc>,
    analytics_script_enabled: bool,
}

#[derive(Deserialize)]
struct Delta {
    inode: i64,
    offset: i64,
    read_until: i64,
    more: bool,
    pageviews: Vec<PageView>,
    hours: Vec<HourTotals>,
}

#[derive(Deserialize)]
struct PageView {
    ts: i64,
    visitor: Uuid,
    path: String,
    referrer: Option<String>,
    browser: String,
    os: String,
    device: String,
    country: Option<String>,
}

#[derive(Deserialize)]
struct HourTotals {
    hour: i64,
    requests: i64,
    bytes: i64,
    s2xx: i64,
    s3xx: i64,
    s4xx: i64,
    s5xx: i64,
}

pub async fn run(pool: PgPool, agents: AgentRegistry, mut shutdown_rx: tokio::sync::broadcast::Receiver<()>) {
    tracing::info!("Analytics collector started");
    // Offset from the traffic accounting poll, which reads the same files.
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(45)) => {}
        _ = shutdown_rx.recv() => return,
    }
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                collect_all(&pool, &agents).await;
                if let Err(e) = prune(&pool).await {
                    tracing::warn!("Analytics: pruning failed: {e}");
                }
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("Analytics collector shutting down gracefully");
                return;
            }
        }
    }
}

async fn collect_all(pool: &PgPool, agents: &AgentRegistry) {
    let sites: Vec<CollectSite> = match sqlx::query_as(
        "SELECT id, domain, server_id, analytics_enabled_at AS enabled_at, analytics_script_enabled \
         FROM sites WHERE analytics_enabled_at IS NOT NULL",
    )
    .fetch_all(pool)
    .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("Analytics: failed to list sites: {e}");
            return;
        }
    };
    let mut by_server: HashMap<Uuid, Vec<CollectSite>> = HashMap::new();
    for site in sites {
        by_server.entry(site.server_id).or_default().push(site);
    }
    futures::stream::iter(by_server.into_values())
        .for_each_concurrent(SERVERS_AT_ONCE, |sites| collect_server(pool, agents, sites))
        .await;
}

/// One server's sites, in turn. A server that does not answer costs a full
/// timeout per call, so its remaining sites wait for the next tick.
async fn collect_server(pool: &PgPool, agents: &AgentRegistry, sites: Vec<CollectSite>) {
    let mut unanswered = 0;
    for site in &sites {
        for source in ["log", "script"] {
            if source == "script" && !site.analytics_script_enabled {
                continue;
            }
            let problem = if unanswered >= UNANSWERED_LIMIT {
                "unavailable"
            } else {
                let result = collect_one(pool, agents, site, source).await;
                if let Err(e) = roll_up_pending(pool, site.id, source, Utc::now().date_naive()).await {
                    tracing::warn!("Analytics: daily sums of {} ({source}) failed: {e}", site.domain);
                }
                match result {
                    Ok(()) => {
                        unanswered = 0;
                        continue;
                    }
                    // The handler never answers 404, so this is an agent without it.
                    Err(CollectError::Agent(AgentError::Status(404, _))) => "agent_outdated",
                    Err(e) => {
                        if matches!(e, CollectError::Agent(AgentError::Connection(_) | AgentError::Request(_))) {
                            unanswered += 1;
                        }
                        tracing::warn!("Analytics: collecting {} ({source}) failed: {e}", site.domain);
                        "unavailable"
                    }
                }
            };
            sqlx::query(
                "INSERT INTO site_analytics_offsets (site_id, source, problem) \
                 SELECT id, $2, $3 FROM sites WHERE id = $1 AND analytics_enabled_at = $4 FOR SHARE \
                 ON CONFLICT (site_id, source) DO UPDATE SET problem = $3",
            )
            .bind(site.id)
            .bind(source)
            .bind(problem)
            .bind(site.enabled_at)
            .execute(pool)
            .await
            .ok();
        }
    }
}

#[derive(Debug)]
enum CollectError {
    Agent(AgentError),
    Reply(serde_json::Error),
    Db(sqlx::Error),
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Agent(e) => write!(f, "{e}"),
            Self::Reply(e) => write!(f, "unexpected agent reply: {e}"),
            Self::Db(e) => write!(f, "{e}"),
        }
    }
}

impl From<sqlx::Error> for CollectError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e)
    }
}

async fn collect_one(pool: &PgPool, agents: &AgentRegistry, site: &CollectSite, source: &str) -> Result<(), CollectError> {
    let agent = agents.for_server(site.server_id).await.map_err(CollectError::Agent)?;
    let salts = current_salts(pool, Utc::now().date_naive()).await?;

    let checkpoint: Option<(Option<i64>, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT log_inode, log_offset, read_until FROM site_analytics_offsets WHERE site_id = $1 AND source = $2",
    )
    .bind(site.id)
    .bind(source)
    .fetch_optional(pool)
    .await?;
    // What was logged while analytics were off is not collected, so on the first
    // call a rotated log that ended before they were switched on is old news.
    let enabled_at = site.enabled_at.timestamp();
    let (mut inode, mut offset, mut read_until) = checkpoint.unwrap_or_default();
    read_until = read_until.or(Some(enabled_at));

    for _ in 0..MAX_CHUNKS {
        let reply = agent
            .post(
                &format!("/nginx/site-analytics-delta/{}", site.domain),
                Some(serde_json::json!({
                    "source": source,
                    "inode": inode,
                    "offset": offset,
                    "read_until": read_until,
                    "not_before": enabled_at,
                    "salts": &salts,
                })),
            )
            .await
            .map_err(CollectError::Agent)?;
        let delta: Delta = serde_json::from_value(reply).map_err(CollectError::Reply)?;
        let stored = store(pool, site, source, &delta).await?;
        if !stored || !delta.more {
            break;
        }
        (inode, offset, read_until) = (Some(delta.inode), Some(delta.offset), Some(delta.read_until));
    }
    Ok(())
}

/// Today's and yesterday's salts, created on first use. `prune` deletes older ones.
async fn current_salts(pool: &PgPool, today: NaiveDate) -> Result<HashMap<String, String>, sqlx::Error> {
    let yesterday = today - Days::new(1);
    for day in [yesterday, today] {
        sqlx::query("INSERT INTO analytics_salts (day, salt) VALUES ($1, $2) ON CONFLICT (day) DO NOTHING")
            .bind(day)
            .bind(hex::encode(rand::random::<[u8; 32]>()))
            .execute(pool)
            .await?;
    }
    let rows: Vec<(NaiveDate, String)> =
        sqlx::query_as("SELECT day, salt FROM analytics_salts").fetch_all(pool).await?;
    Ok(rows.into_iter().map(|(d, s)| (d.format("%Y-%m-%d").to_string(), s)).collect())
}

/// Rows and checkpoint in ONE transaction. Apart, a crash in between either
/// counts a chunk twice or never. `false`: analytics were switched off while the
/// agent was reading, and nothing was stored.
async fn store(pool: &PgPool, site: &CollectSite, source: &str, delta: &Delta) -> Result<bool, CollectError> {
    let site_id = site.id;
    let time = |t: i64| DateTime::<Utc>::from_timestamp(t, 0).unwrap_or_default();
    let mut tx = pool.begin().await?;

    // Locked, so switching off waits for this and then deletes it too.
    let on: Option<i32> = sqlx::query_scalar("SELECT 1 FROM sites WHERE id = $1 AND analytics_enabled_at = $2 FOR SHARE")
        .bind(site_id)
        .bind(site.enabled_at)
        .fetch_optional(&mut *tx)
        .await?;
    if on.is_none() {
        return Ok(false);
    }

    if !delta.pageviews.is_empty() {
        let v = &delta.pageviews;
        sqlx::query(
            "INSERT INTO site_pageviews (site_id, source, ts, visitor, path, referrer, browser, os, device, country) \
             SELECT $1, $2, * FROM UNNEST($3::timestamptz[], $4::uuid[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])",
        )
        .bind(site_id)
        .bind(source)
        .bind(v.iter().map(|p| time(p.ts)).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.visitor).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.path.as_str()).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.referrer.as_deref()).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.browser.as_str()).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.os.as_str()).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.device.as_str()).collect::<Vec<_>>())
        .bind(v.iter().map(|p| p.country.as_deref()).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }

    for h in &delta.hours {
        sqlx::query(
            "INSERT INTO site_requests_hourly AS t (site_id, hour, requests, bytes, s2xx, s3xx, s4xx, s5xx) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (site_id, hour) DO UPDATE SET \
                requests = t.requests + EXCLUDED.requests, bytes = t.bytes + EXCLUDED.bytes, \
                s2xx = t.s2xx + EXCLUDED.s2xx, s3xx = t.s3xx + EXCLUDED.s3xx, \
                s4xx = t.s4xx + EXCLUDED.s4xx, s5xx = t.s5xx + EXCLUDED.s5xx",
        )
        .bind(site_id)
        .bind(time(h.hour))
        .bind(h.requests)
        .bind(h.bytes)
        .bind(h.s2xx)
        .bind(h.s3xx)
        .bind(h.s4xx)
        .bind(h.s5xx)
        .execute(&mut *tx)
        .await?;
    }

    // Inode 0: there is no log yet, so there is no place to keep.
    let found = delta.inode != 0;
    let first_day = delta.pageviews.iter().map(|p| time(p.ts).date_naive()).min();
    sqlx::query(
        "INSERT INTO site_analytics_offsets AS t (site_id, source, log_inode, log_offset, read_until, collected_at, rollup_from) \
         VALUES ($1, $2, $3, $4, $5, NOW(), $6) \
         ON CONFLICT (site_id, source) DO UPDATE SET \
            log_inode = $3, log_offset = $4, read_until = $5, collected_at = NOW(), problem = NULL, \
            since = CASE WHEN t.collected_at IS NULL THEN NOW() ELSE t.since END, \
            rollup_from = LEAST(t.rollup_from, $6)",
    )
    .bind(site_id)
    .bind(source)
    .bind(found.then_some(delta.inode))
    .bind(found.then_some(delta.offset))
    .bind(found.then_some(delta.read_until))
    .bind(first_day)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(true)
}

/// Write the daily sums of the days that are over. Distinct visitors cannot be
/// added to, so a day is counted from all its rows, which is why today is not
/// summed at every tick: readers count today's rows themselves. Rows that arrive
/// late move `rollup_from` back, and their day is counted again.
///
/// A day at a time, each committed on its own: all pending days in one statement
/// ran into the statement limit on a busy site, and then never got any further.
async fn roll_up_pending(pool: &PgPool, site_id: Uuid, source: &str, today: NaiveDate) -> Result<(), sqlx::Error> {
    while roll_up_next_day(pool, site_id, source, today).await? {}
    Ok(())
}

/// Sum the first day still pending. `false`: every finished day is summed.
async fn roll_up_next_day(pool: &PgPool, site_id: Uuid, source: &str, today: NaiveDate) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let day: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT rollup_from FROM site_analytics_offsets WHERE site_id = $1 AND source = $2 AND rollup_from < $3 FOR UPDATE",
    )
    .bind(site_id)
    .bind(source)
    .bind(today)
    .fetch_optional(&mut *tx)
    .await?
    .flatten();
    let Some(day) = day else { return Ok(false) };
    let next = day + Days::new(1);
    // One very busy day takes longer than the pool's 30 s.
    sqlx::query("SET LOCAL statement_timeout = '10min'").execute(&mut *tx).await?;

    sqlx::query("DELETE FROM site_pageviews_daily WHERE site_id = $1 AND source = $2 AND day = $3")
        .bind(site_id)
        .bind(source)
        .bind(day)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO site_pageviews_daily (site_id, source, day, dimension, value, visitors, views) \
         SELECT $1, $2, $3, d.dimension, d.value, COUNT(DISTINCT p.visitor), COUNT(*) \
         FROM site_pageviews p, LATERAL (VALUES \
            ('total', ''), ('path', p.path), ('referrer', p.referrer), ('country', COALESCE(p.country, '')), \
            ('browser', p.browser), ('os', p.os), ('device', p.device)) AS d(dimension, value) \
         WHERE p.site_id = $1 AND p.source = $2 AND d.value IS NOT NULL \
           AND p.ts >= $3::date::timestamp AT TIME ZONE 'UTC' AND p.ts < $4::date::timestamp AT TIME ZONE 'UTC' \
         GROUP BY d.dimension, d.value",
    )
    .bind(site_id)
    .bind(source)
    .bind(day)
    .bind(next)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE site_analytics_offsets SET rollup_from = $3 WHERE site_id = $1 AND source = $2")
        .bind(site_id)
        .bind(source)
        .bind(next)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

async fn prune(pool: &PgPool) -> Result<(), sqlx::Error> {
    // Once a salt is gone, that day's visitor hashes lead nowhere. First, and here
    // rather than where salts are made, so it also happens when no site is on.
    sqlx::query("DELETE FROM analytics_salts WHERE day < $1")
        .bind(Utc::now().date_naive() - Days::new(1))
        .execute(pool)
        .await?;
    // Bounded per tick; whatever is left goes on the next one.
    for _ in 0..25 {
        let gone = sqlx::query(
            "DELETE FROM site_pageviews WHERE ctid = ANY(ARRAY(\
                SELECT ctid FROM site_pageviews WHERE ts < NOW() - make_interval(days => $1) LIMIT $2))",
        )
        .bind(PAGEVIEW_RETENTION_DAYS)
        .bind(PRUNE_BATCH)
        .execute(pool)
        .await?
        .rows_affected();
        if (gone as i64) < PRUNE_BATCH {
            break;
        }
    }
    sqlx::query("DELETE FROM site_pageviews_daily WHERE day < (NOW() AT TIME ZONE 'UTC')::date - $1")
        .bind(PAGEVIEW_RETENTION_DAYS)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM site_requests_hourly WHERE hour < NOW() - make_interval(months => $1)")
        .bind(HOURLY_RETENTION_MONTHS)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    /// A backlog that takes longer to sum than the pool's statement limit, on a
    /// throwaway database:
    /// `ROLL_UP_TEST_DB=postgres://... cargo test backlog_of_days -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn a_backlog_of_days_is_summed_despite_the_statement_limit() {
        let url = std::env::var("ROLL_UP_TEST_DB").unwrap();
        let setup = PgPoolOptions::new().connect(&url).await.unwrap();
        sqlx::migrate!("./migrations").run(&setup).await.unwrap();
        let today = Utc::now().date_naive();
        let user: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash) VALUES (gen_random_uuid() || '@example.org', 'x') RETURNING id",
        )
        .fetch_one(&setup)
        .await
        .unwrap();
        let server: Uuid = sqlx::query_scalar(
            "INSERT INTO servers (user_id, name, agent_token) VALUES ($1, gen_random_uuid()::text, 'x') RETURNING id",
        )
        .bind(user)
        .fetch_one(&setup)
        .await
        .unwrap();
        let site: Uuid = sqlx::query_scalar(
            "INSERT INTO sites (user_id, server_id, domain) VALUES ($1, $2, gen_random_uuid() || '.example.org') RETURNING id",
        )
        .bind(user)
        .bind(server)
        .fetch_one(&setup)
        .await
        .unwrap();
        // Ten finished days of 20,000 views, and 100 views today.
        sqlx::query(
            "INSERT INTO site_pageviews (site_id, source, ts, visitor, path, referrer, browser, os, device) \
             SELECT $1, 'log', ($2::date - d)::timestamp AT TIME ZONE 'UTC' + n * interval '1 second', \
                    md5((n % 500)::text)::uuid, '/p/' || (n % 100), '', 'Chrome', 'Linux', 'Desktop' \
             FROM generate_series(0, 10) d, generate_series(1, 20000) n WHERE d > 0 OR n <= 100",
        )
        .bind(site)
        .bind(today)
        .execute(&setup)
        .await
        .unwrap();
        sqlx::query("INSERT INTO site_analytics_offsets (site_id, source, rollup_from) VALUES ($1, 'log', $2)")
            .bind(site)
            .bind(today - Days::new(10))
            .execute(&setup)
            .await
            .unwrap();

        let limited = PgPoolOptions::new()
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET statement_timeout = '50'").execute(conn).await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .unwrap();
        roll_up_pending(&limited, site, "log", today).await.unwrap();

        let (days, views, visitors): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(*), SUM(views)::bigint, SUM(visitors)::bigint FROM site_pageviews_daily \
             WHERE site_id = $1 AND dimension = 'total'",
        )
        .bind(site)
        .fetch_one(&setup)
        .await
        .unwrap();
        assert_eq!((days, views, visitors), (10, 200_000, 5_000));
        let from: NaiveDate =
            sqlx::query_scalar("SELECT rollup_from FROM site_analytics_offsets WHERE site_id = $1")
                .bind(site)
                .fetch_one(&setup)
                .await
                .unwrap();
        assert_eq!(from, today);
    }
}
