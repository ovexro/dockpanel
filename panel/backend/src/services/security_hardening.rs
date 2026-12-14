//! Security Hardening Service — post-incident enhancements.
//!
//! Provides:
//! - Geo-IP lookup for login/register alerting (Feature 1)
//! - Immutable security audit log writes (Feature 7)
//! - Suspicious event tracking + auto-lockdown (Feature 4/9)
//! - Lockdown state management (Feature 9/11)
//! - Tamper-resistant file logging (Feature 6)

use sqlx::PgPool;
use std::sync::OnceLock;
use std::time::Duration;
use uuid::Uuid;

/// Shared HTTP client for geo-IP lookups (reuses connections).
fn geo_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default()
    })
}

// ── Geo-IP Lookup (Feature 1) ───────────────────────────────────────────

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[allow(dead_code)]
pub struct GeoInfo {
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub isp: String,
    #[serde(default)]
    pub proxy: bool,
    #[serde(default)]
    pub hosting: bool,
    #[serde(default)]
    pub query: String,
}

/// An address that never leaves this machine's networks: nothing to look up, and nothing
/// that should be sent to a third party. Loopback, RFC 1918, link-local, CGNAT, IPv6 ULA
/// and link-local, plus the literal "unknown" that callers pass when no address was found.
///
/// This used to be `starts_with("192.168.") || starts_with("10.") || starts_with("172.")`,
/// which skipped every public 172.x address (172.217.x is Google, 172.64.x is Cloudflare)
/// and knew nothing of IPv6, so a private IPv6 client was sent to ip-api.com.
fn is_local_address(ip: &str) -> bool {
    ip == "unknown"
        || ip
            .parse::<std::net::IpAddr>()
            .map(crate::helpers::ip_is_internal)
            .unwrap_or(false)
}

/// Whether sign-in and registration addresses may be sent to ip-api.com. On by default;
/// the **Geo-IP lookup** switch in Settings turns it off. Alerts for a new address still
/// fire without it, just without a location.
pub async fn geo_lookup_enabled(pool: &PgPool) -> bool {
    get_setting_bool(pool, "security_geo_lookup_enabled", true).await
}

/// Look up geo-IP information for an IP address.
/// Uses ip-api.com free tier (45 req/min, no key needed). The free tier answers over
/// plain HTTP only, so the address is visible to anyone on the path; see
/// `docs/guides/security-hardening.md` (Geo-IP Login Alerts).
/// Returns None on failure (non-blocking, best-effort).
pub async fn lookup_geo_ip(ip: &str) -> Option<GeoInfo> {
    // Skip private/local IPs
    if is_local_address(ip) {
        return Some(GeoInfo {
            country: "Local".into(),
            city: "LAN".into(),
            isp: "Private Network".into(),
            query: ip.into(),
            ..Default::default()
        });
    }
    // Not an address at all: it would otherwise be pasted into the request path.
    ip.parse::<std::net::IpAddr>().ok()?;

    let url = format!(
        "http://ip-api.com/json/{ip}?fields=status,country,city,isp,proxy,hosting,query"
    );

    let resp = geo_client().get(&url).send().await.ok()?;
    let data: serde_json::Value = resp.json().await.ok()?;

    if data.get("status").and_then(|s| s.as_str()) != Some("success") {
        return None;
    }

    Some(GeoInfo {
        country: data["country"].as_str().unwrap_or("").into(),
        city: data["city"].as_str().unwrap_or("").into(),
        isp: data["isp"].as_str().unwrap_or("").into(),
        proxy: data["proxy"].as_bool().unwrap_or(false),
        hosting: data["hosting"].as_bool().unwrap_or(false),
        query: data["query"].as_str().unwrap_or(ip).into(),
    })
}

// ── Immutable Audit Log (Feature 7) ─────────────────────────────────────

/// Write to the immutable security audit log.
/// This table has a PostgreSQL trigger preventing UPDATE/DELETE.
#[allow(clippy::too_many_arguments)]
pub async fn audit_log(
    pool: &PgPool,
    event_type: &str,
    actor_email: Option<&str>,
    actor_ip: Option<&str>,
    target_type: Option<&str>,
    target_name: Option<&str>,
    details: Option<&str>,
    geo: Option<&GeoInfo>,
    severity: &str,
    api_key_id: Option<Uuid>,
) {
    let (country, city, isp) = geo.map(|g| {
        (Some(g.country.as_str()), Some(g.city.as_str()), Some(g.isp.as_str()))
    }).unwrap_or((None, None, None));

    if let Err(e) = sqlx::query(
        "INSERT INTO security_audit_log \
         (event_type, actor_email, actor_ip, target_type, target_name, details, \
          geo_country, geo_city, geo_isp, severity, api_key_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
    )
    .bind(event_type)
    .bind(actor_email)
    .bind(actor_ip)
    .bind(target_type)
    .bind(target_name)
    .bind(details)
    .bind(country)
    .bind(city)
    .bind(isp)
    .bind(severity)
    .bind(api_key_id)
    .execute(pool)
    .await {
        tracing::warn!("Failed to write security audit log: {e}");
    }

    // Feature 6: Also write to tamper-resistant file log
    write_to_audit_file(event_type, actor_email, actor_ip, details, severity);
}

// ── Tamper-Resistant File Logging (Feature 6) ───────────────────────────

/// Write audit entry to append-only file on disk.
/// The directory /var/lib/dockpanel/audit/ should have chattr +a set.
fn write_to_audit_file(
    event_type: &str,
    actor_email: Option<&str>,
    actor_ip: Option<&str>,
    details: Option<&str>,
    severity: &str,
) {
    use std::io::Write;

    let dir = "/var/lib/dockpanel/audit";
    let _ = std::fs::create_dir_all(dir);

    let date = chrono::Utc::now().format("%Y-%m-%d");
    let path = format!("{dir}/audit-{date}.log");

    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let ts = chrono::Utc::now().to_rfc3339();
        let email = actor_email.unwrap_or("-");
        let ip = actor_ip.unwrap_or("-");
        let det = details.unwrap_or("-");
        let _ = writeln!(file, "{ts}\t{severity}\t{event_type}\t{email}\t{ip}\t{det}");
    }
}

// ── Suspicious Event Tracking (Feature 4/9) ─────────────────────────────

/// Record a suspicious event and check if auto-lockdown threshold is reached.
/// Returns true if lockdown was triggered.
///
/// Events detected in-process pass `occurred_at: None` and are stamped now. Events
/// that were queued on disk before the panel could read them pass the time they
/// actually happened — see [`record_suspicious_event_at`].
pub async fn record_suspicious_event(
    pool: &PgPool,
    event_type: &str,
    actor_email: Option<&str>,
    actor_ip: Option<&str>,
    details: Option<&str>,
) -> bool {
    record_suspicious_event_at(pool, event_type, actor_email, actor_ip, details, None).await
}

/// As [`record_suspicious_event`], but for an event whose occurrence time is known
/// and is NOT now.
///
/// The auto-lockdown rule is "N events within M minutes", counted over `created_at`.
/// Stamping an ingested backlog with `NOW()` collapses however long it took to
/// accumulate into a single instant, so a queue that built up over months is counted
/// as one burst and trips the threshold the moment it is read. That is exactly what
/// happens on upgrade to 2.46.0: before it, suspicious-event ingestion sat under
/// `auto_heal_enabled`, which is seeded **false**, so on a stock install the agent
/// wrote `/var/lib/dockpanel/suspicious-events.jsonl` and nothing ever drained it.
/// The first tick after upgrading would replay the whole file as if it were
/// simultaneous and lock every non-admin user out for 24h.
///
/// The agent has always written a per-event `timestamp`; the ingest simply dropped
/// it. Honouring it means an old backlog lands outside the window and a genuine
/// burst still trips the rule.
pub async fn record_suspicious_event_at(
    pool: &PgPool,
    event_type: &str,
    actor_email: Option<&str>,
    actor_ip: Option<&str>,
    details: Option<&str>,
    occurred_at: Option<chrono::DateTime<chrono::Utc>>,
) -> bool {
    // Record the event. COALESCE keeps the column default for the None case rather
    // than duplicating "now" in Rust.
    let _ = sqlx::query(
        "INSERT INTO suspicious_events (event_type, actor_email, actor_ip, details, created_at) \
         VALUES ($1, $2, $3, $4, COALESCE($5, NOW()))"
    )
    .bind(event_type)
    .bind(actor_email)
    .bind(actor_ip)
    .bind(details)
    .bind(occurred_at)
    .execute(pool)
    .await;

    // Check threshold
    let threshold: i64 = get_setting_i64(pool, "security_lockdown_threshold", 5).await;
    let window_mins: i64 = get_setting_i64(pool, "security_lockdown_window_minutes", 10).await;

    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM suspicious_events \
         WHERE created_at > NOW() - make_interval(mins => $1)"
    )
    .bind(window_mins as i32)
    .fetch_one(pool)
    .await
    .unwrap_or((0,));

    if count.0 >= threshold {
        // Check if already locked down
        let locked: Option<(bool,)> = sqlx::query_as(
            "SELECT active FROM lockdown_state WHERE id = 1"
        ).fetch_optional(pool).await.ok().flatten();

        if locked.map(|(a,)| !a).unwrap_or(true) {
            // Trigger auto-lockdown
            let reason = format!(
                "Auto-lockdown: {} suspicious events in {} minutes (threshold: {})",
                count.0, window_mins, threshold
            );
            activate_lockdown(pool, "auto", &reason).await;

            audit_log(
                pool, "lockdown.auto", None, None,
                Some("system"), None,
                Some(&reason), None, "critical",
                None,
            ).await;

            return true;
        }
    }

    false
}

// ── Lockdown Management (Feature 9/11) ──────────────────────────────────

/// Activate lockdown mode.
pub async fn activate_lockdown(pool: &PgPool, triggered_by: &str, reason: &str) {
    let _ = sqlx::query(
        "UPDATE lockdown_state SET \
         active = TRUE, triggered_by = $1, triggered_at = NOW(), reason = $2, \
         terminals_disabled = TRUE, registration_disabled = TRUE, non_admin_blocked = TRUE, \
         unlocked_at = NULL, unlocked_by = NULL \
         WHERE id = 1"
    )
    .bind(triggered_by)
    .bind(reason)
    .execute(pool)
    .await;

    tracing::error!("🔒 LOCKDOWN ACTIVATED: {triggered_by} — {reason}");
}

/// Deactivate lockdown mode (admin only).
pub async fn deactivate_lockdown(pool: &PgPool, admin_email: &str) {
    let _ = sqlx::query(
        "UPDATE lockdown_state SET \
         active = FALSE, unlocked_at = NOW(), unlocked_by = $1 \
         WHERE id = 1"
    )
    .bind(admin_email)
    .execute(pool)
    .await;

    tracing::info!("🔓 LOCKDOWN DEACTIVATED by {admin_email}");
}

/// Check if system is currently in lockdown.
pub async fn is_locked_down(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT active FROM lockdown_state WHERE id = 1")
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Get lockdown state details.
pub async fn get_lockdown_state(pool: &PgPool) -> serde_json::Value {
    let row: Option<(bool, Option<String>, Option<chrono::DateTime<chrono::Utc>>, Option<String>)> =
        sqlx::query_as(
            "SELECT active, triggered_by, triggered_at, reason FROM lockdown_state WHERE id = 1"
        )
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

    match row {
        Some((active, triggered_by, triggered_at, reason)) => serde_json::json!({
            "active": active,
            "triggered_by": triggered_by,
            "triggered_at": triggered_at,
            "reason": reason,
        }),
        None => serde_json::json!({ "active": false }),
    }
}

// ── Geo-IP Alert Notification (Feature 1) ───────────────────────────────

fn or_unknown(s: &str) -> String {
    if s.is_empty() { "unknown".into() } else { s.into() }
}

/// Send an alert to all admin notification channels about a suspicious login/register.
pub async fn alert_suspicious_ip(
    pool: &PgPool,
    event: &str,      // "login" or "register"
    email: &str,
    ip: &str,
    geo: &GeoInfo,
) {
    let proxy_tag = if geo.proxy || geo.hosting { " ⚠️ PROXY/VPN/DATACENTER" } else { "" };
    // No location when the lookup is switched off or ip-api.com did not answer.
    let geo = &GeoInfo {
        country: or_unknown(&geo.country),
        city: or_unknown(&geo.city),
        isp: or_unknown(&geo.isp),
        ..geo.clone()
    };
    let subject = format!(
        "🚨 Security Alert: {} from new IP{}",
        event, proxy_tag
    );
    let message = format!(
        "User: {email}\nIP: {ip}\nCountry: {}\nCity: {}\nISP: {}{}\nTime: {}",
        geo.country, geo.city, geo.isp, proxy_tag,
        chrono::Utc::now().to_rfc3339()
    );
    let html = format!(
        "<h2>Security Alert: {event}</h2>\
         <p><strong>User:</strong> {email}</p>\
         <p><strong>IP:</strong> {ip}</p>\
         <p><strong>Location:</strong> {}, {}</p>\
         <p><strong>ISP:</strong> {}{}</p>\
         <p><strong>Time:</strong> {}</p>",
        crate::helpers::html_escape(&geo.country), crate::helpers::html_escape(&geo.city), crate::helpers::html_escape(&geo.isp), proxy_tag,
        chrono::Utc::now().to_rfc3339(),
        event = crate::helpers::html_escape(event),
        email = crate::helpers::html_escape(email),
        ip = crate::helpers::html_escape(ip),
    );

    // Send to all admin users' notification channels
    let admins: Vec<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM users WHERE role = 'admin'"
    ).fetch_all(pool).await.unwrap_or_default();

    for (admin_id,) in admins {
        if let Some(channels) = super::notifications::get_user_channels(pool, admin_id, None).await {
            super::notifications::send_notification(pool, &channels, &subject, &message, &html, None).await;
        }
    }

    // The panel notification goes through `notify_panel` like every other one.
    // It used to be a hand-written INSERT here, and the two things it left out
    // were the two that matter: the `link` column, so this — the single largest
    // class of notification on a live panel — was the one class that could never
    // become clickable; and the `NOTIF_TX` broadcast, so it was also the one
    // class that never arrived without a page reload. Neither omission was
    // visible from this file, because a raw INSERT into a table with defaults
    // succeeds whatever you leave out of the column list.
    super::notifications::notify_panel(
        pool,
        None,
        &subject,
        &message,
        if geo.proxy || geo.hosting { "critical" } else { "warning" },
        "security",
        Some("/security?tab=audit"),
    )
    .await;
}

/// Send an emergency lockdown notification to all admin channels.
pub async fn alert_lockdown(pool: &PgPool, reason: &str, triggered_by: &str) {
    let subject = "🔒 EMERGENCY: System Lockdown Activated";
    let message = format!(
        "DockPanel has entered lockdown mode.\n\
         Triggered by: {triggered_by}\n\
         Reason: {reason}\n\
         All terminals disabled. Registration blocked.\n\
         Admin action required to unlock."
    );
    let html = format!(
        "<h2 style='color:red'>🔒 System Lockdown</h2>\
         <p><strong>Triggered by:</strong> {triggered_by}</p>\
         <p><strong>Reason:</strong> {reason}</p>\
         <p>All terminals disabled. Registration blocked. Admin action required.</p>",
        triggered_by = crate::helpers::html_escape(triggered_by),
        reason = crate::helpers::html_escape(reason),
    );

    let admins: Vec<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM users WHERE role = 'admin'"
    ).fetch_all(pool).await.unwrap_or_default();

    for (admin_id,) in &admins {
        if let Some(channels) = super::notifications::get_user_channels(pool, *admin_id, None).await {
            super::notifications::send_notification(pool, &channels, subject, &message, &html, None).await;
        }
    }

    // …and to the panel itself. The loop above is the whole of the old delivery,
    // and `get_user_channels` returns `None` for a user with no `alert_rules`
    // row — which is every user until somebody opens Settings and saves a
    // destination. So on a stock install the single most disruptive thing this
    // panel can do to itself, locking every non-admin out for 24 hours,
    // announced itself to nobody. The event reached `security_audit_log`, which
    // is read by one tab of one screen that an operator has to think to visit.
    super::notifications::notify_panel(
        pool,
        None,
        subject,
        &message,
        "critical",
        "security",
        Some("/security?tab=lockdown"),
    )
    .await;
}

// ── Helpers ─────────────────────────────────────────────────────────────

pub async fn get_setting_i64(pool: &PgPool, key: &str, default: i64) -> i64 {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(default)
}

pub async fn get_setting_bool(pool: &PgPool, key: &str, default: bool) -> bool {
    sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(default)
}

#[cfg(test)]
mod geo_tests {
    use super::*;

    #[test]
    fn private_and_local_addresses_are_never_looked_up() {
        for ip in [
            "unknown", "127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.1", "172.31.255.254",
            "100.64.1.1", "169.254.1.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1",
        ] {
            assert!(is_local_address(ip), "{ip} must stay on this machine");
        }
    }

    #[test]
    fn public_addresses_that_start_like_a_private_range_are_looked_up() {
        // The old prefix test skipped all of these.
        for ip in ["172.217.14.206", "172.64.150.1", "172.32.0.1", "172.15.255.255", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!is_local_address(ip), "{ip} is public");
        }
    }

    #[test]
    fn text_that_is_not_an_address_is_not_local_and_is_not_sent() {
        assert!(!is_local_address("1.2.3.4/../x"));
        assert!(!is_local_address(""));
    }

    #[tokio::test]
    async fn a_malformed_address_is_refused_before_any_request() {
        assert!(lookup_geo_ip("1.2.3.4/../x").await.is_none());
        assert!(lookup_geo_ip("").await.is_none());
        let local = lookup_geo_ip("192.168.1.1").await.expect("local answer, no request");
        assert_eq!(local.city, "LAN");
    }

    #[test]
    fn a_missing_location_reads_unknown() {
        assert_eq!(or_unknown(""), "unknown");
        assert_eq!(or_unknown("Romania"), "Romania");
    }
}
