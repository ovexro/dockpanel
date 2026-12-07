use crate::helpers::html_escape;
use sqlx::PgPool;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::broadcast;
use uuid::Uuid;

/// The settings every webhook notification's HTTP client shares — extracted so
/// `post_user_webhook` can build a fresh, PINNED client per call (below) with
/// the same settings rather than duplicating them.
fn webhook_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        // Do NOT follow redirects: the notify_*_url values are vetted by
        // validate_url_not_internal only at write time, so a public URL that
        // 3xx-redirects to http://127.0.0.1 / 169.254.169.254 would otherwise
        // exfiltrate to / probe an internal address. Parity with
        // webhook_gateway.rs::http_client.
        .redirect(reqwest::redirect::Policy::none())
}

/// Shared HTTP client for webhook notifications (reuses connections).
fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        webhook_client_builder()
            .build()
            // Panic (rather than unwrap_or_default) if the builder fails: the default
            // client FOLLOWS redirects, which would silently drop the SSRF control.
            .expect("build notification http client")
    })
}

/// POST a JSON payload to a user-supplied Slack/Discord/webhook URL, re-validating
/// it against SSRF at send time (DNS-rebinding defense — the write-time check can be
/// defeated by a low-TTL record that flips to an internal IP before the alert fires).
///
/// `_client` is the caller's shared `http_client()` — kept as a parameter since
/// every call site already has it to hand, but no longer used for the actual
/// POST. A shared client's resolver would re-resolve `url`'s host
/// independently of the validation above; instead this pins the request to
/// the EXACT address that validation approved, via a fresh per-call client
/// (`pinned_client`) built with the same settings (`webhook_client_builder`).
/// Mirrors webhook_gateway.rs::forward_to_route. The re-validation is bounded
/// by a 3s timeout so a slow/hostile resolver cannot serialize the alert
/// path; fail-closed on error/timeout.
async fn post_user_webhook(_client: &reqwest::Client, url: &str, payload: serde_json::Value) {
    let (host, port) = match crate::helpers::url_authority(url) {
        Ok(hp) => hp,
        Err(e) => {
            tracing::warn!("Notification webhook blocked at send time (SSRF/DNS-rebind?): {e}");
            return;
        }
    };
    let pinned = match tokio::time::timeout(
        Duration::from_secs(3),
        crate::helpers::pinned_client(&host, port, webhook_client_builder()),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::warn!("Notification webhook blocked at send time (SSRF/DNS-rebind?): {e}");
            return;
        }
        Err(_) => {
            tracing::warn!("Notification webhook URL validation timed out; skipping send");
            return;
        }
    };
    match pinned
        .post(url)
        .json(&payload)
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) if !resp.status().is_success() => {
            tracing::warn!("Notification webhook returned {}: {url}", resp.status());
        }
        Err(e) => {
            tracing::warn!("Notification webhook send failed: {e}");
        }
        Ok(_) => {}
    }
}

// ── Real-time notification broadcast (SSE) ─────────────────────────────────

/// Global broadcast sender for real-time notification delivery.
/// Initialized once from main.rs at startup via `init_notif_broadcast`.
static NOTIF_TX: OnceLock<broadcast::Sender<(Uuid, String)>> = OnceLock::new();

/// Register the broadcast sender (called once from main.rs).
pub fn init_notif_broadcast(tx: broadcast::Sender<(Uuid, String)>) {
    NOTIF_TX.set(tx).ok();
}

/// Notification channels for delivering alerts.
pub struct NotifyChannels {
    pub email: Option<String>,
    pub slack_url: Option<String>,
    pub discord_url: Option<String>,
    pub pagerduty_key: Option<String>,
    pub webhook_url: Option<String>,
    /// Comma-separated alert types to suppress from external channels (Gap #69)
    pub muted_types: String,
}

/// Gap #70: Load a custom notification template from settings, or use default formatting.
async fn format_message(pool: &PgPool, channel: &str, subject: &str, message: &str, severity: &str) -> String {
    let key = format!("notif_template_{channel}");
    let template: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key = $1"
    ).bind(&key).fetch_optional(pool).await.ok().flatten();

    if let Some((tmpl,)) = template {
        if !tmpl.is_empty() {
            return tmpl.replace("{{title}}", subject)
                .replace("{{message}}", message)
                .replace("{{severity}}", severity)
                .replace("{{timestamp}}", &chrono::Utc::now().to_rfc3339());
        }
    }

    // Default format per channel
    match channel {
        "slack" => format!("*{subject}*\n{message}"),
        "discord" => format!("**{subject}**\n{message}"),
        _ => format!("{subject}\n\n{message}"),
    }
}

/// Derive severity string from subject line (for webhook/pagerduty payloads).
///
/// Only `send_notification` still calls this — every fired-alert path has a
/// REAL stored severity (`alerts.severity`) and passes it in directly instead;
/// see `severity_color` and the doc on `send_notification_with_runbook`.
/// `send_notification`'s own callers (resolve/git-deploy/security-hardening/
/// auto-healer/status-notice/uptime) have no such stored value, so a guess
/// from the subject text is the best available signal for them.
fn derive_severity(subject: &str) -> &'static str {
    if subject.contains("FAIL") || subject.contains("down") || subject.contains("critical") {
        "critical"
    } else if subject.contains("warning") {
        "warning"
    } else if subject.contains("Resolved") || subject.contains("back up") {
        "info"
    } else {
        "error"
    }
}

/// HTML colour for a stored alert severity. Single-sourced so the initial page
/// (`try_fire_alert`) and its escalation re-page (`check_escalations`) can
/// never disagree about what a warning looks like — before this, the
/// escalation path hardcoded critical-red for every severity, including a
/// re-paged warning.
pub fn severity_color(severity: &str) -> &'static str {
    match severity {
        "critical" => "#ef4444",
        "warning" => "#f59e0b",
        _ => "#3b82f6",
    }
}

/// The PagerDuty `dedup_key` for one alert subject.
///
/// PagerDuty ties a resolve to its trigger by this key and rejects a resolve
/// that carries none. The panel sent none, so no PagerDuty incident it opened
/// was ever resolved by it, and every trigger opened a fresh incident. The key
/// is built from exactly what identifies the alert row (`resolve_alert` targets
/// the same four values), so the firing page, its escalation re-pages and the
/// recovery all land on one PagerDuty incident.
pub fn pagerduty_dedup_key(
    user_id: Uuid,
    entity_id: Option<Uuid>,
    alert_type: &str,
    state_key: &str,
) -> String {
    let entity = entity_id.map(|e| e.to_string()).unwrap_or_else(|| "-".to_string());
    format!("dockpanel:{user_id}:{entity}:{alert_type}:{state_key}")
}

/// The PagerDuty Events v2 body for one page, or `None` when nothing may be
/// sent. A resolve without a `dedup_key` is refused by PagerDuty, so it is
/// skipped rather than posted to fail; a recovery must never go out as a trigger
/// either, which would open a new incident for something that just got better.
fn pagerduty_event(
    routing_key: &str,
    subject: &str,
    severity: &str,
    dedup_key: Option<&str>,
    custom_details: serde_json::Value,
) -> Option<serde_json::Value> {
    let resolving = subject.contains("Resolved") || subject.contains("back up");
    if resolving && dedup_key.is_none() {
        return None;
    }
    let mut body = serde_json::json!({
        "routing_key": routing_key,
        "event_action": if resolving { "resolve" } else { "trigger" },
        "payload": {
            "summary": subject,
            "source": "DockPanel",
            "severity": severity,
            "custom_details": custom_details,
        },
    });
    if let Some(k) = dedup_key {
        body["dedup_key"] = serde_json::json!(k);
    }
    Some(body)
}

async fn send_pagerduty(client: &reqwest::Client, body: serde_json::Value) {
    match client
        .post("https://events.pagerduty.com/v2/enqueue")
        .json(&body)
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        Ok(resp) if !resp.status().is_success() => {
            tracing::warn!("PagerDuty alert returned {}", resp.status());
        }
        Err(e) => {
            tracing::warn!("PagerDuty alert send failed: {e}");
        }
        Ok(_) => {}
    }
}

/// Send a notification via all configured channels.
pub async fn send_notification(
    pool: &PgPool,
    channels: &NotifyChannels,
    subject: &str,
    message: &str,
    body_html: &str,
    pd_key: Option<&str>,
) {
    let client = http_client();
    let severity = derive_severity(subject);

    // Email — supports custom template via notif_template_email
    if let Some(ref email) = channels.email {
        let email_template: Option<(String,)> = sqlx::query_as(
            "SELECT value FROM settings WHERE key = 'notif_template_email'"
        ).fetch_optional(pool).await.ok().flatten();

        let html = if let Some((tmpl,)) = email_template {
            if !tmpl.is_empty() {
                tmpl.replace("{{title}}", &html_escape(subject))
                    .replace("{{message}}", &html_escape(message))
                    .replace("{{severity}}", severity)
                    .replace("{{timestamp}}", &chrono::Utc::now().to_rfc3339())
            } else {
                body_html.to_string()
            }
        } else {
            body_html.to_string()
        };

        if let Err(e) = crate::services::email::send_email(pool, email, subject, &html).await {
            tracing::warn!("Alert email failed: {e}");
        }
    }

    // Slack webhook — supports custom template via notif_template_slack
    if let Some(ref url) = channels.slack_url {
        if !url.is_empty() {
            let text = format_message(pool, "slack", subject, message, severity).await;
            post_user_webhook(client, url, serde_json::json!({ "text": text })).await;
        }
    }

    // Discord webhook — supports custom template via notif_template_discord
    if let Some(ref url) = channels.discord_url {
        if !url.is_empty() {
            let content = format_message(pool, "discord", subject, message, severity).await;
            post_user_webhook(client, url, serde_json::json!({ "content": content })).await;
        }
    }

    // PagerDuty Events API v2
    if let Some(ref key) = channels.pagerduty_key {
        if !key.is_empty() {
            if let Some(body) = pagerduty_event(
                key,
                subject,
                severity,
                pd_key,
                serde_json::json!({ "message": message }),
            ) {
                send_pagerduty(client, body).await;
            }
        }
    }

    // Generic webhook (GAP 31) — supports custom template via notif_template_webhook
    if let Some(ref url) = channels.webhook_url {
        if !url.is_empty() {
            let custom_message = format_message(pool, "webhook", subject, message, severity).await;
            post_user_webhook(client, url, serde_json::json!({
                "title": subject,
                "message": custom_message,
                "severity": severity,
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "source": "dockpanel"
            })).await;
        }
    }
}

/// Resolve panel base URL from settings → env → fallback.
/// Used to build "Open runbook" links in notification payloads.
async fn panel_base_url(pool: &PgPool) -> String {
    if let Ok(Some((url,))) = sqlx::query_as::<_, (String,)>(
        "SELECT value FROM settings WHERE key = 'base_url'",
    )
    .fetch_optional(pool)
    .await
    {
        if !url.is_empty() {
            return url.trim_end_matches('/').to_string();
        }
    }
    std::env::var("BASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_default()
}

/// Phase 4 W3: build the runbook excerpt + URL pair for a given alert type.
///
/// Returns `(None, None)` when no runbook exists (DB row or const default).
/// Returns `(Some excerpt, Some url)` when the runbook is loadable AND a
/// `base_url` is configured; `(Some excerpt, None)` when no `base_url` is set
/// (excerpt still useful for chat/webhook channels, URL omitted).
///
/// Used by both `try_fire_alert` (initial page) and
/// `services::alert_engine::check_escalations` (re-pages on escalation)
/// so escalation notifications carry the same runbook payload as the
/// original fire (W2 consistency repair).
pub async fn load_runbook_payload(
    pool: &PgPool,
    user_id: Uuid,
    alert_type: &str,
) -> (Option<String>, Option<String>) {
    let runbook = crate::services::alert_runbooks::get_runbook(pool, user_id, alert_type).await;
    let excerpt = runbook
        .as_ref()
        .map(|r| crate::services::alert_runbooks::excerpt(&r.runbook_md, 280));
    let url = if runbook.is_some() {
        let base = panel_base_url(pool).await;
        if base.is_empty() {
            None
        } else {
            Some(format!("{base}/alerts/runbooks/{alert_type}"))
        }
    } else {
        None
    };
    (excerpt, url)
}

/// Phase 4 W2: Send a notification with runbook attachment.
/// Used by `try_fire_alert` and `check_escalations` (W3) — non-alert
/// callers stay on `send_notification`.
///
/// `severity` is the caller's OWN stored value — the same one `try_fire_alert`
/// bound to the `alerts` INSERT — not re-derived here. This function used to
/// keyword-scan `subject` for it via `derive_severity`, which is the only
/// severity source `send_notification` (no stored value in scope) still has
/// any business using; a fired alert already knows its severity and every
/// outbound payload below should say so, not guess from the title text.
///
/// Per-channel handling:
/// - email: full markdown rendered via pulldown-cmark, appended to body_html
/// - slack/discord: link + 280-char excerpt appended to message
/// - pagerduty: runbook_url + runbook_excerpt added to custom_details
/// - webhook: runbook_url + runbook_excerpt as top-level keys
pub async fn send_notification_with_runbook(
    pool: &PgPool,
    channels: &NotifyChannels,
    subject: &str,
    message: &str,
    body_html: &str,
    severity: &str,
    runbook_excerpt: Option<&str>,
    runbook_url: Option<&str>,
    pd_key: Option<&str>,
) {
    let client = http_client();

    // Email — appends rendered runbook HTML to body_html.
    if let Some(ref email) = channels.email {
        let email_template: Option<(String,)> = sqlx::query_as(
            "SELECT value FROM settings WHERE key = 'notif_template_email'",
        )
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        let runbook_html = runbook_excerpt
            .map(|md| render_runbook_html(md))
            .unwrap_or_default();
        let runbook_url_str = runbook_url.unwrap_or("");

        let html = if let Some((tmpl,)) = email_template {
            if !tmpl.is_empty() {
                tmpl.replace("{{title}}", &html_escape(subject))
                    .replace("{{message}}", &html_escape(message))
                    .replace("{{severity}}", severity)
                    .replace("{{timestamp}}", &chrono::Utc::now().to_rfc3339())
                    .replace("{{runbook_excerpt}}", &runbook_html)
                    .replace("{{runbook_url}}", runbook_url_str)
            } else {
                append_runbook_to_html(body_html, &runbook_html, runbook_url_str)
            }
        } else {
            append_runbook_to_html(body_html, &runbook_html, runbook_url_str)
        };

        if let Err(e) = crate::services::email::send_email(pool, email, subject, &html).await {
            tracing::warn!("Alert email failed: {e}");
        }
    }

    // Slack — append `*Runbook:* <url|view>\n_excerpt_` to message.
    if let Some(ref url) = channels.slack_url {
        if !url.is_empty() {
            let mut text = format_message(pool, "slack", subject, message, severity).await;
            if let Some(excerpt) = runbook_excerpt {
                if let Some(rurl) = runbook_url {
                    text.push_str(&format!("\n\n*Runbook:* <{rurl}|view>\n_{excerpt}_"));
                } else {
                    text.push_str(&format!("\n\n*Runbook:* _{excerpt}_"));
                }
            }
            post_user_webhook(client, url, serde_json::json!({ "text": text })).await;
        }
    }

    // Discord — append **Runbook:** [view](url)\n*excerpt*
    if let Some(ref url) = channels.discord_url {
        if !url.is_empty() {
            let mut content = format_message(pool, "discord", subject, message, severity).await;
            if let Some(excerpt) = runbook_excerpt {
                if let Some(rurl) = runbook_url {
                    content.push_str(&format!("\n\n**Runbook:** [view]({rurl})\n*{excerpt}*"));
                } else {
                    content.push_str(&format!("\n\n**Runbook:** *{excerpt}*"));
                }
            }
            post_user_webhook(client, url, serde_json::json!({ "content": content })).await;
        }
    }

    // PagerDuty — extend custom_details with runbook fields.
    if let Some(ref key) = channels.pagerduty_key {
        if !key.is_empty() {
            let mut custom_details = serde_json::json!({ "message": message });
            if let Some(excerpt) = runbook_excerpt {
                custom_details["runbook_excerpt"] = serde_json::json!(excerpt);
            }
            if let Some(rurl) = runbook_url {
                custom_details["runbook_url"] = serde_json::json!(rurl);
            }
            if let Some(body) = pagerduty_event(key, subject, severity, pd_key, custom_details) {
                send_pagerduty(client, body).await;
            }
        }
    }

    // Generic webhook — top-level runbook keys.
    if let Some(ref url) = channels.webhook_url {
        if !url.is_empty() {
            let custom_message = format_message(pool, "webhook", subject, message, severity).await;
            let mut payload = serde_json::json!({
                "title": subject,
                "message": custom_message,
                "severity": severity,
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "source": "dockpanel",
            });
            if let Some(excerpt) = runbook_excerpt {
                payload["runbook_excerpt"] = serde_json::json!(excerpt);
            }
            if let Some(rurl) = runbook_url {
                payload["runbook_url"] = serde_json::json!(rurl);
            }
            post_user_webhook(client, url, payload).await;
        }
    }
}

/// Render markdown to safe HTML using pulldown-cmark. Wrapped in catch_unwind
/// defensively — admin-authored input is trusted but the parser is third-party.
fn render_runbook_html(md: &str) -> String {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let result = catch_unwind(AssertUnwindSafe(|| {
        let parser = pulldown_cmark::Parser::new(md);
        let mut html = String::with_capacity(md.len() * 2);
        pulldown_cmark::html::push_html(&mut html, parser);
        html
    }));
    match result {
        Ok(html) => html,
        Err(_) => {
            tracing::warn!("pulldown-cmark panicked rendering runbook; falling back to raw text");
            html_escape(md)
        }
    }
}

fn append_runbook_to_html(body_html: &str, runbook_html: &str, runbook_url: &str) -> String {
    if runbook_html.is_empty() {
        return body_html.to_string();
    }
    let link = if runbook_url.is_empty() {
        String::new()
    } else {
        format!(
            "<p style=\"margin:16px 0 8px\"><a href=\"{runbook_url}\" \
             style=\"color:#3b82f6;text-decoration:none;font-weight:600\">Open runbook in panel →</a></p>"
        )
    };
    format!(
        "{body_html}\
         <hr style=\"margin:24px 0;border:none;border-top:1px solid #e5e7eb\"/>\
         <h3 style=\"font-family:sans-serif;color:#111827;margin:0 0 12px\">Runbook</h3>\
         <div style=\"font-family:sans-serif;color:#374151;line-height:1.5\">{runbook_html}</div>\
         {link}"
    )
}

/// Get notification channels for a user from their alert_rules.
/// Checks server-specific rules first, falls back to global (server_id IS NULL).
pub async fn get_user_channels(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
) -> Option<NotifyChannels> {
    // Try server-specific rules first, then global
    let rule: Option<(bool, Option<String>, Option<String>, Option<String>, Option<String>, String)> = if let Some(sid) = server_id {
        let specific: Option<(bool, Option<String>, Option<String>, Option<String>, Option<String>, String)> = sqlx::query_as(
            "SELECT notify_email, notify_slack_url, notify_discord_url, notify_pagerduty_key, notify_webhook_url, muted_types \
             FROM alert_rules WHERE user_id = $1 AND server_id = $2",
        )
        .bind(user_id)
        .bind(sid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if specific.is_some() {
            specific
        } else {
            sqlx::query_as(
                "SELECT notify_email, notify_slack_url, notify_discord_url, notify_pagerduty_key, notify_webhook_url, muted_types \
                 FROM alert_rules WHERE user_id = $1 AND server_id IS NULL",
            )
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
        }
    } else {
        sqlx::query_as(
            "SELECT notify_email, notify_slack_url, notify_discord_url, notify_pagerduty_key, notify_webhook_url, muted_types \
             FROM alert_rules WHERE user_id = $1 AND server_id IS NULL",
        )
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
    };

    let (notify_email, slack_url, discord_url, pagerduty_key, webhook_url, muted_types) = rule?;

    // These four are encrypted at rest (alerts.rs::upsert_rules). This function
    // takes only a PgPool (no AppState/jwt_secret), matching the exact context
    // `decrypt_credential_from_env` documents itself for.
    let slack_url = slack_url
        .as_deref()
        .map(crate::services::secrets_crypto::decrypt_credential_from_env);
    let discord_url = discord_url
        .as_deref()
        .map(crate::services::secrets_crypto::decrypt_credential_from_env);
    let pagerduty_key = pagerduty_key
        .as_deref()
        .map(crate::services::secrets_crypto::decrypt_credential_from_env);
    let webhook_url = webhook_url
        .as_deref()
        .map(crate::services::secrets_crypto::decrypt_credential_from_env);

    // Look up user email if email notifications are enabled
    let email = if notify_email {
        sqlx::query_scalar::<_, String>("SELECT email FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    Some(NotifyChannels {
        email,
        slack_url,
        discord_url,
        pagerduty_key,
        webhook_url,
        muted_types,
    })
}

/// Phase 4 W3: look up the escalation_policy_id for a user/server pair.
/// Mirrors `get_user_channels` row-resolution: server-specific row wins,
/// global (server_id IS NULL) row is the fallback, no row at all → None.
pub async fn get_user_policy_id(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
) -> Option<Uuid> {
    if let Some(sid) = server_id {
        let specific: Option<(Option<Uuid>,)> = sqlx::query_as(
            "SELECT escalation_policy_id FROM alert_rules \
             WHERE user_id = $1 AND server_id = $2",
        )
        .bind(user_id)
        .bind(sid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();
        if let Some((Some(pid),)) = specific {
            return Some(pid);
        }
        // Specific row existed but policy NULL → preserve "no policy"; only
        // fall back to global when the specific row is absent entirely.
        if specific.is_some() {
            return None;
        }
    }
    let global: Option<(Option<Uuid>,)> = sqlx::query_as(
        "SELECT escalation_policy_id FROM alert_rules \
         WHERE user_id = $1 AND server_id IS NULL",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    global.and_then(|(p,)| p)
}

/// Phase 4 W3: load + decode an `escalation_policies` row's `steps` array.
/// Returns the parsed `Vec<EscalationStep>` or empty vec on any failure.
pub async fn load_escalation_steps(
    pool: &PgPool,
    policy_id: Uuid,
) -> Vec<crate::models::EscalationStep> {
    let row: Option<(serde_json::Value,)> = sqlx::query_as(
        "SELECT steps FROM escalation_policies WHERE id = $1",
    )
    .bind(policy_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let Some((steps_json,)) = row else { return Vec::new(); };
    serde_json::from_value(steps_json).unwrap_or_else(|e| {
        tracing::warn!("Failed to decode escalation_policy {policy_id} steps: {e}");
        Vec::new()
    })
}

/// Phase 4 W3: dispatch a single escalation step's payload.
///
/// Resolves the step's `route` against on-call schedules and user IDs,
/// then sends `send_notification_with_runbook` for each resolved
/// channel-set. `alert_owner_id` is the user_id on the alerts row —
/// used as the fallback "channels of record" for `all_channels` routes
/// and synthetic-webhook routes.
pub async fn dispatch_escalation_step(
    pool: &PgPool,
    alert_owner_id: Uuid,
    alert_owner_server_id: Option<Uuid>,
    alert_type: &str,
    step: &crate::models::EscalationStep,
    subject: &str,
    message: &str,
    body_html: &str,
    severity: &str,
    runbook_excerpt: Option<&str>,
    runbook_url: Option<&str>,
    pd_key: Option<&str>,
) {
    let route = &step.route;
    if let Some(url) = route.strip_prefix("webhook:") {
        // A step-level webhook has no user behind it, so the suppression that
        // applies is the alert owner's — the same row the settings grid edits.
        // This branch used to synthesize an EMPTY suppression list, which meant
        // the one route shape that never consults a user was also the one route
        // shape a mute could not reach: `user:` and `on_call_schedule:` steps go
        // through the per-user fan-out and honour it, this one did not. The grid
        // names webhooks explicitly among what a mute silences, so the promise
        // was kept on three routes out of four.
        if let Some(owner) = get_user_channels(pool, alert_owner_id, alert_owner_server_id).await {
            if is_type_muted(&owner, alert_type) {
                tracing::debug!(
                    "Alert type '{alert_type}' muted by the alert owner — skipping escalation webhook step"
                );
                return;
            }
        }
        // Only the webhook_url is populated: the step names one destination and
        // the operator's other channels are not part of this rung.
        let synthetic = NotifyChannels {
            email: None,
            slack_url: None,
            discord_url: None,
            pagerduty_key: None,
            webhook_url: Some(url.to_string()),
            muted_types: String::new(),
        };
        send_notification_with_runbook(
            pool,
            &synthetic,
            subject,
            message,
            body_html,
            severity,
            runbook_excerpt,
            runbook_url,
            pd_key,
        )
        .await;
        return;
    }

    if route == "all_channels" {
        // Fan out to the alert's owner — preserves pre-W3 default behaviour.
        fanout_to_user(
            pool,
            alert_owner_id,
            alert_owner_server_id,
            alert_type,
            subject,
            message,
            body_html,
            severity,
            runbook_excerpt,
            runbook_url,
            pd_key,
        )
        .await;
        return;
    }

    // on_call_schedule:<uuid> or user:<uuid> → routes resolve to user IDs.
    let users = crate::services::on_call::route_to_user_ids(pool, route).await;
    if users.is_empty() {
        // Fail OPEN to the alert's owner rather than dropping the page. An
        // unresolvable route (deleted schedule, emptied members, deleted routed
        // user, malformed shape) used to silently swallow the notification —
        // and since try_fire_alert dispatches step 0 and returns, that swallowed
        // the *initial* page for a critical alert too. A page to the owner
        // instead of the rota is a degraded delivery; no page at all is a
        // missed outage.
        tracing::warn!(
            "dispatch_escalation_step: route {route} resolved to no users — falling back to the alert owner's channels"
        );
        fanout_to_user(
            pool,
            alert_owner_id,
            alert_owner_server_id,
            alert_type,
            subject,
            message,
            body_html,
            severity,
            runbook_excerpt,
            runbook_url,
            pd_key,
        )
        .await;
        return;
    }
    let mut delivered = false;
    for uid in users {
        delivered |= fanout_to_user(
            pool,
            uid,
            alert_owner_server_id,
            alert_type,
            subject,
            message,
            body_html,
            severity,
            runbook_excerpt,
            runbook_url,
            pd_key,
        )
        .await;
    }

    if !delivered {
        // The route resolved to real user IDs, but none of them has any
        // notification configuration — a rota member who never opened alert
        // settings, or a `user:<uuid>` route to a since-deleted account. That is
        // indistinguishable from an unresolvable route in effect: nobody is
        // paged. Degrade to the owner for the same reason.
        tracing::warn!(
            "dispatch_escalation_step: no routed user for {route} has notification channels — falling back to the alert owner"
        );
        fanout_to_user(
            pool,
            alert_owner_id,
            alert_owner_server_id,
            alert_type,
            subject,
            message,
            body_html,
            severity,
            runbook_excerpt,
            runbook_url,
            pd_key,
        )
        .await;
    }
}

/// Every alert type an operator is able to suppress from external channels.
///
/// The Settings suppression grid renders exactly this vocabulary and both
/// write paths validate against it, so a stored list can never name something
/// the panel does not page about. It drifted once: the grid was a hand-written
/// ten and the panel had grown to twenty producers, so half the alert types
/// that page an operator had no per-type control at all — and the missing half
/// was the half nobody had thought about recently, which is the half that
/// pages you at three in the morning.
///
/// Membership is every alert type this panel raises, with no exemptions — the
/// list and the producers are compared by a pin arm that reads the call sites
/// rather than either list, so a new producer without an entry here fails CI.
///
/// `slow_response` was left out on the first cut, on the reasoning that its
/// FIRING event is written by a direct INSERT that never reaches the fan-out,
/// so a control naming it would govern nothing. That was half the picture and
/// the wrong half: the recovery notice DOES go through the fan-out and does
/// honour this list, so the entry governs every external message that type
/// actually produces. Leaving it out also rejected a stored value that had been
/// working. The asymmetry was real and belonged to the producer, not here —
/// `uptime.rs`'s firing half now calls `try_fire_alert` too (a guard-SELECT
/// ahead of it preserves the old dedup), so both halves of this alert type
/// honour the list the same way every other producer does.
pub const SUPPRESSIBLE_ALERT_TYPES: &[&str] = &[
    "cpu",
    "memory",
    "disk",
    "disk_forecast",
    "memory_leak",
    "offline",
    "service_down",
    "container_down",
    "container_crashloop",
    "container_unhealthy",
    "gpu_utilization",
    "gpu_temperature",
    "gpu_vram",
    "backup_failure",
    "backup_verification_failed",
    "cron_failure",
    "ssl_expiry",
    "ssl_renewal_failure",
    "security",
    "image_scan",
    "wp_vuln_scan",
    "slow_response",
];

/// Tokens of a stored suppression list that name no suppressible alert type.
///
/// Returned rather than silently dropped: a value that persists, echoes back
/// on the next read and suppresses nothing is indistinguishable from a working
/// mute, and the operator keeps being paged by a type their settings say is
/// off. The write paths turn a non-empty result into a rejection that names
/// the offending token.
pub fn unknown_suppressible_types(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter(|s| !SUPPRESSIBLE_ALERT_TYPES.contains(s))
        .map(|s| s.to_string())
        .collect()
}

/// Is this alert type on the user's suppression list (Gap #69)?
///
/// Single-sourced because the mute has to mean the same thing on both edges of
/// an alert's life. It was applied on the firing path and skipped on the resolve
/// path, so muting a type silenced the page and still delivered the recovery —
/// a suppression that only half-suppresses is worse than none, because the
/// operator sees "Resolved: X" for an X they were never told about.
fn is_type_muted(channels: &NotifyChannels, alert_type: &str) -> bool {
    !channels.muted_types.is_empty()
        && channels
            .muted_types
            .split(',')
            .map(|s| s.trim())
            .any(|t| t == alert_type)
}

/// Phase 4 W3: send to one user's channels with that user's own mute
/// preference applied. Used by `dispatch_escalation_step` to honour the
/// routed user's per-type mute even when escalation routes them in.
///
/// Returns whether this user was a SERVICEABLE destination. A deliberate mute
/// counts as serviceable (the operator chose silence, and an escalation must not
/// override it); only "this user has no notification configuration at all"
/// returns false, so a caller can degrade to someone who does.
async fn fanout_to_user(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    alert_type: &str,
    subject: &str,
    message: &str,
    body_html: &str,
    severity: &str,
    runbook_excerpt: Option<&str>,
    runbook_url: Option<&str>,
    pd_key: Option<&str>,
) -> bool {
    let Some(channels) = get_user_channels(pool, user_id, server_id).await else {
        // `alert_rules` rows are only created when a user opens alert settings,
        // so a perfectly valid rota member can have none — this is the common
        // case, not a corrupt one.
        tracing::warn!(
            "No notification channels configured for user {user_id} — cannot deliver '{alert_type}' page to them"
        );
        return false;
    };
    if is_type_muted(&channels, alert_type) {
        tracing::debug!(
            "Alert type '{alert_type}' muted for routed user {user_id} — skipping external channels"
        );
        return true;
    }
    send_notification_with_runbook(
        pool,
        &channels,
        subject,
        message,
        body_html,
        severity,
        runbook_excerpt,
        runbook_url,
        pd_key,
    )
    .await;
    true
}

/// Check if an alert type is enabled for a user.
pub async fn is_alert_enabled(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    alert_type: &str,
) -> bool {
    let column = match alert_type {
        "cpu" => "alert_cpu",
        "memory" => "alert_memory",
        "disk" => "alert_disk",
        "offline" => "alert_offline",
        "backup_failure" => "alert_backup_failure",
        "ssl_expiry" => "alert_ssl_expiry",
        "service_down" => "alert_service_health",
        "gpu_utilization" | "gpu_temperature" | "gpu_vram" => "alert_gpu",
        _ => return true,
    };

    // Try server-specific, then global
    let query = format!(
        "SELECT {column} FROM alert_rules WHERE user_id = $1 AND server_id {}",
        if server_id.is_some() {
            "= $2"
        } else {
            "IS NULL"
        }
    );

    let result: Option<(bool,)> = if let Some(sid) = server_id {
        // Server-specific first
        let specific: Option<(bool,)> = sqlx::query_as(&query)
            .bind(user_id)
            .bind(sid)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();

        if specific.is_some() {
            specific
        } else {
            let global_query = format!(
                "SELECT {column} FROM alert_rules WHERE user_id = $1 AND server_id IS NULL"
            );
            sqlx::query_as(&global_query)
                .bind(user_id)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
        }
    } else {
        sqlx::query_as(&query)
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
    };

    // Default to true if no rules exist (alerts enabled by default)
    result.map(|r| r.0).unwrap_or(true)
}

/// Get threshold settings for a user/server.
pub async fn get_thresholds(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
) -> (i32, i32, i32, i32, i32, i32, String) {
    // (cpu_threshold, cpu_duration, mem_threshold, mem_duration, disk_threshold, cooldown, ssl_days)
    let row: Option<(i32, i32, i32, i32, i32, i32, String)> = if let Some(sid) = server_id {
        let specific: Option<(i32, i32, i32, i32, i32, i32, String)> = sqlx::query_as(
            "SELECT cpu_threshold, cpu_duration, memory_threshold, memory_duration, \
             disk_threshold, cooldown_minutes, ssl_warning_days \
             FROM alert_rules WHERE user_id = $1 AND server_id = $2",
        )
        .bind(user_id)
        .bind(sid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if specific.is_some() {
            specific
        } else {
            global_thresholds(pool, user_id).await
        }
    } else {
        // server_id = None means "the user's global rule" — that is exactly what
        // check_ssl_expiry asks for (SSL is site-scoped, not server-scoped). This
        // arm used to return None unconditionally, so the SSL ladder silently ran
        // on the hardcoded defaults and a user's configured ssl_warning_days was
        // never read.
        global_thresholds(pool, user_id).await
    };

    row.unwrap_or((90, 5, 90, 5, 85, 60, "30,14,7,3,1".to_string()))
}

/// The user's server-independent `alert_rules` row (`server_id IS NULL`).
async fn global_thresholds(
    pool: &PgPool,
    user_id: Uuid,
) -> Option<(i32, i32, i32, i32, i32, i32, String)> {
    sqlx::query_as(
        "SELECT cpu_threshold, cpu_duration, memory_threshold, memory_duration, \
         disk_threshold, cooldown_minutes, ssl_warning_days \
         FROM alert_rules WHERE user_id = $1 AND server_id IS NULL",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Get GPU-specific threshold settings for a user/server.
/// Returns (gpu_util_threshold, gpu_util_duration, gpu_temp_threshold, gpu_vram_threshold, cooldown).
pub async fn get_gpu_thresholds(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
) -> (i32, i32, i32, i32, i32) {
    let row: Option<(i32, i32, i32, i32, i32)> = if let Some(sid) = server_id {
        let specific: Option<(i32, i32, i32, i32, i32)> = sqlx::query_as(
            "SELECT gpu_util_threshold, gpu_util_duration, gpu_temp_threshold, \
             gpu_vram_threshold, cooldown_minutes \
             FROM alert_rules WHERE user_id = $1 AND server_id = $2",
        )
        .bind(user_id)
        .bind(sid)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten();

        if specific.is_some() {
            specific
        } else {
            sqlx::query_as(
                "SELECT gpu_util_threshold, gpu_util_duration, gpu_temp_threshold, \
                 gpu_vram_threshold, cooldown_minutes \
                 FROM alert_rules WHERE user_id = $1 AND server_id IS NULL",
            )
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
        }
    } else {
        None
    };

    row.unwrap_or((95, 5, 85, 95, 60))
}

/// Fire an alert: check cooldown, record in alerts table, send notification.
/// Convenience wrapper that ignores errors (for callers that don't need retry).
///
/// `state_key` names the entity this alert is about — the container name, the
/// service name, the GPU index — and MUST be the same key the caller writes to
/// `alert_state.state_key`. Pass `""` for a condition about the server as a
/// whole (disk, CPU, memory). It is a required argument rather than an
/// `Option` with a default precisely so that a new alert type cannot inherit
/// the unscoped behaviour by saying nothing: see `resolve_alert`, where the
/// absence of this key resolved every sibling alert on the server.
pub async fn fire_alert(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    site_id: Option<Uuid>,
    alert_type: &str,
    state_key: &str,
    severity: &str,
    title: &str,
    message: &str,
) {
    let _ = try_fire_alert(pool, user_id, server_id, site_id, alert_type, state_key, severity, title, message).await;
}

/// The `state_key`s raised under `alert_type = "ssl_renewal_failure"`.
///
/// Both SSL loops raise FIVE different conditions under that one type, and
/// `fire_alert_deduped` below dedups on `(alert_type, site_id, state_key)`.
/// Feeding it the whole-server key made all five one subject, so whichever
/// fired first muted the other four for twelve hours — four of them `critical`.
///
/// The pairing that made this fatal is sequential, not coincidental.
/// `RenewalPlan::Refuse` alerts every twelve hours for as long as a DNS-01 zone
/// stays unreachable, and the downgrade it ends in fires only once that same
/// refusal reaches the certificate's last week. The warning is therefore always
/// inside the window that hid the critical, and the alert saying which names
/// stopped being covered could not be delivered to the only people who could
/// ever receive it.
///
/// Keyed per CONDITION, not per certificate: `site_id` already names the
/// certificate, and the two loops must still collapse to ONE alert when they
/// reach the same condition on the same site — which is the flood control the
/// dedup was added for and which these keys preserve exactly.
pub mod ssl_renewal_key {
    /// The installed certificate was issued by somebody else, so renewing it
    /// would replace it. Announced, not failed.
    pub const DECLINED: &str = "declined";
    /// A renewal was attempted and failed.
    pub const FAILED: &str = "failed";
    /// A renewal could not be attempted at all — a configuration problem, so
    /// deliberately a different sentence from FAILED.
    pub const BLOCKED: &str = "blocked";
    /// A DNS-01 renewal refused while there is still time to fix the zone.
    pub const DNS01_DECLINED: &str = "dns01_declined";
    /// A DNS-01 certificate downgraded to a single name in its last week.
    pub const DNS01_DOWNGRADED: &str = "dns01_downgraded";
    /// A mail host's certificate was NOT issued, because issuing it would have
    /// overwritten a certificate covering more names than the mail host.
    ///
    /// ⚠ Deliberately its own key rather than `BLOCKED`. The two say opposite
    /// things about what happened — `BLOCKED` reports a renewal the panel could
    /// not perform, this reports one it deliberately declined to perform — and
    /// they are raised about the SAME `site_id`. Sharing a key would let
    /// whichever fired first mute the other for twelve hours, which is the
    /// defect `state_key` exists to prevent and the one v2.154.0 shipped to fix.
    pub const MAIL_HOST_CONFLICT: &str = "mail_host_conflict";

    /// Every key above, so a consumer can decide about all of them without
    /// re-listing them and drifting. ⚠ A new `pub const` above MUST be added
    /// here too — a key missing from this array is silently never considered by
    /// `renewal_success_clears`. `alert-resolve-scope` H6 checks MEMBERSHIP by
    /// name, one line per key; it deliberately does not check this array's
    /// declared length, because the compiler already enforces that and an arm
    /// that only counted it was satisfied by dropping a key and duplicating
    /// another.
    pub const ALL: [&str; 6] = [
        DECLINED,
        FAILED,
        BLOCKED,
        DNS01_DECLINED,
        DNS01_DOWNGRADED,
        MAIL_HOST_CONFLICT,
    ];
}

/// Whether a SUCCESSFUL renewal for the site disproves the alert raised under
/// `key`.
///
/// Pure, and the whole decision of [`resolve_ssl_renewal_failure`] lives here so
/// it can be tested one key at a time. Three of the six say a renewal DID NOT
/// HAPPEN, and a renewal happening is what makes them false. The other three
/// describe the certificate that is installed NOW, and a later renewal does not
/// contradict any of them — see the doc on the resolver for why
/// `DNS01_DOWNGRADED` in particular must stay out.
///
/// ⚠ The fall-through is `false`, so a key added later is NOT resolved until
/// somebody decides it should be. That is the safe direction: failing to clear
/// an alert leaves a visible row, while clearing one that is still true removes
/// the operator's only notice that it is.
pub fn renewal_success_clears(key: &str) -> bool {
    matches!(
        key,
        ssl_renewal_key::FAILED | ssl_renewal_key::BLOCKED | ssl_renewal_key::DNS01_DECLINED
    )
}

/// Clear the `ssl_renewal_failure` alerts that a SUCCESSFUL renewal disproves.
///
/// `ssl_expiry` learned to resolve itself long ago — `ssl_decision` in
/// `alert_engine.rs` records why, in its own words: *"Nothing used to resolve an ssl_expiry row, so a cert
/// renewed weeks ago left a 'firing' row that check_escalations re-paged every
/// 30 minutes forever and the purge (resolved-only) never collected."*
/// `ssl_renewal_failure` never learned. Every key below is raised by a loop that
/// has no resolving counterpart, so a certificate that failed, was fixed and then
/// renewed left the critical alert firing: the panel said *"valid again"* on the
/// expiry alert while the renewal alert kept paging, and the Alerts list could
/// never return to green because retention only collects `status = 'resolved'`.
///
/// ⚠ THREE of the six keys, and the split is the whole point. These three say a
/// renewal DID NOT HAPPEN, and a renewal happening is what makes them false:
///
///   * `FAILED` — attempted, failed.
///   * `BLOCKED` — could not be attempted at all.
///   * `DNS01_DECLINED` — declined while there is still time to fix the zone.
///
/// The other three are standing descriptions of the certificate installed NOW,
/// and a later renewal does not contradict any of them:
///
///   * `DNS01_DOWNGRADED` — names really did stop being covered, and they stay
///     uncovered until a wildcard is re-issued. It is also RAISED on this very
///     success path when the plan downgraded, and `fire_alert_deduped` windows on
///     `created_at` regardless of status — so resolving it here would let the
///     re-fire land inside its own 12-hour window and be swallowed. The alert
///     naming what stopped being covered would resolve itself and never come back.
///   * `DECLINED` — the installed certificate is somebody else's. Still true.
///   * `MAIL_HOST_CONFLICT` — a mail host's certificate was refused to protect a
///     wildcard. Renewing that wildcard does not remove the conflict.
///
/// ⚠ Scoped by `site_id` with `server_id: None` ON PURPOSE. `resolve_alert` picks
/// its arm on `server_id.is_some()` FIRST, so passing a server id would build a
/// `WHERE server_id = $2` that misses every row the security scanner raised —
/// that loop fires with `None`, while `auto_healer`'s FAILED fires with
/// `Some(server_id)`. The same logical alert exists in two shapes; only the
/// site arm matches both, and every producer passes a site.
///
/// `resolve_alert` no-ops when nothing is firing (it returns on
/// `rows_affected == 0` before any notification), so calling it for a key that
/// was never raised costs one UPDATE and sends nothing.
pub async fn resolve_ssl_renewal_failure(pool: &PgPool, user_id: Uuid, site_id: Uuid, domain: &str) {
    for key in ssl_renewal_key::ALL
        .into_iter()
        .filter(|k| renewal_success_clears(k))
    {
        resolve_alert(
            pool,
            user_id,
            None,
            Some(site_id),
            "ssl_renewal_failure",
            key,
            &format!("SSL renewal recovered: {domain}"),
            &format!(
                "The certificate for {domain} renewed successfully, so the earlier renewal \
                 alert no longer applies."
            ),
        )
        .await;
    }
}


/// Fire an alert unless one of the same type already fired for the same site
/// inside `within_hours`.
///
/// The loops that watch certificates run every two minutes. An unconditional
/// alert from inside one of them is not a warning, it is a flood — and a flood
/// is how a real alert gets muted. Deduplicating against the alerts table keeps
/// it to one per site per window without introducing a second piece of state
/// that can disagree with the first.
pub async fn fire_alert_deduped(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    site_id: Option<Uuid>,
    alert_type: &str,
    state_key: &str,
    severity: &str,
    title: &str,
    message: &str,
    within_hours: i64,
) {
    // within_hours is a typed i64 — safe to interpolate, and it keeps Postgres
    // from having to infer a parameter type inside an interval expression.
    //
    // The dedup window is scoped by `state_key` too: two different certificates
    // on the same site are two different subjects, and suppressing the second
    // because the first fired is the same conflation `resolve_alert` used to
    // make in the other direction.
    let recent: Option<(i64,)> = sqlx::query_as(&format!(
        "SELECT COUNT(*) FROM alerts \
         WHERE alert_type = $1 AND site_id IS NOT DISTINCT FROM $2 AND state_key = $3 \
         AND created_at > NOW() - INTERVAL '{within_hours} hours'",
    ))
    .bind(alert_type)
    .bind(site_id)
    .bind(state_key)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    if recent.map(|r| r.0).unwrap_or(0) > 0 {
        return;
    }

    fire_alert(pool, user_id, server_id, site_id, alert_type, state_key, severity, title, message).await;
}

/// Fire an alert with Result return for retry support.
///
/// `Ok(true)` means an `alerts` row was written and the fan-out ran.
/// `Ok(false)` means the operator has this type switched off in `alert_rules`,
/// so NOTHING happened: no row, no bell entry, no channel.
///
/// ⚠ The two are not interchangeable and this used to return `Ok(())` for both.
/// Callers read the answer for two different things, and both were wrong for a
/// disabled type:
///
///   * `alert_engine::fire_alert_with_retry` auto-creates a `managed_incidents`
///     row with `visible_on_status_page = TRUE`. Reported as fired, a type the
///     operator switched off published the outage on their PUBLIC status page —
///     the one control meaning "do not tell me about this" was the one that
///     told everybody.
///   * That same function's contract is "was the alert actually recorded", and
///     the SSL ladder gates its `last_warned_day` stamp on it precisely so a
///     page that did not land cannot consume a rung. Reported as fired, a
///     disabled `ssl_expiry` burned rungs anyway — and because `ssl_decision`
///     only fires a TIGHTER rung than the one stamped, re-enabling the type did
///     not bring them back. That is the permanent silence `maintenance_users`
///     names in so many words as the reason suppression is applied at each
///     check's SOURCE and never at the fire.
pub async fn try_fire_alert(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    site_id: Option<Uuid>,
    alert_type: &str,
    state_key: &str,
    severity: &str,
    title: &str,
    message: &str,
) -> Result<bool, String> {
    let pd_key = pagerduty_dedup_key(user_id, server_id.or(site_id), alert_type, state_key);

    // Check if this alert type is enabled
    if !is_alert_enabled(pool, user_id, server_id, alert_type).await {
        return Ok(false);
    }

    // Record in alerts table. `state_key` mirrors `alert_state.state_key` so the
    // resolve path can target this exact entity's row rather than every row of
    // this type on the server.
    sqlx::query(
        "INSERT INTO alerts (user_id, server_id, site_id, alert_type, state_key, severity, title, message) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(user_id)
    .bind(server_id)
    .bind(site_id)
    .bind(alert_type)
    .bind(state_key)
    .bind(severity)
    .bind(title)
    .bind(message)
    .execute(pool)
    .await
    .map_err(|e| format!("Failed to record alert: {e}"))?;

    // Also store in panel notification center (bell icon) — notify all admins
    notify_panel(pool, None, title, message, severity, "alert", Some("/monitoring?tab=alerts")).await;

    // Build the notification payload once — both the NULL-policy fan-out and the
    // policy-driven fan-out reuse it.
    let subject = format!("DockPanel Alert: {title}");
    let (title_html, message_html) = (html_escape(title), html_escape(message));
    let html = format!(
        "<div style=\"font-family:sans-serif;max-width:600px;margin:0 auto\">\
         <h2 style=\"color:{}\">{title_html}</h2>\
         <p>{message_html}</p>\
         <p style=\"color:#6b7280;font-size:14px\">Time: {}</p>\
         </div>",
        severity_color(severity),
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
    );
    // Phase 4 W2 + W3: attach runbook to the notification payload.
    // Same helper is reused by check_escalations so escalation re-pages
    // carry the runbook excerpt + URL too.
    let (runbook_excerpt, runbook_url) = load_runbook_payload(pool, user_id, alert_type).await;

    // Phase 4 W3: if the alert_rules row attaches an escalation policy,
    // page only the channels routed by step 0 (e.g. the current on-call
    // user). NULL policy_id preserves the pre-W3 behaviour exactly.
    let policy_id = get_user_policy_id(pool, user_id, server_id).await;
    if let Some(pid) = policy_id {
        let steps = load_escalation_steps(pool, pid).await;
        if let Some(step0) = steps.first() {
            dispatch_escalation_step(
                pool,
                user_id,
                server_id,
                alert_type,
                step0,
                &subject,
                message,
                &html,
                severity,
                runbook_excerpt.as_deref(),
                runbook_url.as_deref(),
                Some(&pd_key),
            )
            .await;
            return Ok(true);
        }
        tracing::warn!(
            "Alert rule references escalation_policy {pid} with empty/invalid steps — falling back to default channel fan-out"
        );
    }

    // NULL policy (or fallback for malformed policy) → pre-W3 behaviour:
    // page the alert owner's channels with their own mute prefs applied.
    fanout_to_user(
        pool,
        user_id,
        server_id,
        alert_type,
        &subject,
        message,
        &html,
        severity,
        runbook_excerpt.as_deref(),
        runbook_url.as_deref(),
        Some(&pd_key),
    )
    .await;

    Ok(true)
}

/// Insert notification into the panel notification center (bell icon).
/// Pass user_id = None to notify all admins.
/// Also broadcasts via SSE for real-time delivery.
pub async fn notify_panel(
    db: &sqlx::PgPool,
    user_id: Option<uuid::Uuid>,
    title: &str,
    message: &str,
    severity: &str,
    category: &str,
    link: Option<&str>,
) {
    if let Some(uid) = user_id {
        insert_and_broadcast(db, uid, title, message, severity, category, link).await;
    } else {
        let admins: Vec<(uuid::Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE role = 'admin'")
            .fetch_all(db).await.unwrap_or_default();
        for (admin_id,) in &admins {
            insert_and_broadcast(db, *admin_id, title, message, severity, category, link).await;
        }
    }
}

/// One recipient's copy: write the row, then broadcast what was written.
///
/// Two things here used to be wrong in ways nothing could report.
///
/// The INSERT was `let _ = …`, so a notification that failed to store — a
/// constraint, a full disk, a pool timeout — was indistinguishable from one
/// that stored fine. The one class of message whose entire job is to tell you
/// something went wrong was the class that failed silently. It still does not
/// return an error (a caller reporting a deploy result must not fail because
/// the notification did not store), but it now says so at `error!`.
///
/// And the SSE payload was built from the arguments, so it carried no `id`, no
/// `created_at` and no `read_at` — every field a client needs to render the row
/// or to mark it read. That is why the only subscriber in the frontend threw the
/// body away and re-fetched a count instead. The INSERT now RETURNs the row's
/// identity and the payload carries it, so a live list can prepend what arrives
/// instead of asking the server what it just sent.
async fn insert_and_broadcast(
    db: &sqlx::PgPool,
    user_id: uuid::Uuid,
    title: &str,
    message: &str,
    severity: &str,
    category: &str,
    link: Option<&str>,
) {
    let inserted: Result<(uuid::Uuid, chrono::DateTime<chrono::Utc>), _> = sqlx::query_as(
        "INSERT INTO panel_notifications (user_id, title, message, severity, category, link) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at"
    ).bind(user_id).bind(title).bind(message).bind(severity).bind(category).bind(link)
    .fetch_one(db).await;

    let (id, created_at) = match inserted {
        Ok(row) => row,
        Err(e) => {
            tracing::error!(
                "notification not stored for {user_id} ({category}/{severity}): {title} — {e}"
            );
            return;
        }
    };

    if let Some(tx) = NOTIF_TX.get() {
        let payload = serde_json::json!({
            "id": id,
            "title": title,
            "message": message,
            "severity": severity,
            "category": category,
            "link": link,
            "read_at": serde_json::Value::Null,
            "created_at": created_at,
        })
        .to_string();
        let _ = tx.send((user_id, payload));
    }
}

/// Resolve a firing alert and send recovery notification.
///
/// `state_key` MUST be the key the matching fire used, and the same one the
/// caller clears in `alert_state`. Scoping is not a refinement here, it is the
/// correctness property: `alert_state` is keyed
/// `(server_id, alert_type, state_key)` while this UPDATE was keyed only
/// `(user_id, server_id, alert_type)`, so one container recovering resolved the
/// alert rows of every other container down on that server. Those siblings kept
/// `alert_state.current_state = 'firing'`, and a transition-triggered engine
/// never re-announces a condition it believes it already announced — so the
/// remaining outages went silent permanently.
///
/// The recovery page is sent only if this call actually resolved something.
/// "Resolved: X" for a condition that was never firing is a false all-clear, and
/// two live callers (`auto_healer`'s service and disk heals) reach here without
/// checking first.
pub async fn resolve_alert(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Option<Uuid>,
    site_id: Option<Uuid>,
    alert_type: &str,
    state_key: &str,
    title: &str,
    message: &str,
) {
    // Resolve firing alerts of this type FOR THIS ENTITY.
    //
    // The third arm exists because `monitors.site_id` is nullable: a monitor
    // that watches a bare URL fires with both ids NULL, and before `state_key`
    // there was no way to name what such an alert was about, so this function
    // could only refuse. A non-empty key IS the scope — it identifies one
    // subject inside one user's alerts — so that case is now resolvable. Both
    // ids NULL *and* an empty key is still a refusal: that would match every
    // server-wide alert the user has.
    let query = if server_id.is_some() {
        "UPDATE alerts SET status = 'resolved', resolved_at = NOW() \
         WHERE user_id = $1 AND server_id = $2 AND alert_type = $3 AND state_key = $4 AND status = 'firing'"
    } else if site_id.is_some() {
        "UPDATE alerts SET status = 'resolved', resolved_at = NOW() \
         WHERE user_id = $1 AND site_id = $2 AND alert_type = $3 AND state_key = $4 AND status = 'firing'"
    } else if !state_key.is_empty() {
        // `$2::uuid` is cast because this arm never references it for anything
        // else, and an unadorned parameter Postgres cannot type is precisely how
        // the slow-response INSERT stayed dead for months (see `uptime.rs`).
        // Keeping the bind keeps one `.bind()` chain for all three arms.
        "UPDATE alerts SET status = 'resolved', resolved_at = NOW() \
         WHERE user_id = $1 AND $2::uuid IS NULL AND alert_type = $3 AND state_key = $4 AND status = 'firing'"
    } else {
        tracing::warn!(
            "resolve_alert called for '{alert_type}' with no server_id, no site_id and no state_key — refusing to resolve unscoped"
        );
        return;
    };

    let resolved = match sqlx::query(query)
        .bind(user_id)
        .bind(server_id.or(site_id))
        .bind(alert_type)
        .bind(state_key)
        .execute(pool)
        .await
    {
        Ok(r) => r.rows_affected(),
        Err(e) => {
            // A failed UPDATE must not become a recovery page: the condition may
            // well still be firing, and this is the direction that reassures.
            tracing::warn!("resolve_alert UPDATE failed for '{alert_type}' key '{state_key}': {e}");
            return;
        }
    };

    if resolved == 0 {
        tracing::debug!(
            "resolve_alert: nothing firing for '{alert_type}' key '{state_key}' — no recovery notice sent"
        );
        return;
    }

    // Send recovery notification, honouring the same per-type mute the firing
    // path honours. A muted type that pages on recovery is still a page.
    if let Some(channels) = get_user_channels(pool, user_id, server_id).await {
        if is_type_muted(&channels, alert_type) {
            tracing::debug!("Alert type '{alert_type}' muted for user {user_id} — skipping recovery notice");
        } else {
            let subject = format!("DockPanel Resolved: {title}");
            let (title_html, message_html) = (html_escape(title), html_escape(message));
            let html = format!(
                "<div style=\"font-family:sans-serif;max-width:600px;margin:0 auto\">\
                 <h2 style=\"color:#10b981\">{title_html}</h2>\
                 <p>{message_html}</p>\
                 <p style=\"color:#6b7280;font-size:14px\">Time: {}</p>\
                 </div>",
                chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
            );
            let pd_key = pagerduty_dedup_key(user_id, server_id.or(site_id), alert_type, state_key);
            send_notification(pool, &channels, &subject, message, &html, Some(&pd_key)).await;
        }
    }

    // Panel notification center
    notify_panel(pool, Some(user_id), &format!("Resolved: {}", title), message, "info", "alert", Some("/monitoring?tab=alerts")).await;
}

/// Close the SSL-expiry alert of a site whose certificate no longer exists.
///
/// `check_ssl_expiry` only walks sites that still have a certificate, so a site
/// that is deleted (`alerts.site_id` is `ON DELETE SET NULL`, the row survives
/// orphaned) or whose certificate is revoked is never visited again: its
/// `ssl_expiry` alert stayed `firing`, kept the Dashboard count up and
/// `check_escalations` re-paged on-call about it every 30 minutes for the
/// seven-day window. Nothing renewed, so this closes the alert with a notice
/// that says why, and drops the warning-ladder stamp so a certificate issued
/// later starts a fresh ladder. Call it BEFORE the site row is deleted.
pub async fn close_site_ssl_alert(
    pool: &PgPool,
    user_id: Uuid,
    site_id: Uuid,
    domain: &str,
    why: &str,
) {
    let _ = sqlx::query(
        "DELETE FROM alert_state WHERE site_id = $1 AND alert_type = 'ssl_expiry' AND state_key = ''",
    )
    .bind(site_id)
    .execute(pool)
    .await;

    resolve_alert(
        pool,
        user_id,
        None,
        Some(site_id),
        "ssl_expiry",
        "",
        &format!("SSL expiry alert closed for {domain}"),
        &format!("The SSL certificate for {domain} {why}, so there is no expiry left to warn about."),
    )
    .await;
}

/// Close a server-keyed SSL-expiry alert (a stack's or a registered
/// certificate's) whose subject no longer exists or no longer owes one.
///
/// Sibling of `close_site_ssl_alert` for the alerts `check_stack_ssl_expiry`
/// and `check_registered_cert_expiry` raise under
/// `(server_id, "ssl_expiry", state_key)`. Both only walk rows that still
/// qualify (a stack with an ACME domain and a recorded expiry; a certificate a
/// stack is serving), so once the stack is removed, moved to another domain or
/// off ACME, or the certificate stops being served or is deleted, nothing ever
/// visits the key again: the alert stayed `firing`, kept the Dashboard count up
/// and `check_escalations` re-paged on-call about it. Drops the warning-ladder
/// stamp so a later certificate starts a fresh ladder.
pub async fn close_server_ssl_alert(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Uuid,
    state_key: &str,
    subject: &str,
    why: &str,
) {
    let _ = sqlx::query(
        "DELETE FROM alert_state WHERE server_id = $1 AND alert_type = 'ssl_expiry' AND state_key = $2",
    )
    .bind(server_id)
    .bind(state_key)
    .execute(pool)
    .await;

    resolve_alert(
        pool,
        user_id,
        Some(server_id),
        None,
        "ssl_expiry",
        state_key,
        &format!("SSL expiry alert closed for {subject}"),
        &format!("The SSL certificate for {subject} {why}, so there is no expiry left to warn about."),
    )
    .await;
}

// ⚠ MOVED TO THE END OF THE FILE at v2.156.0, and the move is the point.
// `severity_color_tests` sat at line 136 of 1463. Every pin suite's `prod_lines`
// helper blanks from the FIRST `#[cfg(test)]` to EOF, so a test module placed
// mid-file hides everything below it from every `prod_*` arm in every suite —
// here that was 91% of this file, including `ssl_renewal_key`,
// `fire_alert_deduped` and `is_type_muted`. No existing arm was measuring an
// empty subject yet; the first new one written over this file was, which is how
// it was found. Same defect as `routes/ssl.rs` at s388 (#669).

#[cfg(test)]
mod severity_color_tests {
    use super::severity_color;

    #[test]
    fn critical_is_red() {
        assert_eq!(severity_color("critical"), "#ef4444");
    }

    #[test]
    fn warning_is_amber() {
        assert_eq!(severity_color("warning"), "#f59e0b");
    }

    /// `info` and any unrecognised value both fall to the same blue — there is
    /// no third colour to confuse with a real severity, so an unknown string
    /// degrades to the same thing "no severity" always meant.
    #[test]
    fn info_and_anything_unrecognised_is_blue() {
        assert_eq!(severity_color("info"), "#3b82f6");
        assert_eq!(severity_color("bogus"), "#3b82f6");
        assert_eq!(severity_color(""), "#3b82f6");
    }
}

// Appended AFTER `severity_color_tests`, which is already the last thing in this
// file — so the first `#[cfg(test)]` does not move and no production line drops
// below it. See the note above that module.

#[cfg(test)]
mod renewal_success_clears_tests {
    use super::{renewal_success_clears, ssl_renewal_key};

    #[test]
    fn a_success_clears_the_three_that_say_no_renewal_happened() {
        // "attempted, failed"
        assert!(renewal_success_clears(ssl_renewal_key::FAILED));
        // "could not be attempted at all"
        assert!(renewal_success_clears(ssl_renewal_key::BLOCKED));
        // "declined while there is still time to fix the zone"
        assert!(renewal_success_clears(ssl_renewal_key::DNS01_DECLINED));
    }

    #[test]
    fn a_success_does_not_clear_the_three_standing_conditions() {
        // Names really did stop being covered, and they stay uncovered until a
        // wildcard is re-issued. This one is also RAISED on the same success
        // path, and `fire_alert_deduped` windows on `created_at` regardless of
        // status — so resolving it here would let its own re-fire land inside
        // the 12-hour window and vanish.
        assert!(!renewal_success_clears(ssl_renewal_key::DNS01_DOWNGRADED));
        // The installed certificate is somebody else's; renewing ours says
        // nothing about theirs.
        assert!(!renewal_success_clears(ssl_renewal_key::DECLINED));
        // A mail host's certificate was refused to protect a wildcard. Renewing
        // that wildcard does not remove the conflict.
        assert!(!renewal_success_clears(ssl_renewal_key::MAIL_HOST_CONFLICT));
    }

    #[test]
    fn exactly_three_of_the_six_are_cleared() {
        // Both directions at once: widening the set fails here as loudly as
        // narrowing it, which is what stops a later edit from quietly folding a
        // standing condition into the resolved group.
        let cleared = ssl_renewal_key::ALL
            .iter()
            .filter(|k| renewal_success_clears(k))
            .count();
        assert_eq!(cleared, 3, "keys cleared by a successful renewal");
    }

    #[test]
    fn an_unrecognised_key_is_left_alone() {
        // The fall-through must stay `false`: a key added later is not resolved
        // until somebody decides it should be. An unresolved alert is a visible
        // row; a wrongly resolved one is a condition nobody is told about.
        assert!(!renewal_success_clears("some_key_added_later"));
        assert!(!renewal_success_clears(""));
    }
}

#[cfg(test)]
mod pagerduty_tests {
    use super::{pagerduty_dedup_key, pagerduty_event};
    use uuid::Uuid;

    #[test]
    fn a_pagerduty_trigger_and_its_recovery_share_one_dedup_key() {
        let u = Uuid::nil();
        let e = Some(Uuid::nil());
        let fired = pagerduty_dedup_key(u, e, "service_down", "nginx");
        let resolved = pagerduty_dedup_key(u, e, "service_down", "nginx");
        assert_eq!(fired, resolved);
        // Another subject is another incident.
        assert_ne!(fired, pagerduty_dedup_key(u, e, "service_down", "php"));
        assert_ne!(fired, pagerduty_dedup_key(u, e, "container_down", "nginx"));
        assert!(fired.len() <= 255, "PagerDuty caps dedup_key at 255 characters");
    }

    #[test]
    fn a_pagerduty_recovery_resolves_and_never_triggers() {
        let d = serde_json::json!({});
        let t = pagerduty_event("rk", "DockPanel Alert: web is down", "critical", Some("k"), d.clone()).unwrap();
        assert_eq!(t["event_action"], "trigger");
        assert_eq!(t["dedup_key"], "k");
        let r = pagerduty_event("rk", "DockPanel Resolved: web", "info", Some("k"), d.clone()).unwrap();
        assert_eq!(r["event_action"], "resolve");
        assert_eq!(r["dedup_key"], "k");
        // PagerDuty rejects a resolve with no key, and a recovery sent as a trigger
        // would open a new incident: send nothing.
        assert!(pagerduty_event("rk", "DockPanel Resolved: web", "info", None, d.clone()).is_none());
        // A trigger with no key is still allowed (PagerDuty makes one).
        let t2 = pagerduty_event("rk", "DockPanel Alert: x", "error", None, d).unwrap();
        assert!(t2.get("dedup_key").is_none());
    }
}
