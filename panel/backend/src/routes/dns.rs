use crate::safe_cmd::safe_command;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{ApiError, err, internal_error, require_admin, upstream_error};
use crate::services::activity;
use crate::AppState;

const CF_API: &str = "https://api.cloudflare.com/client/v4";

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct DnsZone {
    pub id: Uuid,
    pub user_id: Uuid,
    pub domain: String,
    pub provider: String,
    pub cf_zone_id: Option<String>,
    #[serde(skip_serializing)]
    pub cf_api_token: Option<String>,
    #[serde(skip_serializing)]
    pub cf_api_email: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Deserialize)]
pub struct CreateZoneRequest {
    pub domain: String,
    pub provider: Option<String>, // "cloudflare" (default) or "powerdns"
    pub cf_zone_id: Option<String>,
    pub cf_api_token: Option<String>,
    pub cf_api_email: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct CreateRecordRequest {
    #[serde(rename = "type")]
    pub rtype: String,
    pub name: String,
    pub content: String,
    pub ttl: Option<u32>,
    pub proxied: Option<bool>,
    pub priority: Option<u16>,
}

#[derive(serde::Deserialize)]
pub struct UpdateRecordRequest {
    #[serde(rename = "type")]
    pub rtype: String,
    pub name: String,
    pub content: String,
    pub ttl: Option<u32>,
    pub proxied: Option<bool>,
    pub priority: Option<u16>,
}

/// Hard per-account cap on DNS zones for non-admin accounts (across all providers).
const MAX_ZONES_PER_USER: i64 = 100;

#[derive(serde::Deserialize)]
pub struct UpdateZoneCredentialsRequest {
    pub cf_api_token: String,
    pub cf_api_email: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct TransferZoneRequest {
    pub email: String,
    pub cf_api_token: Option<String>,
    pub cf_api_email: Option<String>,
}

/// Whether `role` may create a new DNS zone for `provider`.
///
/// Every zone is strictly owner-scoped (`dns_zones.user_id`), so `user` and
/// `reseller` accounts may add both Cloudflare and PowerDNS zones (like cPanel).
/// `client` accounts manage transferred zones only and cannot introduce new
/// domains.
fn can_create_zone(role: &str, provider: &str) -> Result<(), (StatusCode, &'static str)> {
    if role == "client" {
        return Err((
            StatusCode::FORBIDDEN,
            "This account can manage the domains it holds but cannot bring a new one into service. Ask an administrator to create it and transfer it to you.",
        ));
    }
    if !matches!(provider, "cloudflare" | "powerdns") {
        return Err((
            StatusCode::BAD_REQUEST,
            "Unsupported provider. Use 'cloudflare' or 'powerdns'.",
        ));
    }
    Ok(())
}

/// Whether an administrator (`caller_id`) may transfer a zone owned by
/// `(owner_id, owner_role)`.
///
/// Keeps cross-admin isolation intact: an administrator cannot transfer another
/// administrator's zone (or act on its stored Cloudflare token).
fn can_admin_transfer_zone(
    caller_id: Uuid,
    owner_id: Uuid,
    owner_role: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if owner_id != caller_id && owner_role == "admin" {
        return Err((StatusCode::NOT_FOUND, "DNS zone not found"));
    }
    Ok(())
}

/// Verify a PowerDNS record FQDN stays within `zone_fqdn`.
fn is_record_in_zone(rec_fqdn: &str, zone_fqdn: &str) -> bool {
    let r = rec_fqdn.to_ascii_lowercase();
    let z = zone_fqdn.to_ascii_lowercase();
    r == z || r.ends_with(&format!(".{z}"))
}

/// Helper: load a zone by id, only if `owner_id` owns it. Every zone handler is
/// strictly owner-scoped: a zone carries its owner's stored Cloudflare
/// credential, so no account — including another administrator — can read,
/// change or delete another account's zone (or act through its token). A zone
/// that is not yours answers 404, the same as one that does not exist.
async fn get_zone(state: &AppState, zone_id: Uuid, owner_id: Uuid) -> Result<DnsZone, ApiError> {
    sqlx::query_as::<_, DnsZone>(
        "SELECT * FROM dns_zones WHERE id = $1 AND user_id = $2",
    )
    .bind(zone_id)
    .bind(owner_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("unknown", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "DNS zone not found"))
}

// ── Cloudflare helpers ──────────────────────────────────────────────────

fn cf_client(token: &str, email: Option<&str>) -> Result<(reqwest::Client, reqwest::header::HeaderMap), ApiError> {
    let client = reqwest::Client::new();
    let mut headers = crate::helpers::cf_headers(token, email);
    if headers.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid Cloudflare credentials"));
    }
    headers.insert(
        "Content-Type",
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    Ok((client, headers))
}

// ── PowerDNS helpers ────────────────────────────────────────────────────

/// Get PowerDNS settings from DB.
async fn pdns_settings(state: &AppState) -> Result<(String, String), ApiError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('pdns_api_url', 'pdns_api_key')",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("unknown", e))?;

    let mut url = String::new();
    let mut key_enc = String::new();
    for (k, v) in rows {
        match k.as_str() {
            "pdns_api_url" => url = v,
            "pdns_api_key" => key_enc = v,
            _ => {}
        }
    }

    if url.is_empty() || key_enc.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "PowerDNS not configured. Set API URL and API Key in Settings.",
        ));
    }

    // Decrypt the API key (with legacy plaintext fallback)
    let key = crate::services::secrets_crypto::decrypt_credential_or_legacy(&key_enc, &state.config.jwt_secret);

    Ok((url, key))
}

/// Build reqwest client for PowerDNS API.
fn pdns_client(api_key: &str) -> Result<(reqwest::Client, reqwest::header::HeaderMap), ApiError> {
    let client = reqwest::Client::new();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-API-Key",
        reqwest::header::HeaderValue::from_str(api_key)
            .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid PowerDNS API key"))?,
    );
    headers.insert(
        "Content-Type",
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    Ok((client, headers))
}

/// Ensure domain ends with a dot (FQDN) for PowerDNS.
fn fqdn(domain: &str) -> String {
    if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    }
}

/// Strip trailing dot from FQDN for display.
fn strip_dot(name: &str) -> String {
    name.trim_end_matches('.').to_string()
}

/// Resolve a user-supplied record name (`@`, relative label, or FQDN with/without
/// trailing dot) into a PowerDNS FQDN inside `domain` with a proper dot boundary.
fn pdns_record_fqdn(name: &str, domain: &str) -> String {
    let d = domain.trim().trim_matches('.');
    let n = name.trim().trim_matches('.');
    if n.is_empty() || n == "@" || n.eq_ignore_ascii_case(d) {
        return fqdn(d);
    }
    if !d.is_empty() {
        if let Some(prefix_len) = n.len().checked_sub(d.len()) {
            if prefix_len > 1
                && n.as_bytes()[prefix_len - 1] == b'.'
                && n.as_bytes()[prefix_len..].eq_ignore_ascii_case(d.as_bytes())
            {
                return fqdn(n);
            }
        }
    }
    fqdn(&format!("{n}.{d}"))
}

/// A DNS name/domain is safe to pass as a POSITIONAL `dig` argument only if dig cannot
/// parse it as an option: non-empty, no leading '-'/'+', and a conservative charset.
/// `allow_underscore` covers query names like `_dmarc` / `_acme-challenge`.
pub(crate) fn is_safe_dig_arg(s: &str, allow_underscore: bool) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('+')
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || c == '.' || c == '-' || (allow_underscore && c == '_')
        })
}

/// Create a synthetic record ID for PowerDNS records (name|type|content).
fn pdns_record_id(name: &str, rtype: &str, content: &str) -> String {
    // URL-safe: hex-encode the composite key
    hex::encode(format!("{}\0{}\0{}", name, rtype, content))
}

/// Parse a synthetic PowerDNS record ID back to (name, type, content).
fn pdns_parse_record_id(id: &str) -> Result<(String, String, String), ApiError> {
    let bytes = hex::decode(id).map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid record ID"))?;
    let s = String::from_utf8(bytes).map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid record ID"))?;
    let parts: Vec<&str> = s.splitn(3, '\0').collect();
    if parts.len() != 3 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
    }
    Ok((parts[0].to_string(), parts[1].to_string(), parts[2].to_string()))
}

/// Parse the `rrsets` array from a PowerDNS zone response. Fails closed if
/// the payload does not contain an explicit `rrsets` array so a malformed or
/// error response can never be mistaken for an empty zone before a PATCH.
fn parse_pdns_zone_rrsets(zone_data: &serde_json::Value) -> Result<Vec<serde_json::Value>, ApiError> {
    zone_data
        .get("rrsets")
        .and_then(|v| v.as_array())
        .cloned()
        .ok_or_else(|| {
            err(
                StatusCode::BAD_GATEWAY,
                "Invalid PowerDNS zone response; no changes were made",
            )
        })
}

/// Read a PowerDNS zone's current rrsets before mutating it. Always checks HTTP
/// status and JSON shape so a transient failure never causes a REPLACE/DELETE
/// patch to wipe existing sibling records.
async fn pdns_fetch_zone_rrsets(
    client: &reqwest::Client,
    pdns_url: &str,
    headers: &reqwest::header::HeaderMap,
    zone_fqdn: &str,
) -> Result<Vec<serde_json::Value>, ApiError> {
    let resp = client
        .get(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
        .headers(headers.clone())
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;
    if !resp.status().is_success() {
        let body_text = resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (read zone {zone_fqdn}): {body_text}");
        return Err(err(
            StatusCode::BAD_GATEWAY,
            "Failed to read current PowerDNS zone records; no changes were made",
        ));
    }
    let zone_data: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| upstream_error("PowerDNS response", e))?;
    parse_pdns_zone_rrsets(&zone_data)
}

/// Flatten PowerDNS rrsets into individual records matching the Cloudflare format.
fn pdns_flatten_records(rrsets: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut records = Vec::new();
    for rrset in rrsets {
        let name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let rtype = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let ttl = rrset.get("ttl").and_then(|v| v.as_u64()).unwrap_or(3600);

        // Skip SOA and internal records
        if rtype == "SOA" {
            continue;
        }

        let recs = rrset.get("records").and_then(|v| v.as_array());
        if let Some(recs) = recs {
            for rec in recs {
                let content = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let disabled = rec.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                if disabled {
                    continue;
                }

                // Extract priority from MX/SRV content (PowerDNS includes it in content)
                let (priority, clean_content) = if rtype == "MX" {
                    let parts: Vec<&str> = content.splitn(2, ' ').collect();
                    if parts.len() == 2 {
                        (parts[0].parse::<u16>().ok(), parts[1].to_string())
                    } else {
                        (None, content.to_string())
                    }
                } else {
                    (None, content.to_string())
                };

                records.push(serde_json::json!({
                    "id": pdns_record_id(name, rtype, content),
                    "type": rtype,
                    "name": strip_dot(name),
                    "content": strip_dot(&clean_content),
                    "ttl": ttl,
                    "priority": priority,
                }));
            }
        }
    }
    records
}

// ── Route handlers ──────────────────────────────────────────────────────

/// GET /api/dns/providers — Report which DNS providers are available to the caller.
pub async fn list_providers(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ('pdns_api_url', 'pdns_api_key')",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list dns providers", e))?;
    let mut has_url = false;
    let mut has_key = false;
    for (k, v) in rows {
        if k == "pdns_api_url" && !v.trim().is_empty() {
            has_url = true;
        } else if k == "pdns_api_key" && !v.trim().is_empty() {
            has_key = true;
        }
    }
    Ok(Json(serde_json::json!({
        "cloudflare": true,
        "powerdns": has_url && has_key,
    })))
}

/// GET /api/dns/zones — List DNS zones owned by the caller.
pub async fn list_zones(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let zones: Vec<DnsZone> = sqlx::query_as(
        "SELECT * FROM dns_zones WHERE user_id = $1 ORDER BY domain LIMIT 500",
    )
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list zones", e))?;

    let result: Vec<serde_json::Value> = zones
        .iter()
        .map(|z| {
            serde_json::json!({
                "id": z.id,
                "user_id": z.user_id,
                "domain": z.domain,
                "provider": z.provider,
                "cf_zone_id": z.cf_zone_id,
                "created_at": z.created_at,
            })
        })
        .collect();

    Ok(Json(result))
}

/// GET /api/admin/dns/zones — Admin-only listing of the caller's own zones plus
/// non-admin users' zones (never another administrator's zones or tokens), so
/// an admin can inspect ownership and transfer zones.
pub async fn list_zones_for_admin(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    require_admin(&claims.role)?;
    let rows: Vec<(Uuid, Uuid, String, String, Option<String>, chrono::DateTime<chrono::Utc>, String, String)> = sqlx::query_as(
        "SELECT z.id, z.user_id, z.domain, z.provider, z.cf_zone_id, z.created_at, u.email, u.role \
         FROM dns_zones z \
         JOIN users u ON u.id = z.user_id \
         WHERE z.user_id = $1 OR u.role <> 'admin' \
         ORDER BY z.domain LIMIT 500",
    )
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list admin zones", e))?;

    let result: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, user_id, domain, provider, cf_zone_id, created_at, owner_email, owner_role)| {
            serde_json::json!({
                "id": id,
                "user_id": user_id,
                "domain": domain,
                "provider": provider,
                "cf_zone_id": cf_zone_id,
                "created_at": created_at,
                "owner_email": owner_email,
                "owner_role": owner_role,
            })
        })
        .collect();

    Ok(Json(result))
}

/// POST /api/dns/zones — Add a DNS zone.
pub async fn create_zone(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(body): Json<CreateZoneRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let provider = body.provider.as_deref().unwrap_or("cloudflare");
    if let Err((status, msg)) = can_create_zone(&claims.role, provider) {
        return Err(err(status, msg));
    }
    if claims.role != "admin" {
        let (zone_count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM dns_zones WHERE user_id = $1",
        )
        .bind(claims.sub)
        .fetch_one(&state.db)
        .await
        .map_err(|e| internal_error("count zones", e))?;
        if zone_count >= MAX_ZONES_PER_USER {
            return Err(err(
                StatusCode::FORBIDDEN,
                &format!("DNS zone limit reached ({MAX_ZONES_PER_USER} per account)"),
            ));
        }
    }

    let domain = body.domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Domain is required"));
    }
    if !crate::routes::is_valid_domain(&domain) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain name"));
    }
    let domain = domain.as_str();
    let local_server_id = state.agents.local_server_id().await;

    // Reject duplicates up front (including legacy rows where server_id is NULL,
    // which PostgreSQL's unique index on (domain, server_id) treats as distinct).
    let existing_zone: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM dns_zones WHERE lower(domain) = lower($1) LIMIT 1",
    )
    .bind(domain)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("check existing dns zone", e))?;
    if existing_zone.is_some() {
        return Err(err(StatusCode::CONFLICT, "Zone already exists"));
    }

    match provider {
        "cloudflare" => {
            let cf_zone_id = body.cf_zone_id.as_deref().unwrap_or("").trim();
            let cf_api_token = body.cf_api_token.as_deref().unwrap_or("").trim();
            if cf_zone_id.is_empty() || cf_api_token.is_empty() {
                return Err(err(StatusCode::BAD_REQUEST, "Cloudflare Zone ID and API token are required"));
            }
            // CF zone IDs are 32-char lowercase hex; validate to keep untrusted input
            // out of the Cloudflare API URL path.
            if cf_zone_id.len() != 32 || !cf_zone_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid Cloudflare Zone ID"));
            }

            // Validate CF credentials
            let (client, headers) = cf_client(cf_api_token, body.cf_api_email.as_deref())?;
            let resp = client
                .get(&format!("{CF_API}/zones/{cf_zone_id}"))
                .headers(headers)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let cf_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;

            if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                let errors = cf_resp.get("errors").cloned().unwrap_or_default();
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    &format!("Cloudflare rejected credentials: {errors}"),
                ));
            }

            // Encrypt the Cloudflare API token at rest (mirrors the pdns_api_key /
            // smtp_password pattern). Read paths decrypt via `helpers::cf_headers`.
            let cf_token_enc = crate::services::secrets_crypto::encrypt_credential(
                cf_api_token, &state.config.jwt_secret,
            ).map_err(|e| internal_error("encrypt cf token", e))?;
            let zone: DnsZone = sqlx::query_as(
                "INSERT INTO dns_zones (user_id, server_id, domain, provider, cf_zone_id, cf_api_token, cf_api_email) \
                 VALUES ($1, $2, $3, 'cloudflare', $4, $5, $6) RETURNING *",
            )
            .bind(claims.sub)
            .bind(local_server_id)
            .bind(domain)
            .bind(cf_zone_id)
            .bind(&cf_token_enc)
            .bind(body.cf_api_email.as_deref().map(|s| s.trim()))
            .fetch_one(&state.db)
            .await
            .map_err(|e| {
                if e.to_string().contains("duplicate") {
                    err(StatusCode::CONFLICT, "Zone already exists")
                } else {
                    internal_error("create zone", e)
                }
            })?;

            tracing::info!("DNS zone added (cloudflare): {} by {}", zone.domain, claims.email);
            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.zone.create",
                Some("dns"), Some(&zone.domain), None, None, claims.key_id,
            ).await;

            Ok((StatusCode::CREATED, Json(serde_json::json!({
                "id": zone.id,
                "user_id": zone.user_id,
                "domain": zone.domain,
                "provider": zone.provider,
                "cf_zone_id": zone.cf_zone_id,
                "created_at": zone.created_at,
            }))))
        }
        "powerdns" => {
            // Reject if any account already owns a PowerDNS zone for this domain
            // (PowerDNS shares a single authoritative namespace on the server).
            let existing_pdns: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM dns_zones WHERE lower(domain) = lower($1) AND provider = 'powerdns' LIMIT 1",
            )
            .bind(domain)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("check existing powerdns zone", e))?;
            if existing_pdns.is_some() {
                return Err(err(StatusCode::CONFLICT, "Zone already exists"));
            }

            // Non-admins cannot claim a PowerDNS zone for a domain already held by
            // another account's site or mail domain.
            if claims.role != "admin" {
                let foreign_site: Option<(i32,)> = sqlx::query_as(
                    "SELECT 1 FROM sites WHERE lower(domain) = lower($1) AND user_id <> $2 LIMIT 1",
                )
                .bind(domain)
                .bind(claims.sub)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| internal_error("check site owner for powerdns", e))?;
                if foreign_site.is_some() {
                    return Err(err(
                        StatusCode::CONFLICT,
                        "Domain is already managed by another account",
                    ));
                }
                let foreign_mail: Option<(i32,)> = sqlx::query_as(
                    "SELECT 1 FROM mail_domains md WHERE lower(md.domain) = lower($1) \
                     AND NOT EXISTS (SELECT 1 FROM sites s WHERE lower(s.domain) = lower(md.domain) AND s.user_id = $2) \
                     LIMIT 1",
                )
                .bind(domain)
                .bind(claims.sub)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| internal_error("check mail owner for powerdns", e))?;
                if foreign_mail.is_some() {
                    return Err(err(
                        StatusCode::CONFLICT,
                        "Domain is already managed by another account",
                    ));
                }
            }

            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let zone_fqdn = fqdn(domain);

            // Create zone in PowerDNS
            let pdns_body = serde_json::json!({
                "name": zone_fqdn,
                "kind": "Native",
                "nameservers": [],
                "soa_edit_api": "DEFAULT",
            });

            let resp = client
                .post(&format!("{pdns_url}/api/v1/servers/localhost/zones"))
                .headers(headers)
                .json(&pdns_body)
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;

            let status = resp.status();
            if !status.is_success() {
                let body_text = resp.text().await.unwrap_or_default();
                // Admins may adopt a pre-existing PowerDNS zone (409); non-admins
                // cannot adopt untracked zones already present on the nameserver.
                if status.as_u16() == 409 && claims.role != "admin" {
                    return Err(err(
                        StatusCode::CONFLICT,
                        "PowerDNS zone already exists on the nameserver",
                    ));
                }
                if status.as_u16() != 409 {
                    tracing::warn!("PowerDNS error (create zone): {body_text}");
                    return Err(err(StatusCode::BAD_GATEWAY, "PowerDNS request failed"));
                }
            }

            let zone: DnsZone = sqlx::query_as(
                "INSERT INTO dns_zones (user_id, server_id, domain, provider) \
                 VALUES ($1, $2, $3, 'powerdns') RETURNING *",
            )
            .bind(claims.sub)
            .bind(local_server_id)
            .bind(domain)
            .fetch_one(&state.db)
            .await
            .map_err(|e| {
                if e.to_string().contains("duplicate") {
                    err(StatusCode::CONFLICT, "Zone already exists")
                } else {
                    internal_error("create zone", e)
                }
            })?;

            tracing::info!("DNS zone added (powerdns): {} by {}", zone.domain, claims.email);
            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.zone.create",
                Some("dns"), Some(&zone.domain), Some("powerdns"), None, claims.key_id,
            ).await;

            Ok((StatusCode::CREATED, Json(serde_json::json!({
                "id": zone.id,
                "user_id": zone.user_id,
                "domain": zone.domain,
                "provider": "powerdns",
                "created_at": zone.created_at,
            }))))
        }
        _ => Err(err(StatusCode::BAD_REQUEST, "Unsupported provider. Use 'cloudflare' or 'powerdns'.")),
    }
}

/// DELETE /api/dns/zones/{id} — Remove a DNS zone.
pub async fn delete_zone(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    // If PowerDNS, delete the zone from the authoritative server FIRST and fail closed:
    // only drop our tracking row once the zone is actually gone, so a transient PowerDNS
    // error can't orphan an authoritative zone (panel says deleted, server still answers).
    if zone.provider == "powerdns" {
        let (pdns_url, pdns_key) = pdns_settings(&state).await?;
        let (client, headers) = pdns_client(&pdns_key)?;
        let zone_fqdn = fqdn(&zone.domain);
        let resp = client
            .delete(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
            .headers(headers)
            .send()
            .await
            .map_err(|e| upstream_error("PowerDNS delete zone", e))?;
        let st = resp.status();
        // 2xx = deleted; 404 = already absent — both are acceptable end states.
        if !st.is_success() && st.as_u16() != 404 {
            let body_text = resp.text().await.unwrap_or_default();
            tracing::warn!("PowerDNS delete-zone error ({}): {body_text}", zone.domain);
            return Err(err(StatusCode::BAD_GATEWAY, "PowerDNS request failed; zone not deleted"));
        }
    }

    sqlx::query("DELETE FROM dns_zones WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("delete zone", e))?;

    tracing::info!("DNS zone removed: {} by {}", zone.domain, claims.email);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "dns.zone.delete",
        Some("dns"), Some(&zone.domain), Some(&zone.provider), None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// PUT /api/dns/zones/{id}/credentials — Rotate the Cloudflare API token or key
/// stored on a zone owned by the caller.
pub async fn update_zone_credentials(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<UpdateZoneCredentialsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;
    if zone.provider != "cloudflare" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Credentials can only be updated on Cloudflare zones",
        ));
    }
    let cf_zone_id = zone.cf_zone_id.as_deref().unwrap_or("").trim();
    let cf_api_token = body.cf_api_token.trim();
    let cf_api_email = body.cf_api_email.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if cf_zone_id.is_empty() || cf_api_token.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Cloudflare API token is required"));
    }

    let (client, headers) = cf_client(cf_api_token, cf_api_email)?;
    let resp = client
        .get(&format!("{CF_API}/zones/{cf_zone_id}"))
        .headers(headers)
        .send()
        .await
        .map_err(|e| upstream_error("Cloudflare API", e))?;
    let cf_resp: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| upstream_error("Cloudflare response", e))?;
    if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        let errors = cf_resp.get("errors").cloned().unwrap_or_default();
        return Err(err(
            StatusCode::BAD_REQUEST,
            &format!("Cloudflare rejected credentials: {errors}"),
        ));
    }

    let cf_token_enc = crate::services::secrets_crypto::encrypt_credential(
        cf_api_token, &state.config.jwt_secret,
    ).map_err(|e| internal_error("encrypt cf token", e))?;

    let res = sqlx::query(
        "UPDATE dns_zones SET cf_api_token = $1, cf_api_email = $2, updated_at = NOW() \
         WHERE id = $3 AND user_id = $4",
    )
    .bind(&cf_token_enc)
    .bind(cf_api_email)
    .bind(id)
    .bind(claims.sub)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("update zone credentials", e))?;
    if res.rows_affected() == 0 {
        return Err(err(
            StatusCode::CONFLICT,
            "DNS zone ownership changed while updating credentials; refresh and try again",
        ));
    }

    let ip = crate::routes::client_ip(&req_headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "dns.zone.credentials.update",
        Some("dns"), Some(&zone.domain), None, ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "dns.zone.credentials.update", Some(&claims.email), ip.as_deref(),
        Some("dns"), Some(&zone.domain), None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/dns/zones/{id}/transfer — Transfer a DNS zone to another account.
///
/// Admin-only. Preserves cross-admin isolation (cannot transfer another admin's
/// zone) across both Cloudflare and PowerDNS zones. Optionally replaces the
/// stored Cloudflare credentials during the handover.
pub async fn transfer_zone(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<TransferZoneRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let row: Option<(Uuid, Uuid, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT z.id, z.user_id, z.domain, z.provider, z.cf_zone_id, u.role \
         FROM dns_zones z JOIN users u ON u.id = z.user_id \
         WHERE z.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("load zone for transfer", e))?;
    let (zone_id, previous_owner, domain, provider, cf_zone_id, owner_role) =
        row.ok_or_else(|| err(StatusCode::NOT_FOUND, "DNS zone not found"))?;

    // Check cross-admin ownership BEFORE validating request fields or querying
    // recipients so foreign-admin zone UUIDs cannot be probed via 400 vs 404.
    if let Err((status, msg)) =
        can_admin_transfer_zone(claims.sub, previous_owner, &owner_role)
    {
        return Err(err(status, msg));
    }

    let email = body.email.trim().to_ascii_lowercase();
    if email.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "Recipient email is required"));
    }
    let recipient: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM users WHERE lower(email) = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("load recipient", e))?;
    let (new_owner, new_owner_role) =
        recipient.ok_or_else(|| err(StatusCode::NOT_FOUND, "No account with that email"))?;

    if new_owner == previous_owner {
        return Err(err(
            StatusCode::CONFLICT,
            "That account already owns this DNS zone",
        ));
    }
    if new_owner_role == "suspended" {
        return Err(err(
            StatusCode::CONFLICT,
            "That account is suspended. Restore it before transferring a DNS zone to it.",
        ));
    }

    let replacement_token = body.cf_api_token.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(token) = replacement_token {
        if provider != "cloudflare" {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Cloudflare credentials only apply to Cloudflare zones",
            ));
        }
        let cf_id = cf_zone_id.as_deref().unwrap_or("").trim();
        let cf_email = body.cf_api_email.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let (client, headers) = cf_client(token, cf_email)?;
        let resp = client
            .get(&format!("{CF_API}/zones/{cf_id}"))
            .headers(headers)
            .send()
            .await
            .map_err(|e| upstream_error("Cloudflare API", e))?;
        let cf_resp: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| upstream_error("Cloudflare response", e))?;
        if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
            let errors = cf_resp.get("errors").cloned().unwrap_or_default();
            return Err(err(
                StatusCode::BAD_REQUEST,
                &format!("Cloudflare rejected credentials: {errors}"),
            ));
        }
        let cf_token_enc = crate::services::secrets_crypto::encrypt_credential(
            token, &state.config.jwt_secret,
        ).map_err(|e| internal_error("encrypt cf token", e))?;

        let res = sqlx::query(
            "UPDATE dns_zones SET user_id = $1, cf_api_token = $2, cf_api_email = $3, updated_at = NOW() \
             WHERE id = $4 AND user_id = $5",
        )
        .bind(new_owner)
        .bind(&cf_token_enc)
        .bind(cf_email)
        .bind(zone_id)
        .bind(previous_owner)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("transfer zone", e))?;
        if res.rows_affected() == 0 {
            return Err(err(
                StatusCode::CONFLICT,
                "DNS zone ownership changed during transfer; refresh and try again",
            ));
        }
    } else {
        let res = sqlx::query(
            "UPDATE dns_zones SET user_id = $1, updated_at = NOW() \
             WHERE id = $2 AND user_id = $3",
        )
        .bind(new_owner)
        .bind(zone_id)
        .bind(previous_owner)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("transfer zone", e))?;
        if res.rows_affected() == 0 {
            return Err(err(
                StatusCode::CONFLICT,
                "DNS zone ownership changed during transfer; refresh and try again",
            ));
        }
    }

    let ip = crate::routes::client_ip(&req_headers);
    let detail = format!("to={email}");
    tracing::info!("DNS zone transferred: {domain} -> {email} by {}", claims.email);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "dns.zone.transfer",
        Some("dns"), Some(&domain), Some(&detail), ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "dns.zone.transfer", Some(&claims.email), ip.as_deref(),
        Some("dns"), Some(&domain), Some(&detail), None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "id": zone_id,
        "domain": domain,
        "owner_id": new_owner,
        "owner_email": email,
    })))
}

/// GET /api/dns/zones/{id}/records — List DNS records.
pub async fn list_records(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    match zone.provider.as_str() {
        "cloudflare" => {
            let token = zone.cf_api_token.as_deref().unwrap_or("");
            let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

            let resp = client
                .get(&format!(
                    "{CF_API}/zones/{}/dns_records?per_page=100&order=type",
                    zone.cf_zone_id.as_deref().unwrap_or("")
                ))
                .headers(headers)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let cf_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;

            if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Err(err(StatusCode::BAD_GATEWAY, "Failed to fetch DNS records from Cloudflare"));
            }

            let records = cf_resp.get("result").cloned().unwrap_or(serde_json::json!([]));
            Ok(Json(serde_json::json!({
                "records": records,
                "domain": zone.domain,
                "provider": "cloudflare",
            })))
        }
        "powerdns" => {
            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let zone_fqdn = fqdn(&zone.domain);

            let resp = client
                .get(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
                .headers(headers)
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;

            if !resp.status().is_success() {
                let body = resp.text().await.unwrap_or_default();
                tracing::warn!("PowerDNS error (list records): {body}");
                return Err(err(StatusCode::BAD_GATEWAY, "PowerDNS request failed"));
            }

            let pdns_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("PowerDNS response", e))?;

            let rrsets = pdns_resp.get("rrsets").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let records = pdns_flatten_records(&rrsets);

            Ok(Json(serde_json::json!({
                "records": records,
                "domain": zone.domain,
                "provider": "powerdns",
            })))
        }
        _ => Err(err(StatusCode::BAD_REQUEST, "Unknown DNS provider")),
    }
}

/// POST /api/dns/zones/{id}/records — Create a DNS record.
pub async fn create_record(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<CreateRecordRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    let allowed_types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"];
    if !allowed_types.contains(&body.rtype.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, &format!("Unsupported record type: {}", body.rtype)));
    }

    match zone.provider.as_str() {
        "cloudflare" => {
            let token = zone.cf_api_token.as_deref().unwrap_or("");
            let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

            let mut cf_body = serde_json::json!({
                "type": body.rtype,
                "name": body.name,
                "content": body.content,
                "ttl": body.ttl.unwrap_or(1),
            });

            if ["A", "AAAA", "CNAME"].contains(&body.rtype.as_str()) {
                cf_body["proxied"] = serde_json::json!(body.proxied.unwrap_or(false));
            }
            if body.rtype == "MX" {
                cf_body["priority"] = serde_json::json!(body.priority.unwrap_or(10));
            }

            let resp = client
                .post(&format!("{CF_API}/zones/{}/dns_records", zone.cf_zone_id.as_deref().unwrap_or("")))
                .headers(headers)
                .json(&cf_body)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let cf_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;

            if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                let errors = cf_resp.get("errors").cloned().unwrap_or_default();
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &format!("Cloudflare error: {errors}")));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.create",
                Some("dns"), Some(&zone.domain), Some(&format!("{} {}", body.rtype, body.name)), None, claims.key_id,
            ).await;

            Ok((StatusCode::CREATED, Json(cf_resp.get("result").cloned().unwrap_or_default())))
        }
        "powerdns" => {
            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let zone_fqdn = fqdn(&zone.domain);
            let ttl = body.ttl.unwrap_or(3600);

            // Build the record name as FQDN
            let rec_name = pdns_record_fqdn(&body.name, &zone.domain);

            // PowerDNS includes priority in content for MX
            let content = if body.rtype == "MX" {
                format!("{} {}", body.priority.unwrap_or(10), fqdn(&body.content))
            } else if body.rtype == "CNAME" || body.rtype == "NS" {
                fqdn(&body.content)
            } else {
                body.content.clone()
            };

            // First, get existing records for this name+type to merge — fail closed if
            // PowerDNS cannot be read so a transient error never wipes sibling records.
            let rrsets = pdns_fetch_zone_rrsets(&client, &pdns_url, &headers, &zone_fqdn).await?;
            let mut existing_records: Vec<serde_json::Value> = Vec::new();
            for rrset in &rrsets {
                let rr_name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let rr_type = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if rr_name == rec_name && rr_type == body.rtype {
                    if let Some(recs) = rrset.get("records").and_then(|v| v.as_array()) {
                        existing_records = recs.clone();
                    }
                    break;
                }
            }

            // Add the new record
            existing_records.push(serde_json::json!({
                "content": content,
                "disabled": false,
            }));

            let patch_body = serde_json::json!({
                "rrsets": [{
                    "name": rec_name,
                    "type": body.rtype,
                    "ttl": ttl,
                    "changetype": "REPLACE",
                    "records": existing_records,
                }]
            });

            let resp = client
                .patch(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
                .headers(headers)
                .json(&patch_body)
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;

            if !resp.status().is_success() {
                let body_text = resp.text().await.unwrap_or_default();
                tracing::warn!("PowerDNS record error: {body_text}");
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "PowerDNS rejected the record"));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.create",
                Some("dns"), Some(&zone.domain), Some(&format!("{} {}", body.rtype, body.name)), None, claims.key_id,
            ).await;

            Ok((StatusCode::CREATED, Json(serde_json::json!({
                "id": pdns_record_id(&rec_name, &body.rtype, &content),
                "type": body.rtype,
                "name": strip_dot(&rec_name),
                "content": strip_dot(&body.content),
                "ttl": ttl,
            }))))
        }
        _ => Err(err(StatusCode::BAD_REQUEST, "Unknown DNS provider")),
    }
}

/// PUT /api/dns/zones/{id}/records/{record_id} — Update a DNS record.
pub async fn update_record(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, record_id)): Path<(Uuid, String)>,
    Json(body): Json<UpdateRecordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    if record_id.is_empty() || record_id.len() > 256 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
    }

    match zone.provider.as_str() {
        "cloudflare" => {
            // CF record IDs are 32-char lowercase hex, same as cf_zone_id (line ~290).
            // record_id is interpolated unescaped into the outbound URL below — without
            // this check a "../../../zones/OTHER/dns_records/RECID"-shaped id (percent-
            // encoded to survive the reverse proxy) reroutes the request, carrying this
            // zone's own decrypted token, to an arbitrary Cloudflare API path.
            if record_id.len() != 32 || !record_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
            }
            let token = zone.cf_api_token.as_deref().unwrap_or("");
            let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

            let mut cf_body = serde_json::json!({
                "type": body.rtype,
                "name": body.name,
                "content": body.content,
                "ttl": body.ttl.unwrap_or(1),
            });

            if ["A", "AAAA", "CNAME"].contains(&body.rtype.as_str()) {
                cf_body["proxied"] = serde_json::json!(body.proxied.unwrap_or(false));
            }
            if body.rtype == "MX" {
                cf_body["priority"] = serde_json::json!(body.priority.unwrap_or(10));
            }

            let resp = client
                .put(&format!(
                    "{CF_API}/zones/{}/dns_records/{record_id}",
                    zone.cf_zone_id.as_deref().unwrap_or("")
                ))
                .headers(headers)
                .json(&cf_body)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let cf_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;

            if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                let errors = cf_resp.get("errors").cloned().unwrap_or_default();
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &format!("Cloudflare error: {errors}")));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.update",
                Some("dns"), Some(&zone.domain), Some(&format!("{} {}", body.rtype, body.name)), None, claims.key_id,
            ).await;

            Ok(Json(cf_resp.get("result").cloned().unwrap_or_default()))
        }
        "powerdns" => {
            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let zone_fqdn = fqdn(&zone.domain);

            // Parse the old record from the ID
            let (old_name, old_type, old_content) = pdns_parse_record_id(&record_id)?;
            if !is_record_in_zone(&old_name, &zone_fqdn) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
            }
            let ttl = body.ttl.unwrap_or(3600);

            // Build new record name
            let new_name = pdns_record_fqdn(&body.name, &zone.domain);

            let new_content = if body.rtype == "MX" {
                format!("{} {}", body.priority.unwrap_or(10), fqdn(&body.content))
            } else if body.rtype == "CNAME" || body.rtype == "NS" {
                fqdn(&body.content)
            } else {
                body.content.clone()
            };

            // Get current rrsets for the old name+type — fail closed on read error.
            let rrsets = pdns_fetch_zone_rrsets(&client, &pdns_url, &headers, &zone_fqdn).await?;

            let mut patch_rrsets: Vec<serde_json::Value> = Vec::new();

            // If name+type changed, delete old and create new
            if old_name != new_name || old_type != body.rtype {
                // Remove old record from its rrset
                let mut old_records: Vec<serde_json::Value> = Vec::new();
                for rrset in &rrsets {
                    let rr_name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let rr_type = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if rr_name == old_name && rr_type == old_type {
                        if let Some(recs) = rrset.get("records").and_then(|v| v.as_array()) {
                            for rec in recs {
                                let c = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
                                if c != old_content {
                                    old_records.push(rec.clone());
                                }
                            }
                        }
                        break;
                    }
                }

                if old_records.is_empty() {
                    patch_rrsets.push(serde_json::json!({
                        "name": old_name,
                        "type": old_type,
                        "changetype": "DELETE",
                    }));
                } else {
                    patch_rrsets.push(serde_json::json!({
                        "name": old_name,
                        "type": old_type,
                        "ttl": ttl,
                        "changetype": "REPLACE",
                        "records": old_records,
                    }));
                }

                // Add to new rrset
                let mut new_records: Vec<serde_json::Value> = Vec::new();
                for rrset in &rrsets {
                    let rr_name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let rr_type = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if rr_name == new_name && rr_type == body.rtype {
                        if let Some(recs) = rrset.get("records").and_then(|v| v.as_array()) {
                            new_records = recs.clone();
                        }
                        break;
                    }
                }
                new_records.push(serde_json::json!({ "content": new_content, "disabled": false }));

                patch_rrsets.push(serde_json::json!({
                    "name": new_name,
                    "type": body.rtype,
                    "ttl": ttl,
                    "changetype": "REPLACE",
                    "records": new_records,
                }));
            } else {
                // Same name+type, just replace content in the rrset
                let mut records: Vec<serde_json::Value> = Vec::new();
                for rrset in &rrsets {
                    let rr_name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let rr_type = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if rr_name == old_name && rr_type == old_type {
                        if let Some(recs) = rrset.get("records").and_then(|v| v.as_array()) {
                            for rec in recs {
                                let c = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
                                if c == old_content {
                                    records.push(serde_json::json!({ "content": new_content, "disabled": false }));
                                } else {
                                    records.push(rec.clone());
                                }
                            }
                        }
                        break;
                    }
                }

                if records.is_empty() {
                    records.push(serde_json::json!({ "content": new_content, "disabled": false }));
                }

                patch_rrsets.push(serde_json::json!({
                    "name": new_name,
                    "type": body.rtype,
                    "ttl": ttl,
                    "changetype": "REPLACE",
                    "records": records,
                }));
            }

            let resp = client
                .patch(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
                .headers(headers)
                .json(&serde_json::json!({ "rrsets": patch_rrsets }))
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;

            if !resp.status().is_success() {
                let body_text = resp.text().await.unwrap_or_default();
                tracing::warn!("PowerDNS record error: {body_text}");
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "PowerDNS rejected the record"));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.update",
                Some("dns"), Some(&zone.domain), Some(&format!("{} {}", body.rtype, body.name)), None, claims.key_id,
            ).await;

            Ok(Json(serde_json::json!({
                "id": pdns_record_id(&new_name, &body.rtype, &new_content),
                "type": body.rtype,
                "name": strip_dot(&new_name),
                "content": strip_dot(&body.content),
                "ttl": ttl,
            })))
        }
        _ => Err(err(StatusCode::BAD_REQUEST, "Unknown DNS provider")),
    }
}

/// DELETE /api/dns/zones/{id}/records/{record_id} — Delete a DNS record.
pub async fn delete_record(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path((id, record_id)): Path<(Uuid, String)>,
    req_headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;
    let ip = crate::routes::client_ip(&req_headers);

    if record_id.is_empty() || record_id.len() > 256 {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
    }

    match zone.provider.as_str() {
        "cloudflare" => {
            // Same discipline as update_record — CF record IDs are 32-char lowercase
            // hex; record_id is unescaped in the outbound URL below.
            if record_id.len() != 32 || !record_id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
            }
            let token = zone.cf_api_token.as_deref().unwrap_or("");
            let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

            let resp = client
                .delete(&format!(
                    "{CF_API}/zones/{}/dns_records/{record_id}",
                    zone.cf_zone_id.as_deref().unwrap_or("")
                ))
                .headers(headers)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let cf_resp: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;

            if !cf_resp.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
                let errors = cf_resp.get("errors").cloned().unwrap_or_default();
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, &format!("Cloudflare error: {errors}")));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.delete",
                Some("dns"), Some(&zone.domain), None, ip.as_deref(), claims.key_id,
            ).await;

            crate::services::security_hardening::audit_log(
                &state.db, "dns.record.delete", Some(&claims.email), ip.as_deref(),
                Some("dns"), Some(&zone.domain), None, None, "warning", claims.key_id,
            ).await;

            Ok(Json(serde_json::json!({ "ok": true })))
        }
        "powerdns" => {
            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let zone_fqdn = fqdn(&zone.domain);

            let (rec_name, rec_type, rec_content) = pdns_parse_record_id(&record_id)?;
            if !is_record_in_zone(&rec_name, &zone_fqdn) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid record ID"));
            }

            // Get current rrset — fail closed on read error.
            let rrsets = pdns_fetch_zone_rrsets(&client, &pdns_url, &headers, &zone_fqdn).await?;

            let mut remaining: Vec<serde_json::Value> = Vec::new();
            for rrset in &rrsets {
                let rr_name = rrset.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let rr_type = rrset.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if rr_name == rec_name && rr_type == rec_type {
                    if let Some(recs) = rrset.get("records").and_then(|v| v.as_array()) {
                        for rec in recs {
                            let c = rec.get("content").and_then(|v| v.as_str()).unwrap_or("");
                            if c != rec_content {
                                remaining.push(rec.clone());
                            }
                        }
                    }
                    break;
                }
            }

            let changetype = if remaining.is_empty() { "DELETE" } else { "REPLACE" };

            let mut patch_rrset = serde_json::json!({
                "name": rec_name,
                "type": rec_type,
                "changetype": changetype,
            });

            if changetype == "REPLACE" {
                patch_rrset["ttl"] = serde_json::json!(3600);
                patch_rrset["records"] = serde_json::json!(remaining);
            }

            let resp = client
                .patch(&format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
                .headers(headers)
                .json(&serde_json::json!({ "rrsets": [patch_rrset] }))
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;

            if !resp.status().is_success() {
                let body_text = resp.text().await.unwrap_or_default();
                tracing::warn!("PowerDNS record error: {body_text}");
                return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "PowerDNS rejected the record"));
            }

            activity::log_activity(
                &state.db, claims.sub, &claims.email, "dns.record.delete",
                Some("dns"), Some(&zone.domain), None, ip.as_deref(), claims.key_id,
            ).await;

            crate::services::security_hardening::audit_log(
                &state.db, "dns.record.delete", Some(&claims.email), ip.as_deref(),
                Some("dns"), Some(&zone.domain), None, None, "warning", claims.key_id,
            ).await;

            Ok(Json(serde_json::json!({ "ok": true })))
        }
        _ => Err(err(StatusCode::BAD_REQUEST, "Unknown DNS provider")),
    }
}

/// POST /api/dns/propagation — Check DNS propagation across multiple public resolvers.
pub async fn check_propagation(
    State(_state): State<AppState>,
    AuthUser(_claims): AuthUser,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {

    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "name required"))?;
    let rtype = body
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("A");

    // Reject anything dig could parse as an option (leading -/+) or that escapes the
    // conservative DNS charset. See is_safe_dig_arg + its unit test.
    if !is_safe_dig_arg(name, true) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid DNS name"));
    }
    let valid_types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"];
    if !valid_types.contains(&rtype) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid record type"));
    }

    let resolvers: &[(&str, &str)] = &[
        ("8.8.8.8", "Google"),
        ("1.1.1.1", "Cloudflare"),
        ("9.9.9.9", "Quad9"),
        ("208.67.222.222", "OpenDNS"),
        ("8.26.56.26", "Comodo"),
    ];

    let mut results = Vec::new();

    for (ip, label) in resolvers {
        let output = safe_command("dig")
            .args([
                &format!("@{ip}"),
                "+short",
                "+time=3",
                "+tries=1",
                rtype,
                name,
            ])
            .output()
            .await;

        let value = output
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();

        results.push(serde_json::json!({
            "resolver": ip,
            "label": label,
            "value": if value.is_empty() { "No response".to_string() } else { value.clone() },
            "found": !value.is_empty(),
        }));
    }

    let propagated = results
        .iter()
        .filter(|r| r["found"].as_bool() == Some(true))
        .count();

    Ok(Json(serde_json::json!({
        "name": name,
        "type": rtype,
        "results": results,
        "propagated": propagated,
        "total": resolvers.len(),
        "fully_propagated": propagated == resolvers.len(),
    })))
}

// ── DNS Health Check ────────────────────────────────────────────────────

async fn run_dig(domain: &str, rtype: &str) -> String {
    safe_command("dig")
        .args(["+short", "+time=3", "+tries=1", rtype, domain])
        .output()
        .await
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// POST /api/dns/health-check — Run DNS health checks on a domain.
pub async fn dns_health_check(
    State(_state): State<AppState>,
    AuthUser(_claims): AuthUser,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let domain = body
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "domain required"))?;

    // Reject anything dig could parse as an option, or that escapes the DNS charset.
    if domain.len() > 253 || !is_safe_dig_arg(domain, false) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid domain"));
    }

    let mut checks = Vec::new();

    // 1. SOA record
    let soa = run_dig(domain, "SOA").await;
    checks.push(serde_json::json!({
        "check": "SOA Record",
        "status": if !soa.is_empty() { "pass" } else { "fail" },
        "detail": if soa.is_empty() { "No SOA record found".to_string() } else { soa },
    }));

    // 2. NS records
    let ns = run_dig(domain, "NS").await;
    let ns_count = ns.lines().filter(|l| !l.is_empty()).count();
    checks.push(serde_json::json!({
        "check": "NS Records",
        "status": if ns_count >= 2 { "pass" } else if ns_count == 1 { "warn" } else { "fail" },
        "detail": format!("{} nameserver(s) found", ns_count),
    }));

    // 3. A record exists
    let a = run_dig(domain, "A").await;
    checks.push(serde_json::json!({
        "check": "A Record",
        "status": if !a.is_empty() { "pass" } else { "info" },
        "detail": if a.is_empty() { "No A record — domain won't resolve to an IP".to_string() } else { a },
    }));

    // 4. MX record
    let mx = run_dig(domain, "MX").await;
    checks.push(serde_json::json!({
        "check": "MX Record",
        "status": if !mx.is_empty() { "pass" } else { "info" },
        "detail": if mx.is_empty() { "No MX record — domain can't receive email".to_string() } else { mx },
    }));

    // 5. SPF
    let txt = run_dig(domain, "TXT").await;
    let has_spf = txt.contains("v=spf1");
    checks.push(serde_json::json!({
        "check": "SPF Record",
        "status": if has_spf { "pass" } else { "warn" },
        "detail": if has_spf { "SPF configured" } else { "No SPF record — email authentication missing" },
    }));

    // 6. DNSSEC
    let dnssec_output = safe_command("dig")
        .args(["+dnssec", "+short", "DNSKEY", domain])
        .output()
        .await;
    let has_dnssec = dnssec_output
        .ok()
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    checks.push(serde_json::json!({
        "check": "DNSSEC",
        "status": if has_dnssec { "pass" } else { "info" },
        "detail": if has_dnssec { "DNSSEC is active" } else { "DNSSEC not configured (optional)" },
    }));

    let pass_count = checks.iter().filter(|c| c["status"] == "pass").count();
    let fail_count = checks.iter().filter(|c| c["status"] == "fail").count();

    Ok(Json(serde_json::json!({
        "domain": domain,
        "checks": checks,
        "pass": pass_count,
        "fail": fail_count,
        "total": checks.len(),
    })))
}

// ── DNSSEC Status & Management ──────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct UpdateDnssecRequest {
    pub enabled: bool,
}

/// Allow-listed public view of a PowerDNS cryptokey. `privatekey` is absent by
/// construction so private key material can never be serialized to the client.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
struct PublicDnssecKey {
    id: u64,
    keytype: String,
    active: bool,
    published: bool,
    flags: u16,
    protocol: Option<u8>,
    algorithm_id: Option<u8>,
    algorithm: String,
    bits: Option<u32>,
    key_tag: Option<u16>,
    public_key: String,
    dnskey: String,
    ds: Vec<String>,
}

fn parse_pdns_cryptokeys(raw: &[serde_json::Value]) -> Vec<PublicDnssecKey> {
    raw.iter()
        .filter_map(|v| {
            let id = v.get("id").and_then(|x| x.as_u64())?;
            let dnskey = v
                .get("dnskey")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let mut parts = dnskey.splitn(4, char::is_whitespace);
            let parsed_flags = parts.next().and_then(|s| s.parse::<u16>().ok());
            let protocol = parts.next().and_then(|s| s.parse::<u8>().ok());
            let algorithm_id = parts.next().and_then(|s| s.parse::<u8>().ok());
            let public_key = parts
                .next()
                .map(|s| s.split_whitespace().collect::<String>())
                .unwrap_or_default();

            let flags = v
                .get("flags")
                .and_then(|x| x.as_u64())
                .and_then(|x| u16::try_from(x).ok())
                .or(parsed_flags)
                .unwrap_or(0);

            let ds: Vec<String> = v
                .get("ds")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|d| d.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        // PowerDNS also returns a SHA-1 (digest type 1) DS, and
                        // lists it first. RFC 8624 forbids it for delegation.
                        .filter(|s| s.split_whitespace().nth(2) != Some("1"))
                        .collect()
                })
                .unwrap_or_default();

            let key_tag = ds
                .first()
                .and_then(|d| d.split_whitespace().next())
                .and_then(|t| t.parse::<u16>().ok());

            Some(PublicDnssecKey {
                id,
                keytype: v
                    .get("keytype")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
                active: v.get("active").and_then(|x| x.as_bool()).unwrap_or(false),
                published: v.get("published").and_then(|x| x.as_bool()).unwrap_or(false),
                flags,
                protocol,
                algorithm_id,
                algorithm: v
                    .get("algorithm")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                bits: v
                    .get("bits")
                    .and_then(|x| x.as_u64())
                    .and_then(|x| u32::try_from(x).ok()),
                key_tag,
                public_key,
                dnskey,
                ds,
            })
        })
        .collect()
}

fn build_pdns_dnssec_response(
    zone_json: &serde_json::Value,
    keys_raw: &[serde_json::Value],
) -> serde_json::Value {
    let keys = parse_pdns_cryptokeys(keys_raw);
    let zone_dnssec = zone_json
        .get("dnssec")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let active = zone_dnssec || keys.iter().any(|k| k.active);
    let primary_key = keys
        .iter()
        .find(|k| k.active && !k.ds.is_empty())
        .or_else(|| keys.iter().find(|k| k.active))
        .or_else(|| keys.first());

    serde_json::json!({
        "supported": true,
        "manageable": true,
        "provider": "powerdns",
        "status": if active { "active" } else { "disabled" },
        "active": active,
        "nsec3param": zone_json.get("nsec3param").and_then(|v| v.as_str()).unwrap_or(""),
        "api_rectify": zone_json.get("api_rectify").and_then(|v| v.as_bool()).unwrap_or(false),
        "ds_record": primary_key.and_then(|k| k.ds.first()).cloned(),
        "key_tag": primary_key.and_then(|k| k.key_tag),
        "algorithm": primary_key.map(|k| k.algorithm.clone()).filter(|s| !s.is_empty()),
        "keys": keys,
    })
}

fn pdns_error_message(body_text: &str, fallback: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body_text)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::trim).map(str::to_string))
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(200).collect())
        .unwrap_or_else(|| fallback.to_string())
}

async fn fetch_pdns_dnssec(
    pdns_url: &str,
    client: &reqwest::Client,
    headers: &reqwest::header::HeaderMap,
    domain: &str,
) -> Result<serde_json::Value, ApiError> {
    let zone_fqdn = fqdn(domain);

    let zone_resp = client
        .get(format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
        .headers(headers.clone())
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;
    if !zone_resp.status().is_success() {
        let body = zone_resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (get zone for dnssec): {body}");
        return Err(err(
            StatusCode::BAD_GATEWAY,
            &pdns_error_message(&body, "PowerDNS request failed"),
        ));
    }
    let zone_json: serde_json::Value = zone_resp
        .json()
        .await
        .map_err(|e| upstream_error("PowerDNS response", e))?;

    let keys_resp = client
        .get(format!(
            "{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}/cryptokeys"
        ))
        .headers(headers.clone())
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;
    if !keys_resp.status().is_success() {
        let body = keys_resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (get cryptokeys): {body}");
        return Err(err(
            StatusCode::BAD_GATEWAY,
            &pdns_error_message(&body, "PowerDNS cryptokeys request failed"),
        ));
    }
    let keys_raw: Vec<serde_json::Value> = keys_resp
        .json()
        .await
        .map_err(|e| upstream_error("PowerDNS response", e))?;

    Ok(build_pdns_dnssec_response(&zone_json, &keys_raw))
}

/// GET /api/dns/zones/{id}/dnssec — Get DNSSEC status for a zone.
pub async fn dnssec_status(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    match zone.provider.as_str() {
        "powerdns" => {
            let (pdns_url, pdns_key) = pdns_settings(&state).await?;
            let (client, headers) = pdns_client(&pdns_key)?;
            let data = fetch_pdns_dnssec(&pdns_url, &client, &headers, &zone.domain).await?;
            Ok(Json(data))
        }
        "cloudflare" => {
            let token = zone.cf_api_token.as_deref().unwrap_or("");
            let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

            let resp = client
                .get(format!(
                    "{CF_API}/zones/{}/dnssec",
                    zone.cf_zone_id.as_deref().unwrap_or("")
                ))
                .headers(headers)
                .send()
                .await
                .map_err(|e| upstream_error("Cloudflare API", e))?;

            let data: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| upstream_error("Cloudflare response", e))?;
            let result = data.get("result").cloned().unwrap_or(serde_json::json!({}));
            let status = result
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");

            Ok(Json(serde_json::json!({
                "supported": true,
                "manageable": false,
                "provider": "cloudflare",
                "status": status,
                "active": status == "active",
                "ds_record": result.get("ds").cloned(),
                "key_tag": result.get("key_tag").cloned(),
                "algorithm": result.get("algorithm").cloned(),
            })))
        }
        _ => Ok(Json(serde_json::json!({
            "supported": false,
            "manageable": false,
            "message": "DNSSEC is only available for Cloudflare and PowerDNS zones",
        }))),
    }
}

/// PUT /api/dns/zones/{id}/dnssec — Enable or disable DNSSEC for a PowerDNS zone.
pub async fn update_dnssec(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDnssecRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "powerdns" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "DNSSEC toggling is currently supported for PowerDNS zones only",
        ));
    }

    let (pdns_url, pdns_key) = pdns_settings(&state).await?;
    let (client, headers) = pdns_client(&pdns_key)?;
    let zone_fqdn = fqdn(&zone.domain);
    let zone_url = format!("{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}");

    if body.enabled {
        // Preserve any operator-chosen NSEC3PARAM; default to RFC 9276 zero-iteration NSEC3.
        let current = fetch_pdns_dnssec(&pdns_url, &client, &headers, &zone.domain).await?;
        let existing_nsec3 = current
            .get("nsec3param")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let nsec3param = if existing_nsec3.is_empty() {
            "1 0 0 -"
        } else {
            existing_nsec3
        };

        let put_resp = client
            .put(&zone_url)
            .headers(headers.clone())
            .json(&serde_json::json!({
                "dnssec": true,
                "nsec3param": nsec3param,
                "api_rectify": true,
            }))
            .send()
            .await
            .map_err(|e| upstream_error("PowerDNS API", e))?;
        if !put_resp.status().is_success() {
            let status = put_resp.status();
            let text = put_resp.text().await.unwrap_or_default();
            tracing::warn!("PowerDNS error (enable dnssec on {}): {text}", zone.domain);
            let code = if status == StatusCode::UNPROCESSABLE_ENTITY {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::BAD_GATEWAY
            };
            return Err(err(code, &pdns_error_message(&text, "PowerDNS rejected DNSSEC enable")));
        }

        // PowerDNS 4.9+/5.x auto-creates a CSK when dnssec flips false -> true;
        // if an older backend left cryptokeys empty, create one ECDSA P-256 CSK.
        let after = fetch_pdns_dnssec(&pdns_url, &client, &headers, &zone.domain).await?;
        let has_active_key = after
            .get("keys")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.iter().any(|k| k.get("active").and_then(|a| a.as_bool()).unwrap_or(false)));
        if !has_active_key {
            let key_resp = client
                .post(format!("{zone_url}/cryptokeys"))
                .headers(headers.clone())
                .json(&serde_json::json!({
                    "keytype": "csk",
                    "active": true,
                    "published": true,
                    "algorithm": "ecdsa256",
                }))
                .send()
                .await
                .map_err(|e| upstream_error("PowerDNS API", e))?;
            if !key_resp.status().is_success() {
                let text = key_resp.text().await.unwrap_or_default();
                tracing::warn!("PowerDNS error (create cryptokey on {}): {text}", zone.domain);
                return Err(err(
                    StatusCode::BAD_GATEWAY,
                    &pdns_error_message(&text, "PowerDNS failed to create DNSSEC key"),
                ));
            }
        }
    } else {
        let put_resp = client
            .put(&zone_url)
            .headers(headers.clone())
            .json(&serde_json::json!({
                "dnssec": false,
                "nsec3param": "",
                "api_rectify": false,
            }))
            .send()
            .await
            .map_err(|e| upstream_error("PowerDNS API", e))?;
        if !put_resp.status().is_success() {
            let text = put_resp.text().await.unwrap_or_default();
            tracing::warn!("PowerDNS error (disable dnssec on {}): {text}", zone.domain);
            return Err(err(
                StatusCode::BAD_GATEWAY,
                &pdns_error_message(&text, "PowerDNS failed to disable DNSSEC"),
            ));
        }

        // Defensive cleanup for PowerDNS builds that retain cryptokeys after dnssec=false.
        let remaining = fetch_pdns_dnssec(&pdns_url, &client, &headers, &zone.domain).await?;
        if let Some(keys) = remaining.get("keys").and_then(|v| v.as_array()) {
            for key in keys {
                if let Some(key_id) = key.get("id").and_then(|v| v.as_u64()) {
                    let del_resp = client
                        .delete(format!("{zone_url}/cryptokeys/{key_id}"))
                        .headers(headers.clone())
                        .send()
                        .await
                        .map_err(|e| upstream_error("PowerDNS API", e))?;
                    if !del_resp.status().is_success() && del_resp.status() != StatusCode::NOT_FOUND {
                        let text = del_resp.text().await.unwrap_or_default();
                        tracing::warn!("PowerDNS error (delete cryptokey {key_id} on {}): {text}", zone.domain);
                        return Err(err(
                            StatusCode::BAD_GATEWAY,
                            &pdns_error_message(&text, "PowerDNS failed to remove DNSSEC key"),
                        ));
                    }
                }
            }
        }
    }

    let rectify_resp = client
        .put(format!("{zone_url}/rectify"))
        .headers(headers.clone())
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;
    if !rectify_resp.status().is_success() {
        let text = rectify_resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (rectify {}): {text}", zone.domain);
        return Err(err(
            StatusCode::BAD_GATEWAY,
            &pdns_error_message(&text, "PowerDNS zone rectify failed"),
        ));
    }

    let action = if body.enabled {
        "dns.dnssec.enable"
    } else {
        "dns.dnssec.disable"
    };
    let details = if body.enabled {
        "DNSSEC enabled (NSEC3 + api_rectify)"
    } else {
        "DNSSEC disabled"
    };
    tracing::info!("{action} for PowerDNS zone {} by {}", zone.domain, claims.email);
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        action,
        Some("dns_zone"),
        Some(&zone.domain),
        Some(details),
        None,
        claims.key_id,
    )
    .await;

    let updated = fetch_pdns_dnssec(&pdns_url, &client, &headers, &zone.domain).await?;
    Ok(Json(updated))
}

// ── DNS Changelog ───────────────────────────────────────────────────────

/// GET /api/dns/zones/{id}/changelog — Get DNS change history.
pub async fn dns_changelog(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    let entries: Vec<(String, String, Option<String>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as(
            "SELECT action, COALESCE(user_email, ''), details, created_at FROM activity_logs \
             WHERE action LIKE 'dns.%' AND target_name = $1 AND user_id = $2 \
             ORDER BY created_at DESC LIMIT 50",
        )
        .bind(&zone.domain)
        .bind(claims.sub)
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("dns changelog", e))?;

    let logs: Vec<serde_json::Value> = entries
        .iter()
        .map(|(action, email, details, time)| {
            serde_json::json!({
                "action": action,
                "user": email,
                "details": details,
                "time": time,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({ "entries": logs })))
}

// ── DNS Analytics ───────────────────────────────────────────────────────

/// GET /api/dns/zones/{id}/analytics — Get DNS query analytics (Cloudflare only).
pub async fn dns_analytics(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "cloudflare" {
        return Ok(Json(serde_json::json!({
            "supported": false,
            "message": "Analytics only available for Cloudflare zones",
        })));
    }

    let token = zone.cf_api_token.as_deref().unwrap_or("");
    let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

    // Fetch DNS analytics for last 24 hours
    let since = (chrono::Utc::now() - chrono::Duration::hours(24))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let until = chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    let resp = client
        .get(&format!(
            "{CF_API}/zones/{}/dns_analytics/report?since={since}&until={until}&metrics=queryCount,responseTimeAvg&dimensions=queryType",
            zone.cf_zone_id.as_deref().unwrap_or("")
        ))
        .headers(headers)
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    let status = resp.status();
    let data: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    if !status.is_success() {
        // Analytics API might not be available on free plans
        return Ok(Json(serde_json::json!({
            "supported": true,
            "available": false,
            "message": "DNS analytics not available (may require paid Cloudflare plan)",
        })));
    }

    let result = data
        .get("result")
        .cloned()
        .unwrap_or(serde_json::json!({}));
    let totals = result
        .get("totals")
        .cloned()
        .unwrap_or(serde_json::json!({}));
    let rows = result
        .get("data")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let total_queries = totals
        .get("queryCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let avg_response = totals
        .get("responseTimeAvg")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    let by_type: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let dims = r.get("dimensions").and_then(|v| v.as_array());
            let metrics = r.get("metrics").and_then(|v| v.as_array());
            serde_json::json!({
                "type": dims.and_then(|d| d.first()).and_then(|v| v.as_str()).unwrap_or(""),
                "queries": metrics.and_then(|m| m.first()).and_then(|v| v.as_u64()).unwrap_or(0),
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "supported": true,
        "available": true,
        "total_queries": total_queries,
        "avg_response_ms": (avg_response * 1000.0).round() / 1000.0,
        "by_type": by_type,
        "period": "24h",
    })))
}

// ── Cloudflare Zone Settings ───────────────────────────────────────────

/// GET /api/dns/zones/{id}/cf/settings — Get Cloudflare zone settings.
pub async fn cf_zone_settings(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "cloudflare" {
        return Ok(Json(serde_json::json!({
            "supported": false,
            "message": "Settings management only available for Cloudflare zones",
        })));
    }

    let token = zone.cf_api_token.as_deref().unwrap_or("");
    let zone_id = zone.cf_zone_id.as_deref().unwrap_or("");
    let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

    // Fetch multiple settings in parallel
    let settings_keys = ["security_level", "development_mode", "ssl", "always_use_https", "min_tls_version"];
    let mut results = serde_json::Map::new();

    for key in &settings_keys {
        let resp = client
            .get(&format!("{CF_API}/zones/{zone_id}/settings/{key}"))
            .headers(headers.clone())
            .send()
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

        let data: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

        if let Some(result) = data.get("result") {
            if let Some(value) = result.get("value") {
                results.insert(key.to_string(), value.clone());
            }
        }
    }

    Ok(Json(serde_json::json!({
        "supported": true,
        "settings": results,
    })))
}

/// PUT /api/dns/zones/{id}/cf/settings — Update a Cloudflare zone setting.
pub async fn cf_update_setting(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;
    let ip = crate::routes::client_ip(&req_headers);

    if zone.provider != "cloudflare" {
        return Err(err(StatusCode::BAD_REQUEST, "Only available for Cloudflare zones"));
    }

    let setting = body.get("setting").and_then(|v| v.as_str())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing 'setting' field"))?;
    let value = body.get("value")
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing 'value' field"))?;

    // Whitelist allowed settings
    const ALLOWED: &[&str] = &[
        "security_level", "development_mode", "ssl", "always_use_https", "min_tls_version",
    ];
    if !ALLOWED.contains(&setting) {
        return Err(err(StatusCode::BAD_REQUEST, &format!(
            "Setting '{setting}' not allowed. Allowed: {}", ALLOWED.join(", ")
        )));
    }

    // Validate values
    match setting {
        "security_level" => {
            let v = value.as_str().unwrap_or("");
            if !["off", "essentially_off", "low", "medium", "high", "under_attack"].contains(&v) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid security_level value"));
            }
        }
        "development_mode" => {
            if !value.is_string() || !["on", "off"].contains(&value.as_str().unwrap_or("")) {
                return Err(err(StatusCode::BAD_REQUEST, "development_mode must be 'on' or 'off'"));
            }
        }
        "ssl" => {
            let v = value.as_str().unwrap_or("");
            if !["off", "flexible", "full", "strict"].contains(&v) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid ssl value. Use: off, flexible, full, strict"));
            }
        }
        "always_use_https" => {
            if !value.is_string() || !["on", "off"].contains(&value.as_str().unwrap_or("")) {
                return Err(err(StatusCode::BAD_REQUEST, "always_use_https must be 'on' or 'off'"));
            }
        }
        "min_tls_version" => {
            let v = value.as_str().unwrap_or("");
            if !["1.0", "1.1", "1.2", "1.3"].contains(&v) {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid min_tls_version. Use: 1.0, 1.1, 1.2, 1.3"));
            }
        }
        _ => {}
    }

    let token = zone.cf_api_token.as_deref().unwrap_or("");
    let zone_id = zone.cf_zone_id.as_deref().unwrap_or("");
    let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

    let resp = client
        .patch(&format!("{CF_API}/zones/{zone_id}/settings/{setting}"))
        .headers(headers)
        .json(&serde_json::json!({ "value": value }))
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    let status = resp.status();
    let data: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    if !status.is_success() {
        let cf_err = data.get("errors")
            .and_then(|e| e.as_array())
            .and_then(|a| a.first())
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("Unknown Cloudflare error");
        return Err(err(StatusCode::BAD_GATEWAY, cf_err));
    }

    tracing::info!("CF setting updated: {setting}={value} for zone {}", zone.domain);
    activity::log_activity(
        &state.db, claims.sub, &claims.email,
        &format!("dns.cf.setting.{setting}"),
        Some("dns_zone"), Some(&zone.domain), None, ip.as_deref(), claims.key_id,
    ).await;

    crate::services::security_hardening::audit_log(
        &state.db, &format!("dns.cf.setting.{setting}"), Some(&claims.email), ip.as_deref(),
        Some("dns_zone"), Some(&zone.domain), None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "setting": setting,
        "value": value,
    })))
}

// ── Cloudflare Cache Purge ─────────────────────────────────────────────

/// POST /api/dns/zones/{id}/cf/cache/purge — Purge Cloudflare cache.
pub async fn cf_purge_cache(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "cloudflare" {
        return Err(err(StatusCode::BAD_REQUEST, "Cache purge only available for Cloudflare zones"));
    }

    let token = zone.cf_api_token.as_deref().unwrap_or("");
    let zone_id = zone.cf_zone_id.as_deref().unwrap_or("");
    let (client, headers) = cf_client(token, zone.cf_api_email.as_deref())?;

    // Build purge request: either purge_everything or specific files
    let purge_body = if let Some(files) = body.get("files").and_then(|f| f.as_array()) {
        if files.is_empty() || files.len() > 30 {
            return Err(err(StatusCode::BAD_REQUEST, "Provide 1-30 URLs to purge"));
        }
        serde_json::json!({ "files": files })
    } else {
        serde_json::json!({ "purge_everything": true })
    };

    let resp = client
        .post(&format!("{CF_API}/zones/{zone_id}/purge_cache"))
        .headers(headers)
        .json(&purge_body)
        .send()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    let status = resp.status();
    let data: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    if !status.is_success() {
        let cf_err = data.get("errors")
            .and_then(|e| e.as_array())
            .and_then(|a| a.first())
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("Cloudflare cache purge failed");
        return Err(err(StatusCode::BAD_GATEWAY, cf_err));
    }

    let purge_type = if body.get("files").is_some() { "selective" } else { "full" };
    tracing::info!("CF cache purge ({purge_type}) for zone {}", zone.domain);
    activity::log_activity(
        &state.db, claims.sub, &claims.email,
        &format!("dns.cf.cache.purge.{purge_type}"),
        Some("dns_zone"), Some(&zone.domain), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "purge_type": purge_type,
    })))
}

// ── PowerDNS Zone Transfers (AXFR / Secondary NS) ──────────────────────

const MAX_PDNS_TRANSFER_ENTRIES: usize = 50;

#[derive(serde::Deserialize)]
pub struct UpdatePdnsTransfersRequest {
    #[serde(default)]
    pub allow_axfr_from: Vec<String>,
    #[serde(default)]
    pub also_notify: Vec<String>,
}

fn validate_axfr_entry(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return Err(format!(
            "Invalid AXFR entry '{s}': use an IP, CIDR, or AUTO-NS"
        ));
    }
    if s.eq_ignore_ascii_case("AUTO-NS") {
        return Ok("AUTO-NS".to_string());
    }
    if crate::helpers::valid_panel_ip_entry(s) {
        return Ok(s.to_string());
    }
    Err(format!(
        "Invalid AXFR entry '{s}': use an IP, CIDR, or AUTO-NS"
    ))
}

fn validate_notify_target(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return Err(format!(
            "Invalid ALSO-NOTIFY target '{s}': use an IP or IP:port (bracket IPv6 as [addr]:port)"
        ));
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Ok(s.to_string());
    }
    if let Ok(addr) = s.parse::<std::net::SocketAddr>()
        && addr.port() != 0
    {
        return Ok(s.to_string());
    }
    Err(format!(
        "Invalid ALSO-NOTIFY target '{s}': use an IP or IP:port (bracket IPv6 as [addr]:port)"
    ))
}

fn normalize_transfer_list<F>(
    entries: &[String],
    field: &str,
    validate: F,
) -> Result<Vec<String>, ApiError>
where
    F: Fn(&str) -> Result<String, String>,
{
    let mut out = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let normalized = validate(trimmed).map_err(|msg| err(StatusCode::BAD_REQUEST, &msg))?;
        if !out.contains(&normalized) {
            if out.len() >= MAX_PDNS_TRANSFER_ENTRIES {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    &format!("{field} cannot exceed {MAX_PDNS_TRANSFER_ENTRIES} entries"),
                ));
            }
            out.push(normalized);
        }
    }
    Ok(out)
}

fn parse_pdns_transfer_metadata(items: &[serde_json::Value]) -> (Vec<String>, Vec<String>) {
    let mut allow_axfr_from = Vec::new();
    let mut also_notify = Vec::new();
    for item in items {
        let kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let values: Vec<String> = item
            .get("metadata")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::trim))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        match kind {
            "ALLOW-AXFR-FROM" => allow_axfr_from = values,
            "ALSO-NOTIFY" => also_notify = values,
            _ => {}
        }
    }
    (allow_axfr_from, also_notify)
}

fn pdns_transfer_error_message(body_text: &str, fallback: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body_text)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(str::trim)
                .map(str::to_string)
        })
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(200).collect())
        .unwrap_or_else(|| fallback.to_string())
}

async fn put_pdns_metadata(
    client: &reqwest::Client,
    headers: &reqwest::header::HeaderMap,
    pdns_url: &str,
    zone_fqdn: &str,
    kind: &str,
    values: &[String],
) -> Result<(), ApiError> {
    let resp = client
        .put(format!(
            "{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}/metadata/{kind}"
        ))
        .headers(headers.clone())
        .json(&serde_json::json!({ "metadata": values }))
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (put metadata {kind} on {zone_fqdn}): {text}");
        let code = if status == StatusCode::UNPROCESSABLE_ENTITY {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err(err(
            code,
            &pdns_transfer_error_message(&text, "PowerDNS metadata update failed"),
        ));
    }
    Ok(())
}

/// GET /api/dns/zones/{id}/pdns/transfers — Get per-zone AXFR allowlist and ALSO-NOTIFY targets.
pub async fn pdns_get_transfers(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "powerdns" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Zone transfer settings are only available for PowerDNS zones",
        ));
    }

    let (pdns_url, pdns_key) = pdns_settings(&state).await?;
    let (client, headers) = pdns_client(&pdns_key)?;
    let zone_fqdn = fqdn(&zone.domain);

    let resp = client
        .get(format!(
            "{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}/metadata"
        ))
        .headers(headers)
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (get metadata on {}): {text}", zone.domain);
        return Err(err(
            StatusCode::BAD_GATEWAY,
            &pdns_transfer_error_message(&text, "PowerDNS metadata request failed"),
        ));
    }

    let items: Vec<serde_json::Value> = resp
        .json()
        .await
        .map_err(|e| upstream_error("PowerDNS response", e))?;
    let (allow_axfr_from, also_notify) = parse_pdns_transfer_metadata(&items);

    Ok(Json(serde_json::json!({
        "supported": true,
        "provider": "powerdns",
        "domain": zone.domain,
        "allow_axfr_from": allow_axfr_from,
        "also_notify": also_notify,
    })))
}

/// PUT /api/dns/zones/{id}/pdns/transfers — Update per-zone ALLOW-AXFR-FROM and ALSO-NOTIFY metadata.
pub async fn pdns_update_transfers(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePdnsTransfersRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "powerdns" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Zone transfer settings are only available for PowerDNS zones",
        ));
    }

    let allow_axfr_from =
        normalize_transfer_list(&body.allow_axfr_from, "allow_axfr_from", validate_axfr_entry)?;
    let also_notify =
        normalize_transfer_list(&body.also_notify, "also_notify", validate_notify_target)?;

    let (pdns_url, pdns_key) = pdns_settings(&state).await?;
    let (client, headers) = pdns_client(&pdns_key)?;
    let zone_fqdn = fqdn(&zone.domain);

    put_pdns_metadata(
        &client,
        &headers,
        &pdns_url,
        &zone_fqdn,
        "ALLOW-AXFR-FROM",
        &allow_axfr_from,
    )
    .await?;
    put_pdns_metadata(
        &client,
        &headers,
        &pdns_url,
        &zone_fqdn,
        "ALSO-NOTIFY",
        &also_notify,
    )
    .await?;

    let details = format!(
        "ALLOW-AXFR-FROM={} ALSO-NOTIFY={}",
        allow_axfr_from.len(),
        also_notify.len()
    );
    tracing::info!(
        "PowerDNS transfers updated for {} ({details}) by {}",
        zone.domain,
        claims.email
    );
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "dns.pdns.transfers.update",
        Some("dns_zone"),
        Some(&zone.domain),
        Some(&details),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "supported": true,
        "provider": "powerdns",
        "domain": zone.domain,
        "allow_axfr_from": allow_axfr_from,
        "also_notify": also_notify,
    })))
}

/// POST /api/dns/zones/{id}/pdns/notify — Queue a DNS NOTIFY to secondary nameservers.
pub async fn pdns_notify(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let zone = get_zone(&state, id, claims.sub).await?;

    if zone.provider != "powerdns" {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Zone NOTIFY is only available for PowerDNS zones",
        ));
    }

    let (pdns_url, pdns_key) = pdns_settings(&state).await?;
    let (client, headers) = pdns_client(&pdns_key)?;
    let zone_fqdn = fqdn(&zone.domain);

    let resp = client
        .put(format!(
            "{pdns_url}/api/v1/servers/localhost/zones/{zone_fqdn}/notify"
        ))
        .headers(headers)
        .send()
        .await
        .map_err(|e| upstream_error("PowerDNS API", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        tracing::warn!("PowerDNS error (notify {}): {text}", zone.domain);
        let code = if status == StatusCode::UNPROCESSABLE_ENTITY {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err(err(
            code,
            &pdns_transfer_error_message(&text, "PowerDNS zone NOTIFY failed"),
        ));
    }

    let payload: serde_json::Value = resp.json().await.unwrap_or_default();
    let result_msg = payload
        .get("result")
        .and_then(|v| v.as_str())
        .unwrap_or("Notification queued")
        .to_string();

    tracing::info!(
        "PowerDNS NOTIFY queued for {} by {}: {result_msg}",
        zone.domain,
        claims.email
    );
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "dns.pdns.notify",
        Some("dns_zone"),
        Some(&zone.domain),
        Some(&result_msg),
        None,
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "domain": zone.domain,
        "result": result_msg,
    })))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_PDNS_TRANSFER_ENTRIES, build_pdns_dnssec_response, can_admin_transfer_zone,
        can_create_zone, is_record_in_zone, is_safe_dig_arg, normalize_transfer_list,
        parse_pdns_cryptokeys, parse_pdns_transfer_metadata, pdns_error_message,
        validate_axfr_entry, validate_notify_target,
    };
    use axum::http::StatusCode;
    use uuid::Uuid;

    #[test]
    fn dig_arg_rejects_option_injection() {
        // A leading dash/plus would let dig parse the value as an option (e.g. -f<file>).
        assert!(!is_safe_dig_arg("-fFILE", true));
        assert!(!is_safe_dig_arg("+short", true));
        assert!(!is_safe_dig_arg("-x", false));
        assert!(!is_safe_dig_arg("", true));
        // Escaping the charset (spaces, slashes, shell metachars) is rejected.
        assert!(!is_safe_dig_arg("a b", true));
        assert!(!is_safe_dig_arg("a/b", true));
        assert!(!is_safe_dig_arg("a;b", true));
        // Underscore only where allowed (query names vs health-check domains).
        assert!(is_safe_dig_arg("_dmarc.example.com", true));
        assert!(!is_safe_dig_arg("_dmarc.example.com", false));
        // Normal names pass.
        assert!(is_safe_dig_arg("example.com", true));
        assert!(is_safe_dig_arg("sub.example.com", false));
        assert!(is_safe_dig_arg("mail-1.example.com", false));
    }

    #[test]
    fn parse_pdns_cryptokeys_extracts_registrar_fields_and_drops_privatekey() {
        let raw = vec![serde_json::json!({
            "id": 1,
            "type": "Cryptokey",
            "keytype": "csk",
            "active": true,
            "published": true,
            "flags": 257,
            "algorithm": "ECDSAP256SHA256",
            "bits": 256,
            "dnskey": "257 3 13 AAAA1111BBBB2222CCCC3333==",
            "ds": [
                "64849 13 1 0123456789abcdef0123456789abcdef01234567",
                "64849 13 2 e5629e72f394b97b2d0addbbf7f11aa17f3f37c853609a6cbe238a49ec70f4ae",
                "64849 13 4 ed1f7b18370d22a2134c05d02b26713788f0d669eb4cdbe4543198fa00d71d5ad5f3d9b5e73d1a9a96722c25ca6d457d"
            ],
            "privatekey": "redacted-test-fixture-value"
        })];

        let parsed = parse_pdns_cryptokeys(&raw);
        assert_eq!(parsed.len(), 1);
        let k = &parsed[0];
        assert_eq!(k.id, 1);
        assert_eq!(k.keytype, "csk");
        assert!(k.active && k.published);
        assert_eq!(k.flags, 257);
        assert_eq!(k.protocol, Some(3));
        assert_eq!(k.algorithm_id, Some(13));
        assert_eq!(k.algorithm, "ECDSAP256SHA256");
        assert_eq!(k.bits, Some(256));
        assert_eq!(k.key_tag, Some(64849));
        assert_eq!(k.public_key, "AAAA1111BBBB2222CCCC3333==");
        assert_eq!(k.ds.len(), 2);
        assert!(k.ds.iter().all(|d| !d.starts_with("64849 13 1 ")), "SHA-1 DS offered");

        let zone = serde_json::json!({
            "dnssec": true,
            "nsec3param": "1 0 0 -",
            "api_rectify": true
        });
        let resp = build_pdns_dnssec_response(&zone, &raw);
        let serialized = resp.to_string();
        assert!(!serialized.contains("privatekey"), "privatekey field must never be serialized");
        assert!(
            !serialized.contains("redacted-test-fixture-value"),
            "private key material leaked: {serialized}"
        );
        assert_eq!(resp["active"], true);
        assert_eq!(resp["manageable"], true);
        assert_eq!(resp["key_tag"], 64849);
        assert_eq!(resp["nsec3param"], "1 0 0 -");
        assert_eq!(resp["api_rectify"], true);
    }

    #[test]
    fn build_pdns_dnssec_response_handles_disabled_zone() {
        let zone = serde_json::json!({
            "dnssec": false,
            "nsec3param": "",
            "api_rectify": false
        });
        let resp = build_pdns_dnssec_response(&zone, &[]);
        assert_eq!(resp["supported"], true);
        assert_eq!(resp["manageable"], true);
        assert_eq!(resp["active"], false);
        assert_eq!(resp["status"], "disabled");
        assert_eq!(resp["keys"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn pdns_error_message_extracts_json_error_or_falls_back() {
        assert_eq!(
            pdns_error_message(r#"{"error":"Zone does not support DNSSEC"}"#, "fallback"),
            "Zone does not support DNSSEC"
        );
        assert_eq!(pdns_error_message("not json", "fallback"), "fallback");
    }

    #[test]
    fn validate_axfr_entry_accepts_ips_cidrs_and_auto_ns() {
        assert_eq!(validate_axfr_entry("AUTO-NS").unwrap(), "AUTO-NS");
        assert_eq!(validate_axfr_entry(" auto-ns ").unwrap(), "AUTO-NS");
        assert_eq!(validate_axfr_entry("204.42.254.5").unwrap(), "204.42.254.5");
        assert_eq!(validate_axfr_entry("203.0.113.0/24").unwrap(), "203.0.113.0/24");
        assert_eq!(validate_axfr_entry("2001:db8::1").unwrap(), "2001:db8::1");
        assert_eq!(validate_axfr_entry("2001:db8::/32").unwrap(), "2001:db8::/32");

        for bad in [
            "",
            "   ",
            "ns1.example.com",
            "203.0.113.1/33",
            "2001:db8::/129",
            "203.0.113.1 / 24",
            "204.42.254.5:53",
            "127.0.0.1;rm -rf /",
        ] {
            assert!(validate_axfr_entry(bad).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn validate_notify_target_accepts_ips_and_ports() {
        assert_eq!(validate_notify_target("204.42.254.5").unwrap(), "204.42.254.5");
        assert_eq!(validate_notify_target("2001:db8::1").unwrap(), "2001:db8::1");
        assert_eq!(
            validate_notify_target("198.51.100.2:5353").unwrap(),
            "198.51.100.2:5353"
        );
        assert_eq!(
            validate_notify_target("[2001:db8::2]:5353").unwrap(),
            "[2001:db8::2]:5353"
        );

        for bad in [
            "",
            "AUTO-NS",
            "ns2.example.com",
            "203.0.113.0/24",
            "198.51.100.2:0",
            "[2001:db8::2]:0",
            "198.51.100.2:99999",
            "[2001:db8::2]",
            "204.42.254.5 extra",
        ] {
            assert!(
                validate_notify_target(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn normalize_transfer_list_dedups_and_enforces_cap() {
        let input = vec![
            " 204.42.254.5 ".to_string(),
            "".to_string(),
            "auto-ns".to_string(),
            "204.42.254.5".to_string(),
            "AUTO-NS".to_string(),
        ];
        let out = normalize_transfer_list(&input, "allow_axfr_from", validate_axfr_entry)
            .expect("valid entries");
        assert_eq!(out, vec!["204.42.254.5", "AUTO-NS"]);

        let too_many: Vec<String> = (1..=(MAX_PDNS_TRANSFER_ENTRIES + 1))
            .map(|i| format!("198.51.100.{i}"))
            .collect();
        assert!(normalize_transfer_list(&too_many, "allow_axfr_from", validate_axfr_entry).is_err());
    }

    #[test]
    fn parse_pdns_transfer_metadata_extracts_axfr_and_notify() {
        let raw = vec![
            serde_json::json!({"kind": "SOA-EDIT-API", "metadata": ["DEFAULT"]}),
            serde_json::json!({"kind": "ALLOW-AXFR-FROM", "metadata": ["AUTO-NS", " 204.42.254.5 ", ""]}),
            serde_json::json!({"kind": "ALSO-NOTIFY", "metadata": ["204.42.254.5", "[2001:db8::1]:53"]}),
        ];
        let (axfr, notify) = parse_pdns_transfer_metadata(&raw);
        assert_eq!(axfr, vec!["AUTO-NS", "204.42.254.5"]);
        assert_eq!(notify, vec!["204.42.254.5", "[2001:db8::1]:53"]);
    }

    #[test]
    fn zone_creation_allows_users_for_all_providers_and_blocks_clients() {
        assert!(can_create_zone("admin", "cloudflare").is_ok());
        assert!(can_create_zone("admin", "powerdns").is_ok());
        assert!(can_create_zone("user", "cloudflare").is_ok());
        assert!(can_create_zone("user", "powerdns").is_ok());
        assert!(can_create_zone("reseller", "cloudflare").is_ok());
        assert!(can_create_zone("reseller", "powerdns").is_ok());
        assert!(can_create_zone("client", "cloudflare").is_err());
        assert!(can_create_zone("client", "powerdns").is_err());
        assert!(can_create_zone("user", "route53").is_err());
    }

    #[test]
    fn admin_transfer_enforces_cross_admin_isolation() {
        let admin_a = Uuid::new_v4();
        let admin_b = Uuid::new_v4();
        let user_c = Uuid::new_v4();
        assert!(can_admin_transfer_zone(admin_a, admin_a, "admin").is_ok());
        assert!(can_admin_transfer_zone(admin_a, user_c, "user").is_ok());
        assert!(can_admin_transfer_zone(admin_a, user_c, "client").is_ok());
        assert_eq!(
            can_admin_transfer_zone(admin_a, admin_b, "admin").unwrap_err().0,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn powerdns_record_name_must_stay_within_zone() {
        assert!(is_record_in_zone("example.com.", "example.com."));
        assert!(is_record_in_zone("www.example.com.", "example.com."));
        assert!(is_record_in_zone("a.b.EXAMPLE.COM.", "example.com."));
        assert!(!is_record_in_zone("evil-example.com.", "example.com."));
        assert!(!is_record_in_zone("other.net.", "example.com."));
    }

    #[test]
    fn parse_pdns_zone_rrsets_fails_closed_when_missing_or_invalid() {
        assert!(super::parse_pdns_zone_rrsets(&serde_json::json!({})).is_err());
        assert!(super::parse_pdns_zone_rrsets(&serde_json::json!({"error": "Not Found"})).is_err());
        assert!(super::parse_pdns_zone_rrsets(&serde_json::json!({"rrsets": null})).is_err());
        let ok = super::parse_pdns_zone_rrsets(&serde_json::json!({"rrsets": [{"name": "example.com.", "type": "A"}]})).unwrap();
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn pdns_record_fqdn_enforces_dot_boundary_and_trailing_dot() {
        assert_eq!(super::pdns_record_fqdn("@", "example.com"), "example.com.");
        assert_eq!(super::pdns_record_fqdn("example.com", "example.com"), "example.com.");
        assert_eq!(super::pdns_record_fqdn("www", "example.com"), "www.example.com.");
        assert_eq!(super::pdns_record_fqdn("www.example.com", "example.com"), "www.example.com.");
        assert_eq!(super::pdns_record_fqdn("www.example.com.", "example.com"), "www.example.com.");
        assert_eq!(super::pdns_record_fqdn("myexample.com", "example.com"), "myexample.com.example.com.");
        // Leading dots and multibyte UTF-8 must never panic or emit leading dots.
        assert_eq!(super::pdns_record_fqdn(".example.com", "example.com"), "example.com.");
        assert_eq!(super::pdns_record_fqdn(".", "example.com"), "example.com.");
        assert_eq!(super::pdns_record_fqdn("éééééé", "example.com"), "éééééé.example.com.");
        assert_eq!(super::pdns_record_fqdn("ééééééé", "example.com"), "ééééééé.example.com.");
        assert_eq!(super::pdns_record_fqdn("é.example.com", "example.com"), "é.example.com.");
    }
}
