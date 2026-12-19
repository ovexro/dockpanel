use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::Engine;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{agent_error, err, internal_error, ApiError};
use crate::services::activity;
use crate::AppState;

const ALLOWED_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct UserSshKey {
    pub id: Uuid,
    pub user_id: Uuid,
    pub label: String,
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(serde::Deserialize)]
pub struct AddKeyBody {
    pub label: String,
    pub public_key: String,
}

#[derive(serde::Deserialize)]
pub struct ToggleShellBody {
    pub enabled: bool,
}

/// Validate an OpenSSH public key string and return `(normalized_key, key_type, sha256_fingerprint)`.
pub fn parse_and_fingerprint_ssh_key(raw: &str) -> Result<(String, String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return Err("SSH public key is empty or too long".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("SSH public key must be a single line with no control characters".into());
    }
    let mut parts = trimmed.split_whitespace();
    let key_type = parts.next().unwrap_or("");
    let key_blob = parts.next().unwrap_or("");
    if !ALLOWED_KEY_TYPES.contains(&key_type) {
        return Err(format!(
            "Unsupported SSH key type '{key_type}'. Supported: ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256/384/521, sk-*"
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key_blob)
        .map_err(|_| "Invalid base64 key material in SSH public key".to_string())?;
    if decoded.len() < 16 {
        return Err("SSH public key payload is too short".into());
    }
    let digest = Sha256::digest(&decoded);
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    );
    let comment = parts.next().unwrap_or("");
    let normalized = if comment.is_empty() {
        format!("{key_type} {key_blob}")
    } else {
        format!("{key_type} {key_blob} {comment}")
    };
    Ok((normalized, key_type.to_string(), fp))
}

/// Push a user's `user_ssh_keys` to one specific SFTP-enabled site.
pub async fn sync_keys_for_site(
    state: &AppState,
    user_id: Uuid,
    domain: &str,
    sftp_uid: i32,
    agent: &crate::services::agent::AgentHandle,
) -> Result<usize, String> {
    let keys: Vec<(String,)> = sqlx::query_as(
        "SELECT public_key FROM user_ssh_keys WHERE user_id = $1 ORDER BY created_at ASC",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("DB error loading SSH keys: {e}"))?;
    let list: Vec<String> = keys.into_iter().map(|(k,)| k).collect();
    let count = list.len();
    agent
        .put(
            &format!("/sftp/sites/{domain}/keys"),
            serde_json::json!({ "uid": sftp_uid, "keys": list }),
        )
        .await
        .map_err(|e| format!("Agent sync failed for {domain}: {e}"))?;
    Ok(count)
}

/// Sync a user's SSH keys across every SFTP-enabled site they own.
async fn sync_user_keys_to_all_sites(
    state: &AppState,
    user_id: Uuid,
) -> (usize, Vec<String>) {
    let sites: Vec<(String, Option<Uuid>, i32)> = sqlx::query_as(
        "SELECT domain, server_id, sftp_uid FROM sites \
         WHERE user_id = $1 AND sftp_enabled = TRUE AND sftp_uid IS NOT NULL",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let mut synced = 0usize;
    let mut errors = Vec::new();
    for (domain, server_id, uid) in sites {
        match crate::helpers::agent_for_site_server(state, server_id, &domain).await {
            Ok(agent) => match sync_keys_for_site(state, user_id, &domain, uid, &agent).await {
                Ok(_) => synced += 1,
                Err(e) => errors.push(e),
            },
            Err(_) => errors.push(format!("Agent offline for {domain}")),
        }
    }
    (synced, errors)
}

/// GET /api/account/ssh-keys — List the caller's SSH keys and SFTP/SSH-enabled sites.
pub async fn list_keys(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    let keys: Vec<UserSshKey> = sqlx::query_as(
        "SELECT id, user_id, label, public_key, fingerprint, key_type, created_at \
         FROM user_ssh_keys WHERE user_id = $1 ORDER BY created_at DESC",
    )
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list account ssh keys", e))?;

    let sites: Vec<(Uuid, String, bool, Option<i32>, bool, Option<String>)> = sqlx::query_as(
        "SELECT s.id, s.domain, s.sftp_enabled, s.sftp_uid, s.ssh_shell_enabled, srv.ip_address \
         FROM sites s LEFT JOIN servers srv ON srv.id = s.server_id \
         WHERE s.user_id = $1 ORDER BY s.domain ASC",
    )
    .bind(claims.sub)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list account sftp sites", e))?;

    let site_rows: Vec<serde_json::Value> = sites
        .into_iter()
        .map(|(id, domain, sftp_enabled, sftp_uid, ssh_shell_enabled, ip_address)| {
            let username = sftp_uid.map(|u| format!("sftp{u}"));
            let host = ip_address.unwrap_or_else(|| domain.clone());
            serde_json::json!({
                "site_id": id,
                "domain": domain,
                "sftp_enabled": sftp_enabled,
                "sftp_username": username,
                "ssh_shell_enabled": ssh_shell_enabled,
                "host": host,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "keys": keys,
        "sites": site_rows,
    })))
}

/// POST /api/account/ssh-keys — Add an SSH public key to the caller's account and sync to SFTP sites.
pub async fn add_key(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Json(body): Json<AddKeyBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let label = body.label.trim();
    if label.is_empty() || label.len() > 100 {
        return Err(err(StatusCode::BAD_REQUEST, "Label must be 1–100 characters"));
    }
    let (normalized, key_type, fingerprint) = parse_and_fingerprint_ssh_key(&body.public_key)
        .map_err(|e| err(StatusCode::BAD_REQUEST, &e))?;

    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM user_ssh_keys WHERE user_id = $1",
    )
    .bind(claims.sub)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("count ssh keys", e))?;
    if count >= 25 {
        return Err(err(StatusCode::BAD_REQUEST, "Maximum 25 SSH keys per account"));
    }

    let key: UserSshKey = sqlx::query_as(
        "INSERT INTO user_ssh_keys (user_id, label, public_key, fingerprint, key_type) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, user_id, label, public_key, fingerprint, key_type, created_at",
    )
    .bind(claims.sub)
    .bind(label)
    .bind(&normalized)
    .bind(&fingerprint)
    .bind(&key_type)
    .fetch_one(&state.db)
    .await
    .map_err(|e| {
        if let sqlx::Error::Database(ref db_err) = e {
            if db_err.code().as_deref() == Some("23505") {
                return err(StatusCode::CONFLICT, "This SSH key is already added to your account");
            }
        }
        internal_error("add account ssh key", e)
    })?;

    let (synced_sites, sync_errors) = sync_user_keys_to_all_sites(&state, claims.sub).await;
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "account.ssh_key.add",
        Some("ssh_key"),
        Some(label),
        Some(&fingerprint),
        ip.as_deref(),
        claims.key_id,
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "key": key,
            "synced_sites": synced_sites,
            "sync_errors": sync_errors,
        })),
    ))
}

/// DELETE /api/account/ssh-keys/{id} — Remove a key from the caller's account and re-sync SFTP sites.
pub async fn delete_key(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let removed: Option<(Uuid, String, String)> = sqlx::query_as(
        "DELETE FROM user_ssh_keys WHERE id = $1 AND ($2 = 'admin' OR user_id = $3) \
         RETURNING user_id, label, fingerprint",
    )
    .bind(id)
    .bind(&claims.role)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("delete account ssh key", e))?;

    let (owner_id, label, fingerprint) = removed
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "SSH key not found"))?;

    let (synced_sites, sync_errors) = sync_user_keys_to_all_sites(&state, owner_id).await;
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "account.ssh_key.remove",
        Some("ssh_key"),
        Some(&label),
        Some(&fingerprint),
        ip.as_deref(),
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "synced_sites": synced_sites,
        "sync_errors": sync_errors,
    })))
}

/// POST /api/sites/{id}/sftp/sync-keys — Manually re-sync the site owner's SSH keys to this site.
pub async fn sync_site_keys(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let site: (Uuid, String, Option<Uuid>, bool, Option<i32>) = sqlx::query_as(&format!(
        "SELECT s.user_id, s.domain, s.server_id, s.sftp_enabled, s.sftp_uid \
         FROM sites s WHERE {}",
        crate::helpers::SITE_CALLER_PREDICATE
    ))
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("sync site keys", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))?;

    let (owner_id, domain, server_id, sftp_enabled, sftp_uid) = site;
    let uid = sftp_uid.filter(|_| sftp_enabled).ok_or_else(|| {
        err(StatusCode::BAD_REQUEST, "Enable SFTP on this site before syncing SSH keys")
    })?;
    let agent = crate::helpers::agent_for_site_server(&state, server_id, &domain).await?;
    let count = sync_keys_for_site(&state, owner_id, &domain, uid, &agent)
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &e))?;
    Ok(Json(serde_json::json!({ "ok": true, "synced": count })))
}

/// POST /api/sites/{id}/ssh-shell — Enable or disable restricted SSH shell access on an SFTP site.
pub async fn toggle_site_ssh_shell(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ToggleShellBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let site: (Uuid, String, Option<Uuid>, bool, Option<i32>) = sqlx::query_as(&format!(
        "SELECT s.user_id, s.domain, s.server_id, s.sftp_enabled, s.sftp_uid \
         FROM sites s WHERE {}",
        crate::helpers::SITE_CALLER_PREDICATE
    ))
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("toggle ssh shell", e))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "Site not found"))?;

    let (owner_id, domain, server_id, sftp_enabled, sftp_uid) = site;
    let uid = sftp_uid.filter(|_| sftp_enabled).ok_or_else(|| {
        err(StatusCode::BAD_REQUEST, "Enable SFTP on this site before toggling SSH shell access")
    })?;

    let agent = crate::helpers::agent_for_site_server(&state, server_id, &domain).await?;
    agent
        .post(
            &format!("/sftp/sites/{domain}/shell"),
            Some(serde_json::json!({ "uid": uid, "enabled": body.enabled })),
        )
        .await
        .map_err(|e| agent_error("SSH shell", e))?;

    sqlx::query("UPDATE sites SET ssh_shell_enabled = $1, updated_at = NOW() WHERE id = $2")
        .bind(body.enabled)
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("save ssh shell state", e))?;

    let _ = sync_keys_for_site(&state, owner_id, &domain, uid, &agent).await;

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        if body.enabled { "site.ssh_shell.enabled" } else { "site.ssh_shell.disabled" },
        Some("site"),
        Some(&domain),
        None,
        ip.as_deref(),
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "ssh_shell_enabled": body.enabled,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ed25519_key_and_computes_sha256_fingerprint() {
        let sample = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
        let (norm, ktype, fp) = parse_and_fingerprint_ssh_key(sample).expect("valid key");
        assert_eq!(ktype, "ssh-ed25519");
        assert!(norm.starts_with("ssh-ed25519 AAAA"));
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.contains('='));
    }

    #[test]
    fn rejects_control_chars_and_injected_key_options() {
        assert!(parse_and_fingerprint_ssh_key("command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").is_err());
        assert!(parse_and_fingerprint_ssh_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\nssh-ed25519 BBB").is_err());
        assert!(parse_and_fingerprint_ssh_key("ssh-dss AAAAB3NzaC1kc3MAAACB").is_err());
    }
}
