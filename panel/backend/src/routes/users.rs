use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use uuid::Uuid;

use argon2::{
    password_hash::{rand_core::OsRng, SaltString},
    Argon2, PasswordHasher,
};

use crate::auth::AdminUser;
use crate::error::{internal_error, err, ApiError};
use crate::models::User;
use crate::services::activity;
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: String,
    pub role: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct UpdateUserRequest {
    pub role: Option<String>,
    pub password: Option<String>,
}

#[derive(serde::Serialize, Clone)]
pub struct UserLockoutInfo {
    pub locked_until: chrono::DateTime<chrono::Utc>,
    pub remaining_seconds: i64,
    pub attempt_count: i32,
    pub trigger_ip: String,
    pub last_user_agent: Option<String>,
    pub active_lockouts: i64,
}

#[derive(serde::Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    pub reseller_id: Option<Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub site_count: i64,
    /// Carried so the user table can offer "Reset 2FA" on the rows that have an
    /// enrolment and stay quiet on the rows that do not. Without it the control
    /// would be a button that refuses on most of the list — the shape this panel
    /// keeps having to remove.
    pub totp_enabled: bool,
    pub last_login_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_login_ip: Option<String>,
    pub active_session_count: i64,
    pub locked: bool,
    pub lockout_info: Option<UserLockoutInfo>,
}

#[derive(sqlx::FromRow)]
struct UserListRow {
    id: Uuid,
    email: String,
    role: String,
    reseller_id: Option<Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    site_count: i64,
    totp_enabled: bool,
    last_login_at: Option<chrono::DateTime<chrono::Utc>>,
    last_login_ip: Option<String>,
    active_session_count: i64,
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
    lockout_attempts: Option<i32>,
    lockout_ip: Option<String>,
    lockout_ua: Option<String>,
    active_lockout_count: i64,
}

/// GET /api/users — List all users (admin only), including lockout status, last login
/// and active session count.
pub async fn list(
    State(state): State<AppState>,
    AdminUser(_claims): AdminUser,
) -> Result<Json<Vec<UserResponse>>, ApiError> {

    let rows: Vec<UserListRow> = sqlx::query_as(
        "SELECT u.id, u.email, u.role, u.reseller_id, u.created_at, \
         COALESCE((SELECT COUNT(*) FROM sites WHERE user_id = u.id), 0) as site_count, \
         u.totp_enabled, \
         u.last_login_at, u.last_login_ip, \
         COALESCE((SELECT COUNT(*) FROM user_sessions WHERE user_id = u.id), 0) AS active_session_count, \
         lo.locked_until, lo.attempt_count AS lockout_attempts, lo.ip_address AS lockout_ip, \
         lo.last_user_agent AS lockout_ua, \
         COALESCE((SELECT COUNT(*) FROM login_lockouts ll \
                   WHERE (ll.user_id = u.id OR LOWER(ll.email) = LOWER(u.email)) \
                     AND ll.locked_until > NOW()), 0) AS active_lockout_count \
         FROM users u \
         LEFT JOIN LATERAL ( \
             SELECT locked_until, attempt_count, ip_address, last_user_agent \
             FROM login_lockouts \
             WHERE (user_id = u.id OR LOWER(email) = LOWER(u.email)) AND locked_until > NOW() \
             ORDER BY locked_until DESC LIMIT 1 \
         ) lo ON TRUE \
         ORDER BY u.created_at ASC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list users", e))?;

    let now = chrono::Utc::now();
    let users: Vec<UserResponse> = rows
        .into_iter()
        .map(|r| {
            let lockout_info = match (r.locked_until, r.lockout_ip) {
                (Some(until), Some(ip)) if until > now => Some(UserLockoutInfo {
                    locked_until: until,
                    remaining_seconds: (until - now).num_seconds().max(0),
                    attempt_count: r.lockout_attempts.unwrap_or(5),
                    trigger_ip: ip,
                    last_user_agent: r.lockout_ua,
                    active_lockouts: r.active_lockout_count.max(1),
                }),
                _ => None,
            };
            let locked = lockout_info.is_some();
            UserResponse {
                id: r.id,
                email: r.email,
                role: r.role,
                reseller_id: r.reseller_id,
                created_at: r.created_at,
                site_count: r.site_count,
                totp_enabled: r.totp_enabled,
                last_login_at: r.last_login_at,
                last_login_ip: r.last_login_ip,
                active_session_count: r.active_session_count,
                locked,
                lockout_info,
            }
        })
        .collect();

    Ok(Json(users))
}
/// The role values an operator may assign through this module.
///
/// ONE list, because there were three identical copies — create, update and the
/// un-suspend restore — and adding `client` to the database CHECK and to the user
/// editor still left all three refusing it, so the role existed everywhere except
/// where it is written. `suspended` is deliberately absent: it is reached through
/// `toggle_suspend`, never assigned directly.
///
/// Public because `helpers::unsuspend_account` validates a stashed role against
/// it. It is deliberately shared rather than copied — a fourth copy is how the
/// first three got out of step.
pub const ASSIGNABLE_ROLES: [&str; 4] = ["admin", "reseller", "user", "client"];

/// The message that names them. `err` takes a `&str`, so this cannot be built
/// from the list at runtime — a unit test asserts it mentions every one instead,
/// which is the same guarantee by a different route.
const ASSIGNABLE_ROLES_MSG: &str = "Role must be one of: admin, reseller, user, client";

/// True when `target` is another administrator — the caller's peer, not their
/// subordinate. `AdminUser` below is a role check ONLY, so without this every
/// two admin accounts on the same install are fully interchangeable: reset
/// each other's password, strip each other's 2FA-recovering password (see
/// `reset_password`), or delete each other and inherit their entire server
/// fleet (`remove`'s `UPDATE servers SET user_id = ...` below). Multiple
/// administrators is a live, supported configuration, not a hypothetical one
/// — `docs/guides/roles-and-ownership.md` describes a per-admin hardware
/// boundary for sites ("does not extend to a machine another administrator
/// added"), and `534dc51`/v2.185.0 fixed a second-admin-visibility bug
/// elsewhere in this arc. `list`/`create` are deliberately untouched: seeing
/// the directory or minting a new account doesn't hand over an existing one.
fn is_other_admin(target_role: &str, target_id: Uuid, caller_id: Uuid) -> bool {
    target_role == "admin" && target_id != caller_id
}


/// POST /api/users — Create a new user (admin only).
pub async fn create(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {

    if body.email.is_empty() || body.email.len() > 254 || !body.email.contains('@') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid email"));
    }
    if body.password.len() < 8 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Password must be at least 8 characters",
        ));
    }

    let role = body.role.as_deref().unwrap_or("user");
    if !ASSIGNABLE_ROLES.contains(&role) {
        return Err(err(StatusCode::BAD_REQUEST, ASSIGNABLE_ROLES_MSG));
    }

    // Check email uniqueness
    let existing: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM users WHERE email = $1")
            .bind(&body.email)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal_error("create users", e))?;

    if existing.is_some() {
        return Err(err(StatusCode::CONFLICT, "Email already registered"));
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|e| internal_error("create users", e))?
        .to_string();

    // `email_verified` is TRUE because this is an ADMIN-CREATED account, not a
    // self-registration: the administrator types the address and the password, and
    // no verification mail is ever sent from here. Omitting the column left it at
    // its `NOT NULL DEFAULT FALSE` and issued no `email_token` either — which is
    // exactly the pair `login` treats as "unverified" while the verify route can
    // only match `WHERE email_token = $1`. Every account this door made was
    // therefore unable to sign in the moment SMTP existed, and unable to fix it.
    //
    // Same defect as #100, in a different door, and the trap closed on itself: the
    // welcome mail below goes out over the same SMTP whose presence arms the block,
    // and it says "please log in" while carrying no verification link.
    //
    // The address is ASSERTED here, not proven — the same trade the two other
    // non-self-service doors already make (`oauth`, `whmcs`). Proving it instead
    // would mean issuing a token and sending mail from an admin action, which
    // reintroduces the dependency on SMTP that caused the lockout.
    let user: User = sqlx::query_as(
        "INSERT INTO users (email, password_hash, role, email_verified) \
         VALUES ($1, $2, $3, TRUE) RETURNING *",
    )
    .bind(&body.email)
    .bind(&hash)
    .bind(role)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("create users", e))?;

    tracing::info!("User created by {}: {} ({})", claims.email, user.email, role);
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.create",
        Some("user"), Some(&user.email), Some(role), ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.create", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&user.email), Some(role), None, "warning",
        claims.key_id,
    ).await;

    // GAP 42: Send welcome email (best-effort, skip silently if SMTP not configured)
    {
        let panel_url = &state.config.base_url;
        let welcome_html = format!(
            r#"<div style="font-family: sans-serif; max-width: 600px; margin: 0 auto;">
                <h2 style="color: #4f46e5;">Welcome to DockPanel</h2>
                <p>Your DockPanel account has been created by an administrator.</p>
                <p><strong>Email:</strong> {}</p>
                <p><strong>Panel URL:</strong> <a href="{}">{}</a></p>
                <p>Please log in and change your password at your earliest convenience.</p>
                <p style="color: #9ca3af; font-size: 12px;">If you did not expect this account, please contact your administrator.</p>
            </div>"#,
            crate::helpers::html_escape(&user.email), crate::helpers::html_escape(panel_url), crate::helpers::html_escape(panel_url)
        );
        if let Err(e) = crate::services::email::send_email(
            &state.db, &user.email, "Welcome to DockPanel", &welcome_html
        ).await {
            tracing::debug!("Welcome email not sent to {}: {e}", user.email);
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": user.id,
            "email": user.email,
            "role": user.role,
        })),
    ))
}

/// PUT /api/users/{id} — Update user role or password (admin only).
pub async fn update(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateUserRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {

    // Verify user exists
    let _user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("update users", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&_user.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot modify another administrator's account",
        ));
    }

    if let Some(ref role) = body.role {
        if !ASSIGNABLE_ROLES.contains(&role.as_str()) {
            return Err(err(StatusCode::BAD_REQUEST, ASSIGNABLE_ROLES_MSG));
        }
        let role_changed = role.as_str() != _user.role;
        // An admin cannot change their OWN role (mirrors the self-guards on
        // toggle_suspend/remove): prevents accidental self-lockout AND closes the
        // re-escalation path where a stale admin token flips itself back to admin.
        if id == claims.sub && role_changed {
            return Err(err(StatusCode::BAD_REQUEST, "Cannot change your own role"));
        }
        // Only mutate + revoke on an ACTUAL change — a no-op self-submit must not log the
        // caller out. The last-admin guard is folded into the UPDATE's WHERE so a demotion
        // can never orphan the panel of admins (the row updates only if the new role is
        // admin, the current role isn't admin, or more than one admin remains); this is
        // atomic-as-a-statement rather than the check-then-act it replaced. Clearing
        // reseller_id on promotion keeps a tenant-root from staying owned by another
        // reseller (PRIV-03).
        if role_changed {
            let res = sqlx::query(
                "UPDATE users SET role = $1, \
                 reseller_id = CASE WHEN $1 IN ('reseller','admin') THEN NULL ELSE reseller_id END, \
                 updated_at = NOW() \
                 WHERE id = $2 \
                   AND ($1 = 'admin' OR role <> 'admin' OR (SELECT COUNT(*) FROM users WHERE role = 'admin') > 1)",
            )
            .bind(role)
            .bind(id)
            .execute(&state.db)
            .await
            .map_err(|e| internal_error("update users", e))?;

            if res.rows_affected() == 0 {
                // The user exists (fetched above), so a 0-row update means the last-admin
                // guard in the WHERE blocked the demotion.
                return Err(err(StatusCode::BAD_REQUEST, "Cannot demote the last admin"));
            }

            // Role change must take effect immediately — actually revoke the victim's live
            // token(s). A plain DELETE of user_sessions is a no-op against the stateless JWT.
            crate::routes::auth::revoke_all_user_sessions(&state, id).await;
            // A demoted administrator's crons must stop running as root now.
            crate::routes::crons::resync_all(&state.db, &state.agents).await;
        }
    }

    if let Some(ref password) = body.password {
        if password.len() < 8 {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "Password must be at least 8 characters",
            ));
        }
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| internal_error("update users", e))?
            .to_string();

        sqlx::query("UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2")
            .bind(&hash)
            .bind(id)
            .execute(&state.db)
            .await
            .map_err(|e| internal_error("update users", e))?;

        // A password change must evict the user's live token(s) — same invariant as
        // reset_password (admin + self-service) and reseller update_user.
        crate::routes::auth::revoke_all_user_sessions(&state, id).await;
        crate::routes::auth::revoke_user_credentials(&state, id, None).await;
    }

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.update",
        Some("user"), Some(&_user.email), None, ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.update", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&_user.email), None, None, "warning",
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/users/{id}/toggle-suspend — Suspend or un-suspend a user (admin only).
///
/// Suspending sets the user's role to "suspended" and records what it was in
/// `users.prior_role`; un-suspending gives that role back. All sessions are
/// invalidated either way.
///
/// The stash used to live in `users.reset_token`, which the public password-reset
/// flow also writes — so a suspended account could destroy the record of its own
/// role by asking for a password reset, and came back as a plain `user`. Both
/// halves of the fix are elsewhere: the column is `prior_role` and the statements
/// are `helpers::suspend_account` / `helpers::unsuspend_account`, shared with the
/// billing webhook so the two cannot drift.
pub async fn toggle_suspend(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if id == claims.sub {
        return Err(err(StatusCode::BAD_REQUEST, "Cannot suspend your own account"));
    }

    let user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("toggle_suspend", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&user.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot suspend another administrator's account",
        ));
    }

    // Both arms write the role themselves, in one statement each, so the stash and
    // the status can never come apart.
    //
    // An administrator restoring through the panel has no deny-list — they may
    // give back anything that was recorded, including `admin`. The billing
    // webhook passes one; see `helpers::unsuspend_account`.
    let (new_role, action) = if user.role == "suspended" {
        match crate::helpers::unsuspend_account(&state, id, &[]).await? {
            Some(role) => (role, "user.unsuspend"),
            // Only reachable for an account suspended by a build that predates
            // `users.prior_role`, whose record the password-reset flow had already
            // overwritten. Guessing here is the defect this whole change removes,
            // so say what happened and name the way out instead.
            None => {
                return Err(err(
                    StatusCode::CONFLICT,
                    "This account was suspended by an older version and the record of its \
                     previous role was lost, so un-suspending cannot know what to give back. \
                     Set the role directly from the user editor — that also lifts the suspension.",
                ))
            }
        }
    } else {
        crate::helpers::suspend_account(&state, id, "").await?;
        ("suspended".to_string(), "user.suspend")
    };

    // Actually revoke the user's live token(s) — a plain DELETE of user_sessions does
    // not invalidate the stateless JWT, so suspension would otherwise be a no-op for
    // up to 2h (and the suspended user could keep whatever role their token carries).
    crate::routes::auth::revoke_all_user_sessions(&state, id).await;

    tracing::info!("{action} by {}: {} -> role={new_role}", claims.email, user.email);
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, action,
        Some("user"), Some(&user.email), Some(&new_role), ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, action, Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&user.email), Some(&new_role), None, "warning",
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "email": user.email,
        "role": new_role,
        "suspended": new_role == "suspended",
    })))
}

#[derive(serde::Deserialize)]
pub struct ResetPasswordRequest {
    pub password: String,
}

/// POST /api/users/{id}/reset-password — Admin resets a user's password.
///
/// Hashes the new password with Argon2, updates the DB, and invalidates all sessions.
pub async fn reset_password(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if body.password.len() < 8 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Password must be at least 8 characters",
        ));
    }
    if body.password.len() > 128 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Password must be at most 128 characters",
        ));
    }

    let user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("reset_password", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&user.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot reset another administrator's password",
        ));
    }

    // Hash new password with Argon2
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|e| internal_error("reset_password", e))?
        .to_string();

    // Update password
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2")
        .bind(&hash)
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("reset_password", e))?;

    // Actually revoke the user's live token(s) so a stolen/active session cannot
    // survive the reset — matches the self-service reset path (auth.rs).
    crate::routes::auth::revoke_all_user_sessions(&state, id).await;
    crate::routes::auth::revoke_user_credentials(&state, id, None).await;

    tracing::info!("Password reset by admin {} for user {}", claims.email, user.email);
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.reset_password",
        Some("user"), Some(&user.email), None, ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.reset_password", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&user.email), None, None, "warning",
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true, "email": user.email })))
}

/// POST /api/users/{id}/reset-2fa — Clear a user's two-factor enrolment.
///
/// The door of last resort. `auth::twofa_disable` was, until this route existed,
/// the ONLY statement in the panel that clears `totp_enabled`, and it can only be
/// reached by someone who can still produce a code — either from the authenticator
/// they have lost, or from the recovery codes. Which is the trap: every account
/// that enrolled before v2.83.0 holds ten recovery codes it was never shown (the
/// block that draws them sat inside a branch the enable handler cleared in the
/// same breath), so for those accounts BOTH factors are gone at once and there was
/// no panel path back at all — only direct database access. This is that path.
///
/// ⚠ It deliberately refuses to act on the CALLER. Resetting your own 2FA from
/// here would strip the factor with no code presented at all, which is precisely
/// what `twofa_disable` exists to prevent — a hijacked admin session would turn
/// the safeguard off in one click. An administrator who has lost their own
/// authenticator is the case this route cannot serve, and the security-hardening
/// guide states that limit outright rather than papering over it.
///
/// ⚠ An administrator CAN reset another administrator's 2FA — deliberately left
/// outside `is_other_admin`, unlike `update`/`reset_password`/`remove`/
/// `toggle_suspend` below. Clearing a factor does not by itself grant sign-in
/// (the password is untouched), so it is not the same class as those four,
/// which do hand over full control of the target account. It is logged as its
/// own action so it is never silent, and it remains the only recovery path for
/// an administrator who has lost both their authenticator and their recovery
/// codes (see the doc comment above).
pub async fn reset_2fa(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if id == claims.sub {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Use My Account to change your own 2FA — resetting it here would skip the code check",
        ));
    }

    let user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("reset_2fa", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    // A half-finished enrolment leaves `totp_secret` set with `totp_enabled` still
    // false, and that also wants clearing — so the refusal is keyed on there being
    // nothing at all to clear, not on the flag alone.
    if !user.totp_enabled && user.totp_secret.is_none() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "This user has no two-factor enrolment to reset",
        ));
    }

    sqlx::query(
        "UPDATE users SET totp_enabled = FALSE, totp_secret = NULL, totp_last_step = NULL, recovery_codes = NULL, updated_at = NOW() WHERE id = $1",
    )
    .bind(id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("reset_2fa", e))?;

    // Same reasoning as `reset_password`: the account's authentication just
    // changed, so anything already holding a session on it starts again.
    crate::routes::auth::revoke_all_user_sessions(&state, id).await;
    crate::routes::auth::revoke_user_credentials(&state, id, None).await;

    tracing::info!("2FA reset by admin {} for user {}", claims.email, user.email);
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.reset_2fa",
        Some("user"), Some(&user.email), None, ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.reset_2fa", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&user.email), None, None, "warning",
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true, "email": user.email })))
}

/// DELETE /api/users/{id} — Delete a user (admin only, cannot delete self).
pub async fn remove(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {

    if id == claims.sub {
        return Err(err(StatusCode::BAD_REQUEST, "Cannot delete your own account"));
    }

    let user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("remove users", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&user.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot delete another administrator's account",
        ));
    }

    // Revoke the user's live token(s) BEFORE deletion — otherwise the stateless JWT
    // keeps authenticating as a now-nonexistent principal until it expires.
    crate::routes::auth::revoke_all_user_sessions(&state, id).await;

    // ⚠ THE MACHINE MUST CHANGE HANDS BEFORE THE ACCOUNT GOES, OR EVERY SITE ON IT
    // GOES WITH IT.
    //
    // `servers.user_id` is `NOT NULL REFERENCES users(id) ON DELETE CASCADE`
    // (20260312800000_saas_auth.sql:29) and `sites.server_id` is
    // `REFERENCES servers(id) ON DELETE CASCADE` (20260319000000_multi_server.sql:8).
    // Those two edges compose: deleting the account that happens to hold a machine
    // deleted the `servers` row, which deleted EVERY `sites` row on it — every
    // owner's, not just this account's — and with them everything keyed on `site_id`
    // (backups, crons, databases, schedules, deploy configs and logs, wp scans).
    // The handler returned `{"ok": true}` and the files kept serving from disk, so
    // the panel simply forgot an entire server's inventory with no error anywhere.
    //
    // It is not an exotic state. The local row is owned by the FIRST admin by
    // `created_at` (`services/agent.rs:1250`) and every fleet member by whoever
    // registered it (`routes/servers.rs:92`), so retiring the founding
    // administrator — the ordinary reason an operator opens this screen — was the
    // trigger.
    //
    // RE-POINT rather than REFUSE, deliberately. Refusing would be safe for the
    // data and would make that account permanently undeletable: nothing in the
    // panel can re-assign a server today, so the operator would have no way to
    // satisfy the refusal. The caller is an administrator by `AdminUser`, so
    // handing them the machine keeps every site, keeps every `WHERE user_id = $1`
    // read answering, and invents no owner. It is reported in the response and in
    // the activity log rather than done silently.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| internal_error("remove users", e))?;

    let reassigned: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM servers WHERE user_id = $1 ORDER BY is_local DESC, name")
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| internal_error("remove users", e))?;

    if !reassigned.is_empty() {
        sqlx::query("UPDATE servers SET user_id = $1 WHERE user_id = $2")
            .bind(claims.sub)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| internal_error("remove users", e))?;
    }

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| internal_error("remove users", e))?;

    tx.commit()
        .await
        .map_err(|e| internal_error("remove users", e))?;

    let reassigned: Vec<String> = reassigned.into_iter().map(|(n,)| n).collect();

    // Scrub the on-call references no foreign key can reach: rota membership is
    // a UUID[] and escalation routes are opaque strings inside a JSONB blob.
    // Leaving them dangling silently drops pages — `resolve_on_call_user` indexes
    // straight into `members` and hands back the deleted UUID, so the rotation
    // "pages" a principal that no longer exists. The write path already refuses
    // nonexistent members (on_call::validate_members_exist); this makes the
    // delete path reciprocate.
    //
    // Strictly AFTER the delete: several FKs to `users` are NO ACTION (maintenance
    // windows, deploy approvals), so the DELETE can legitimately fail — and this
    // scrub is irreversible. Running it first would strip a still-existing user
    // from every rotation and then return 500, leaving the operator with an
    // "internal error" and a silently gutted on-call schedule.
    crate::routes::on_call::scrub_deleted_user(&state.db, id).await;

    tracing::info!("User deleted by {}: {}", claims.email, user.email);
    if !reassigned.is_empty() {
        tracing::info!(
            "Reassigned {} server(s) from {} to {}: {}",
            reassigned.len(),
            user.email,
            claims.email,
            reassigned.join(", ")
        );
    }
    let ip = crate::routes::client_ip(&headers);
    // The `details` slot, so the reassignment is in the audit trail rather
    // than only in the response the operator may never read. Bound once so
    // both the mutable activity log and the immutable audit log carry the
    // same value.
    let details = if reassigned.is_empty() {
        None
    } else {
        Some(format!("reassigned servers: {}", reassigned.join(", ")))
    };
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.delete",
        Some("user"), Some(&user.email), details.as_deref(), ip.as_deref(),
        claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.delete", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&user.email), details.as_deref(), None, "warning",
        claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "email": user.email,
        "reassigned_servers": reassigned,
    })))
}

// ─── Login lockouts & session management ────────────────────────────────────

#[derive(serde::Serialize, sqlx::FromRow)]
pub struct LockoutEntry {
    pub id: Uuid,
    pub email: String,
    pub ip_address: String,
    pub user_id: Option<Uuid>,
    pub attempt_count: i32,
    pub first_attempt_at: chrono::DateTime<chrono::Utc>,
    pub last_attempt_at: chrono::DateTime<chrono::Utc>,
    pub locked_until: Option<chrono::DateTime<chrono::Utc>>,
    pub last_user_agent: Option<String>,
}

/// GET /api/users/lockouts — List all currently active login lockouts (admin only).
pub async fn list_lockouts(
    State(state): State<AppState>,
    AdminUser(_claims): AdminUser,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let rows: Vec<LockoutEntry> = sqlx::query_as(
        "SELECT id, email, ip_address, user_id, attempt_count, first_attempt_at, \
         last_attempt_at, locked_until, last_user_agent \
         FROM login_lockouts \
         WHERE locked_until > NOW() \
         ORDER BY locked_until DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("list lockouts", e))?;

    let now = chrono::Utc::now();
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let remaining = r
                .locked_until
                .map(|u| (u - now).num_seconds().max(0))
                .unwrap_or(0);
            serde_json::json!({
                "id": r.id,
                "email": r.email,
                "ip_address": r.ip_address,
                "user_id": r.user_id,
                "attempt_count": r.attempt_count,
                "first_attempt_at": r.first_attempt_at,
                "last_attempt_at": r.last_attempt_at,
                "locked_until": r.locked_until,
                "remaining_seconds": remaining,
                "last_user_agent": r.last_user_agent,
            })
        })
        .collect();

    Ok(Json(items))
}

/// POST /api/users/{id}/unlock — Clear all active login and 2FA lockouts for a user (admin only).
pub async fn unlock(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("unlock user", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    let cleared_ips: Vec<(String,)> = sqlx::query_as(
        "DELETE FROM login_lockouts \
         WHERE user_id = $1 OR LOWER(email) = LOWER($2) \
         RETURNING ip_address",
    )
    .bind(id)
    .bind(&user.email)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("unlock user", e))?;

    let ips: Vec<String> = cleared_ips.into_iter().map(|(ip,)| ip).collect();
    {
        let mut attempts = state.login_attempts.lock().unwrap_or_else(|e| e.into_inner());
        for ip in &ips {
            attempts.remove(ip);
        }
        attempts.remove(&format!("forgot:{}", user.email.to_lowercase()));
    }
    {
        let mut twofa = state.twofa_attempts.lock().unwrap_or_else(|e| e.into_inner());
        twofa.remove(&id);
    }

    let actor_ip = crate::routes::client_ip(&headers);
    let detail = if ips.is_empty() {
        "Cleared lockout state".to_string()
    } else {
        format!("Cleared {} lockout(s) from IP(s): {}", ips.len(), ips.join(", "))
    };
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.unlock",
        Some("user"), Some(&user.email), Some(&detail), actor_ip.as_deref(),
        claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.unlock", Some(&claims.email), actor_ip.as_deref(),
        Some("user"), Some(&user.email), Some(&detail), None, "info",
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "email": user.email,
        "cleared_count": ips.len(),
        "cleared_ips": ips,
    })))
}

/// DELETE /api/users/lockouts/{id} — Clear a specific lockout row (admin only).
pub async fn clear_lockout(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(lockout_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM login_lockouts WHERE id = $1 RETURNING email, ip_address",
    )
    .bind(lockout_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("clear lockout", e))?;

    let (email, locked_ip) = row
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Lockout entry not found"))?;

    {
        let mut attempts = state.login_attempts.lock().unwrap_or_else(|e| e.into_inner());
        attempts.remove(&locked_ip);
    }

    let actor_ip = crate::routes::client_ip(&headers);
    let detail = format!("Cleared lockout for {email} (IP {locked_ip})");
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.unlock",
        Some("user"), Some(&email), Some(&detail), actor_ip.as_deref(),
        claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.unlock", Some(&claims.email), actor_ip.as_deref(),
        Some("user"), Some(&email), Some(&detail), None, "info",
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({
        "ok": true,
        "email": email,
        "ip_address": locked_ip,
    })))
}

/// GET /api/users/{id}/sessions — List active sessions for a specific user (admin only).
pub async fn list_user_sessions(
    State(state): State<AppState>,
    AdminUser(_claims): AdminUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let exists: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("list user sessions", e))?;
    let (email,) = exists.ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    let rows: Vec<(Uuid, Option<String>, Option<String>, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as(
            "SELECT id, ip_address, user_agent, created_at, last_seen_at \
             FROM user_sessions WHERE user_id = $1 ORDER BY last_seen_at DESC",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("list user sessions", e))?;

    let sessions: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(sid, ip, ua, created, seen)| {
            serde_json::json!({
                "id": sid,
                "ip_address": ip,
                "user_agent": ua,
                "created_at": created,
                "last_seen_at": seen,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "user_id": id,
        "email": email,
        "sessions": sessions,
    })))
}

/// DELETE /api/users/{id}/sessions/{session_id} — Revoke one session for a user (admin only).
pub async fn revoke_user_session(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path((id, session_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let target: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("revoke user session", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&target.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot revoke sessions for another administrator",
        ));
    }

    let row: Option<(String,)> = sqlx::query_as(
        "DELETE FROM user_sessions WHERE id = $1 AND user_id = $2 RETURNING jti",
    )
    .bind(session_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("revoke user session", e))?;

    let (jti,) = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "Session not found"))?;
    {
        let mut blacklist = state.token_blacklist.write().await;
        blacklist.insert(jti.clone());
    }
    let _ = sqlx::query(
        "INSERT INTO token_blacklist (jti, expires_at) VALUES ($1, NOW() + INTERVAL '2 hours') ON CONFLICT DO NOTHING",
    )
    .bind(&jti)
    .execute(&state.db)
    .await;

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.revoke_session",
        Some("user"), Some(&target.email), None, ip.as_deref(),
        claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.revoke_session", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&target.email), None, None, "warning",
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// DELETE /api/users/{id}/sessions — Revoke ALL active sessions for a user (admin only).
pub async fn revoke_all_user_sessions_admin(
    State(state): State<AppState>,
    AdminUser(claims): AdminUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let target: User = sqlx::query_as("SELECT * FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("revoke all user sessions", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "User not found"))?;

    if is_other_admin(&target.role, id, claims.sub) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "Cannot revoke sessions for another administrator",
        ));
    }

    crate::routes::auth::revoke_all_user_sessions(&state, id).await;

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "user.revoke_all_sessions",
        Some("user"), Some(&target.email), None, ip.as_deref(),
        claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db, "user.revoke_all_sessions", Some(&claims.email), ip.as_deref(),
        Some("user"), Some(&target.email), None, None, "warning",
        claims.key_id,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "email": target.email })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockout_remaining_formats_human_readable_minutes() {
        assert_eq!(crate::routes::auth::format_lockout_remaining(0), "less than 1 minute");
        assert_eq!(crate::routes::auth::format_lockout_remaining(45), "less than 1 minute");
        assert_eq!(crate::routes::auth::format_lockout_remaining(61), "2 minutes");
        assert_eq!(crate::routes::auth::format_lockout_remaining(900), "15 minutes");
    }

    #[test]
    fn the_role_message_names_every_assignable_role() {
        // The list and the sentence describing it are two facts that must agree,
        // and `err` takes a `&str` so the sentence cannot be built from the list.
        // Adding a role to the array and forgetting the message would tell an
        // operator their valid role is invalid.
        for role in ASSIGNABLE_ROLES {
            assert!(
                ASSIGNABLE_ROLES_MSG.contains(role),
                "role {role:?} is assignable but the error message does not name it"
            );
        }
    }

    #[test]
    fn suspended_is_not_directly_assignable() {
        // It is reached through toggle_suspend, which also stashes the previous
        // role. Allowing it here would suspend an account without recording what
        // to restore it to.
        assert!(!ASSIGNABLE_ROLES.contains(&"suspended"));
    }

    #[test]
    fn the_client_role_is_assignable_and_survives_an_unsuspend() {
        // s312 / GitHub #51. Three separate copies of this list existed — create,
        // update and the un-suspend restore — so a role added to the database
        // CHECK and the user editor was still refused by all three.
        //
        // ⚠ This comment used to end by naming the harm outright — "silently
        // downgraded to user when the account is un-suspended, which would hand
        // a client back a role that can create sites" — above an assertion that
        // could not detect it. Membership in this list was never what decided
        // the restore: the stash it read lived in `users.reset_token`, which the
        // public password-reset flow also wrote, so the value was frequently not
        // a role at all and the fallback ran regardless of what this list said.
        // The test described the bug and passed through it (s316; the fifth time
        // a test in this project has spelled its own defect).
        //
        // The restore no longer reads a shared column and no longer falls back
        // to `user`. What this assertion is actually good for is the narrower
        // thing it always proved — that `client` is assignable at all — and the
        // arms that cover the restore now live beside the code, in
        // `helpers::suspend_restore_tests`, plus `tests/suspend-restore-pin-e2e.sh`.
        assert!(ASSIGNABLE_ROLES.contains(&"client"));
    }
}
