use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use uuid::Uuid;

use crate::auth::AdminUser;
use crate::error::{internal_error, err, upstream_error, ApiError};
use crate::services::activity;
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

/// OAuth provider configuration
struct OAuthProvider {
    auth_url: &'static str,
    token_url: &'static str,
    userinfo_url: &'static str,
    scopes: &'static str,
}

/// The providers this panel can be configured for. Named once so the settings
/// UI offers exactly the set `get_provider` accepts — a fourth card for a
/// provider the backend does not know would be a control that cannot work.
pub const OAUTH_PROVIDERS: &[&str] = &["google", "github", "gitlab"];

/// The redirect URI this panel sends to the provider, and therefore the one an
/// operator must register at the provider's console.
///
/// It is built here rather than at each call site because there are now three:
/// `authorize` sends it, `callback` re-sends it for the token exchange (the
/// provider rejects the exchange when the two disagree), and the settings UI
/// displays it so the operator can copy it. The UI is the reason this is a
/// function: a screen that guesses the URI from the browser's own origin would
/// be confidently wrong whenever BASE_URL differs from the address the admin
/// happens to be browsing, and the resulting `redirect_uri_mismatch` names
/// neither side. Three copies of one `format!` is how they drift apart.
pub fn redirect_uri(base_url: &str, provider_name: &str) -> String {
    format!("{base_url}/api/auth/oauth/{provider_name}/callback")
}

/// `Value::to_string()` serializes a JSON string WITH its surrounding quote
/// characters — it's `Display` for the JSON representation, not the string's
/// own content. A provider's numeric `id` field survives that unqualified
/// (GitHub/GitLab), but a string field like Google's `sub` does not: it comes
/// out as `"1234567890"` (14 chars, quotes included) instead of the real id.
fn stringify_id(v: &serde_json::Value) -> String {
    v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())
}

fn get_provider(name: &str) -> Option<OAuthProvider> {
    match name {
        "google" => Some(OAuthProvider {
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
            token_url: "https://oauth2.googleapis.com/token",
            userinfo_url: "https://www.googleapis.com/oauth2/v3/userinfo",
            scopes: "openid email profile",
        }),
        "github" => Some(OAuthProvider {
            auth_url: "https://github.com/login/oauth/authorize",
            token_url: "https://github.com/login/oauth/access_token",
            userinfo_url: "https://api.github.com/user",
            scopes: "user:email",
        }),
        "gitlab" => Some(OAuthProvider {
            auth_url: "https://gitlab.com/oauth/authorize",
            token_url: "https://gitlab.com/oauth/token",
            userinfo_url: "https://gitlab.com/api/v4/user",
            scopes: "read_user",
        }),
        _ => None,
    }
}

/// GET /api/settings/oauth-redirects — the redirect URIs to register, admin only.
///
/// Deliberately returns only what `GET /api/settings` cannot: the client ids and
/// the masked secrets already come from there, and a second source for them
/// would be a second thing to keep in step.
///
/// `base_url` is reported so the UI can say *why* when it is empty. BASE_URL is
/// read with `unwrap_or_default()`, so an unset one is not an error at boot — it
/// silently makes every redirect URI relative, which no provider accepts. The
/// operator then sees a login button that fails at the provider with a message
/// about the panel's address, having never been told the panel does not know it.
pub async fn redirect_uris(
    State(state): State<AppState>,
    AdminUser(_claims): AdminUser,
) -> Result<axum::Json<serde_json::Value>, ApiError> {
    let base = &state.config.base_url;

    let uris: serde_json::Map<String, serde_json::Value> = OAUTH_PROVIDERS
        .iter()
        .map(|p| ((*p).to_string(), serde_json::Value::String(redirect_uri(base, p))))
        .collect();

    Ok(axum::Json(serde_json::json!({
        "base_url": base,
        "base_url_configured": !base.is_empty(),
        "redirect_uris": uris,
    })))
}

/// GET /api/auth/oauth/{provider} — Redirect to OAuth provider
pub async fn authorize(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let provider = get_provider(&provider_name)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Unknown OAuth provider"))?;

    // Read client_id from settings
    let key = format!("oauth_{provider_name}_client_id");
    let client_id: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key = $1"
    )
    .bind(&key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("authorize", e))?;

    let client_id = client_id
        .map(|(v,)| v)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, &format!("{provider_name} OAuth not configured")))?;

    // Generate CSRF state token
    let csrf_state = Uuid::new_v4().to_string();
    {
        let mut states = state.oauth_states.lock().unwrap_or_else(|e| e.into_inner());
        states.insert(csrf_state.clone(), (provider_name.clone(), std::time::Instant::now()));
    }

    let redirect_uri = redirect_uri(&state.config.base_url, &provider_name);

    let auth_url = format!(
        "{}?client_id={}&redirect_uri={}&scope={}&state={}&response_type=code",
        provider.auth_url,
        urlencoding::encode(&client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(provider.scopes),
        urlencoding::encode(&csrf_state),
    );

    // Bind `state` to THIS browser via a short-lived cookie, mirroring the value
    // already in `state.oauth_states`. Without this, a valid `state` only proves
    // "some /authorize call happened" — not that the browser presenting it at
    // /callback is the one that made it. Login-CSRF: an attacker starts their own
    // OAuth flow, captures the provider's redirect back to this panel (a real
    // code+state pair for the ATTACKER's account) without letting their own
    // browser follow it, then hands that exact callback URL to a victim. The old
    // code validated `state` purely against the server-side map — which the
    // attacker's `state` legitimately is a member of — and would have logged the
    // victim's browser into the attacker's account. `callback` below now also
    // requires this cookie to be present and to match `query.state`.
    let secure_flag = crate::routes::auth::cookie_secure_flag(&headers);
    let csrf_cookie = format!(
        "oauth_csrf={csrf_state}; HttpOnly{secure_flag}; SameSite=Lax; Path=/; Max-Age=600"
    );

    Ok(Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::SET_COOKIE, csrf_cookie)
        .header(header::LOCATION, auth_url)
        .body(axum::body::Body::empty())
        .unwrap()
        .into_response())
}

/// GET /api/auth/oauth/{provider}/callback — Handle OAuth callback
pub async fn callback(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: axum::http::HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    // This door mints the same session cookie as the password and passkey doors and
    // owed the same two gates. It had neither: the panel IP allowlist gates the
    // panel, and lockdown is supposed to hold non-admins out until it expires —
    // both were enforced at the other doors and skipped here, so with SSO
    // configured, restricting the panel by IP and putting it into lockdown each
    // left this path open.
    crate::routes::auth::enforce_panel_ip_allowlist(&state.db, &headers).await?;

    // Check for OAuth error response from provider
    if let Some(ref error) = query.error {
        let desc = query.error_description.as_deref().unwrap_or("Unknown error");
        return Err(err(StatusCode::BAD_REQUEST, &format!("OAuth error: {error} — {desc}")));
    }
    let code = query.code.as_ref()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing authorization code"))?;

    let provider = get_provider(&provider_name)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Unknown OAuth provider"))?;

    // Validate CSRF state is a member of the server-side map — proves SOME
    // /authorize call issued it, nothing about WHO is presenting it now.
    //
    // Neither failure branch below (nor the cookie-mismatch one further down)
    // calls `record_suspicious_event`, and that is deliberate, same reasoning as
    // `passkeys.rs`'s counter-regression check: that function auto-activates
    // system-wide lockdown at five events in ten minutes, and this endpoint is
    // reachable by anyone with no account and no credential at all
    // (`GET .../callback?state=garbage`) — wiring it in would let any anonymous
    // visitor lock every non-admin out of the panel with five bad requests.
    // `err()` below still logs and returns a 400; that is the right ceiling here.
    {
        let mut states = state.oauth_states.lock().unwrap_or_else(|e| e.into_inner());
        let entry = states.remove(&query.state);
        match entry {
            Some((name, created)) if name == provider_name && created.elapsed().as_secs() < 600 => {}
            _ => return Err(err(StatusCode::BAD_REQUEST, "Invalid or expired OAuth state")),
        }
    }

    // Validate the browser presenting this callback is the one `authorize` set
    // the csrf cookie for, and that it names the SAME state — this is what turns
    // the check above from "a valid flow happened" into "this browser's flow".
    // Missing/mismatched cookie means either a non-browser replay of a captured
    // callback URL, or exactly the login-CSRF handoff this cookie exists to stop.
    let csrf_cookie = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .find_map(|s| s.trim().strip_prefix("oauth_csrf=").map(|v| v.to_string()))
        });
    if csrf_cookie.as_deref() != Some(query.state.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid or expired OAuth state"));
    }

    // Read client credentials
    let client_id_key = format!("oauth_{provider_name}_client_id");
    let client_secret_key = format!("oauth_{provider_name}_client_secret");

    let creds: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key IN ($1, $2)"
    )
    .bind(&client_id_key)
    .bind(&client_secret_key)
    .fetch_all(&state.db)
    .await
    .map_err(|e| internal_error("callback", e))?;

    let cred_map: HashMap<String, String> = creds.into_iter().collect();
    let client_id = cred_map.get(&client_id_key).cloned().unwrap_or_default();
    let client_secret_enc = cred_map.get(&client_secret_key).cloned().unwrap_or_default();

    if client_id.is_empty() || client_secret_enc.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "OAuth not fully configured"));
    }

    // Decrypt the client secret (with legacy plaintext fallback)
    let client_secret = crate::services::secrets_crypto::decrypt_credential_or_legacy(
        &client_secret_enc, &state.config.jwt_secret,
    );

    let redirect_uri = redirect_uri(&state.config.base_url, &provider_name);

    // Exchange code for token
    let http = reqwest::Client::new();
    let token_resp = http.post(provider.token_url)
        .header("Accept", "application/json")
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
        .map_err(|e| upstream_error(&format!("{provider_name} OAuth token exchange"), e))?;

    let token_data: serde_json::Value = token_resp.json().await
        .map_err(|e| upstream_error(&format!("{provider_name} OAuth token exchange"), e))?;

    let access_token = token_data.get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| err(StatusCode::BAD_GATEWAY, "No access_token in OAuth response"))?;

    // Fetch user info
    let userinfo_resp = http.get(provider.userinfo_url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("User-Agent", "DockPanel")
        .send()
        .await
        .map_err(|e| upstream_error(&format!("{provider_name} OAuth userinfo fetch"), e))?;

    let userinfo: serde_json::Value = userinfo_resp.json().await
        .map_err(|e| upstream_error(&format!("{provider_name} OAuth userinfo fetch"), e))?;

    // Extract email based on provider
    let email = match provider_name.as_str() {
        "google" => userinfo.get("email").and_then(|v| v.as_str()).map(|s| s.to_string()),
        "github" => {
            // GitHub might not return email in profile if it's private
            let email_from_profile = userinfo.get("email").and_then(|v| v.as_str()).map(|s| s.to_string());
            if email_from_profile.is_some() && !email_from_profile.as_ref().unwrap().is_empty() {
                email_from_profile
            } else {
                // Fetch from /user/emails endpoint
                let emails_resp = http.get("https://api.github.com/user/emails")
                    .header("Authorization", format!("Bearer {access_token}"))
                    .header("User-Agent", "DockPanel")
                    .send().await.ok();
                if let Some(resp) = emails_resp {
                    let emails: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();
                    emails.iter()
                        .find(|e| e.get("primary").and_then(|v| v.as_bool()).unwrap_or(false) && e.get("verified").and_then(|v| v.as_bool()).unwrap_or(false))
                        .and_then(|e| e.get("email").and_then(|v| v.as_str()).map(|s| s.to_string()))
                } else {
                    None
                }
            }
        }
        "gitlab" => userinfo.get("email").and_then(|v| v.as_str()).map(|s| s.to_string()),
        _ => None,
    };

    let email = email.ok_or_else(|| err(StatusCode::BAD_GATEWAY, "Could not retrieve email from OAuth provider"))?;

    // Reject an explicitly-unverified email before it can auto-link to (or
    // auto-log-into) an existing account by email match alone — the linking
    // logic below trusts `email` completely once we get this far. Absent means
    // allow (`unwrap_or(true)`): GitLab's user endpoint and GitHub's profile-email
    // path don't return this field at all, and treating "field missing" as a
    // rejection would break both with no evidence either is a problem. Google's
    // OIDC userinfo endpoint (configured above) does reliably return it.
    let email_verified = userinfo.get("email_verified").and_then(|v| v.as_bool()).unwrap_or(true);
    if !email_verified {
        return Err(err(StatusCode::BAD_GATEWAY, "OAuth provider reports this email address is not verified"));
    }

    // See `stringify_id` below: `Value::to_string()` keeps a JSON string's
    // quote characters, which corrupted Google's `sub` (a JSON string) while
    // leaving GitHub/GitLab's `id` (a JSON number) untouched.
    let oauth_id = userinfo.get("id").map(stringify_id)
        .unwrap_or_else(|| userinfo.get("sub").map(stringify_id).unwrap_or_default());

    if oauth_id.is_empty() {
        return Err(err(StatusCode::BAD_GATEWAY, "OAuth provider did not return a user ID"));
    }

    // Find or create user
    let user: Option<crate::models::User> = sqlx::query_as(
        "SELECT * FROM users WHERE email = $1"
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("callback", e))?;

    let user = match user {
        Some(mut u) => {
            // Four-way, not three: auto-link an OAuth-only account with no
            // provider yet, allow a plain login when already linked to THIS
            // SAME provider account, reject a provider-account swap under a
            // matching provider NAME, and reject everything else (a
            // password-holder with no link yet, OR an account already linked
            // to a DIFFERENT provider).
            //
            // The prior code only tested `oauth_provider.is_none()` on the reject
            // branch, so once ANY provider was linked, a callback from a SECOND,
            // different provider reporting the same email fell through both
            // branches unchecked and logged straight in — contradicting this
            // comment's own claim of an "already same provider" check, and
            // bypassing the password-holder protection below it too.
            if u.oauth_provider.is_none() && u.password_hash.is_empty() {
                sqlx::query("UPDATE users SET oauth_provider = $1, oauth_id = $2 WHERE id = $3")
                    .bind(&provider_name)
                    .bind(&oauth_id)
                    .bind(u.id)
                    .execute(&state.db)
                    .await
                    .ok();
                let ip = crate::routes::client_ip(&headers);
                activity::log_activity(
                    &state.db, u.id, &u.email, "auth.oauth_link",
                    Some("user"), Some(&provider_name), None, ip.as_deref(), None,
                ).await;
                crate::services::security_hardening::audit_log(
                    &state.db, "auth.oauth_link", Some(&u.email), ip.as_deref(),
                    Some("user"), Some(&provider_name), None, None, "info", None,
                ).await;
                u.oauth_provider = Some(provider_name.clone());
            } else if u.oauth_provider.as_deref() != Some(provider_name.as_str()) {
                return Err(err(StatusCode::CONFLICT,
                    "An account with this email already exists and uses a different sign-in method. \
                     Sign in with that method, or contact your administrator."));
            } else if u.oauth_id.as_deref() != Some(oauth_id.as_str()) {
                // The provider NAME matches, but the provider's own permanent
                // account id does not — `oauth_id` is only ever written
                // together with `oauth_provider` (the UPDATE above and the
                // auto-create INSERT below), so a genuine returning login can
                // never land here; matching on email + provider name alone
                // was the whole check. The realistic way to reach this branch
                // is the email changing hands AT THE PROVIDER (a departed
                // employee's mailbox reassigned to a new hire's fresh
                // account) — without this, that new person would silently
                // inherit the departed employee's dockpanel account and role.
                return Err(err(StatusCode::CONFLICT,
                    "An account with this email is linked to a different account at this provider. \
                     Contact your administrator."));
            }
            u
        }
        None => {
            // Auto-create user.
            //
            // TWO gates, because there are two ways to open this door and until
            // s275 they disagreed with each other.
            //
            // `self_registration_enabled` (routes/auth.rs) governs password
            // registration and defaults CLOSED — an absent row means disabled.
            // `oauth_auto_create` governed this path and defaulted OPEN — an
            // absent row meant allowed. Both rows are absent on a fresh install,
            // so the panel's answer to "is registration open?" depended on which
            // door you knocked on. An operator who turned the visible
            // Self-Registration toggle off and later configured a provider had
            // self-registration silently back on, through a setting that had no
            // UI control at all.
            //
            // So an EXPLICIT `self_registration_enabled=false` now closes this
            // path too: off means off, whichever door. This deliberately reads
            // the explicit value rather than the effective one — an install that
            // never set the row keeps today's behaviour, so no existing OAuth
            // deployment breaks on upgrade; only operators who actually asked
            // for registration to be off get what they asked for.
            let self_reg: Option<(String,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'self_registration_enabled'"
            )
            .fetch_optional(&state.db).await
                .map_err(|e| internal_error("self-registration setting", e))?;
            if self_reg.map(|(v,)| v == "false").unwrap_or(false) {
                return Err(err(StatusCode::FORBIDDEN,
                    "Registration is disabled. Contact your administrator."));
            }

            let auto_create: Option<(String,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'oauth_auto_create'"
            )
            .fetch_optional(&state.db).await
                .map_err(|e| internal_error("oauth auto-create setting", e))?;
            let auto_create = auto_create.map(|(v,)| v != "false").unwrap_or(true);

            if !auto_create {
                return Err(err(StatusCode::FORBIDDEN, "OAuth auto-registration is disabled. Contact your administrator."));
            }

            // A THIRD gate, and the same lesson as the two above: `register`
            // (auth.rs:807) marks a new account unapproved when
            // `security_approval_required` is on, and this door omitted the column
            // entirely — so it fell to its `DEFAULT TRUE` and the account was admitted
            // on the spot. It never surfaced in Security → Approvals either, because
            // that list selects `WHERE approved = FALSE`. An operator who switched
            // approval on got it applied to one of the two ways in, with no sign that
            // the other was open.
            //
            // Written into the INSERT rather than a follow-up UPDATE so the row is
            // never briefly approved, and bound rather than interpolated.
            let approval_required = crate::services::security_hardening::get_setting_bool(
                &state.db, "security_approval_required", false,
            ).await;

            let new_user: crate::models::User = sqlx::query_as(
                "INSERT INTO users (email, password_hash, role, email_verified, oauth_provider, oauth_id, approved) \
                 VALUES ($1, '', 'user', true, $2, $3, $4) RETURNING *"
            )
            .bind(&email)
            .bind(&provider_name)
            .bind(&oauth_id)
            .bind(!approval_required)
            .fetch_one(&state.db)
            .await
            .map_err(|e| {
                if e.to_string().contains("duplicate key") {
                    err(StatusCode::CONFLICT, "Email already registered")
                } else {
                    internal_error("callback", e)
                }
            })?;

            tracing::info!("OAuth user created: {} via {}", email, provider_name);
            let ip = crate::routes::client_ip(&headers);
            activity::log_activity(
                &state.db, new_user.id, &new_user.email, "auth.oauth_register",
                Some("user"), Some(&provider_name), None, ip.as_deref(), None,
            ).await;
            crate::services::security_hardening::audit_log(
                &state.db, "auth.oauth_register", Some(&new_user.email), ip.as_deref(),
                Some("user"), Some(&provider_name), None, None, "info", None,
            ).await;
            new_user
        }
    };

    // Block suspended accounts on the OAuth login path too (parity with password and
    // passkey login) — otherwise suspension is bypassable by logging in via OAuth.
    if user.role == "suspended" {
        return Err(err(StatusCode::FORBIDDEN, "Account suspended"));
    }

    // Feature 8, and the missing half of the parity the comment above claims: the
    // password door refuses an unapproved account at auth.rs:305 and the passkey door
    // at passkeys.rs:843, but this one did not check at all. Suspension parity was
    // added here and approval parity was not, so of the three ways in, approval was
    // enforced at two. COALESCE is copied from the other two deliberately — a row
    // predating the column reads as approved, so repairing the gap cannot lock out an
    // account that could sign in yesterday.
    if let Ok(Some((approved,))) = sqlx::query_as::<_, (bool,)>(
        "SELECT COALESCE(approved, TRUE) FROM users WHERE id = $1"
    ).bind(user.id).fetch_optional(&state.db).await {
        if !approved {
            return Err(err(StatusCode::FORBIDDEN, "Account pending admin approval"));
        }
    }

    // Lockdown, same rule and same admin escape hatch as the other two doors: an
    // admin can always get in to lift it, everyone else waits. Checked here rather
    // than at the top of the handler because the exemption is per-user.
    if user.role != "admin"
        && crate::services::security_hardening::is_locked_down(&state.db).await
    {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "System is in lockdown mode"));
    }

    // If 2FA is enabled, issue a temporary token and redirect to 2FA challenge
    if user.totp_enabled {
        let now = chrono::Utc::now().timestamp() as usize;
        #[derive(serde::Serialize)]
        struct TwoFaClaims {
            sub: uuid::Uuid,
            purpose: String,
            exp: usize,
        }
        let temp_claims = TwoFaClaims {
            sub: user.id,
            purpose: "2fa".to_string(),
            exp: now + 300, // 5 minutes
        };
        let temp_token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &temp_claims,
            &jsonwebtoken::EncodingKey::from_secret(state.config.jwt_secret.as_bytes()),
        )
        .map_err(|e| internal_error("oauth 2fa token encode", e))?;

        crate::services::activity::log_activity(
            &state.db, user.id, &user.email, "auth.oauth_login_2fa_required",
            Some("user"), Some(&provider_name), None, None, None,
        ).await;

        // Redirect to frontend 2FA page with temp token
        let redirect_url = format!("/login?oauth_2fa={temp_token}");
        return Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, redirect_url)
            .body(axum::body::Body::empty())
            .unwrap()
            .into_response());
    }

    // Issue JWT session (no 2FA required)
    let now = chrono::Utc::now().timestamp() as usize;
    let jti = Uuid::new_v4().to_string();
    let claims = crate::auth::Claims {
        sub: user.id,
        email: user.email.clone(),
        role: user.role.clone(),
        iat: now,
        exp: now + 7200, // 2 hours
        jti: Some(jti.clone()),
        key_id: None,
        impersonated_by: None,
        impersonator_email: None,
    };

    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(state.config.jwt_secret.as_bytes()),
    )
    .map_err(|e| internal_error("oauth session token encode", e))?;

    // Record the session so it is visible to session management AND — critically —
    // revocable: the DELETE user_sessions RETURNING jti -> blacklist sweeps (logout,
    // admin de-escalation, self-service reset) can only reach a session that has a row.
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string());
    let _ = sqlx::query(
        "INSERT INTO user_sessions (user_id, jti, ip_address, user_agent) VALUES ($1, $2, $3, $4)"
    )
    .bind(user.id)
    .bind(&jti)
    .bind(&ip)
    .bind(&ua)
    .execute(&state.db)
    .await;
    super::auth::record_last_login(&state.db, user.id, ip.as_deref().unwrap_or("unknown")).await;

    crate::services::activity::log_activity(
        &state.db, user.id, &user.email, "auth.oauth_login",
        Some("user"), Some(&provider_name), None, ip.as_deref(), None,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "auth.oauth_login", Some(&user.email), ip.as_deref(),
        Some("user"), Some(&provider_name), None, None, "info", None,
    ).await;

    // Set cookie and redirect to dashboard.
    // Browsers reject Secure cookies on HTTP — only set Secure when the request
    // actually arrived over HTTPS (#47, v2.8.14; #71 — must NOT key off BASE_URL,
    // which is https for a domain even while the vhost is served over HTTP).
    let secure_flag = crate::routes::auth::cookie_secure_flag(&headers);
    let cookie = format!(
        "token={token}; HttpOnly{secure_flag}; SameSite=Lax; Path=/; Max-Age=7200"
    );

    Ok(Response::builder()
        .status(StatusCode::FOUND)
        .header(header::SET_COOKIE, cookie)
        .header(header::LOCATION, "/")
        .body(axum::body::Body::empty())
        .unwrap()
        .into_response())
}
