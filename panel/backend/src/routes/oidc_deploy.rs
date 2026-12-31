//! Deploy a git deployment from GitHub Actions with an OIDC token.
//!
//! A workflow with `permissions: id-token: write` can ask GitHub for a signed,
//! short-lived JWT naming the repository, ref, environment and run it came
//! from. The panel checks the signature against GitHub's published keys and
//! the claims against the deployment's trust policy, then deploys. Nothing
//! secret is stored in the repository and nothing long-lived can leak.
//!
//! Routes:
//! - `GET/PUT/DELETE /api/git-deploys/{id}/oidc` — the trust policy (admin).
//! - `POST /api/oidc/github/git-deploys/{id}/deploy` — start a deploy (token).
//! - `GET  /api/oidc/github/git-deploys/{id}/deploys/{deploy_id}` — its progress (token).

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use jsonwebtoken::{jwk::{Jwk, JwkSet}, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::{err, internal_error, require_admin, ApiError};
use crate::routes::git_deploys::{spawn_deploy_task, GitDeploy, GIT_DEPLOY_SELECT};
use crate::services::activity;
use crate::AppState;

pub(crate) const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
const GITHUB_JWKS_URL: &str = "https://token.actions.githubusercontent.com/.well-known/jwks";
/// Keys are re-fetched at most this often in the normal case…
const JWKS_TTL: Duration = Duration::from_secs(3600);
/// …and an unknown `kid` forces a refresh no more often than this, so a flood
/// of forged tokens cannot turn the panel into a GitHub load generator.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(30);
/// Keys older than this are not used at all until a fetch succeeds.
const JWKS_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
/// Clock skew tolerated on `exp` and `nbf`.
const LEEWAY_SECS: u64 = 60;
/// How long a started deploy can still be looked up through the status route.
const RUN_RETENTION: Duration = Duration::from_secs(2 * 3600);
/// The action as a workflow should reference it: the copy released with this panel.
const ACTION: &str = concat!("ovexro/dockpanel/integrations/github-action@v", env!("CARGO_PKG_VERSION"));
/// What `git_deploy_history.triggered_by` says for these deploys.
const TRIGGERED_BY: &str = "github-oidc";

// ── Trust policy ────────────────────────────────────────────────────────────

#[derive(Serialize, sqlx::FromRow, Clone)]
pub struct OidcTrust {
    pub git_deploy_id: Uuid,
    pub repository: String,
    pub repository_id: Option<String>,
    pub ref_pattern: Option<String>,
    pub environment: Option<String>,
    pub audience: String,
    pub enabled: bool,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize)]
pub struct TrustBody {
    pub repository: String,
    #[serde(default)]
    pub ref_pattern: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

const TRUST_SELECT: &str = "SELECT git_deploy_id, repository, repository_id, ref_pattern, environment, \
    audience, enabled, last_used_at, created_at, updated_at FROM git_deploy_oidc_trusts";

/// `owner/repo`, in GitHub's own character set for both halves.
pub(crate) fn is_valid_repository(s: &str) -> bool {
    let Some((owner, repo)) = s.split_once('/') else { return false };
    let ok = |p: &str, max: usize| {
        !p.is_empty()
            && p.len() <= max
            && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    ok(owner, 39) && ok(repo, 100) && repo != "." && repo != ".."
}

/// A full ref, or a prefix ending in a single trailing `*`.
pub(crate) fn is_valid_ref_pattern(s: &str) -> bool {
    if !s.starts_with("refs/") || s.len() > 255 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match s.find('*') {
        None => true,
        // Only one star, only at the end, and not `refs/*` (that is "anything").
        Some(i) => i == s.len() - 1 && s != "refs/*",
    }
}

pub(crate) fn ref_matches(pattern: &str, git_ref: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => git_ref.starts_with(prefix),
        None => git_ref == pattern,
    }
}

/// The audience a new policy gets when the caller names none: the panel's own
/// address, which is what the action sends by default.
fn default_audience(base_url: &str) -> String {
    let b = base_url.trim().trim_end_matches('/');
    if b.is_empty() { "dockpanel".to_string() } else { b.to_string() }
}

fn blank_to_none(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn owned_deploy(state: &AppState, id: Uuid, user_id: Uuid) -> Result<GitDeploy, ApiError> {
    sqlx::query_as::<_, GitDeploy>(&format!("{GIT_DEPLOY_SELECT} WHERE d.id = $1 AND d.user_id = $2"))
        .bind(id)
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("oidc trust", e))?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "Git deploy not found"))
}

/// GET /api/git-deploys/{id}/oidc — the trust policy, or `null` when there is none.
pub async fn get_trust(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    owned_deploy(&state, id, claims.sub).await?;
    let trust: Option<OidcTrust> = sqlx::query_as(&format!("{TRUST_SELECT} WHERE git_deploy_id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("oidc trust", e))?;
    Ok(Json(serde_json::json!({
        "trust": trust,
        "action": ACTION,
        "issuer": GITHUB_ISSUER,
        "default_audience": default_audience(&state.config.base_url),
    })))
}

/// PUT /api/git-deploys/{id}/oidc — create or replace the trust policy.
pub async fn put_trust(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(body): Json<TrustBody>,
) -> Result<Json<OidcTrust>, ApiError> {
    require_admin(&claims.role)?;
    let deploy = owned_deploy(&state, id, claims.sub).await?;

    let repository = body.repository.trim().to_string();
    if !is_valid_repository(&repository) {
        return Err(err(StatusCode::BAD_REQUEST, "Repository must be 'owner/repo'"));
    }
    let ref_pattern = blank_to_none(body.ref_pattern);
    if let Some(p) = &ref_pattern
        && !is_valid_ref_pattern(p)
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Ref must be a full ref such as 'refs/heads/main', or a prefix ending in '*' such as 'refs/tags/v*'",
        ));
    }
    let environment = blank_to_none(body.environment);
    if environment.as_deref().is_some_and(|e| e.len() > 255) {
        return Err(err(StatusCode::BAD_REQUEST, "Environment name is too long"));
    }
    let audience = blank_to_none(body.audience).unwrap_or_else(|| default_audience(&state.config.base_url));
    if audience.len() > 255 {
        return Err(err(StatusCode::BAD_REQUEST, "Audience is too long"));
    }

    // Changing the repository drops the pinned id: it belonged to the old one.
    let trust: OidcTrust = sqlx::query_as(
        "INSERT INTO git_deploy_oidc_trusts (git_deploy_id, repository, ref_pattern, environment, audience, enabled) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (git_deploy_id) DO UPDATE SET \
           repository_id = CASE WHEN lower(git_deploy_oidc_trusts.repository) = lower(EXCLUDED.repository) \
                                THEN git_deploy_oidc_trusts.repository_id ELSE NULL END, \
           repository = EXCLUDED.repository, ref_pattern = EXCLUDED.ref_pattern, \
           environment = EXCLUDED.environment, audience = EXCLUDED.audience, \
           enabled = EXCLUDED.enabled, updated_at = NOW() \
         RETURNING git_deploy_id, repository, repository_id, ref_pattern, environment, audience, enabled, \
           last_used_at, created_at, updated_at",
    )
    .bind(id)
    .bind(&repository)
    .bind(&ref_pattern)
    .bind(&environment)
    .bind(&audience)
    .bind(body.enabled)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("oidc trust", e))?;

    let ip = crate::routes::client_ip(&headers);
    let details = format!(
        "repository={repository} ref={} environment={} enabled={}",
        ref_pattern.as_deref().unwrap_or("(deploy branch)"),
        environment.as_deref().unwrap_or("(any)"),
        body.enabled
    );
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "git_deploy.oidc_trust.set",
        Some("git_deploy"), Some(&deploy.name), Some(&details), ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "git_deploy.oidc_trust.set", Some(&claims.email), ip.as_deref(),
        Some("git_deploy"), Some(&deploy.name), Some(&details), None, "warning", claims.key_id,
    ).await;

    Ok(Json(trust))
}

/// DELETE /api/git-deploys/{id}/oidc — remove the trust policy.
pub async fn delete_trust(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let deploy = owned_deploy(&state, id, claims.sub).await?;
    sqlx::query("DELETE FROM git_deploy_oidc_trusts WHERE git_deploy_id = $1")
        .bind(id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("oidc trust", e))?;
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "git_deploy.oidc_trust.remove",
        Some("git_deploy"), Some(&deploy.name), None, ip.as_deref(), claims.key_id,
    ).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ── Token verification ──────────────────────────────────────────────────────

/// The claims of a GitHub Actions OIDC token that the policy reads.
/// <https://docs.github.com/actions/reference/security/oidc>
#[derive(Debug, Deserialize, Clone)]
pub struct GithubClaims {
    pub repository: String,
    #[serde(default)]
    pub repository_id: Option<String>,
    #[serde(rename = "ref", default)]
    pub git_ref: String,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub workflow_ref: Option<String>,
    #[serde(default)]
    pub event_name: Option<String>,
    #[serde(default)]
    pub jti: Option<String>,
    pub exp: i64,
}

/// Why these claims do not satisfy the policy, or `None` when they do.
/// Pure, so the rules are tested without a signed token.
pub(crate) fn policy_refusal(trust: &OidcTrust, deploy_branch: &str, c: &GithubClaims) -> Option<String> {
    if !c.repository.eq_ignore_ascii_case(&trust.repository) {
        return Some(format!("repository '{}' is not trusted by this deployment", c.repository));
    }
    if let (Some(pinned), Some(got)) = (&trust.repository_id, &c.repository_id)
        && pinned != got
    {
        return Some(format!(
            "repository '{}' has id {got}, but this deployment trusts id {pinned} \
             (was the repository deleted and re-created?)",
            c.repository
        ));
    }
    if trust.repository_id.is_some() && c.repository_id.is_none() {
        return Some("token carries no repository_id".into());
    }
    let pattern = trust
        .ref_pattern
        .clone()
        .unwrap_or_else(|| format!("refs/heads/{deploy_branch}"));
    if !ref_matches(&pattern, &c.git_ref) {
        return Some(format!("ref '{}' does not match the trusted ref '{pattern}'", c.git_ref));
    }
    if let Some(env) = &trust.environment
        && c.environment.as_deref() != Some(env.as_str())
    {
        return Some(format!(
            "this deployment only trusts jobs in the '{env}' environment (got {})",
            c.environment.as_deref().map(|e| format!("'{e}'")).unwrap_or_else(|| "none".into())
        ));
    }
    None
}

/// The last keys fetched, and when. Never locked across an await, so a request
/// whose key is cached does not wait for a refresh.
static JWKS: LazyLock<Mutex<Option<(JwkSet, Instant)>>> = LazyLock::new(Default::default);
/// When a fetch was last STARTED, successful or not: a failing endpoint has to
/// count against `JWKS_MIN_REFRESH` too. Held for the length of the fetch, so
/// there is one at a time.
static JWKS_ATTEMPT: LazyLock<tokio::sync::Mutex<Option<Instant>>> = LazyLock::new(Default::default);

async fn fetch_jwks() -> Result<JwkSet, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(GITHUB_JWKS_URL).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("GitHub returned {}", resp.status()));
    }
    resp.json::<JwkSet>().await.map_err(|e| e.to_string())
}

/// The cached key for `kid` and the age of the set it came from.
fn cached_key(kid: &str) -> Option<(Jwk, Duration)> {
    let cache = JWKS.lock().unwrap_or_else(|e| e.into_inner());
    let (set, at) = cache.as_ref()?;
    set.find(kid).map(|k| (k.clone(), at.elapsed())).filter(|(_, age)| *age < JWKS_MAX_AGE)
}

/// Fetch the keys unless that was tried within `JWKS_MIN_REFRESH`.
async fn refresh_jwks() {
    let mut attempt = JWKS_ATTEMPT.lock().await;
    if attempt.is_some_and(|t| t.elapsed() < JWKS_MIN_REFRESH) {
        return;
    }
    *attempt = Some(Instant::now());
    match fetch_jwks().await {
        Ok(set) => *JWKS.lock().unwrap_or_else(|e| e.into_inner()) = Some((set, Instant::now())),
        Err(e) => tracing::warn!("Could not fetch GitHub's OIDC keys: {e}"),
    }
}

/// The key GitHub signed `kid` with, from cache or freshly fetched.
async fn github_key(kid: &str) -> Result<DecodingKey, ApiError> {
    let jwk = match cached_key(kid) {
        Some((jwk, age)) => {
            if age > JWKS_TTL {
                tokio::spawn(refresh_jwks());
            }
            jwk
        }
        None => {
            // In a task, so a caller that hangs up does not cancel a fetch that has
            // already counted against `JWKS_MIN_REFRESH`.
            let _ = tokio::spawn(refresh_jwks()).await;
            match cached_key(kid) {
                Some((jwk, _)) => jwk,
                None => {
                    let have_keys = JWKS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .is_some_and(|(_, at)| at.elapsed() < JWKS_MAX_AGE);
                    return Err(if have_keys {
                        err(StatusCode::UNAUTHORIZED, "Token is not signed by a GitHub Actions key")
                    } else {
                        err(StatusCode::BAD_GATEWAY, "Could not fetch GitHub's OIDC signing keys")
                    });
                }
            }
        }
    };
    DecodingKey::from_jwk(&jwk).map_err(|_| err(StatusCode::UNAUTHORIZED, "Unusable signing key"))
}

/// Check the signature, issuer, audience and lifetime of `token`.
pub(crate) fn decode_claims(token: &str, key: &DecodingKey, audience: &str) -> Result<GithubClaims, String> {
    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&[GITHUB_ISSUER]);
    v.set_audience(&[audience]);
    v.leeway = LEEWAY_SECS;
    v.validate_nbf = true; // off by default
    v.set_required_spec_claims(&["exp", "iss", "aud"]);
    jsonwebtoken::decode::<GithubClaims>(token, key, &v)
        .map(|d| d.claims)
        .map_err(|e| match e.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidAudience => {
                format!("token audience does not match '{audience}' — set the action's `audience` input to it")
            }
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => "token has expired".into(),
            jsonwebtoken::errors::ErrorKind::ImmatureSignature => "token is not valid yet (check the panel's clock)".into(),
            jsonwebtoken::errors::ErrorKind::InvalidIssuer => "token was not issued by GitHub Actions".into(),
            jsonwebtoken::errors::ErrorKind::InvalidSignature => "token signature is invalid".into(),
            _ => format!("token is invalid: {e}"),
        })
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get("authorization")?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token.trim())
}

/// Spend a token: true once per `jti`, across panel restarts.
///
/// Runs inside the transaction that takes the deploy lock, so a token is spent
/// exactly when a deploy starts: a refused request rolls it back, and a concurrent
/// replay waits on the unique `jti` until the first one has decided.
async fn spend_jti(conn: &mut sqlx::PgConnection, jti: &str, exp: i64) -> Result<bool, sqlx::Error> {
    // An hour past expiry, so a database clock that runs ahead of this one cannot
    // drop a token that is still accepted.
    sqlx::query("DELETE FROM git_deploy_oidc_spent_tokens WHERE expires_at < NOW() - INTERVAL '1 hour'")
        .execute(&mut *conn)
        .await?;
    let expires_at = chrono::DateTime::from_timestamp(exp.saturating_add(LEEWAY_SECS as i64), 0)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC);
    let r = sqlx::query(
        "INSERT INTO git_deploy_oidc_spent_tokens (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING",
    )
    .bind(jti)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Everything a verified request is allowed to act on.
struct Verified {
    deploy: GitDeploy,
    trust: OidcTrust,
    claims: GithubClaims,
}

/// Uniform for "no such deployment", "no policy" and "policy disabled", so an
/// unauthenticated caller learns nothing about which ids exist.
fn no_trust() -> ApiError {
    err(StatusCode::NOT_FOUND, "No GitHub OIDC trust is configured for this deployment")
}

async fn verify(state: &AppState, headers: &HeaderMap, id: Uuid) -> Result<Verified, ApiError> {
    let token = bearer(headers)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Missing 'Authorization: Bearer <GitHub OIDC token>'"))?;

    let trust: OidcTrust = sqlx::query_as(&format!("{TRUST_SELECT} WHERE git_deploy_id = $1 AND enabled"))
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("oidc verify", e))?
        .ok_or_else(no_trust)?;

    // Rejected tokens are not counted against the deployment. Its id is in plain
    // text in the workflow file, so a per-deployment limit would let anyone who can
    // read that file lock the real workflow out, and an RS256 signature is not
    // something repeated attempts can guess.
    let header = jsonwebtoken::decode_header(token)
        .map_err(|_| err(StatusCode::UNAUTHORIZED, "Token is not a JWT"))?;
    if header.alg != Algorithm::RS256 {
        return Err(err(StatusCode::UNAUTHORIZED, "Token must be signed with RS256"));
    }
    let kid = header
        .kid
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Token has no key id"))?;
    let key = github_key(&kid).await?;
    let claims = decode_claims(token, &key, &trust.audience)
        .map_err(|why| err(StatusCode::UNAUTHORIZED, &format!("Rejected: {why}")))?;

    let deploy: GitDeploy = sqlx::query_as(&format!("{GIT_DEPLOY_SELECT} WHERE d.id = $1"))
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("oidc verify", e))?
        .ok_or_else(no_trust)?;

    if let Some(why) = policy_refusal(&trust, &deploy.branch, &claims) {
        tracing::warn!("GitHub OIDC deploy of {} refused: {why}", deploy.name);
        return Err(err(StatusCode::FORBIDDEN, &format!("Rejected: {why}")));
    }

    Ok(Verified { deploy, trust, claims })
}

// ── Deploy and status ───────────────────────────────────────────────────────

/// A deploy started through this route: which git deploy, and when.
struct Run {
    git_deploy_id: Uuid,
    started_at: chrono::DateTime<chrono::Utc>,
    started: Instant,
    /// The caller's `Idempotency-Key`, so a retry finds the deploy it started.
    key: Option<String>,
    /// Whether a post-deploy hook was configured when it started.
    has_hook: bool,
}

/// Deploys started through this route, by deploy_id.
static RUNS: LazyLock<Mutex<HashMap<Uuid, Run>>> = LazyLock::new(Default::default);

/// Held from the last look at `RUNS` until the new deploy is in it.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn started_with_key(id: Uuid, key: &str) -> Option<Uuid> {
    let runs = RUNS.lock().unwrap_or_else(|e| e.into_inner());
    runs.iter()
        .find(|(_, r)| r.git_deploy_id == id && r.key.as_deref() == Some(key))
        .map(|(deploy_id, _)| *deploy_id)
}

fn accepted(id: Uuid, deploy_id: Uuid, name: &str, branch: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "deploy_id": deploy_id,
            "name": name,
            "branch": branch,
            "status_url": format!("/api/oidc/github/git-deploys/{id}/deploys/{deploy_id}"),
            "message": "Deployment started",
        })),
    )
}

/// POST /api/oidc/github/git-deploys/{id}/deploy — start a deploy.
///
/// With an `Idempotency-Key` header, a repeat answers with the deploy the first
/// request started: the caller may never have seen that answer.
pub async fn trigger(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let verified = verify(&state, &headers, id).await?;

    // In a task of its own: a caller that hangs up cancels this handler, and a
    // deploy must not be left locked with nothing building it, or running with no
    // activity-log entry.
    tokio::spawn(start(state, headers, id, verified))
        .await
        .map_err(|e| internal_error("oidc deploy", e))?
}

/// Start the deploy a verified token asks for.
async fn start(
    state: AppState,
    headers: HeaderMap,
    id: Uuid,
    Verified { deploy, trust, claims }: Verified,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let Some(jti) = claims.jti.as_deref() else {
        return Err(err(StatusCode::UNAUTHORIZED, "Rejected: token has no jti"));
    };

    // Before anything that can refuse: a repeat asks about a deploy that already
    // started, and may well carry the token that started it.
    let key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|k| !k.is_empty() && k.len() <= 128)
        .map(str::to_string);
    if let Some(deploy_id) = key.as_deref().and_then(|k| started_with_key(id, k)) {
        return Ok(accepted(id, deploy_id, &deploy.name, &deploy.branch));
    }

    // First token through the policy pins the repository's numeric id.
    if trust.repository_id.is_none()
        && let Some(rid) = &claims.repository_id
    {
        let _ = sqlx::query(
            "UPDATE git_deploy_oidc_trusts SET repository_id = $2 WHERE git_deploy_id = $1 AND repository_id IS NULL",
        )
        .bind(id)
        .bind(rid)
        .execute(&state.db)
        .await;
    }

    // An open critical/major incident of a monitor on this deploy's domain blocks
    // the deploy, as it does the manual, webhook and scheduled ones.
    if crate::helpers::git_deploy_has_open_incident(&state.db, id).await {
        return Err(err(StatusCode::CONFLICT, "Deploy blocked: active critical/major incident in progress"));
    }

    // A deployment that needs a second admin's sign-off is not something a CI
    // job may sign off by itself. Use a GitHub environment with required
    // reviewers instead, and name it in the trust policy.
    if deploy.deploy_protected {
        return Err(err(
            StatusCode::CONFLICT,
            "This deployment requires approval from another admin, so it cannot be deployed from CI. \
             Turn approval off and require reviewers on a GitHub environment instead.",
        ));
    }

    let agent = state.agents.for_server(deploy.server_id).await.map_err(|e| {
        tracing::warn!("GitHub OIDC deploy for {} refused: server {} unreachable ({e})", deploy.name, deploy.server_id);
        err(StatusCode::BAD_GATEWAY, "Deploy target server is unreachable")
    })?;

    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(deploy.user_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();

    // One start at a time, so that a repeat racing the first request finds its
    // deploy here instead of a 409.
    let starting = STARTING.lock().await;
    if let Some(deploy_id) = key.as_deref().and_then(|k| started_with_key(id, k)) {
        return Ok(accepted(id, deploy_id, &deploy.name, &deploy.branch));
    }

    // The token is spent and the deployment locked together, or neither is. An
    // early return drops the transaction, which rolls it back.
    let mut tx = state.db.begin().await.map_err(|e| internal_error("oidc deploy lock", e))?;
    if !spend_jti(&mut tx, jti, claims.exp).await.map_err(|e| internal_error("oidc deploy lock", e))? {
        return Err(err(StatusCode::UNAUTHORIZED, "Rejected: this token has already started a deploy"));
    }
    let locked = sqlx::query(
        "UPDATE git_deploys SET status = 'building', updated_at = NOW() \
         WHERE id = $1 AND (status IS DISTINCT FROM 'building' OR updated_at < NOW() - INTERVAL '30 minutes')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal_error("oidc deploy lock", e))?;
    if locked.rows_affected() == 0 {
        return Err(err(StatusCode::CONFLICT, "Deploy already in progress"));
    }
    tx.commit().await.map_err(|e| internal_error("oidc deploy lock", e))?;

    let deploy_id = Uuid::new_v4();
    crate::helpers::register_provision_log(&state.provision_logs, &state.deploy_owners, deploy_id, deploy.user_id, 32);
    {
        let mut runs = RUNS.lock().unwrap_or_else(|e| e.into_inner());
        runs.retain(|_, r| r.started.elapsed() < RUN_RETENTION);
        runs.insert(deploy_id, Run {
            git_deploy_id: id,
            started_at: chrono::Utc::now(),
            started: Instant::now(),
            key,
            has_hook: deploy.post_deploy_cmd.as_deref().is_some_and(|c| !c.trim().is_empty()),
        });
    }

    drop(starting);

    let name = deploy.name.clone();
    let branch = deploy.branch.clone();
    let owner = deploy.user_id;
    let db = state.db.clone();
    spawn_deploy_task(state, agent, deploy_id, deploy, owner, email.clone(), TRIGGERED_BY);

    let _ = sqlx::query("UPDATE git_deploy_oidc_trusts SET last_used_at = NOW() WHERE git_deploy_id = $1")
        .bind(id)
        .execute(&db)
        .await;

    let details = format!(
        "repository={} ref={} sha={} actor={} event={} run_id={} workflow={} environment={}",
        claims.repository,
        claims.git_ref,
        claims.sha.as_deref().unwrap_or("-"),
        claims.actor.as_deref().unwrap_or("-"),
        claims.event_name.as_deref().unwrap_or("-"),
        claims.run_id.as_deref().unwrap_or("-"),
        claims.workflow_ref.as_deref().unwrap_or("-"),
        claims.environment.as_deref().unwrap_or("-"),
    );
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &db, owner, &email, "git_deploy.oidc_deploy",
        Some("git_deploy"), Some(&name), Some(&details), ip.as_deref(), None,
    ).await;
    tracing::info!("GitHub OIDC deploy of {name} started: {details}");

    Ok(accepted(id, deploy_id, &name, &branch))
}

/// Where a deploy stands, from its live step log while that exists.
///
/// `complete` is emitted once the container is up, BEFORE a post-deploy hook runs,
/// so with a hook it is the hook's own step that ends the deploy, and a failed hook
/// (a migration, say) fails the job. A Compose deploy runs no hook.
pub(crate) fn state_from_steps(steps: &[crate::routes::sites::ProvisionStep], has_hook: bool) -> &'static str {
    let last = |name: &str| steps.iter().rev().find(|s| s.step == name).map(|s| s.status.as_str());
    let end = match last("complete") {
        Some("done") if has_hook && last("compose").is_none() => last("post_deploy"),
        other => other,
    };
    match end {
        Some("done") => "succeeded",
        Some("error") => "failed",
        _ => "running",
    }
}

/// The live state while there is a step log, the history row's once it is gone.
pub(crate) fn overall_state(live: Option<&'static str>, recorded: Option<&str>, has_hook: bool) -> &'static str {
    match (live, recorded) {
        // Succeeded, but the row that carries the commit is still being written.
        (Some("succeeded"), None) => "running",
        (Some(live), _) => live,
        // The row is written before the hook runs, so it cannot say how that ended.
        (None, Some("success")) if has_hook => "unknown",
        (None, Some("success")) => "succeeded",
        (None, Some(_)) => "failed",
        // The step log is gone and nothing was recorded: the panel restarted
        // mid-deploy, or the record failed to write.
        (None, None) => "unknown",
    }
}

/// The steps as a CI job may see them: which ones ran and how they ended.
///
/// `message` is withheld. It carries raw git, build and hook output, any of which
/// can contain a credential, and what this route returns is printed in a workflow
/// log that is public for a public repository. The panel shows it to the owner.
pub(crate) fn public_steps(steps: &[crate::routes::sites::ProvisionStep]) -> Vec<serde_json::Value> {
    steps
        .iter()
        .map(|s| serde_json::json!({ "step": s.step, "label": s.label, "status": s.status }))
        .collect()
}

/// GET /api/oidc/github/git-deploys/{id}/deploys/{deploy_id} — progress of a deploy.
pub async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, deploy_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Verified { deploy, .. } = verify(&state, &headers, id).await?;

    let (started_at, has_hook) = {
        let runs = RUNS.lock().unwrap_or_else(|e| e.into_inner());
        match runs.get(&deploy_id) {
            Some(r) if r.git_deploy_id == id => (r.started_at, r.has_hook),
            _ => return Err(err(StatusCode::NOT_FOUND, "Unknown deploy")),
        }
    };

    // The log belongs to the deployment's owner, and the token above was checked
    // against this deployment. Refused once the log has been retired, which is
    // ordinary here: the history row answers from then on.
    let steps = crate::helpers::open_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        deploy_id,
        deploy.user_id,
        "Unknown deploy",
    )
    .ok()
    .map(|(history, _)| history);

    let history: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT status, commit_hash, commit_message FROM git_deploy_history \
         WHERE git_deploy_id = $1 AND triggered_by = $2 AND created_at >= $3 \
         ORDER BY created_at ASC LIMIT 1",
    )
    .bind(id)
    .bind(TRIGGERED_BY)
    .bind(started_at)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("oidc status", e))?;

    let state_str = overall_state(
        steps.as_deref().map(|s| state_from_steps(s, has_hook)),
        history.as_ref().map(|h| h.0.as_str()),
        has_hook,
    );

    Ok(Json(serde_json::json!({
        "deploy_id": deploy_id,
        "state": state_str,
        "steps": public_steps(&steps.unwrap_or_default()),
        // A deploy that failed before it had a checkout is recorded as "unknown".
        "commit": history.as_ref().map(|h| h.1.as_str()).filter(|c| *c != "unknown"),
        "commit_message": history.as_ref().and_then(|h| h.2.clone()),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use aws_lc_rs::signature::KeyPair as _;

    fn trust(repo: &str) -> OidcTrust {
        OidcTrust {
            git_deploy_id: Uuid::nil(),
            repository: repo.into(),
            repository_id: None,
            ref_pattern: None,
            environment: None,
            audience: "https://panel.example.com".into(),
            enabled: true,
            last_used_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn claims(repo: &str, git_ref: &str) -> GithubClaims {
        GithubClaims {
            repository: repo.into(),
            repository_id: Some("42".into()),
            git_ref: git_ref.into(),
            sha: None,
            environment: None,
            actor: None,
            run_id: None,
            workflow_ref: None,
            event_name: None,
            jti: Some("j".into()),
            exp: 0,
        }
    }

    #[test]
    fn repository_must_match_case_insensitively() {
        let t = trust("Acme/Web");
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/heads/main")).is_none());
        assert!(policy_refusal(&t, "main", &claims("acme/web-fork", "refs/heads/main")).is_some());
        assert!(policy_refusal(&t, "main", &claims("evil/web", "refs/heads/main")).is_some());
    }

    #[test]
    fn default_ref_is_the_deploy_branch() {
        let t = trust("acme/web");
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/heads/main")).is_none());
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/heads/feature")).is_some());
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/pull/1/merge")).is_some());
        // A tag named like the branch is not the branch.
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/tags/main")).is_some());
    }

    #[test]
    fn ref_patterns() {
        let mut t = trust("acme/web");
        t.ref_pattern = Some("refs/tags/v*".into());
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/tags/v1.2.0")).is_none());
        assert!(policy_refusal(&t, "main", &claims("acme/web", "refs/heads/main")).is_some());
        assert!(is_valid_ref_pattern("refs/heads/main"));
        assert!(is_valid_ref_pattern("refs/tags/v*"));
        assert!(!is_valid_ref_pattern("refs/*"));
        assert!(!is_valid_ref_pattern("main"));
        assert!(!is_valid_ref_pattern("refs/*/main"));
        assert!(!is_valid_ref_pattern("refs/heads/a b"));
    }

    #[test]
    fn environment_is_enforced_when_set() {
        let mut t = trust("acme/web");
        t.environment = Some("production".into());
        let mut c = claims("acme/web", "refs/heads/main");
        assert!(policy_refusal(&t, "main", &c).is_some());
        c.environment = Some("staging".into());
        assert!(policy_refusal(&t, "main", &c).is_some());
        c.environment = Some("production".into());
        assert!(policy_refusal(&t, "main", &c).is_none());
    }

    #[test]
    fn pinned_repository_id_blocks_a_recreated_repository() {
        let mut t = trust("acme/web");
        t.repository_id = Some("42".into());
        let mut c = claims("acme/web", "refs/heads/main");
        assert!(policy_refusal(&t, "main", &c).is_none());
        c.repository_id = Some("99".into());
        assert!(policy_refusal(&t, "main", &c).is_some());
        c.repository_id = None;
        assert!(policy_refusal(&t, "main", &c).is_some());
    }

    #[test]
    fn repository_names() {
        assert!(is_valid_repository("acme/web.app"));
        assert!(is_valid_repository("a-b_c/d"));
        assert!(!is_valid_repository("acme"));
        assert!(!is_valid_repository("acme/"));
        assert!(!is_valid_repository("acme/web/extra"));
        assert!(!is_valid_repository("acme/.."));
        assert!(!is_valid_repository("ac me/web"));
    }

    #[test]
    fn a_hook_leaves_the_history_row_undecided() {
        assert_eq!(overall_state(None, Some("success"), false), "succeeded");
        assert_eq!(overall_state(None, Some("success"), true), "unknown");
        assert_eq!(overall_state(None, Some("failed"), true), "failed");
        assert_eq!(overall_state(None, None, false), "unknown");
        assert_eq!(overall_state(Some("succeeded"), None, false), "running");
        assert_eq!(overall_state(Some("succeeded"), Some("success"), true), "succeeded");
        assert_eq!(overall_state(Some("failed"), Some("success"), true), "failed");
    }

    #[test]
    fn bearer_header() {
        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer abc.def.ghi".parse().unwrap());
        assert_eq!(bearer(&h), Some("abc.def.ghi"));
        h.insert("authorization", "Basic abc".parse().unwrap());
        assert_eq!(bearer(&h), None);
    }

    #[test]
    fn state_follows_the_complete_step() {
        use crate::routes::sites::ProvisionStep;
        let step = |s: &str, st: &str| ProvisionStep { step: s.into(), label: String::new(), status: st.into(), message: None };
        assert_eq!(state_from_steps(&[step("clone", "done")], false), "running");
        assert_eq!(state_from_steps(&[step("clone", "done"), step("complete", "done")], false), "succeeded");
        assert_eq!(state_from_steps(&[step("clone", "error"), step("complete", "error")], true), "failed");
        // With a hook, `complete` is not the end.
        assert_eq!(state_from_steps(&[step("complete", "done")], true), "running");
        assert_eq!(state_from_steps(&[step("complete", "done"), step("post_deploy", "in_progress")], true), "running");
        assert_eq!(state_from_steps(&[step("complete", "done"), step("post_deploy", "done")], true), "succeeded");
        assert_eq!(state_from_steps(&[step("complete", "done"), step("post_deploy", "error")], true), "failed");
        // ...except for Compose, which never runs one.
        assert_eq!(state_from_steps(&[step("compose", "done"), step("complete", "done")], true), "succeeded");
    }

    #[test]
    fn step_messages_never_reach_a_workflow_log() {
        use crate::routes::sites::ProvisionStep;
        let steps = [ProvisionStep {
            step: "clone".into(),
            label: "Cloning repository".into(),
            status: "error".into(),
            message: Some("fatal: https://ghp_secret@github.com/acme/web.git not found".into()),
        }];
        let out = serde_json::to_string(&public_steps(&steps)).unwrap();
        assert!(out.contains("Cloning repository") && out.contains("error"));
        assert!(!out.contains("ghp_secret") && !out.contains("message"));
    }

    // A real RS256 round trip: the signature, issuer, audience and expiry
    // checks are jsonwebtoken's, but which ones we ask for is ours.
    // Made for this run: the repository holds no private key.
    static TEST_KEY: LazyLock<KeyPair> =
        LazyLock::new(|| KeyPair::generate(KeySize::Rsa2048).expect("RSA key"));

    fn private_key() -> jsonwebtoken::EncodingKey {
        let der: Pkcs8V1Der = TEST_KEY.as_der().expect("PKCS#8");
        let body = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der.as_ref());
        let label = "PRIVATE KEY";
        let pem = format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n");
        jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("private key")
    }

    fn sign(claims: serde_json::Value) -> String {
        let mut h = jsonwebtoken::Header::new(Algorithm::RS256);
        h.kid = Some("test".into());
        jsonwebtoken::encode(&h, &claims, &private_key()).unwrap()
    }

    fn base() -> serde_json::Value {
        let now = chrono::Utc::now().timestamp();
        serde_json::json!({
            "iss": GITHUB_ISSUER, "aud": "https://panel.example.com",
            "iat": now, "nbf": now, "exp": now + 300,
            "repository": "acme/web", "repository_id": "42", "ref": "refs/heads/main", "jti": "x",
        })
    }

    #[test]
    fn signed_token_round_trip() {
        let key = DecodingKey::from_rsa_der(TEST_KEY.public_key().as_ref());
        let aud = "https://panel.example.com";
        let c = decode_claims(&sign(base()), &key, aud).unwrap();
        assert_eq!(c.repository, "acme/web");
        assert_eq!(c.git_ref, "refs/heads/main");

        let mut wrong_aud = base();
        wrong_aud["aud"] = "https://other.example.com".into();
        assert!(decode_claims(&sign(wrong_aud), &key, aud).unwrap_err().contains("audience"));

        let mut wrong_iss = base();
        wrong_iss["iss"] = "https://evil.example.com".into();
        assert!(decode_claims(&sign(wrong_iss), &key, aud).is_err());

        let mut expired = base();
        expired["exp"] = (chrono::Utc::now().timestamp() - 3600).into();
        assert!(decode_claims(&sign(expired), &key, aud).is_err());

        let mut early = base();
        early["nbf"] = (chrono::Utc::now().timestamp() + 200).into();
        assert!(decode_claims(&sign(early), &key, aud).unwrap_err().contains("not valid yet"));

        // Tampered payload, original signature.
        let tok = sign(base());
        let mut parts: Vec<&str> = tok.split('.').collect();
        let mut forged = base();
        forged["repository"] = "evil/web".into();
        let body = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, forged.to_string());
        parts[1] = &body;
        assert!(decode_claims(&parts.join("."), &key, aud).is_err());
    }
}
