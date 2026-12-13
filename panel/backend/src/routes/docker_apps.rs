use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::sse::{Event, KeepAlive, Sse},
    Json,
};
use futures::stream::StreamExt;
use std::collections::HashMap;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::auth::ServerScope;
use crate::error::{internal_error, err, agent_error, require_admin, ApiError};
use crate::routes::{is_valid_container_id, is_valid_name};
use crate::routes::sites::ProvisionStep;
use crate::services::activity;
use crate::services::expected_stops;
use crate::services::extensions::fire_event;
use crate::AppState;

#[derive(serde::Deserialize)]
pub struct DeployRequest {
    pub template_id: String,
    pub name: String,
    pub port: u16,
    pub env: Option<HashMap<String, String>>,
    pub domain: Option<String>,
    pub ssl_email: Option<String>,
    /// Set when TLS is terminated by a proxy in front of this server, so the
    /// panel must not attempt Let's Encrypt for the domain. Without it there is
    /// no way to decline: leaving `ssl_email` empty does not decline, because
    /// the handler substitutes the operator's account address. Defaults to
    /// false, so an existing caller that omits it keeps requesting a
    /// certificate exactly as before.
    ///
    /// A back-compat alias for `tls_mode = "none"`, kept for a caller that
    /// still sends only this field — an explicit `tls_mode` below wins.
    #[serde(default)]
    pub external_tls: bool,
    /// "none" | "acme" | "provided". Absent = legacy inference from
    /// `ssl_email`/`external_tls`, same as it always was. Added s414: the
    /// agent's own `/apps/deploy` has accepted this (and `tls_certificate`
    /// below) since `TlsIntent` was built for stacks — the panel simply never
    /// sent it for a template app, so `provided` mode could never be
    /// requested here even though the agent fully supports it.
    #[serde(default)]
    pub tls_mode: Option<String>,
    /// Registry alias; provided mode only.
    #[serde(default)]
    pub tls_certificate: Option<String>,
    pub memory_mb: Option<u64>,
    pub cpu_percent: Option<u64>,
    #[serde(default)]
    pub gpu_enabled: bool,
}

/// GET /api/apps/templates — List available app templates.
pub async fn list_templates(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let result = agent
        .get("/apps/templates")
        .await
        .map_err(|e| agent_error("Docker apps", e))?;

    Ok(Json(result))
}

/// POST /api/apps/deploy — Deploy a Docker app from template (async with SSE progress).
/// Does `image` satisfy one of the comma-separated entries in an
/// `allowed_images` policy?
///
/// Deliberately not a substring test. `contains` would let an entry of `nginx`
/// admit `evil/nginx-backdoor`, which is the opposite of what an allow-list is
/// for. An entry matches when it is the whole reference, when it is the
/// repository the reference tags or digests, or when it ends in `/*` and names
/// a repository prefix — `ghcr.io/myorg/*`.
pub fn image_allowed_by(allowed: &str, image: &str) -> bool {
    allowed.split(',').map(str::trim).any(|entry| {
        if entry == "*" {
            return true;
        }
        if entry.is_empty() {
            return false;
        }
        if let Some(prefix) = entry.strip_suffix("/*") {
            return image == prefix || image.starts_with(&format!("{prefix}/"));
        }
        if image == entry {
            return true;
        }
        match image.strip_prefix(entry) {
            Some(rest) => rest.starts_with(':') || rest.starts_with('@'),
            None => false,
        }
    })
}

/// Refuse any of `images` the caller's container policy does not allow.
///
/// The policy is per user and the `allowed_images` half is the only one an
/// image-taking door can evaluate: the count and resource ceilings are about a
/// deployment as a whole and are enforced where a deployment is shaped. Doors
/// that receive an image reference directly — change-image, compose, stacks —
/// call this so a restriction the operator set is not simply absent there.
pub async fn enforce_allowed_images(
    db: &sqlx::PgPool,
    user_id: Uuid,
    images: &[String],
) -> Result<(), ApiError> {
    if images.is_empty() {
        return Ok(());
    }
    let allowed: Option<(Option<String>,)> =
        sqlx::query_as("SELECT allowed_images FROM container_policies WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await
            .map_err(|e| internal_error("container policy check", e))?;
    let Some((Some(allowed),)) = allowed else {
        return Ok(());
    };
    if allowed.trim().is_empty() {
        return Ok(());
    }
    for image in images {
        if !image_allowed_by(&allowed, image) {
            return Err(err(
                StatusCode::FORBIDDEN,
                &format!("{image} is not in the images you are allowed to deploy"),
            ));
        }
    }
    Ok(())
}

pub async fn deploy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    headers: axum::http::HeaderMap,
    Json(body): Json<DeployRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_admin(&claims.role)?;

    if !is_valid_name(&body.name) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid app name"));
    }

    if body.port == 0 {
        return Err(err(StatusCode::BAD_REQUEST, "Port must be between 1 and 65535"));
    }

    // Validate env vars: max 50 vars, max 4KB per value
    if let Some(ref env) = body.env {
        if env.len() > 50 {
            return Err(err(StatusCode::BAD_REQUEST, "Too many environment variables (max 50)"));
        }
        for (key, value) in env {
            if key.is_empty() || key.len() > 255 {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid environment variable name"));
            }
            if value.len() > 4096 {
                return Err(err(StatusCode::BAD_REQUEST, "Environment variable value too large (max 4KB)"));
            }
        }
    }

    // ── Unconditional resource clamp (s237 audit) ──
    // Mirrors update_limits (L780-797) so a deploy is bounded even when the operator has no
    // container_policies row. Without this, the agent applies memory only for mem>0 and CPU
    // (post-s237) for any cpu>0 with no upper bound, so an unclamped request could exhaust the
    // host. The per-user policy below is an ADDITIONAL, tighter ceiling on top of these bounds.
    if let Some(mem) = body.memory_mb {
        if mem < 4 || mem > 65536 {
            return Err(err(StatusCode::BAD_REQUEST, "memory_mb must be between 4 and 65536"));
        }
    }
    if let Some(cpu) = body.cpu_percent {
        if cpu == 0 || cpu > 10000 {
            return Err(err(StatusCode::BAD_REQUEST, "cpu_percent must be between 1 and 10000"));
        }
    }

    // ── Container policy enforcement ──
    let policy: Option<(i32, i64, i32, Option<String>)> = sqlx::query_as(
        "SELECT max_containers, max_memory_mb, max_cpu_percent, allowed_images FROM container_policies WHERE user_id = $1"
    )
    .bind(claims.sub)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("container policy check", e))?;

    if let Some((max_containers, max_memory, max_cpu, allowed_images)) = &policy {
        // Check container count via agent (count dockpanel-managed containers
        // this CALLER owns — every other admin's containers on the same box
        // used to count against this one's cap; see count_owned_by).
        // Fail CLOSED on the target: an agent error OR a malformed (non-array)
        // response refuses the deploy instead of silently bypassing the quota.
        // Mirrors list_apps' agent_error propagation.
        let apps_json = agent
            .get("/apps")
            .await
            .map_err(|e| agent_error("container count check", e))?;
        apps_json
            .as_array()
            .ok_or_else(|| err(StatusCode::BAD_GATEWAY, "Could not verify container count"))?;
        let mut count = count_owned_by(&apps_json, claims.sub);

        // The quota is per USER, not per machine (mirrors policy_usage's own
        // fleet walk, and the doc line under Info on the Container Policies
        // page) — fold in the caller's containers on every OTHER online
        // server too. Best-effort: an unreachable peer only undercounts here
        // and never blocks this deploy; the target server above is exempt
        // from that leniency because reaching it live is already required to
        // deploy there at all.
        for member in state.agents.online_fleet().await.iter().filter(|m| m.id != server_id) {
            if let Ok(peer_apps) = member.agent.get("/apps").await {
                count += count_owned_by(&peer_apps, claims.sub);
            }
        }

        if count >= *max_containers as usize {
            return Err(err(StatusCode::FORBIDDEN, &format!("Container limit reached ({max_containers})")));
        }

        // Enforce memory limit
        if let Some(mem) = body.memory_mb {
            if mem as i64 > *max_memory {
                return Err(err(StatusCode::FORBIDDEN, &format!("Memory exceeds policy limit ({max_memory}MB)")));
            }
        }

        // Enforce CPU limit
        if let Some(cpu) = body.cpu_percent {
            if cpu as i32 > *max_cpu {
                return Err(err(StatusCode::FORBIDDEN, &format!("CPU exceeds policy limit ({max_cpu}%)")));
            }
        }

        // Check allowed images.
        //
        // This used to test `template_id.contains(entry)` — the catalogue id,
        // never an image reference — under a control whose own help text says
        // "Restrict which Docker images a user can deploy". A policy naming an
        // image therefore matched nothing on the one door that read it, and the
        // doors that take an image directly did not read it at all.
        //
        // The template id is still accepted, exactly, so a policy written
        // against the old behaviour keeps working; what it no longer does is
        // match a longer id that merely contains it.
        if let Some(allowed) = allowed_images {
            if !allowed.is_empty() {
                let by_id = allowed
                    .split(',')
                    .map(str::trim)
                    .any(|a| a == "*" || a == body.template_id);
                if !by_id {
                    let image = crate::routes::image_scans::resolve_template_image(
                        &agent,
                        &body.template_id,
                    )
                    .await;
                    match image {
                        Some(img) if image_allowed_by(allowed, &img) => {}
                        Some(img) => {
                            return Err(err(
                                StatusCode::FORBIDDEN,
                                &format!("{img} is not in the images you are allowed to deploy"),
                            ));
                        }
                        // Fail closed: a policy restricting images cannot be
                        // honoured against an image we could not determine.
                        None => {
                            return Err(err(
                                StatusCode::FORBIDDEN,
                                "Could not determine this template's image, and a policy restricts \
                                 which images you may deploy",
                            ));
                        }
                    }
                }
            }
        }
    }

    // ── Prerequisite gate ──
    // The same checks the deploy form ran while it was being filled in. Enforcing
    // by CALLING the checker (rather than re-deriving the conditions here) is what
    // keeps the sentence the user was shown and the sentence they are refused with
    // identical — the drift this layer exists to prevent. Only `blocking` results
    // refuse; a warning is the operator's call.
    {
        use crate::services::prerequisites::apps::{AppDeployIntent, evaluate};

        let intent = AppDeployIntent {
            template_id: body.template_id.clone(),
            name: body.name.clone(),
            port: body.port,
            env: body.env.clone().unwrap_or_default(),
            memory_mb: body.memory_mb,
        };
        let specs = template_env_specs(&agent, &body.template_id).await;
        let facts = gather_app_facts(&state.db, &agent, server_id, body.port).await;

        let results = evaluate(&intent, &specs, &facts);
        if let Some(blocker) = crate::services::prerequisites::first_blocker(&results) {
            return Err(err(
                StatusCode::PRECONDITION_FAILED,
                &format!("{} — {}", blocker.title, blocker.detail),
            ));
        }
    }

    // Image scan deploy gate (no-op unless admin opted in via Settings).
    // Scoped to the server being deployed TO — the scan that decides has to be
    // a scan of the machine that will run the image.
    crate::routes::image_scans::preflight_gate(&state.db, server_id, &agent, &body.template_id).await?;

    // Pass user_id to agent for labeling
    let user_id_for_agent = claims.sub.to_string();

    let deploy_id = Uuid::new_v4();

    // Create provisioning channel (reuse the same provision_logs map from AppState)
    // and record ownership for SSE log access control. These were two separate
    // lock scopes, which left the key momentarily present with no owner.
    crate::helpers::register_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        deploy_id,
        claims.sub,
        32,
    );

    let logs = state.provision_logs.clone();
    let agent = agent.clone();
    let db = state.db.clone();
    let user_id = claims.sub;
    // The host this app is being deployed to. A Docker app is genuinely
    // server-level — it runs on whichever machine the operator selected — but the
    // A record published for it below must name THAT machine, and it named the
    // panel instead. See `helpers::public_ip_for_server`.
    let dns_server_id = server_id;
    let email = claims.email.clone();
    let app_name = body.name.clone();
    let template = body.template_id.clone();

    // Until now this line WAS the whole of the domain handling: filtered for
    // emptiness and put on the wire. No format check (the agent had one), no
    // reserved-domain block (the agent has never had one), and no conflict query
    // against `sites` or `git_deploys` — data the panel holds in its own database
    // and simply never consulted. So an app could be deployed onto a live site's
    // domain and the agent would replace that site's vhost, and onto the panel's
    // own hostname. The check must happen HERE and not later: the spawned task
    // below creates a DNS A record before the agent is ever called, so a domain
    // rejected downstream still leaves a live record behind.
    let deploy_domain = match body.domain.clone().filter(|d| !d.is_empty()) {
        Some(d) => Some(
            crate::services::domain_claim::ensure_claimable(
                &state.db,
                &state.agents,
                &d,
                &headers,
                crate::services::domain_claim::Holder::New,
                &claims.role,
            )
            .await?,
        ),
        None => None,
    };
    // Requesting a certificate is the right default — most people pointing a
    // domain at this box want one, which is why an omitted address falls back to
    // the operator's. But it has to be declinable: behind an upstream TLS
    // terminator this server never holds :80/:443, so every deploy spent an
    // ACME attempt that could not succeed.
    let deploy_ssl_email = if body.external_tls {
        None
    } else {
        body.ssl_email.clone().or_else(|| Some(claims.email.clone()))
    };
    let deploy_memory = body.memory_mb;
    let deploy_cpu = body.cpu_percent;
    let deploy_gpu_enabled = body.gpu_enabled;

    // Read reverse proxy preference (nginx or traefik)
    let reverse_proxy: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key = 'reverse_proxy'"
    ).fetch_optional(&state.db).await
        .map_err(|e| internal_error("docker app reverse proxy setting", e))?;
    let use_traefik = reverse_proxy.map(|(v,)| v == "traefik").unwrap_or(false);

    // The mode is decided once, before any provisioning task starts — mirroring
    // stacks::create, whose `requested_tls_mode`/`plan_tls` this reuses so a
    // template app gets the SAME `provided`-mode validation (alias grammar,
    // registry lookup, agent-version gate, SAN-covers check) rather than a
    // second, drifting copy of it.
    //
    // No domain means nothing to secure regardless of what a stored/derived
    // mode would otherwise say — matching this handler's own prior behaviour,
    // where `ssl_email` was only ever forwarded `if deploy_domain.is_some()`.
    // An explicit `tls_mode` with no domain still reaches `plan_tls` below and
    // is refused there ("a TLS mode needs a domain"), which is new only in the
    // sense that requesting a mode without a domain was never possible before
    // this field existed.
    let requested_mode = crate::routes::stacks::requested_tls_mode(body.tls_mode.as_deref())?;
    let mode = match requested_mode {
        Some(explicit) => explicit,
        None if deploy_domain.is_none() => "none",
        None if body.external_tls => "none",
        None => crate::routes::stacks::effective_tls_mode(None, deploy_ssl_email.as_deref()),
    };
    let tls = crate::routes::stacks::plan_tls(
        &state.db,
        &agent,
        mode,
        deploy_domain.as_deref(),
        deploy_ssl_email.as_deref(),
        body.tls_certificate.as_deref(),
        claims.sub,
        server_id,
    )
    .await?;

    let mut agent_body = serde_json::json!({
        "template_id": body.template_id,
        "name": body.name,
        "port": body.port,
        "env": body.env.unwrap_or_default(),
        "user_id": user_id_for_agent,
        "gpu_enabled": body.gpu_enabled,
    });
    if let Some(ref domain) = deploy_domain {
        agent_body["domain"] = serde_json::json!(domain);
    }
    if let Some(email) = tls.deploy_email() {
        agent_body["ssl_email"] = serde_json::json!(email);
    }
    agent_body["tls_mode"] = serde_json::json!(tls.mode);
    if let Some(ref alias) = tls.alias {
        agent_body["tls_certificate"] = serde_json::json!(alias);
    }
    if let Some(mem) = deploy_memory {
        agent_body["memory_mb"] = serde_json::json!(mem);
    }
    if let Some(cpu) = deploy_cpu {
        agent_body["cpu_percent"] = serde_json::json!(cpu);
    }
    if use_traefik {
        agent_body["use_traefik"] = serde_json::json!(true);
    }

    // Spawn background deploy task
    let key_id = claims.key_id;
    tokio::spawn(async move {
        let emit = |step: &str, label: &str, status: &str, msg: Option<String>| {
            let ev = ProvisionStep {
                step: step.into(),
                label: label.into(),
                status: status.into(),
                message: msg,
            };
            if let Ok(mut map) = logs.lock() {
                if let Some((history, tx, _)) = map.get_mut(&deploy_id) {
                    history.push(ev.clone());
                    let _ = tx.send(ev);
                }
            }
        };

        // Step 1: Auto-create DNS record if domain is provided
        if let Some(ref domain) = deploy_domain {
            emit("dns", "Creating DNS record", "in_progress", None);

            // Extract parent domain (e.g., "mail.dockpanel.dev" → "dockpanel.dev")
            let parts: Vec<&str> = domain.splitn(3, '.').collect();
            let parent_domain = if parts.len() >= 3 {
                format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
            } else {
                domain.clone()
            };

            // Look up DNS zone for this domain
            let zone: Option<(Uuid, String, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
                "SELECT id, provider, cf_zone_id, cf_api_token, cf_api_email FROM dns_zones WHERE domain = $1 AND user_id = $2"
            )
            .bind(&parent_domain)
            .bind(user_id)
            .fetch_optional(&db)
            .await
            .ok()
            .flatten();

            if let Some((_zone_id, provider, cf_zone_id, cf_api_token, cf_api_email)) = zone {
                let Some(server_ip) =
                    crate::helpers::public_ip_for_server(&db, Some(dns_server_id)).await
                else {
                    // No record beats a record naming the wrong machine: that one
                    // resolves, and answers with someone else's app.
                    emit("dns", "Creating DNS record", "failed", Some("could not determine this server's public address".to_string()));
                    return;
                };

                if provider == "cloudflare" {
                    if let (Some(zone_id), Some(token)) = (cf_zone_id, cf_api_token) {
                        let client = reqwest::Client::new();
                        let headers = crate::helpers::cf_headers(&token, cf_api_email.as_deref());

                        let result = client
                            .post(&format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"))
                            .headers(headers)
                            .json(&serde_json::json!({
                                "type": "A",
                                "name": domain,
                                "content": server_ip,
                                "proxied": true,
                                "ttl": 1,
                            }))
                            .send()
                            .await;

                        match result {
                            Ok(resp) => {
                                let body = resp.json::<serde_json::Value>().await.ok();
                                let success = body.as_ref().and_then(|b| b.get("success")).and_then(|v| v.as_bool()).unwrap_or(false);
                                if success {
                                    emit("dns", "Creating DNS record", "done", None);
                                    tracing::info!("Auto-DNS: created A record {domain} → {server_ip}");
                                } else {
                                    let err_msg = body.as_ref()
                                        .and_then(|b| b.get("errors"))
                                        .and_then(|e| e.as_array())
                                        .and_then(|a| a.first())
                                        .and_then(|e| e.get("message"))
                                        .and_then(|m| m.as_str())
                                        .unwrap_or("Unknown error");
                                    emit("dns", "Creating DNS record", "error",
                                        Some(format!("DNS failed: {err_msg} — create manually")));
                                    tracing::warn!("Auto-DNS failed for {domain}: {err_msg}");
                                }
                            }
                            Err(e) => {
                                emit("dns", "Creating DNS record", "error",
                                    Some(format!("DNS API error: {e} — create manually")));
                            }
                        }
                    }
                }
                else if provider == "powerdns" {
                    // Get PowerDNS settings
                    let pdns: Vec<(String, String)> = sqlx::query_as(
                        "SELECT key, value FROM settings WHERE key IN ('pdns_api_url', 'pdns_api_key')"
                    ).fetch_all(&db).await.unwrap_or_default();
                    let pdns_url = pdns.iter().find(|(k,_)| k == "pdns_api_url").map(|(_,v)| v.clone());
                    let pdns_key_enc = pdns.iter().find(|(k,_)| k == "pdns_api_key").map(|(_,v)| v.clone());

                    if let (Some(url), Some(key_enc)) = (pdns_url, pdns_key_enc) {
                        let key = crate::services::secrets_crypto::decrypt_credential_from_env(&key_enc);
                        let client = reqwest::Client::new();
                        let zone_fqdn = if parent_domain.ends_with('.') { parent_domain.clone() } else { format!("{parent_domain}.") };

                        let result = client
                            .patch(&format!("{url}/api/v1/servers/localhost/zones/{zone_fqdn}"))
                            .header("X-API-Key", &key)
                            .json(&serde_json::json!({
                                "rrsets": [{
                                    "name": format!("{domain}."),
                                    "type": "A",
                                    "ttl": 300,
                                    "changetype": "REPLACE",
                                    "records": [{ "content": server_ip, "disabled": false }]
                                }]
                            }))
                            .send()
                            .await;

                        match result {
                            Ok(resp) if resp.status().is_success() => {
                                emit("dns", "Creating DNS record", "done", None);
                                tracing::info!("Auto-DNS (PowerDNS): created A record {domain} → {server_ip}");
                            }
                            Ok(resp) => {
                                let text = resp.text().await.unwrap_or_default();
                                emit("dns", "Creating DNS record", "error",
                                    Some(format!("PowerDNS error: {text} — create manually")));
                            }
                            Err(e) => {
                                emit("dns", "Creating DNS record", "error",
                                    Some(format!("PowerDNS API error: {e} — create manually")));
                            }
                        }
                    } else {
                        emit("dns", "Creating DNS record", "error",
                            Some("PowerDNS not configured — create record manually".into()));
                    }
                }
            } else {
                emit("dns", "Creating DNS record", "error",
                    Some(format!("No DNS zone found for {parent_domain} — create record manually")));
            }
        }

        // Step 2: Pull image + deploy container (+ proxy + SSL handled by agent)
        emit("pull", "Pulling Docker image", "in_progress", None);

        match agent.post_long("/apps/deploy", Some(agent_body), crate::services::agent::BACKUP_OP_TIMEOUT_SECS).await {
            Ok(result) => {
                emit("pull", "Pulling Docker image", "done", None);
                emit("start", "Starting container", "done", None);

                // Check if proxy/SSL were set up
                if deploy_domain.is_some() {
                    let has_proxy = result.get("proxy").is_some();
                    let has_ssl = result.get("ssl").and_then(|v| v.as_bool()).unwrap_or(false);
                    if has_proxy {
                        emit("proxy", "Configuring reverse proxy", "done", None);
                    }
                    if has_ssl {
                        emit("ssl", "Provisioning SSL certificate", "done", None);
                    } else if has_proxy {
                        emit("ssl", "SSL certificate", "error",
                            Some("Skipped — can be provisioned later".into()));
                    }
                }

                // Password-protect any TEMPLATE_SIDECAR-backed app once it's
                // live on a domain. The sidecar's docker-socket-proxy
                // correctly restricts WHAT the app can do to the shared
                // host's Docker daemon (deny-by-default ACL), but nothing
                // ever gated WHO can reach the app itself — Dozzle's own
                // real auth needs either a mounted users.yml (bcrypt hash
                // inside, no pure-env-var equivalent — verified against
                // Dozzle's own docs before relying on it) or a forward-proxy
                // header scheme, neither achievable through this template's
                // env_vars alone. nginx auth_basic in front of the domain
                // closes it at the layer DockPanel already controls, reusing
                // the same htpasswd mechanism Sites' own password-protect
                // feature uses (routes/sites.rs::add_password_protect) —
                // called here directly against the agent since a docker app
                // never gets a `sites` row to key that route on.
                //
                // Currently only Dozzle carries a sidecar; extend
                // SIDECAR_TEMPLATES if a future template adds one (see
                // TEMPLATE_SIDECAR in panel/agent/src/services/docker_apps.rs).
                //
                // KNOWN GAP: the generated password is shown once (emitted
                // here + logged to system_logs as a durable backup) with no
                // self-service view/reset UI yet — that's a tracked fast-follow,
                // not a blocker for closing the actual leak.
                const SIDECAR_TEMPLATES: &[&str] = &["dozzle"];
                if SIDECAR_TEMPLATES.contains(&template.as_str()) {
                    if let Some(ref domain) = deploy_domain {
                        let auth_username = "admin";
                        let auth_password: String = {
                            use rand::Rng;
                            let bytes: Vec<u8> = (0..16).map(|_| rand::rng().random::<u8>()).collect();
                            hex::encode(bytes)
                        };
                        match agent.post("/nginx/password-protect", Some(serde_json::json!({
                            "domain": domain, "path": "/",
                            "username": auth_username, "password": auth_password,
                        }))).await {
                            Ok(_) => {
                                let msg = format!(
                                    "Username: {auth_username} — Password: {auth_password} \
                                     (shown once here and logged to System Logs — save it now)"
                                );
                                emit("auth", "Password-protecting the app", "done", Some(msg.clone()));
                                crate::services::system_log::log_event(
                                    &db, "warning", "api",
                                    &format!("Auto-generated password protection for {app_name} ({domain})"),
                                    Some(&msg),
                                ).await;
                            }
                            Err(e) => {
                                emit("auth", "Password-protecting the app", "error", Some(format!(
                                    "Could not password-protect this app: {e} — it is reachable \
                                     with NO login until this is fixed by hand"
                                )));
                                tracing::error!(
                                    "Failed to password-protect sidecar app {app_name} ({domain}): {e}"
                                );
                            }
                        }
                    }
                }

                emit("complete", "App deployed", "done", None);

                tracing::info!("App deployed: {} ({}){}", app_name, template,
                    deploy_domain.as_ref().map(|d| format!(" → {d}")).unwrap_or_default());
                activity::log_activity(
                    &db, user_id, &email, "app.deploy",
                    Some("app"), Some(&app_name), Some(&template), None, key_id,
                ).await;

                crate::services::extensions::fire_event(&db, "app.deployed", serde_json::json!({
                    "name": app_name, "domain": deploy_domain,
                }));

                // Give the domain an owner row so SSL renewal can find it —
                // see migration 20260905180000_docker_app_ssl_domains.sql for
                // why this table exists and what it deliberately does not do.
                // Written regardless of `tls.mode` (mirrors `docker_stacks`'
                // own INSERT), so the renewal fallback can see a `none`/
                // `provided` app and correctly decline to touch it instead of
                // reading it as "never deployed".
                if let Some(ref domain) = deploy_domain {
                    let _ = sqlx::query(
                        "INSERT INTO docker_app_domains \
                         (user_id, server_id, app_name, domain, ssl_email, tls_mode) \
                         VALUES ($1, $2, $3, $4, $5, $6) \
                         ON CONFLICT (server_id, domain) DO UPDATE SET \
                           user_id = EXCLUDED.user_id, app_name = EXCLUDED.app_name, \
                           ssl_email = EXCLUDED.ssl_email, tls_mode = EXCLUDED.tls_mode, \
                           updated_at = NOW()",
                    )
                    .bind(user_id)
                    .bind(server_id)
                    .bind(&app_name)
                    .bind(domain)
                    .bind(deploy_ssl_email.as_deref())
                    .bind(tls.mode)
                    .execute(&db)
                    .await;
                }

                // Seed container_sleep_config's gpu_enabled the moment it's
                // knowable. Nothing else in the panel records whether a
                // container was deployed with GPU passthrough — `deploy_app`'s
                // own DeviceRequest is written straight into Docker's HostConfig
                // and never echoed back by `/apps` — so without this the column
                // stays permanently false and auto_sleep_idle_containers cannot
                // tell a GPU workload from an idle web app. auto_sleep_enabled
                // and sleep_after_minutes are deliberately NOT in the UPDATE SET:
                // an admin's own choice made through the sleep-settings screen
                // (or the column defaults on a fresh row) must survive a
                // redeploy the sleeper hasn't seen yet.
                if let Some(new_container_id) = result.get("container_id").and_then(|v| v.as_str()) {
                    let _ = sqlx::query(
                        "INSERT INTO container_sleep_config \
                             (container_id, container_name, domain, gpu_enabled, auto_sleep_enabled, sleep_after_minutes, last_activity_at, server_id) \
                         VALUES ($1, $2, $3, $4, false, 30, NOW(), $5) \
                         ON CONFLICT (container_id) DO UPDATE SET \
                             gpu_enabled = $4, container_name = $2, domain = $3, server_id = $5, updated_at = NOW()",
                    )
                    .bind(new_container_id)
                    .bind(&app_name)
                    .bind(&deploy_domain)
                    .bind(deploy_gpu_enabled)
                    .bind(dns_server_id)
                    .execute(&db)
                    .await;
                }

                // GAP 12: Auto-create monitor for Docker app with domain
                if let Some(ref domain) = deploy_domain {
                    // Monitor the scheme this deploy actually produced. The agent
                    // reports `ssl` only when it provisioned a certificate — the
                    // same value the "SSL certificate" step above was emitted
                    // from — so a deploy that just told the operator SSL was
                    // skipped no longer gets a monitor that can only ever fail.
                    let scheme = if result.get("ssl").and_then(|v| v.as_bool()).unwrap_or(false) {
                        "https"
                    } else {
                        "http"
                    };
                    let url = format!("{scheme}://{domain}");
                    let _ = sqlx::query(
                        "INSERT INTO monitors (user_id, url, name, check_interval, status, enabled, monitor_type) \
                         VALUES ($1, $2, $3, 60, 'pending', TRUE, 'http') ON CONFLICT DO NOTHING"
                    )
                    .bind(user_id).bind(&url).bind(&format!("{app_name} ({domain})"))
                    .execute(&db).await;

                    // Auto-create status page component
                    let _ = sqlx::query(
                        "INSERT INTO status_page_components (user_id, name, description, group_name) \
                         SELECT $1, $2, $3, 'Docker Apps' WHERE EXISTS (SELECT 1 FROM status_page_config WHERE user_id = $1 AND enabled = TRUE)"
                    )
                    .bind(user_id).bind(&app_name)
                    .bind(format!("Docker app: {app_name}"))
                    .execute(&db).await;
                }
            }
            Err(e) => {
                // The deploy door had the defect the update door was repaired for in
                // v2.117.0, 480 lines below: this one arm catches every way a deploy
                // can fail — the image refusing to resolve, the container refusing to
                // create or start, the proxy, the volume ownership repair — and filed
                // all of them under the step that pulls the image. An operator whose
                // container would not start was told the pull had failed and went to
                // audit a registry that had answered perfectly.
                //
                // Same shape as the fix there: resolve the pull step honestly rather
                // than asserting an outcome for it, and report the failure on a step
                // that names no phase. The agent's own message already says what
                // happened; classifying it here would mean matching on the wording of
                // another process's error strings.
                emit("pull", "Pulling Docker image", "pending", None);
                emit("deploy", "Deploying app", "error", Some(format!("{e}")));
                emit("complete", "Deploy failed", "error", None);
                tracing::error!("App deploy failed: {} ({}): {e}", app_name, template);

                crate::services::system_log::log_event(
                    &db,
                    "error",
                    "api",
                    &format!("App deploy failed: {} ({})", app_name, template),
                    Some(&e.to_string()),
                ).await;
            }
        }

        tokio::time::sleep(Duration::from_secs(30)).await;
        logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&deploy_id);
    });

    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({
        "deploy_id": deploy_id,
        "message": "Deployment started",
    }))))
}

// ── Deploy preflight (the guidance layer's Docker-apps vertical) ────────────

/// The prefix the agent adds when it names an app's container
/// (`docker_apps::deploy`: `format!("dockpanel-app-{name}")`).
const CONTAINER_NAME_PREFIX: &str = "dockpanel-app-";

#[derive(serde::Deserialize)]
pub struct AppPreflightQuery {
    pub template_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    /// Names of env vars the form currently has a non-empty value for. Only the
    /// NAMES travel: a preflight that ran as the user typed a database password
    /// would put that password in a query string, the access log and the browser
    /// history. The check only needs to know which fields are filled.
    #[serde(default)]
    pub filled_env: String,
}

/// Gather everything the app checks need, in as few agent round-trips as
/// possible, and never let a missing fact become a refusal.
async fn gather_app_facts(
    db: &sqlx::PgPool,
    agent: &crate::services::agent::AgentHandle,
    server_id: uuid::Uuid,
    port: u16,
) -> crate::services::prerequisites::apps::HostFacts {
    use crate::services::prerequisites::apps::{HostFacts, PortHolder};

    let mut facts = HostFacts::default();

    // Containers DockPanel manages: their names and published ports.
    //
    // The agent reports the CONTAINER name, which carries the `dockpanel-app-`
    // prefix the deploy adds (`dockpanel-app-pg-ok`), while the user types the
    // bare app name (`pg-ok`). Comparing the two directly makes the collision
    // check permanently inert — it was, until a fresh box showed a duplicate name
    // reported as available. Strip the prefix so both the comparison and the
    // "taken by" sentence speak the user's names.
    if let Ok(apps) = agent.get("/apps").await {
        if let Some(arr) = apps.as_array() {
            for app in arr {
                if let Some(raw) = app.get("name").and_then(|v| v.as_str()) {
                    let name = raw.strip_prefix(CONTAINER_NAME_PREFIX).unwrap_or(raw);
                    facts.taken_names.push(name.to_string());
                    if let Some(p) = app.get("port").and_then(|v| v.as_u64()) {
                        facts.used_ports.push(PortHolder {
                            port: p as u16,
                            description: format!("the app `{name}`"),
                        });
                    }
                }
            }
        }
    }

    // Sites that proxy to a local port hold one too — but only on the host these
    // facts describe. The read was fleet-wide, so a port occupied by a site on
    // another machine was reported as taken here: the preflight refused a free
    // port, and did so more often the larger the fleet grew. "Which ports are in
    // use" is a question about ONE box.
    let site_ports: Vec<(Option<i32>, String)> = sqlx::query_as(
        "SELECT proxy_port, domain FROM sites WHERE proxy_port IS NOT NULL AND server_id = $1",
    )
    .bind(server_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (p, domain) in site_ports {
        if let Some(p) = p {
            if p > 0 && p <= u16::MAX as i32 {
                facts.used_ports.push(PortHolder {
                    port: p as u16,
                    description: format!("the site {domain}"),
                });
            }
        }
    }

    if let Ok(info) = agent.get("/system/info").await {
        facts.mem_total_mb = info.get("mem_total_mb").and_then(|v| v.as_u64());
        facts.mem_used_mb = info.get("mem_used_mb").and_then(|v| v.as_u64());
    }

    // The host's own verdict on the port. An agent older than v2.29.0 has no
    // such route, so this stays `None` and the check degrades to `unknown` —
    // a fleet member we can't interrogate must not be a fleet member we refuse.
    if port > 0 {
        facts.port_probe_free = agent
            .get(&format!("/system/port-check?port={port}"))
            .await
            .ok()
            .and_then(|v| v.get("free").and_then(|f| f.as_bool()));
    }

    facts
}

/// Read a template's declared env vars from the agent's template catalogue.
async fn template_env_specs(
    agent: &crate::services::agent::AgentHandle,
    template_id: &str,
) -> Vec<crate::services::prerequisites::apps::AppEnvSpec> {
    use crate::services::prerequisites::apps::AppEnvSpec;

    let Ok(templates) = agent.get("/apps/templates").await else {
        return Vec::new();
    };

    templates
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|t| t.get("id").and_then(|v| v.as_str()) == Some(template_id))
        })
        .and_then(|t| t.get("env_vars"))
        .and_then(|v| v.as_array())
        .map(|vars| {
            vars.iter()
                .map(|v| {
                    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                    let b = |k: &str| v.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
                    AppEnvSpec {
                        name: s("name"),
                        label: {
                            let l = s("label");
                            if l.is_empty() { s("name") } else { l }
                        },
                        default: s("default"),
                        required: b("required"),
                        secret: b("secret"),
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Build the intent the checks evaluate.
///
/// `filled_env` carries only the NAMES of fields the form has values for, so
/// `check_required_env` sees a placeholder rather than the secret itself. The
/// check only ever tests emptiness.
fn intent_from_query(q: &AppPreflightQuery) -> crate::services::prerequisites::apps::AppDeployIntent {
    crate::services::prerequisites::apps::AppDeployIntent {
        template_id: q.template_id.clone(),
        name: q.name.clone(),
        port: q.port,
        env: q
            .filled_env
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_string(), "set".to_string()))
            .collect(),
        memory_mb: q.memory_mb,
    }
}

/// GET /api/apps/preflight — Evaluate the prerequisites for an intended deploy.
///
/// Called as the deploy form is filled in, so that the conditions which would
/// otherwise surface as `Deploy failed: …` several minutes into an image pull are
/// visible while they are still cheap to fix.
pub async fn preflight(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    axum::extract::Query(q): axum::extract::Query<AppPreflightQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let intent = intent_from_query(&q);
    let specs = template_env_specs(&agent, &q.template_id).await;
    let facts = gather_app_facts(&state.db, &agent, server_id, q.port).await;

    let results = crate::services::prerequisites::apps::evaluate(&intent, &specs, &facts);
    let blocked = crate::services::prerequisites::first_blocker(&results).is_some();

    Ok(Json(serde_json::json!({ "checks": results, "blocked": blocked })))
}

/// GET /api/apps/deploy/{deploy_id}/log — SSE stream of deploy progress.
pub async fn deploy_log(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(deploy_id): Path<Uuid>,
) -> Result<Sse<impl futures::Stream<Item = Result<Event, axum::BoxError>>>, ApiError> {
    // The admin exemption is gone. This map is one keyspace shared with site
    // provisioning, whose stream carries a generated CMS password, and `/api/sites`
    // is user_id-scoped — so "has the admin role" was never a licence to read
    // another tenant's log through here.
    let (snapshot, rx) = crate::helpers::open_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        deploy_id,
        claims.sub,
        "No active deploy",
    )?;

    let snapshot_stream = futures::stream::iter(
        snapshot.into_iter().map(|step| {
            let data = serde_json::to_string(&step).unwrap_or_default();
            Ok(Event::default().data(data))
        }),
    );

    let live_stream = BroadcastStream::new(rx).filter_map(|result| async {
        match result {
            Ok(step) => {
                let data = serde_json::to_string(&step).ok()?;
                Some(Ok(Event::default().data(data)))
            }
            Err(_) => None,
        }
    });

    // The underlying channel closes (and this stream ends) once the deploy
    // finishes and its map entry is dropped — but a deploy in progress at
    // shutdown time can still run well past the graceful-drain window, so
    // race it against the panel's own shutdown signal too.
    Ok(
        Sse::new(
            snapshot_stream
                .chain(live_stream)
                .take_until(crate::helpers::shutdown_signal_fut(&state)),
        )
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping")),
    )
}

/// GET /api/apps — List deployed Docker apps.
pub async fn list_apps(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let mut result = agent
        .get("/apps")
        .await
        .map_err(|e| agent_error("Docker apps", e))?;

    // Annotate each container with WHY it is stopped, if the panel stopped it.
    //
    // Carried on this already-server-scoped payload rather than exposed as its
    // own endpoint: `container_expected_stops` is keyed by server, and a
    // separate global listing would have to be scoped from scratch. Without it
    // the Apps page calls every stopped container "crashed" — including the ones
    // the panel itself stopped — and after this release that page is the only
    // surface still speaking about them.
    let reasons = expected_stops::reasons_on_server(&state.db, server_id).await;
    if !reasons.is_empty() {
        if let Some(arr) = result.as_array_mut() {
            for app in arr.iter_mut() {
                let name = app
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some((_, reason, actor_email)) = reasons.iter().find(|(n, _, _)| *n == name) {
                    if let Some(obj) = app.as_object_mut() {
                        obj.insert(
                            "expected_stop_reason".to_string(),
                            serde_json::Value::String(reason.clone()),
                        );
                        if let Some(email) = actor_email {
                            obj.insert(
                                "expected_stop_by".to_string(),
                                serde_json::Value::String(email.clone()),
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(Json(result))
}

/// Resolve a caller-supplied container id to the name the agent reports.
///
/// `is_valid_container_id` accepts any 1-64 character hex string and Docker
/// resolves an id PREFIX, so `POST /api/apps/1a2b3c4d5e6f/stop` — the short form
/// `docker ps` prints — stops the container and returns 200. The alert engine
/// keys on the full name the agent reports, so writing the caller's string would
/// record a row nothing can ever match.
///
/// Returns `None` when the container is not in the listing, and the caller then
/// records nothing: a MISSING expectation costs one spurious alert, a MIS-KEYED
/// one costs permanent silence for that container.
async fn resolve_container_name(
    agent: &crate::services::agent::AgentHandle,
    container_id: &str,
) -> Option<String> {
    let apps = agent.get("/apps").await.ok()?;
    let arr = apps.as_array()?;

    // An exact id wins outright. Otherwise collect every prefix match and accept
    // it only if it is UNIQUE — an ambiguous prefix must resolve to nothing
    // rather than to whichever container happens to be listed first.
    let mut prefix_hits: Vec<&str> = Vec::new();
    for app in arr {
        let Some(id) = app.get("container_id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(name) = app.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if id == container_id {
            return Some(name.to_string());
        }
        if id.starts_with(container_id) {
            prefix_hits.push(name);
        }
    }

    match prefix_hits.as_slice() {
        [only] => Some((*only).to_string()),
        _ => None,
    }
}

/// POST /api/apps/{container_id}/stop — Stop an app.
pub async fn stop_app(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let agent_path = format!("/apps/{}/stop", container_id);
    agent
        .post(&agent_path, None)
        .await
        .map_err(|e| agent_error("Container stop", e))?;

    // Recorded only AFTER the stop succeeds. Recording it first and having the
    // agent refuse would mark a container that is still running as expectedly
    // stopped, and its next genuine crash would be suppressed.
    if let Some(name) = resolve_container_name(&agent, &container_id).await {
        expected_stops::record(
            &state.db,
            server_id,
            &name,
            expected_stops::REASON_OPERATOR_STOP,
            Some(&claims.email),
        )
        .await;
        expected_stops::resolve_open_container_down(&state.db, server_id, &name).await;
    }

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container.stop",
        Some("container"), Some(&container_id), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/apps/{container_id}/start — Start an app.
pub async fn start_app(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let agent_path = format!("/apps/{}/start", container_id);
    agent
        .post(&agent_path, None)
        .await
        .map_err(|e| agent_error("Container start", e))?;

    // Immediacy only — the alert engine clears this from its own observation
    // within a sweep either way. Doing it here as well means the Apps page stops
    // calling the container "stopped intentionally" the moment it is started,
    // rather than up to two minutes later.
    if let Some(name) = resolve_container_name(&agent, &container_id).await {
        expected_stops::clear(&state.db, server_id, &name).await;
    }

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container.start",
        Some("container"), Some(&container_id), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/apps/{container_id}/restart — Restart an app.
pub async fn restart_app(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let agent_path = format!("/apps/{}/restart", container_id);
    agent
        .post(&agent_path, None)
        .await
        .map_err(|e| agent_error("Container restart", e))?;

    if let Some(name) = resolve_container_name(&agent, &container_id).await {
        expected_stops::clear(&state.db, server_id, &name).await;
    }

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container.restart",
        Some("container"), Some(&container_id), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /api/apps/{container_id}/logs — Get app logs.
pub async fn app_logs(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let agent_path = format!("/apps/{}/logs", container_id);
    let result = agent
        .get(&agent_path)
        .await
        .map_err(|e| agent_error("Container logs", e))?;

    Ok(Json(result))
}

/// POST /api/apps/{container_id}/update — Pull latest image and recreate container (async with SSE).
pub async fn update_app(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let deploy_id = Uuid::new_v4();

    crate::helpers::register_provision_log(
        &state.provision_logs,
        &state.deploy_owners,
        deploy_id,
        claims.sub,
        32,
    );

    let logs = state.provision_logs.clone();
    let agent = agent.clone();
    let db = state.db.clone();
    let user_id = claims.sub;
    let email = claims.email.clone();
    let cid = container_id.clone();
    let key_id = claims.key_id;

    tokio::spawn(async move {
        let emit = |step: &str, label: &str, status: &str, msg: Option<String>| {
            let ev = ProvisionStep {
                step: step.into(), label: label.into(), status: status.into(), message: msg,
            };
            if let Ok(mut map) = logs.lock() {
                if let Some((history, tx, _)) = map.get_mut(&deploy_id) {
                    history.push(ev.clone());
                    let _ = tx.send(ev);
                }
            }
        };

        emit("pull", "Pulling latest image", "in_progress", None);

        // Recorded BEFORE the recreate starts, not after it succeeds (the
        // opposite of stop_app/sleep_container above): the whole point of this
        // call is to interrupt a running container on purpose, via a remove
        // then create the agent performs internally, and the healer's 120s
        // tick must be blind to that gap from the moment it opens — not after,
        // by which point it may already have "healed" a container mid-recreate
        // into a torn `docker cp`. Cleared unconditionally once the call
        // returns, success or failure, or a refused/failed update would leave
        // a container that never actually stopped marked expected-stopped
        // forever, silently suppressing its next genuine crash.
        // [[project_dockpanel_tech_debt_p185]] carry G.
        let container_name = resolve_container_name(&agent, &cid).await;
        if let Some(ref name) = container_name {
            expected_stops::record(
                &db,
                server_id,
                name,
                expected_stops::REASON_RECREATE,
                Some(&email),
            )
            .await;
        }

        let agent_path = format!("/apps/{}/update", cid);
        // `post_long`, not `post`: this call pulls an image AND may copy an app's data out
        // of its writable layer onto a bind mount, neither of which fits a 60s budget on a
        // modest uplink. On the plain verb a slow-but-succeeding update reports failure to
        // the operator while completing behind them.
        match agent.post_long(&agent_path, None, 900).await {
            Ok(result) => {
                let blue_green = result
                    .get("blue_green")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let migrated: Vec<String> = result
                    .get("migrated_volumes")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                emit("pull", "Pulling latest image", "done", None);
                if !migrated.is_empty() {
                    emit(
                        "migrate",
                        "Moved app data onto persistent storage",
                        "done",
                        Some(format!(
                            "This app was deployed before DockPanel gave it a persistent \
                             volume, so its data lived inside the container and would have \
                             been lost on this update. It has been copied to durable storage \
                             and will survive future updates: {}",
                            migrated.join(", ")
                        )),
                    );
                }
                let repaired: Vec<String> = result
                    .get("repaired_volumes")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if !repaired.is_empty() {
                    emit(
                        "repair",
                        "Repaired file ownership on the app's data",
                        "done",
                        Some(format!(
                            "DockPanel v2.111.0 to v2.113.1 moved this app's data onto \
                             persistent storage but left every file owned by root, so an app \
                             that does not run as root could not write it — if this one has \
                             been failing to start since it was last updated, that is why. \
                             Ownership has been given back to the account the app runs as: {}",
                            repaired.join(", ")
                        )),
                    );
                }
                if blue_green {
                    emit("health", "Health check passed", "done", None);
                    emit("swap", "Traffic swapped (zero-downtime)", "done", None);
                    emit("cleanup", "Old container removed", "done", None);
                    emit("complete", "App updated (zero-downtime)", "done", None);
                } else {
                    emit("recreate", "Recreating container", "done", None);
                    emit("complete", "App updated", "done", None);
                }
                if let Some(new_id) = result.get("container_id").and_then(|v| v.as_str()) {
                    rekey_sleep_config(&db, &cid, new_id).await;
                }
                activity::log_activity(
                    &db, user_id, &email, "app.update",
                    Some("app"), Some(&cid), None, None, key_id,
                ).await;
                tracing::info!(
                    "App updated{}: {cid}",
                    if blue_green { " (blue-green)" } else { "" }
                );
            }
            Err(e) => {
                // This arm catches every way the update can fail — the image
                // refusing to resolve, the migration aborting, the remove, the
                // create, the start. It used to file all of them under the step
                // that pulls the image, so an operator whose migration aborted
                // was told the pull had failed and went looking at the registry.
                //
                // The agent's message already names what actually happened, so
                // the step only has to stop asserting one it may never have
                // reached. Classifying it here would mean matching on the
                // wording of another process's error strings.
                // v2.117.0 stopped this arm asserting a phase it may never have
                // reached, but left the phase it DID assert running: the pull step
                // was emitted `in_progress` before the agent call above and nothing
                // resolved it on failure, so the operator watched a live spinner sit
                // under a red "Update failed" for ever. `pending` rather than `error`
                // for the same reason the label was dropped — pull, recreate and
                // migrate are one agent call, so the panel genuinely does not know
                // whether the image arrived, and saying so is the honest terminal
                // state. It is also the only one available: an absence arm forbids
                // reporting this step as a pull failure.
                emit("pull", "Pulling latest image", "pending", None);
                emit("update", "Updating app", "error", Some(format!("{e}")));
                emit("complete", "Update failed", "error", None);
                tracing::error!("App update failed: {cid}: {e}");
            }
        }

        // Every exit path above — the call succeeded, or it failed at any
        // point (pull, migrate, remove, create) — reaches here, so this runs
        // regardless. See the record() comment above for why that matters.
        if let Some(ref name) = container_name {
            expected_stops::clear(&db, server_id, name).await;
        }

        tokio::time::sleep(Duration::from_secs(60)).await;
        logs.lock().unwrap_or_else(|e| e.into_inner()).remove(&deploy_id);
    });

    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({
        "deploy_id": deploy_id,
        "message": "Update started",
    }))))
}

/// GET /api/apps/{container_id}/env — Get container environment variables.
pub async fn app_env(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let agent_path = format!("/apps/{}/env", container_id);
    let result = agent
        .get(&agent_path)
        .await
        .map_err(|e| agent_error("Container env", e))?;

    Ok(Json(result))
}

/// PUT /api/apps/{container_id}/env — Update container environment variables.
pub async fn update_env(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    // Same bounds the deploy door has enforced all along (see `deploy`, above).
    // This door never had them because until now the edit dialog could only
    // send back keys the container already had, so the only reachable input was
    // a value the operator typed over an existing one. It can compose arbitrary
    // keys now, which makes the two doors equally reachable and the asymmetry
    // indefensible: without this, PUT /env is the one env door with no length
    // cap, no count cap and no value-size cap.
    if let Some(env) = body.get("env").and_then(|e| e.as_object()) {
        if env.len() > 50 {
            return Err(err(StatusCode::BAD_REQUEST, "Too many environment variables (max 50)"));
        }
        for (key, value) in env {
            if key.is_empty() || key.len() > 255 {
                return Err(err(StatusCode::BAD_REQUEST, "Invalid environment variable name"));
            }
            // Docker splits on the first `=`, so a key containing one silently
            // becomes a different variable than the one the operator named. The
            // deploy door never had to refuse this because its keys came from
            // the catalogue; this one takes them from a text input.
            if key.contains('=') || key.contains('\0') {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "Environment variable name may not contain '=' or a null byte",
                ));
            }
            if value.as_str().is_some_and(|v| v.len() > 4096) {
                return Err(err(StatusCode::BAD_REQUEST, "Environment variable value too large (max 4KB)"));
            }
        }
    }

    // Long verb: saving env recreates the container, and may first copy the app's data
    // out of its writable layer onto a bind mount (#110).
    //
    // Spawned onto its own task, like `update_app` above: the browser holding
    // this request open is proxied through Cloudflare's ~100s origin budget,
    // well inside the 900s this can legitimately take, and if that edge cuts
    // the connection the resulting drop must not cancel the agent call
    // mid-recreate. The task outlives this handler; the response is simply
    // never written if nothing is left to write it to.
    let agent = agent.clone();
    let db = state.db.clone();
    let user_id = claims.sub;
    let email = claims.email.clone();
    let cid = container_id.clone();
    let key_id = claims.key_id;
    let result = tokio::spawn(async move {
        // Recorded BEFORE the recreate starts and cleared unconditionally
        // once the call returns, same reasoning as `update_app` above — the
        // healer's 120s tick must be blind to the recreate's own gap from the
        // moment it opens, and a row left behind after a refused/failed call
        // would suppress this container's next genuine crash forever.
        // [[project_dockpanel_tech_debt_p185]] carry G.
        let container_name = resolve_container_name(&agent, &cid).await;
        if let Some(ref name) = container_name {
            expected_stops::record(
                &db,
                server_id,
                name,
                expected_stops::REASON_RECREATE,
                Some(&email),
            )
            .await;
        }

        let outcome = agent.put_long(&format!("/apps/{cid}/env"), body, 900).await;
        if let Some(ref name) = container_name {
            expected_stops::clear(&db, server_id, name).await;
        }
        let result = outcome.map_err(|e| agent_error("Update env", e))?;

        if let Some(new_id) = result.get("container_id").and_then(|v| v.as_str()) {
            rekey_sleep_config(&db, &cid, new_id).await;
        }
        activity::log_activity(
            &db, user_id, &email, "app.update_env",
            Some("app"), Some(&cid), None, None, key_id,
        )
        .await;
        Ok::<_, ApiError>(result)
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Update env task panicked: {e}")))??;
    Ok(Json(result))
}

/// GET /api/apps/{container_id}/stats — Get container resource stats.
pub async fn container_stats(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .get(&format!("/apps/{container_id}/stats"))
        .await
        .map_err(|e| agent_error("Container stats", e))?;
    Ok(Json(result))
}

/// PUT /api/apps/{container_id}/image — Change Docker app image tag.
pub async fn update_image(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let image = body.get("image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();

    if image.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "image is required (e.g., postgres:17)"));
    }

    // Validate image format: allow alphanumeric, dots, dashes, slashes, colons, underscores
    if image.len() > 256 || image.contains(' ') || image.contains('\0') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid image format"));
    }

    // The operator is naming an image to run, which is what the deploy gate
    // exists to judge — the same question `POST /api/apps/deploy` asks, about
    // the same host. Unlike `update_app` below, this is not a re-pull of the
    // reference already running, so the stored scan is a scan of the image
    // being INTRODUCED and gating on it is sound.
    crate::routes::image_scans::preflight_gate_image(&state.db, server_id, &agent, image).await?;
    enforce_allowed_images(&state.db, claims.sub, &[image.to_string()]).await?;

    // Long verb: this pulls an image and recreates the container, and may first copy the
    // app's data out of its writable layer onto a bind mount (#110).
    //
    // Spawned onto its own task, like `update_env` above: this is another
    // recreate-shaped call sitting behind a browser connection Cloudflare will
    // cut at ~100s, well inside the 900s budget — the drop must not cancel it
    // mid-recreate.
    let image = image.to_string();
    let agent = agent.clone();
    let db = state.db.clone();
    let user_id = claims.sub;
    let email = claims.email.clone();
    let cid = container_id.clone();
    let key_id = claims.key_id;
    let result = tokio::spawn(async move {
        // Recorded BEFORE the recreate starts and cleared unconditionally
        // once the call returns, same reasoning as `update_app`/`update_env`
        // above. [[project_dockpanel_tech_debt_p185]] carry G.
        let container_name = resolve_container_name(&agent, &cid).await;
        if let Some(ref name) = container_name {
            expected_stops::record(
                &db,
                server_id,
                name,
                expected_stops::REASON_RECREATE,
                Some(&email),
            )
            .await;
        }

        let outcome = agent
            .post_long(
                &format!("/apps/{cid}/change-image"),
                Some(serde_json::json!({ "image": image })),
                900,
            )
            .await;
        if let Some(ref name) = container_name {
            expected_stops::clear(&db, server_id, name).await;
        }
        let result = outcome.map_err(|e| agent_error("Change image", e))?;

        if let Some(new_id) = result.get("container_id").and_then(|v| v.as_str()) {
            rekey_sleep_config(&db, &cid, new_id).await;
        }

        activity::log_activity(
            &db, user_id, &email, "app.change_image",
            Some("app"), Some(&cid), Some(&image), None, key_id,
        ).await;

        tracing::info!("App image changed: {cid} → {image}");
        Ok::<_, ApiError>(result)
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, &format!("Change image task panicked: {e}")))??;

    Ok(Json(result))
}

/// PUT /api/apps/{container_id}/limits — Update CPU/memory limits on a running container.
pub async fn update_limits(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let memory_mb = body.get("memory_mb").and_then(|v| v.as_u64());
    let cpu_percent = body.get("cpu_percent").and_then(|v| v.as_u64());

    if memory_mb.is_none() && cpu_percent.is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "At least one of memory_mb or cpu_percent is required"));
    }

    if let Some(mem) = memory_mb {
        if mem < 4 || mem > 65536 {
            return Err(err(StatusCode::BAD_REQUEST, "memory_mb must be between 4 and 65536"));
        }
    }

    if let Some(cpu) = cpu_percent {
        if cpu == 0 || cpu > 10000 {
            return Err(err(StatusCode::BAD_REQUEST, "cpu_percent must be between 1 and 10000"));
        }
    }

    let result = agent
        .post(
            &format!("/apps/{container_id}/update-limits"),
            Some(serde_json::json!({
                "memory_mb": memory_mb,
                "cpu_percent": cpu_percent,
            })),
        )
        .await
        .map_err(|e| agent_error("Update limits", e))?;

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.update_limits",
        Some("app"), Some(&container_id), None, None, claims.key_id,
    ).await;

    tracing::info!("App limits updated: {container_id} (mem: {:?}MB, cpu: {:?}%)", memory_mb, cpu_percent);
    Ok(Json(result))
}

/// GET /api/apps/{container_id}/shell-info — Get shell availability.
///
/// Gated on the lockdown for the same reason the exec below is: the agent
/// answers this by running `docker exec <id> which bash` inside the container,
/// so it is command execution on the host, and it is the step the Apps console
/// takes immediately before opening a shell. Closing the exec and leaving its
/// own probe open would be hardening that stops one step short.
pub async fn shell_info(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if crate::routes::terminal::terminals_locked_down(&state.db).await {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "System is in lockdown mode. Container shell access is disabled until \
             an administrator unlocks the panel (Security → Lockdown).",
        ));
    }

    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .get(&format!("/apps/{container_id}/shell-info"))
        .await
        .map_err(|e| agent_error("Shell info", e))?;
    Ok(Json(result))
}

/// POST /api/apps/{container_id}/exec — Execute a command inside a container.
///
/// The panel has two surfaces that hand an operator a live shell, and until
/// v2.110.0 the lockdown only closed one of them. The Terminal page is refused
/// at three doors; this one — the Apps console, which posts an arbitrary string
/// the agent runs as `docker exec <id> sh -c <cmd>` — read no lockdown state at
/// all, and could not have: `State` was bound as `_state`, so the handler was
/// structurally incapable of asking. Meanwhile `GET /api/security/lockdown`
/// reported `terminals_blocked: true` to the page, under a comment saying that
/// field exists so "the page and the gate cannot drift apart".
///
/// `require_admin` is not the mitigation it looks like here. A lockdown is
/// declared precisely when an admin session is believed compromised — it is
/// what the suspicious-event threshold detects — so the role gate is the
/// credential the intruder is assumed to hold. The reasoning is the sibling's,
/// written at the terminal mint: refusing one live session on the host while
/// permitting another "would leave the flag half-honoured in the direction that
/// helps an intruder".
///
/// Placed above the role gate for the same reason it is there, and calling the
/// terminal module's own predicate rather than re-deriving it, so this door and
/// the three it joins cannot answer differently.
pub async fn exec_command(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if crate::routes::terminal::terminals_locked_down(&state.db).await {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "System is in lockdown mode. Container shell access is disabled until \
             an administrator unlocks the panel (Security → Lockdown).",
        ));
    }

    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .post(&format!("/apps/{container_id}/exec"), Some(body))
        .await
        .map_err(|e| agent_error("Container exec", e))?;
    Ok(Json(result))
}

// ─── Ollama Model Management ────────────────────────────────────────────

/// GET /api/apps/{container_id}/ollama/models — List models in an Ollama container.
pub async fn ollama_list_models(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .get(&format!("/apps/{container_id}/ollama/models"))
        .await
        .map_err(|e| agent_error("Ollama list models", e))?;
    Ok(Json(result))
}

/// GET /api/apps/{container_id}/ollama/pull — State of the latest model pull.
pub async fn ollama_pull_status(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .get(&format!("/apps/{container_id}/ollama/pull"))
        .await
        .map_err(|e| agent_error("Ollama pull status", e))?;
    Ok(Json(result))
}

/// POST /api/apps/{container_id}/ollama/pull — Start pulling a model into an Ollama container
/// (the agent answers at once; the browser polls the GET above).
pub async fn ollama_pull_model(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .post(&format!("/apps/{container_id}/ollama/pull"), Some(body))
        .await
        .map_err(|e| agent_error("Ollama pull model", e))?;
    Ok(Json(result))
}

/// POST /api/apps/{container_id}/ollama/delete — Delete a model from an Ollama container.
pub async fn ollama_delete_model(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .post(&format!("/apps/{container_id}/ollama/delete"), Some(body))
        .await
        .map_err(|e| agent_error("Ollama delete model", e))?;
    Ok(Json(result))
}

/// GET /api/apps/{container_id}/volumes — Get volume info and sizes.
pub async fn container_volumes(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .get(&format!("/apps/{container_id}/volumes"))
        .await
        .map_err(|e| agent_error("Container volumes", e))?;
    Ok(Json(result))
}

/// POST /api/apps/registry-login — Login to a private Docker registry.
pub async fn registry_login(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .post("/apps/registry-login", Some(body))
        .await
        .map_err(|e| agent_error("Registry login", e))?;
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db,
        claims.sub,
        &claims.email,
        "app.registry_login",
        Some("registry"),
        None,
        None,
        ip.as_deref(),
        claims.key_id,
    )
    .await;
    crate::services::security_hardening::audit_log(
        &state.db,
        "app.registry_login",
        Some(&claims.email),
        ip.as_deref(),
        Some("registry"),
        None,
        None,
        None,
        "warning",
        claims.key_id,
    )
    .await;
    Ok(Json(result))
}

/// GET /api/apps/registries — List configured registries.
pub async fn list_registries(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .get("/apps/registries")
        .await
        .map_err(|e| agent_error("List registries", e))?;
    Ok(Json(result))
}

/// POST /api/apps/registry-logout — Logout from a registry.
pub async fn registry_logout(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .post("/apps/registry-logout", Some(body))
        .await
        .map_err(|e| agent_error("Registry logout", e))?;
    Ok(Json(result))
}

/// GET /api/apps/images — List Docker images.
pub async fn list_images(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .get("/apps/images")
        .await
        .map_err(|e| agent_error("Docker images", e))?;
    Ok(Json(result))
}

/// POST /api/apps/images/prune — Remove unused Docker images.
pub async fn prune_images(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .post("/apps/images/prune", None)
        .await
        .map_err(|e| agent_error("Prune images", e))?;
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.prune_images",
        Some("docker"), None, None, None, claims.key_id,
    ).await;
    Ok(Json(result))
}

/// DELETE /api/apps/images/{id} — Remove a specific Docker image.
pub async fn remove_image(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .delete(&format!("/apps/images/{id}"))
        .await
        .map_err(|e| agent_error("Remove image", e))?;
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.remove_image",
        Some("docker"), Some(&id), None, None, claims.key_id,
    ).await;
    Ok(Json(result))
}

/// POST /api/apps/{container_id}/snapshot — Commit container to image.
pub async fn snapshot_container(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }
    let result = agent
        .post(&format!("/apps/{container_id}/snapshot"), Some(body))
        .await
        .map_err(|e| agent_error("Container snapshot", e))?;
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.snapshot",
        Some("app"), Some(&container_id), None, None, claims.key_id,
    ).await;
    Ok(Json(result))
}

/// POST /api/apps/compose/validate — Validate compose YAML with detailed feedback.
pub async fn compose_validate(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let yaml = body["yaml"]
        .as_str()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing 'yaml' field"))?;

    if yaml.len() > 65536 {
        return Err(err(StatusCode::BAD_REQUEST, "YAML too large (max 64KB)"));
    }

    let result = agent
        .post("/apps/compose/validate", Some(serde_json::json!({ "yaml": yaml })))
        .await
        .map_err(|e| agent_error("Compose validate", e))?;

    Ok(Json(result))
}

/// POST /api/apps/compose/parse — Parse docker-compose.yml and preview services.
pub async fn compose_parse(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let yaml = body["yaml"]
        .as_str()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing 'yaml' field"))?;

    if yaml.len() > 65536 {
        return Err(err(StatusCode::BAD_REQUEST, "YAML too large (max 64KB)"));
    }

    let result = agent
        .post("/apps/compose/parse", Some(serde_json::json!({ "yaml": yaml })))
        .await
        .map_err(|e| agent_error("Compose parse", e))?;

    Ok(Json(result))
}

/// POST /api/apps/compose/deploy — Deploy services from docker-compose.yml.
pub async fn compose_deploy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_admin(&claims.role)?;

    let yaml = body["yaml"]
        .as_str()
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "Missing 'yaml' field"))?;

    if yaml.len() > 65536 {
        return Err(err(StatusCode::BAD_REQUEST, "YAML too large (max 64KB)"));
    }

    // Validate Compose YAML for container escape vectors
    super::validate_compose_yaml(yaml)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;

    // A compose file is a list of images to run, so the deploy gate applies to
    // every one of them. Refused here, before the agent is asked to do anything.
    let images = super::compose_images(yaml);
    enforce_allowed_images(&state.db, claims.sub, &images).await?;
    for image in images {
        crate::routes::image_scans::preflight_gate_image(&state.db, _server_id, &agent, &image)
            .await?;
    }

    // Same wait as a stack's deploy: the agent pulls image after image (300s each) and
    // the plain 60s `post` reported a failure for a deploy that went on to succeed.
    let result = match super::stacks::post_within_request(&agent, "/apps/compose/deploy", Some(serde_json::json!({ "yaml": yaml }))).await {
        Some(r) => r.map_err(|e| agent_error("Docker deploy", e))?,
        None => return Err(super::stacks::stack_still_deploying()),
    };

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.compose_deploy",
        Some("app"), None, Some("compose"), None, claims.key_id,
    ).await;

    Ok((StatusCode::CREATED, Json(result)))
}

/// DELETE /api/apps/{container_id} — Remove a deployed app.
pub async fn remove_app(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    // Resolved BEFORE the removal, because afterwards there is nothing left to
    // inspect: the agent's response carries the domain it freed, never the
    // container's name. A removed container is also never listed again, so the
    // engine's own observation can never clear its expectation — this is the
    // one door that can do it without a window.
    let removed_name = resolve_container_name(&agent, &container_id).await;

    let agent_path = format!("/apps/{}", container_id);
    let result = agent
        .delete(&agent_path)
        .await
        .map_err(|e| agent_error("Container removal", e))?;

    // Only after the removal succeeded. Clearing first and having the agent
    // refuse would un-suppress a container that is still deliberately stopped,
    // and the next sweep would page for it.
    if let Some(ref name) = removed_name {
        expected_stops::clear(&state.db, server_id, name).await;
    }

    // The SSL-renewal ownership row this domain got at deploy must not outlive
    // the app, or a future app reusing the freed domain would inherit a
    // stranger's renewal history (wrong owner, stale tls_mode/ssl_email).
    if let Some(domain_removed) = result.get("domain_removed").and_then(|v| v.as_str()) {
        let _ = sqlx::query(
            "DELETE FROM docker_app_domains WHERE server_id = $1 AND lower(domain) = lower($2)",
        )
        .bind(server_id)
        .bind(domain_removed)
        .execute(&state.db)
        .await;
    }

    // Auto-cleanup DNS record if a domain was removed
    if let Some(domain_removed) = result.get("domain_removed").and_then(|v| v.as_str()) {
        let dns_domain = domain_removed.to_string();
        let dns_db = state.db.clone();
        let dns_user = claims.sub;
        // The host the app was removed FROM. The cleanup below deletes a record
        // only where its content matches this address, so reading the panel's
        // address meant a member's record never matched and outlived the app it
        // pointed at — a dangling A record, which is a takeover surface rather
        // than clutter.
        let dns_server_id = server_id;
        tokio::spawn(async move {
            // Extract parent domain
            let parts: Vec<&str> = dns_domain.splitn(3, '.').collect();
            let parent = if parts.len() >= 3 {
                format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
            } else {
                dns_domain.clone()
            };

            let zone: Option<(String, Option<String>, Option<String>, Option<String>)> = match sqlx::query_as(
                "SELECT provider, cf_zone_id, cf_api_token, cf_api_email FROM dns_zones WHERE domain = $1 AND user_id = $2"
            ).bind(&parent).bind(dns_user).fetch_optional(&dns_db).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("DB error fetching DNS zone for docker app cleanup: {e}");
                    None
                }
            };

            if let Some((provider, cf_zone_id, cf_api_token, cf_api_email)) = zone {
                let Some(server_ip) =
                    crate::helpers::public_ip_for_server(&dns_db, Some(dns_server_id)).await
                else {
                    tracing::warn!("Auto-DNS cleanup: could not resolve the public address of the server {dns_domain} was removed from — leaving the record in place rather than deleting one that may belong to another host");
                    return;
                };

                if provider == "cloudflare" {
                    if let (Some(zid), Some(tok)) = (cf_zone_id, cf_api_token) {
                        let client = reqwest::Client::new();
                        let headers = crate::helpers::cf_headers(&tok, cf_api_email.as_deref());
                        // Find the A record for this domain
                        if let Ok(resp) = client.get(&format!("https://api.cloudflare.com/client/v4/zones/{zid}/dns_records?type=A&name={dns_domain}"))
                            .headers(headers.clone()).send().await {
                            if let Ok(data) = resp.json::<serde_json::Value>().await {
                                if let Some(records) = data.get("result").and_then(|r| r.as_array()) {
                                    for record in records {
                                        if let (Some(rid), Some(content)) = (record.get("id").and_then(|v| v.as_str()), record.get("content").and_then(|v| v.as_str())) {
                                            if content == server_ip {
                                                let _ = client.delete(&format!("https://api.cloudflare.com/client/v4/zones/{zid}/dns_records/{rid}"))
                                                    .headers(headers.clone()).send().await;
                                                tracing::info!("Auto-DNS cleanup: deleted A record for app domain {dns_domain}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if provider == "powerdns" {
                    let pdns: Vec<(String, String)> = sqlx::query_as(
                        "SELECT key, value FROM settings WHERE key IN ('pdns_api_url', 'pdns_api_key')"
                    ).fetch_all(&dns_db).await.unwrap_or_default();
                    let purl = pdns.iter().find(|(k,_)| k == "pdns_api_url").map(|(_,v)| v.clone());
                    let pkey_enc = pdns.iter().find(|(k,_)| k == "pdns_api_key").map(|(_,v)| v.clone());
                    if let (Some(url), Some(key_enc)) = (purl, pkey_enc) {
                        let key = crate::services::secrets_crypto::decrypt_credential_from_env(&key_enc);
                        let zfqdn = if parent.ends_with('.') { parent } else { format!("{parent}.") };
                        let _ = reqwest::Client::new()
                            .patch(&format!("{url}/api/v1/servers/localhost/zones/{zfqdn}"))
                            .header("X-API-Key", &key)
                            .json(&serde_json::json!({"rrsets":[{"name":format!("{dns_domain}."),"type":"A","ttl":300,"changetype":"DELETE","records":[]}]}))
                            .send().await;
                        tracing::info!("Auto-DNS cleanup (PowerDNS): deleted A record for app domain {dns_domain}");
                    }
                }
            }
        });
    }

    tracing::info!("App removed: {}", container_id);
    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "app.remove",
        Some("app"), Some(&container_id), None, ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "app.remove", Some(&claims.email), ip.as_deref(),
        Some("app"), Some(&container_id), None, None, "warning", claims.key_id,
    ).await;

    fire_event(&state.db, "app.removed", serde_json::json!({
        "container_id": container_id,
    }));

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /api/apps/updates — Check all containers for available image updates.
pub async fn check_updates(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent
        .get("/apps/update-check")
        .await
        .map_err(|e| agent_error("Update check", e))?;
    Ok(Json(result))
}

/// GET /api/apps/gpu-info — Get GPU availability information from the server.
pub async fn gpu_info(
    State(_state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(_server_id, agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    let result = agent.get("/apps/gpu-info").await
        .map_err(|e| agent_error("GPU info", e))?;
    Ok(Json(result))
}

// ─── Container Isolation Policies (Admin) ──────────────────────

// A container already carries its owner — `deploy_app` stamps the deploying
// admin's id onto the `dockpanel.user.id` label, and `list_deployed_apps`
// reads it straight back onto `DeployedApp.user_id` for every `/apps`
// response. Nothing about that primitive was missing; two counters below just
// summed the whole array instead of consulting it. A container with no label
// (deployed before this existed, or a malformed one) has no owner here and is
// excluded from every user's count — not folded into anyone's total.
fn app_owner(app: &serde_json::Value) -> Option<Uuid> {
    app.get("user_id")?.as_str().and_then(|s| Uuid::parse_str(s).ok())
}

fn count_owned_by(apps_json: &serde_json::Value, user_id: Uuid) -> usize {
    apps_json
        .as_array()
        .map(|arr| arr.iter().filter(|a| app_owner(a) == Some(user_id)).count())
        .unwrap_or(0)
}

/// One fleet walk producing every online user's container count at once, so a
/// page listing N users' policies does not re-walk the fleet N times. Best
/// effort per host, same posture the display endpoint already documented: an
/// unreachable member undercounts (visible via the returned `unreachable`)
/// rather than blocking the caller or lying about the total.
async fn fleet_usage_by_user(state: &AppState) -> (HashMap<Uuid, usize>, usize, usize, usize) {
    let mut by_user: HashMap<Uuid, usize> = HashMap::new();
    let mut unowned = 0usize;
    let mut unreachable = 0usize;
    let fleet = state.agents.online_fleet().await;
    for member in &fleet {
        match member.agent.get("/apps").await {
            Ok(apps_json) => {
                for app in apps_json.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
                    match app_owner(app) {
                        Some(uid) => *by_user.entry(uid).or_insert(0) += 1,
                        None => unowned += 1,
                    }
                }
            }
            Err(e) => {
                unreachable += 1;
                tracing::warn!(
                    "Container quota: {} did not answer ({e}) — the usage figures are a floor",
                    member.name
                );
            }
        }
    }
    (by_user, fleet.len() - unreachable, unreachable, unowned)
}

#[derive(serde::Deserialize)]
pub struct PolicyRequest {
    pub user_id: Option<Uuid>,
    pub max_containers: Option<i32>,
    pub max_memory_mb: Option<i64>,
    pub max_cpu_percent: Option<i32>,
    // network_isolation removed (s238): the column was written+displayed but read by nothing at
    // deploy — a false security control. Column left dormant in the DB. An unknown JSON field from
    // a stale frontend is ignored by serde. See CHANGELOG 2.15.0.
    pub allowed_images: Option<String>,
}

/// GET /api/container-policies — List all container policies.
pub async fn list_policies(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let policies: Vec<(Uuid, Uuid, i32, i64, i32, Option<String>, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as(
            "SELECT cp.id, cp.user_id, cp.max_containers, cp.max_memory_mb, cp.max_cpu_percent, \
             cp.allowed_images, cp.created_at, cp.updated_at \
             FROM container_policies cp ORDER BY cp.created_at DESC"
        )
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("list container policies", e))?;

    // One fleet walk for every row on this page, instead of one per policy —
    // each entry gets its own count from the SAME snapshot (see
    // fleet_usage_by_user's own comment for the unreachable-server posture).
    let (by_user, servers_counted, servers_unreachable, unowned) = fleet_usage_by_user(&state).await;

    // Also fetch user emails for display
    let items: Vec<serde_json::Value> = {
        let mut result = Vec::with_capacity(policies.len());
        for (id, uid, max_c, max_m, max_cpu, allowed, created, updated) in &policies {
            let email: Option<(String,)> = sqlx::query_as("SELECT email FROM users WHERE id = $1")
                .bind(uid)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
            result.push(serde_json::json!({
                "id": id,
                "user_id": uid,
                "user_email": email.map(|e| e.0),
                "max_containers": max_c,
                "max_memory_mb": max_m,
                "max_cpu_percent": max_cpu,
                "allowed_images": allowed,
                "created_at": created,
                "updated_at": updated,
                "used": by_user.get(uid).copied().unwrap_or(0),
            }));
        }
        result
    };

    Ok(Json(serde_json::json!({
        "policies": items,
        "servers_counted": servers_counted,
        "servers_unreachable": servers_unreachable,
        "unowned_containers": unowned,
    })))
}

/// POST /api/container-policies — Create a container policy for a user.
pub async fn create_policy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    headers: axum::http::HeaderMap,
    Json(body): Json<PolicyRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require_admin(&claims.role)?;

    let user_id = body.user_id.ok_or_else(|| err(StatusCode::BAD_REQUEST, "user_id is required"))?;
    let max_containers = body.max_containers.unwrap_or(10).max(1).min(1000);
    let max_memory = body.max_memory_mb.unwrap_or(4096).max(128).min(1_048_576);
    let max_cpu = body.max_cpu_percent.unwrap_or(400).max(10).min(10000);

    // Validate allowed_images (comma-separated, max 4KB)
    if let Some(ref imgs) = body.allowed_images {
        if imgs.len() > 4096 {
            return Err(err(StatusCode::BAD_REQUEST, "allowed_images too long"));
        }
    }

    // Verify user exists
    let user_exists: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("verify user", e))?;
    if user_exists.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "User not found"));
    }

    let id: (Uuid,) = sqlx::query_as(
        "INSERT INTO container_policies (user_id, max_containers, max_memory_mb, max_cpu_percent, allowed_images) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (user_id) DO UPDATE SET \
         max_containers = EXCLUDED.max_containers, max_memory_mb = EXCLUDED.max_memory_mb, \
         max_cpu_percent = EXCLUDED.max_cpu_percent, \
         allowed_images = EXCLUDED.allowed_images, updated_at = NOW() \
         RETURNING id"
    )
    .bind(user_id)
    .bind(max_containers)
    .bind(max_memory)
    .bind(max_cpu)
    .bind(&body.allowed_images)
    .fetch_one(&state.db)
    .await
    .map_err(|e| internal_error("create container policy", e))?;

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container_policy.created",
        Some("container_policy"), Some(&user_id.to_string()), None, ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "container_policy.created", Some(&claims.email), ip.as_deref(),
        Some("container_policy"), Some(&user_id.to_string()), None, None, "warning", claims.key_id,
    ).await;

    Ok((StatusCode::CREATED, Json(serde_json::json!({ "ok": true, "id": id.0 }))))
}

/// GET /api/container-policies/{user_id} — Get policy for a specific user.
pub async fn get_policy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(user_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    // Users can see their own policy; admins can see any
    if claims.sub != user_id {
        require_admin(&claims.role)?;
    }

    let policy: Option<(Uuid, i32, i64, i32, Option<String>, chrono::DateTime<chrono::Utc>)> =
        sqlx::query_as(
            "SELECT id, max_containers, max_memory_mb, max_cpu_percent, allowed_images, updated_at \
             FROM container_policies WHERE user_id = $1"
        )
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("get container policy", e))?;

    match policy {
        Some((id, max_c, max_m, max_cpu, allowed, updated)) => {
            Ok(Json(serde_json::json!({
                "id": id,
                "user_id": user_id,
                "max_containers": max_c,
                "max_memory_mb": max_m,
                "max_cpu_percent": max_cpu,
                "allowed_images": allowed,
                "updated_at": updated,
            })))
        }
        None => Ok(Json(serde_json::json!({ "policy": null }))),
    }
}

/// PUT /api/container-policies/{user_id} — Update a user's container policy.
pub async fn update_policy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(user_id): Path<Uuid>,
    headers: axum::http::HeaderMap,
    Json(body): Json<PolicyRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let result = sqlx::query(
        "UPDATE container_policies SET \
         max_containers = COALESCE($1, max_containers), \
         max_memory_mb = COALESCE($2, max_memory_mb), \
         max_cpu_percent = COALESCE($3, max_cpu_percent), \
         allowed_images = CASE WHEN $4 = '' THEN NULL ELSE COALESCE($4, allowed_images) END, \
         updated_at = NOW() \
         WHERE user_id = $5"
    )
    .bind(body.max_containers.map(|v| v.max(1).min(1000)))
    .bind(body.max_memory_mb.map(|v| v.max(128).min(1_048_576)))
    .bind(body.max_cpu_percent.map(|v| v.max(10).min(10000)))
    .bind(&body.allowed_images)
    .bind(user_id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("update container policy", e))?;

    if result.rows_affected() == 0 {
        return Err(err(StatusCode::NOT_FOUND, "Policy not found for this user"));
    }

    let ip = crate::routes::client_ip(&headers);
    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container_policy.updated",
        Some("container_policy"), Some(&user_id.to_string()), None, ip.as_deref(), claims.key_id,
    ).await;
    crate::services::security_hardening::audit_log(
        &state.db, "container_policy.updated", Some(&claims.email), ip.as_deref(),
        Some("container_policy"), Some(&user_id.to_string()), None, None, "warning", claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// DELETE /api/container-policies/{user_id} — Remove a user's container policy (reverts to no limits).
pub async fn delete_policy(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(user_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let result = sqlx::query("DELETE FROM container_policies WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await
        .map_err(|e| internal_error("delete container policy", e))?;

    if result.rows_affected() == 0 {
        return Err(err(StatusCode::NOT_FOUND, "Policy not found"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /api/container-policies/{user_id}/usage — Get current resource usage vs policy.
pub async fn policy_usage(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(user_id): Path<Uuid>,
    // The extractor stays for the ownership check it performs on the way in; the
    // handle it yields is unused now that the count spans the fleet.
    ServerScope(_server_id, _agent): ServerScope,
) -> Result<Json<serde_json::Value>, ApiError> {
    if claims.sub != user_id {
        require_admin(&claims.role)?;
    }

    let policy: Option<(i32, i64, i32)> = sqlx::query_as(
        "SELECT max_containers, max_memory_mb, max_cpu_percent FROM container_policies WHERE user_id = $1"
    )
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal_error("policy usage", e))?;

    // Count containers across the FLEET, because the quota is per USER and a user
    // is not confined to one machine. Asking only the selected server let the same
    // account run `max_containers` on every host and still read as within quota on
    // each — the limit was enforced per box while being presented per person.
    //
    // AND scoped to the requested user_id — every `/apps` entry already carries
    // its owner (see app_owner's own comment); this used to sum the whole fleet
    // regardless of whose usage was asked for, so two different users' policies
    // read back the identical fleet-wide count.
    //
    // Still best-effort per host, and deliberately so: unlike deploy, this is a
    // display figure, and a member that will not answer must not blank the number.
    // But an under-count is now visible rather than silent — `servers_unreachable`
    // says the total is a floor.
    let (by_user, servers_counted, servers_unreachable, unowned) = fleet_usage_by_user(&state).await;
    let container_count = by_user.get(&user_id).copied().unwrap_or(0);

    match policy {
        Some((max_c, max_m, max_cpu)) => {
            Ok(Json(serde_json::json!({
                "containers": { "used": container_count, "max": max_c },
                "memory_mb": { "max": max_m },
                "cpu_percent": { "max": max_cpu },
                "has_policy": true,
                "servers_counted": servers_counted,
                "servers_unreachable": servers_unreachable,
                "unowned_containers": unowned,
            })))
        }
        None => {
            Ok(Json(serde_json::json!({
                "containers": { "used": container_count, "max": null },
                "has_policy": false,
                "servers_counted": servers_counted,
                "servers_unreachable": servers_unreachable,
                "unowned_containers": unowned,
            })))
        }
    }
}

// ─── Container Auto-Sleep / Scale to Zero ──────────────────────

/// `update_app`/`update_image`/`update_env` all stop, remove and re-create
/// the container — minting a NEW Docker container id while keeping the same
/// name (the same behavior `container_expected_stops`'s own migration
/// comment names all three functions for, s238/20260822000000). Unlike that
/// table, `container_sleep_config` is still keyed on `container_id` alone,
/// so without this the row becomes permanently unreachable under its old
/// id: `GET .../sleep-config` reads it back as "not configured" (no error,
/// no row found) and the sweeper's `WHERE auto_sleep_enabled = true` never
/// finds it again. An operator who enables auto-sleep, then later does an
/// ordinary Update/image-change/env-edit, silently loses that setting with
/// no indication anything happened.
///
/// Best-effort: the container recreate has already succeeded by the time
/// this runs, so a failure here logs loudly rather than turning an
/// otherwise-successful update into an error response.
async fn rekey_sleep_config(db: &sqlx::PgPool, old_container_id: &str, new_container_id: &str) {
    if old_container_id == new_container_id || new_container_id.is_empty() {
        return;
    }
    if let Err(e) = sqlx::query(
        "UPDATE container_sleep_config SET container_id = $1 WHERE container_id = $2",
    )
    .bind(new_container_id)
    .bind(old_container_id)
    .execute(db)
    .await
    {
        tracing::error!(
            "Failed to re-key sleep config after container recreate ({old_container_id} -> {new_container_id}): {e}"
        );
    }
}

#[derive(serde::Deserialize)]
pub struct SleepConfigRequest {
    pub auto_sleep_enabled: Option<bool>,
    pub sleep_after_minutes: Option<i32>,
}

/// GET /api/apps/{container_id}/sleep-config — Get sleep configuration for a container.
pub async fn get_sleep_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let config: Option<(bool, i32, bool, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, i32)> =
        sqlx::query_as(
            "SELECT auto_sleep_enabled, sleep_after_minutes, is_sleeping, last_slept_at, last_woken_at, total_sleeps \
             FROM container_sleep_config WHERE container_id = $1"
        )
        .bind(&container_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| internal_error("get sleep config", e))?;

    match config {
        Some((enabled, minutes, sleeping, slept_at, woken_at, total)) => {
            Ok(Json(serde_json::json!({
                "auto_sleep_enabled": enabled,
                "sleep_after_minutes": minutes,
                "is_sleeping": sleeping,
                "last_slept_at": slept_at,
                "last_woken_at": woken_at,
                "total_sleeps": total,
            })))
        }
        None => Ok(Json(serde_json::json!({
            "auto_sleep_enabled": false,
            "sleep_after_minutes": 30,
            "is_sleeping": false,
        }))),
    }
}

/// PUT /api/apps/{container_id}/sleep-config — Update sleep configuration.
pub async fn update_sleep_config(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
    Json(body): Json<SleepConfigRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    let minutes = body.sleep_after_minutes.unwrap_or(30).max(5).min(1440);
    let enabled = body.auto_sleep_enabled.unwrap_or(false);

    // Resolve container name and domain from agent
    let mut container_name = container_id.clone();
    let mut domain: Option<String> = None;
    if let Ok(apps) = agent.get("/apps").await {
        if let Some(apps_arr) = apps.as_array() {
            for app in apps_arr {
                if app.get("container_id").and_then(|v| v.as_str()) == Some(&container_id) {
                    container_name = app.get("name").and_then(|v| v.as_str()).unwrap_or(&container_id).to_string();
                    domain = app.get("domain").and_then(|v| v.as_str()).map(String::from);
                    break;
                }
            }
        }
    }

    // `server_id` is bound because the sleeper reads it to decide which host to
    // ask about idleness and which host to stop the container on. This is the
    // half that is easy to miss and expensive to miss: the migration that added
    // the column backfilled every existing row, so omitting the bind here would
    // not look broken — it would look FIXED, right up until the first container
    // configured after the upgrade, whose row would carry NULL and be skipped by
    // a sleeper that (correctly) refuses to guess a host. That is exactly how
    // `mail_domains.server_id` came to be NULL on every panel-created row for
    // five months: the column was added and backfilled, and the INSERT that
    // writes new rows was never taught to name it.
    sqlx::query(
        "INSERT INTO container_sleep_config (container_id, container_name, domain, auto_sleep_enabled, sleep_after_minutes, last_activity_at, server_id) \
         VALUES ($1, $2, $3, $4, $5, NOW(), $6) \
         ON CONFLICT (container_id) DO UPDATE SET \
         auto_sleep_enabled = $4, sleep_after_minutes = $5, container_name = $2, domain = $3, server_id = $6, updated_at = NOW()"
    )
    .bind(&container_id)
    .bind(&container_name)
    .bind(&domain)
    .bind(enabled)
    .bind(minutes)
    .bind(server_id)
    .execute(&state.db)
    .await
    .map_err(|e| internal_error("update sleep config", e))?;

    activity::log_activity(
        &state.db, claims.sub, &claims.email,
        if enabled { "container.auto_sleep_enabled" } else { "container.auto_sleep_disabled" },
        Some("container"), Some(&container_name), None, None, claims.key_id,
    ).await;

    // Report whether the loop that honours this setting is actually running.
    //
    // The sleeper is a step inside the auto-healer, which is off by default and
    // is configured on a different page entirely. Enabling auto-sleep on a fresh
    // install therefore stored the setting, answered `ok`, and did nothing at
    // all — for ever, silently. The switch is not wrong to store; it is wrong to
    // report plain success while the thing that acts on it is switched off, so
    // the caller gets told and can say so.
    let auto_heal_enabled: bool = sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE key = 'auto_heal_enabled'"
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .map(|v| v == "true")
    .unwrap_or(false);

    Ok(Json(serde_json::json!({
        "ok": true,
        "auto_heal_enabled": auto_heal_enabled,
    })))
}

/// POST /api/apps/{container_id}/wake — Wake a sleeping container.
pub async fn wake_container(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    // Start the container
    agent.post(&format!("/apps/{container_id}/start"), None::<serde_json::Value>)
        .await
        .map_err(|e| agent_error("Wake container", e))?;

    // Update sleep state. The Docker start above already succeeded, so a DB
    // hiccup here must not fail this request — but a swallowed error used to
    // leave `is_sleeping` permanently desynced from reality: a container that
    // is actually running would stay marked asleep and be permanently
    // excluded from the auto-sleep sweeper's own reconciliation (it only acts
    // on rows it believes are awake). Log it so the desync is at least
    // observable, matching the pattern this project already uses for a
    // non-fatal persistence failure (see `wp_hardening`'s upsert).
    sqlx::query(
        "UPDATE container_sleep_config SET is_sleeping = false, last_woken_at = NOW(), \
         last_activity_at = NOW(), updated_at = NOW() WHERE container_id = $1"
    )
    .bind(&container_id)
    .execute(&state.db)
    .await
    .map_err(|e| tracing::warn!("Failed to persist wake state for container {container_id}: {e} — is_sleeping may now disagree with reality"))
    .ok();

    if let Some(name) = resolve_container_name(&agent, &container_id).await {
        expected_stops::clear(&state.db, server_id, &name).await;
    }

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container.wake",
        Some("container"), Some(&container_id), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/apps/{container_id}/sleep — Manually sleep a container.
pub async fn sleep_container(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    ServerScope(server_id, agent): ServerScope,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if !is_valid_container_id(&container_id) {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    agent.post(&format!("/apps/{container_id}/stop"), None::<serde_json::Value>)
        .await
        .map_err(|e| agent_error("Sleep container", e))?;

    // Same reasoning as `wake_container` above: the Docker stop already
    // succeeded, so a DB hiccup here must not fail the request, but a
    // swallowed error used to leave `is_sleeping` desynced — a container
    // that is actually stopped could read as awake, hiding it from any
    // sleeping-containers view. Log it, matching `wake_container`.
    sqlx::query(
        "UPDATE container_sleep_config SET is_sleeping = true, last_slept_at = NOW(), \
         total_sleeps = total_sleeps + 1, updated_at = NOW() WHERE container_id = $1"
    )
    .bind(&container_id)
    .execute(&state.db)
    .await
    .map_err(|e| tracing::warn!("Failed to persist sleep state for container {container_id}: {e} — is_sleeping may now disagree with reality"))
    .ok();

    if let Some(name) = resolve_container_name(&agent, &container_id).await {
        expected_stops::record(
            &state.db,
            server_id,
            &name,
            expected_stops::REASON_MANUAL_SLEEP,
            Some(&claims.email),
        )
        .await;
        expected_stops::resolve_open_container_down(&state.db, server_id, &name).await;
    }

    activity::log_activity(
        &state.db, claims.sub, &claims.email, "container.manual_sleep",
        Some("container"), Some(&container_id), None, None, claims.key_id,
    ).await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/apps/{container_id}/activity-ping — Admin-only manual activity bump for a container's
/// auto-sleep timer. NOTE: this is NOT an nginx keepalive — that would require a JWT nginx cannot
/// hold; the frontend does not call it either. Admin-gated so a non-admin can't defeat auto-sleep
/// on an arbitrary container; kept for a future authenticated-panel keepalive.
pub async fn activity_ping(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Path(container_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;
    if container_id.is_empty() || container_id.len() > 64
        || !container_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid container ID"));
    }

    sqlx::query(
        "UPDATE container_sleep_config SET last_activity_at = NOW() WHERE container_id = $1"
    )
    .bind(&container_id)
    .execute(&state.db)
    .await
    .ok();

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// GET /api/apps/sleep-status — List all containers with sleep config (admin overview).
pub async fn sleep_status_list(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_admin(&claims.role)?;

    let configs: Vec<(String, String, Option<String>, bool, i32, bool, Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>, i32)> =
        sqlx::query_as(
            "SELECT container_id, container_name, domain, auto_sleep_enabled, sleep_after_minutes, \
             is_sleeping, last_slept_at, last_woken_at, total_sleeps \
             FROM container_sleep_config ORDER BY container_name"
        )
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal_error("sleep status list", e))?;

    let items: Vec<serde_json::Value> = configs.iter().map(|(cid, name, domain, enabled, mins, sleeping, slept, woken, total)| {
        serde_json::json!({
            "container_id": cid,
            "container_name": name,
            "domain": domain,
            "auto_sleep_enabled": enabled,
            "sleep_after_minutes": mins,
            "is_sleeping": sleeping,
            "last_slept_at": slept,
            "last_woken_at": woken,
            "total_sleeps": total,
        })
    }).collect();

    Ok(Json(serde_json::json!({ "configs": items })))
}

#[cfg(test)]
mod allowed_image_tests {
    use super::image_allowed_by;

    #[test]
    fn an_entry_matches_the_reference_it_names() {
        assert!(image_allowed_by("nginx", "nginx"));
        assert!(image_allowed_by("nginx", "nginx:1.27"));
        assert!(image_allowed_by("nginx", "nginx@sha256:abc"));
        assert!(image_allowed_by("nginx:1.27", "nginx:1.27"));
        assert!(image_allowed_by("ghcr.io/org/app", "ghcr.io/org/app:v2"));
        assert!(image_allowed_by("wordpress, nginx", "nginx:alpine"));
        assert!(image_allowed_by("*", "anything/at:all"));
    }

    #[test]
    fn an_entry_does_not_match_a_repository_that_merely_contains_it() {
        // The defect this replaces: a `contains` test let an allow-list entry of
        // `nginx` admit an unrelated image with `nginx` in its name.
        assert!(!image_allowed_by("nginx", "evil/nginx-backdoor:latest"));
        assert!(!image_allowed_by("nginx", "nginxinc/nginx-unprivileged"));
        assert!(!image_allowed_by("nginx", "mynginx:1"));
        assert!(!image_allowed_by("nginx:1.27", "nginx:1.28"));
        assert!(!image_allowed_by("", "nginx"));
        assert!(!image_allowed_by("postgres", "mysql:8"));
    }

    #[test]
    fn a_trailing_slash_star_names_a_repository_prefix() {
        assert!(image_allowed_by("ghcr.io/myorg/*", "ghcr.io/myorg/api:1"));
        assert!(image_allowed_by("ghcr.io/myorg/*", "ghcr.io/myorg"));
        assert!(!image_allowed_by(
            "ghcr.io/myorg/*",
            "ghcr.io/otherorg/api:1"
        ));
        // Not a substring escape: the prefix has to end at a path boundary.
        assert!(!image_allowed_by(
            "ghcr.io/myorg/*",
            "ghcr.io/myorg-evil/api:1"
        ));
    }
}
