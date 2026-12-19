use crate::error::{ApiError, err, internal_error};
use axum::http::StatusCode;
use uuid::Uuid;

pub(super) fn validate_mode(
    atomic: bool,
    script: &str,
    as_root: bool,
    branch: &str,
) -> Result<(), ApiError> {
    if !atomic || !script.is_empty() || as_root {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Rust builds require atomic deploy without a deploy script or root execution",
        ));
    }
    if branch.trim().is_empty()
        || branch.starts_with('-')
        || branch.contains("..")
        || branch.contains(char::is_whitespace)
    {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid Rust build branch"));
    }
    Ok(())
}

fn validate_target(command: &str, bin: Option<&str>) -> Result<(), ApiError> {
    crate::routes::sites::validate_app_command("rust", command)?;
    let executable = command.split_whitespace().next().unwrap_or_default();
    let rel = executable.strip_prefix("./").unwrap_or(executable);
    if rel.split('/').any(|s| s.starts_with('.')) || rel.split('/').next() == Some("storage") {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Rust executable cannot replace hidden or shared paths",
        ));
    }
    let target = bin.unwrap_or_else(|| rel.rsplit('/').next().unwrap_or_default());
    if target.is_empty()
        || target.len() > 128
        || target.starts_with('-')
        || !target
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid Cargo binary name; set rust_bin to a single target name",
        ));
    }
    Ok(())
}

fn cpu_quota(site: i32, owner: i32) -> Result<i32, ApiError> {
    if !(10..=800).contains(&site) || !(10..=10_000).contains(&owner) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Invalid Rust build CPU limits",
        ));
    }
    Ok(site.min(owner))
}

/// Resolve both limits in one snapshot. Only an absent policy gets the default;
/// a corrupt row or a failed read must never turn into an unrestricted build.
pub(super) async fn load(
    db: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    site_id: Uuid,
    domain: &str,
    bin: Option<&str>,
) -> Result<serde_json::Value, ApiError> {
    let (owner_id, command, site, owner): (Uuid, Option<String>, i32, i32) = sqlx::query_as(
        "SELECT s.user_id, s.app_command, s.app_cpu_quota, \
                CASE WHEN p.user_id IS NULL THEN 50 ELSE p.max_cpu_percent END \
         FROM sites s JOIN users u ON u.id=s.user_id AND u.role <> 'suspended' \
         JOIN lockdown_state l ON l.id=1 AND NOT l.active \
         LEFT JOIN container_policies p ON p.user_id = s.user_id \
         WHERE s.id = $1 AND s.domain = $2 AND s.enabled AND s.runtime = 'rust'",
    )
    .bind(site_id)
    .bind(domain)
    .fetch_optional(db)
    .await
    .map_err(|e| internal_error("Rust build limits", e))?
    .ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "Rust builds require an enabled Rust site",
        )
    })?;
    if owner_id.is_nil() {
        return Err(err(StatusCode::BAD_REQUEST, "Invalid Rust build owner"));
    }
    let command =
        command.ok_or_else(|| err(StatusCode::BAD_REQUEST, "Rust builds require app_command"))?;
    validate_target(&command, bin)?;
    let quota = cpu_quota(site, owner)?;
    Ok(serde_json::json!({
        "owner_id": owner_id,
        "cpu_quota": quota,
        "app_command": command,
        "bin": bin,
    }))
}

fn changed() -> ApiError {
    err(
        StatusCode::CONFLICT,
        "Build authorization or deployment settings changed; retry deployment",
    )
}

/// Fence a site transfer, server move, saved-config replacement or policy change.
/// The locking read is used only for the final switch, never across compilation.
async fn authorize(
    conn: &mut sqlx::PgConnection,
    config: &super::DeployConfig,
    domain: &str,
    final_step: bool,
) -> Result<serde_json::Value, ApiError> {
    let lock = if final_step {
        " FOR SHARE OF s, d, l NOWAIT FOR UPDATE OF u NOWAIT"
    } else {
        ""
    };
    let allowed = sqlx::query_scalar::<_, bool>(&format!(
        "SELECT true FROM sites s JOIN users u ON s.user_id=u.id \
         JOIN deploy_configs d ON d.site_id=s.id JOIN lockdown_state l ON l.id=1 \
         WHERE s.id=$1 AND s.user_id=$2 AND s.server_id=$3 AND s.domain=$4 AND s.enabled \
         AND s.runtime='rust' AND u.role <> 'suspended' AND NOT l.active \
         AND d.id=$5 AND d.updated_at=$6 AND d.rust_build AND d.deploy_key_path IS NOT DISTINCT FROM $7{lock}"
    )).bind(config.site_id).bind(config.build_owner).bind(config.build_server).bind(domain)
      .bind(config.id).bind(config.updated_at).bind(&config.deploy_key_path)
      .fetch_optional(&mut *conn).await.map_err(|e| internal_error("build authorization",e))?;
    if allowed != Some(true) {
        return Err(changed());
    }
    if final_step {
        // Lock the existing policy; the FK to the locked owner fences insertion
        // of a first policy while the previously policy-less site activates.
        sqlx::query("SELECT user_id FROM container_policies WHERE user_id=$1 FOR SHARE NOWAIT")
            .bind(config.build_owner)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| internal_error("lock build policy", e))?;
    }
    let snapshot = load(conn, config.site_id, domain, config.rust_bin.as_deref()).await?;
    if snapshot["owner_id"] != serde_json::json!(config.build_owner) {
        return Err(changed());
    }
    Ok(snapshot)
}

pub(super) async fn preflight(
    db: &sqlx::PgPool,
    config: &super::DeployConfig,
    domain: &str,
) -> Result<serde_json::Value, ApiError> {
    let mut conn = db
        .acquire()
        .await
        .map_err(|e| internal_error("build preflight", e))?;
    authorize(&mut conn, config, domain, false).await
}

// Keep the activation transaction open for the app and batched workers, including
// a possible rollback. Each worker batch permits a 300s graceful stop; allow for
// app restarts, storage preparation and service manager overhead as well.
const ACTIVATION_TIMEOUT_SECS: u64 = 1800;

pub(super) async fn dispatch(
    db: &sqlx::PgPool,
    agent: &crate::services::agent::AgentHandle,
    domain: &str,
    config: &super::DeployConfig,
    mut body: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    validate_mode(
        config.atomic_deploy,
        &config.deploy_script,
        config.script_as_root,
        &config.branch,
    )?;
    body["shared_dirs"] = serde_json::json!(["storage", ".env"]);
    const ROUTE: &str = "/deploy/rust/prepare";
    let policy = preflight(db, config, domain).await?;
    body["rust_build"] = policy.clone();
    let mut report = agent
        .post_long(ROUTE, Some(body), 340)
        .await
        .map_err(|e| crate::error::agent_error("Rust checkout", e))?;
    for step in ["compile", "activate"] {
        if report["success"] == false {
            return Ok(report);
        }
        if report["confirm"] != step
            || crate::helpers::site_has_open_incident(db, config.site_id).await
        {
            return Err(changed());
        }
        let ticket =
            serde_json::from_value::<Uuid>(report["ticket"].clone()).map_err(|_| changed())?;
        let mut tx = db
            .begin()
            .await
            .map_err(|e| internal_error("build checkpoint", e))?;
        let activating = step == "activate";
        if authorize(&mut tx, config, domain, activating).await? != policy {
            return Err(changed());
        }
        let pending = agent.post_long(
            ROUTE,
            Some(serde_json::json!({"ticket":ticket})),
            if activating {
                ACTIVATION_TIMEOUT_SECS
            } else {
                1900
            },
        );
        // Release the connection before starting a potentially long build.
        if !activating {
            tx.commit()
                .await
                .map_err(|e| internal_error("finish build check", e))?;
        }
        report = pending
            .await
            .map_err(|e| crate::error::agent_error("Rust build", e))?;
    }
    Ok(report)
}

/// Generic push senders may omit provider headers, but all declared event
/// types must agree. GitLab uses an all-zero after SHA on branch deletion.
pub(super) fn matches_push(headers: &axum::http::HeaderMap, bytes: &[u8], branch: &str) -> bool {
    for (header, expected) in [
        ("x-github-event", "push"),
        ("x-gitea-event", "push"),
        ("x-gogs-event", "push"),
        ("x-forgejo-event", "push"),
        ("x-gitlab-event", "Push Hook"),
        ("x-event-key", "repo:push"),
    ] {
        if headers
            .get_all(header)
            .iter()
            .any(|value| value != expected)
        {
            return false;
        }
    }
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    !branch.is_empty()
        && payload["ref"]
            .as_str()
            .and_then(|r| r.strip_prefix("refs/heads/"))
            == Some(branch)
        && ["object_kind", "event_name", "event_type", "event", "action"]
            .iter()
            .all(|key| payload.get(key).is_none_or(|value| value == "push"))
        && payload.get("deleted").is_none_or(|value| value == false)
        && ["after", "checkout_sha"].iter().all(|key| {
            payload.get(key).is_none_or(|value| {
                value
                    .as_str()
                    .is_some_and(|sha| !sha.trim().trim_matches('0').is_empty())
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_one_cargo_target_never_an_option_or_path() {
        assert!(validate_target("./bin/my_app-1 serve", None).is_ok());
        assert!(validate_target("./bin/target.file serve", Some("workspace-app")).is_ok());
        assert!(validate_target("./bin/target.file serve", None).is_err());
        for name in [
            "",
            "-V",
            ".",
            "../a",
            "a/b",
            "a b",
            "a;",
            "å",
            &"x".repeat(129),
        ] {
            assert!(
                validate_target("./app serve", Some(name)).is_err(),
                "{name}"
            );
        }
        for cmd in [
            "",
            "   ",
            "/tmp/app",
            "../app",
            "./storage/app",
            "./.git/config",
            "./app; id",
        ] {
            assert!(validate_target(cmd, Some("ok")).is_err(), "{cmd}");
        }
    }

    #[test]
    fn limits_fail_closed_before_taking_the_minimum() {
        assert_eq!(cpu_quota(30, 50).unwrap(), 30);
        assert_eq!(cpu_quota(100, 50).unwrap(), 50);
        assert_eq!(cpu_quota(800, 10_000).unwrap(), 800);
        for (site, owner) in [(0, 50), (9, 50), (801, 50), (50, 0), (50, 9), (50, 10_001)] {
            assert!(cpu_quota(site, owner).is_err());
        }
    }
}
