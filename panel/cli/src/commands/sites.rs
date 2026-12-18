use crate::client;
use serde_json::json;

pub struct SiteInfo {
    pub domain: String,
    pub runtime: String,
    pub ssl: bool,
}

pub fn list_nginx_sites() -> Vec<SiteInfo> {
    let mut sites = Vec::new();
    let sites_dir = std::path::Path::new("/etc/nginx/sites-enabled");

    let dir = match std::fs::read_dir(sites_dir) {
        Ok(d) => d,
        Err(_) => return sites,
    };

    for entry in dir.flatten() {
        let path = entry.path();
        let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if filename == "dockpanel-panel.conf"
            || filename == "dockpanel.dev.conf"
            || filename == "default"
        {
            continue;
        }

        if let Ok(content) = std::fs::read_to_string(&path) {
            let domain = content
                .lines()
                .find(|l| l.trim().starts_with("server_name"))
                .and_then(|l| l.trim().strip_prefix("server_name"))
                .and_then(|l| {
                    l.trim()
                        .trim_end_matches(';')
                        .split_whitespace()
                        .next()
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| filename.replace(".conf", ""));

            if domain == "_" {
                continue;
            }

            let ssl = content.contains("ssl_certificate");
            let runtime = if content.contains("proxy_pass") {
                "proxy"
            } else if content.contains("fastcgi_pass") || content.contains("php") {
                "php"
            } else {
                "static"
            };

            sites.push(SiteInfo {
                domain,
                runtime: runtime.to_string(),
                ssl,
            });
        }
    }

    sites.sort_by(|a, b| a.domain.cmp(&b.domain));
    sites.dedup_by(|a, b| a.domain == b.domain);
    sites
}

pub async fn cmd_sites_list(token: &str, output: &str, filter: Option<&str>) -> Result<(), String> {
    let info = client::agent_get("/system/info", token).await?;
    let _ = info;

    let mut sites = list_nginx_sites();

    // Apply filter
    if let Some(f) = filter {
        let f_lower = f.to_lowercase();
        sites.retain(|s| s.domain.to_lowercase().contains(&f_lower));
    }

    if output == "json" {
        let json_arr: Vec<serde_json::Value> = sites
            .iter()
            .map(|s| {
                json!({
                    "domain": s.domain,
                    "runtime": s.runtime,
                    "ssl": s.ssl,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json_arr).unwrap_or_default());
        return Ok(());
    }

    if sites.is_empty() {
        println!("No sites configured.");
        return Ok(());
    }

    println!(
        "\x1b[1m{:<30} {:<10} {:<6}\x1b[0m",
        "DOMAIN", "TYPE", "SSL"
    );

    for site in &sites {
        println!(
            "{:<30} {:<10} {:<6}",
            site.domain,
            site.runtime,
            if site.ssl { "yes" } else { "no" }
        );
    }

    println!("\n{} site(s)", sites.len());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_sites_create(
    token: &str,
    domain: &str,
    runtime: &str,
    proxy_port: Option<u16>,
    app_command: Option<&str>,
    memory_mb: Option<u32>,
    cpu_quota: Option<u32>,
    x_frame_options: Option<&str>,
    ssl: bool,
    ssl_email: Option<&str>,
) -> Result<(), String> {
    if !matches!(runtime, "static" | "php" | "proxy" | "node" | "python" | "rust") {
        return Err("--runtime must be static, php, proxy, node, python, or rust".to_string());
    }
    if matches!(runtime, "proxy" | "node" | "python" | "rust") && proxy_port.is_none() {
        return Err(format!("--proxy-port is required for {runtime} runtime"));
    }
    if matches!(runtime, "node" | "python" | "rust")
        && app_command.is_none_or(|c| c.trim().is_empty())
    {
        return Err(format!("--app-command is required for {runtime} runtime"));
    }
    if let Some(m) = memory_mb
        && !(64..=16_384).contains(&m)
    {
        return Err("--memory-mb must be between 64 and 16384".to_string());
    }
    if let Some(c) = cpu_quota
        && !(10..=800).contains(&c)
    {
        return Err("--cpu-quota must be between 10 and 800".to_string());
    }
    if let Some(xfo) = x_frame_options
        && !(xfo.eq_ignore_ascii_case("SAMEORIGIN")
            || xfo.eq_ignore_ascii_case("DENY")
            || xfo.eq_ignore_ascii_case("off"))
    {
        return Err("--x-frame-options must be SAMEORIGIN, DENY, or off".to_string());
    }
    if ssl && ssl_email.is_none() {
        return Err("--ssl-email is required when using --ssl".to_string());
    }

    let mut body = json!({
        "runtime": runtime,
    });

    if let Some(port) = proxy_port {
        body["proxy_port"] = json!(port);
    }
    if let Some(cmd) = app_command.filter(|c| !c.trim().is_empty()) {
        body["app_command"] = json!(cmd.trim());
    }
    if let Some(m) = memory_mb {
        body["app_memory_mb"] = json!(m);
    }
    if let Some(c) = cpu_quota {
        body["app_cpu_quota"] = json!(c);
    }
    if let Some(xfo) = x_frame_options {
        body["x_frame_options"] = json!(xfo);
    }

    println!("Creating site {domain} ({runtime})...");
    let result = client::agent_put(&format!("/nginx/sites/{domain}"), &body, token).await?;

    if result["success"].as_bool() == Some(true) {
        println!("\x1b[32m✓\x1b[0m Site created: {domain}");
    } else {
        let msg = result["message"].as_str().unwrap_or("Unknown error");
        return Err(format!("Failed to create site: {msg}"));
    }

    if ssl {
        println!("Provisioning SSL certificate...");
        let mut ssl_body = json!({
            "email": ssl_email.unwrap(),
            "runtime": runtime,
        });
        if let Some(port) = proxy_port {
            ssl_body["proxy_port"] = json!(port);
        }
        match client::agent_post(&format!("/ssl/provision/{domain}"), &ssl_body, token).await {
            Ok(r) => {
                if r["success"].as_bool() == Some(true) {
                    let expiry = r["expiry"].as_str().unwrap_or("unknown");
                    println!("\x1b[32m✓\x1b[0m SSL provisioned (expires: {expiry})");
                }
            }
            Err(e) => {
                eprintln!("\x1b[33mwarning:\x1b[0m SSL provisioning failed: {e}");
                eprintln!("  Site created without SSL. Provision manually with:");
                eprintln!("  dockpanel ssl provision {domain} --email {}", ssl_email.unwrap_or("you@example.com"));
            }
        }
    }

    Ok(())
}

pub async fn cmd_sites_delete(token: &str, domain: &str) -> Result<(), String> {
    println!("Deleting site {domain}...");
    let result = client::agent_delete(&format!("/nginx/sites/{domain}"), token).await?;

    if result["success"].as_bool() == Some(true) {
        println!("\x1b[32m✓\x1b[0m Site deleted: {domain}");
    } else {
        let msg = result["message"].as_str().unwrap_or("Unknown error");
        return Err(format!("Failed to delete site: {msg}"));
    }

    Ok(())
}

pub async fn cmd_sites_info(token: &str, domain: &str) -> Result<(), String> {
    let info = client::agent_get(&format!("/nginx/sites/{domain}"), token).await?;

    println!("\x1b[1mSite: {domain}\x1b[0m");
    println!(
        "  Config:      {}",
        if info["config_exists"].as_bool() == Some(true) {
            "\x1b[32mexists\x1b[0m"
        } else {
            "\x1b[31mnot found\x1b[0m"
        }
    );
    println!(
        "  SSL:         {}",
        if info["ssl_enabled"].as_bool() == Some(true) {
            "\x1b[32menabled\x1b[0m"
        } else {
            "\x1b[90mdisabled\x1b[0m"
        }
    );

    if let Some(cert) = info["ssl_cert_path"].as_str() {
        println!("  Certificate: {cert}");
    }
    if let Some(expiry) = info["ssl_expiry"].as_str() {
        println!("  Expires:     {expiry}");
    }

    Ok(())
}

fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_sites_deploy_release(
    token: &str,
    domain: &str,
    archive: &str,
    runtime: &str,
    app_command: Option<&str>,
    commit: Option<&str>,
    shared_dirs: Option<&str>,
    migrate: bool,
    keep_releases: u32,
) -> Result<(), String> {
    let archive_path = std::path::Path::new(archive);
    if !archive_path.is_file() {
        return Err(format!("Archive not found: {archive}"));
    }
    if !matches!(runtime, "static" | "php" | "proxy" | "node" | "python" | "rust") {
        return Err("--runtime must be static, php, proxy, node, python, or rust".to_string());
    }

    let mut qs = vec![
        format!("runtime={}", encode_query_component(runtime)),
        format!("keep_releases={}", keep_releases.clamp(2, 20)),
    ];
    if let Some(c) = commit.map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("commit={}", encode_query_component(c)));
    }
    if let Some(cmd) = app_command.map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("app_command={}", encode_query_component(cmd)));
    }
    if let Some(sd) = shared_dirs.map(str::trim).filter(|s| !s.is_empty()) {
        qs.push(format!("shared_dirs={}", encode_query_component(sd)));
    }
    if migrate {
        qs.push("migrate=true".to_string());
    }

    let path = format!("/deploy/upload/{domain}?{}", qs.join("&"));
    println!("Uploading release archive {archive} to {domain} ({runtime})...");
    let result = client::agent_post_file(&path, archive_path, "application/gzip", token).await?;

    if let Some(output) = result["output"].as_str() {
        print!("{output}");
        if !output.ends_with('\n') {
            println!();
        }
    }
    if result["success"].as_bool() == Some(true) {
        println!("\x1b[32m✓\x1b[0m Release deployed to {domain}");
        Ok(())
    } else {
        Err(format!("Release deploy failed for {domain}"))
    }
}

pub async fn cmd_sites_workers_list(token: &str, domain: &str, output: &str) -> Result<(), String> {
    let resp = client::agent_get(&format!("/sites/{domain}/workers"), token).await?;
    if output == "json" {
        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        return Ok(());
    }
    let workers = resp["workers"].as_array().cloned().unwrap_or_default();
    if workers.is_empty() {
        println!("No background workers for {domain}.");
        return Ok(());
    }
    println!("\x1b[1m{:<20} {:<12} {:<10} ID\x1b[0m", "NAME", "STATE", "PROCS");
    for w in &workers {
        let name = w["name"].as_str().unwrap_or("-");
        let state = w["state"].as_str().unwrap_or("unknown");
        let running = w["running_count"].as_u64().unwrap_or(0);
        let total = w["total_count"].as_u64().unwrap_or(0);
        let id = w["worker_id"].as_str().unwrap_or("-");
        println!("{:<20} {:<12} {:<10} {}", name, state, format!("{running}/{total}"), id);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_sites_workers_set(
    token: &str,
    domain: &str,
    name: &str,
    command: &str,
    runtime: &str,
    numprocs: u32,
    memory_mb: u32,
    cpu_quota: u32,
    stop_grace_secs: u32,
    restart_on_deploy: bool,
    enabled: bool,
    socket_path: Option<&str>,
) -> Result<(), String> {
    if !matches!(runtime, "rust" | "node" | "python" | "php") {
        return Err("--runtime must be rust, node, python, or php".to_string());
    }
    let clean_socket = socket_path.map(str::trim).filter(|s| !s.is_empty());
    if clean_socket.is_some() && numprocs != 1 {
        return Err("--socket-path requires --numprocs 1".to_string());
    }
    let id = name.trim().to_ascii_lowercase();
    let mut body = json!({
        "name": id,
        "command": command.trim(),
        "runtime": runtime,
        "numprocs": numprocs,
        "memory_mb": memory_mb,
        "cpu_quota": cpu_quota,
        "stop_grace_secs": stop_grace_secs,
        "restart_on_deploy": restart_on_deploy,
        "enabled": enabled,
        "start_now": enabled,
    });
    if let Some(sock) = clean_socket {
        body["socket_path"] = json!(sock);
    }
    let resp = client::agent_put(&format!("/sites/{domain}/workers/{id}"), &body, token).await?;
    let state = resp["status"]["state"].as_str().unwrap_or("ok");
    println!("\x1b[32m✓\x1b[0m Worker {id} synced for {domain} (state: {state})");
    Ok(())
}

pub async fn cmd_sites_workers_remove(token: &str, domain: &str, worker_id: &str) -> Result<(), String> {
    client::agent_delete(&format!("/sites/{domain}/workers/{worker_id}"), token).await?;
    println!("\x1b[32m✓\x1b[0m Worker {worker_id} removed from {domain}");
    Ok(())
}

pub async fn cmd_sites_workers_action(
    token: &str,
    domain: &str,
    action: &str,
    worker_id: Option<&str>,
) -> Result<(), String> {
    let action = action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err("action must be start, stop, or restart".to_string());
    }
    if let Some(wid) = worker_id {
        let resp = client::agent_post(
            &format!("/sites/{domain}/workers/{wid}/action"),
            &json!({ "action": action }),
            token,
        )
        .await?;
        let state = resp["status"]["state"].as_str().unwrap_or("ok");
        println!("\x1b[32m✓\x1b[0m Worker {wid} {action}ed for {domain} (state: {state})");
    } else if action == "restart" {
        let resp = client::agent_post(&format!("/sites/{domain}/workers/restart-all"), &json!({}), token).await?;
        let count = resp["restarted"].as_u64().unwrap_or(0);
        println!("\x1b[32m✓\x1b[0m Restarted {count} worker process(es) for {domain}");
    } else {
        return Err("worker_id is required for start/stop (omit only for restart-all)".to_string());
    }
    Ok(())
}

pub async fn cmd_sites_workers_logs(
    token: &str,
    domain: &str,
    worker_id: &str,
    lines: u32,
    instance: Option<u32>,
) -> Result<(), String> {
    let path = match instance {
        Some(idx) => format!("/sites/{domain}/workers/{worker_id}/logs?lines={lines}&instance={idx}"),
        None => format!("/sites/{domain}/workers/{worker_id}/logs?lines={lines}"),
    };
    let resp = client::agent_get(&path, token).await?;
    if let Some(arr) = resp["lines"].as_array() {
        for line in arr {
            if let Some(s) = line.as_str() {
                println!("{s}");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_sites_proxy_routes_set(
    token: &str,
    domain: &str,
    prefix: &str,
    socket: Option<&str>,
    port: Option<u16>,
    websocket: bool,
    proxy_buffering: bool,
    no_logs: bool,
    no_store: bool,
    max_body_kb: u32,
    read_timeout_secs: u32,
) -> Result<(), String> {
    let (target_type, target_socket, target_port) = match (socket, port) {
        (Some(s), None) => ("unix", Some(s.trim()), None),
        (None, Some(p)) => ("tcp", None, Some(p)),
        _ => return Err("Provide either --socket <relpath> or --port <1024-65535>".to_string()),
    };
    let body = json!({
        "routes": [{
            "path_prefix": prefix.trim(),
            "target_type": target_type,
            "target_socket": target_socket,
            "target_port": target_port,
            "websocket": websocket,
            "proxy_buffering": proxy_buffering,
            "no_logs": no_logs,
            "no_store": no_store,
            "max_body_kb": max_body_kb,
            "read_timeout_secs": read_timeout_secs,
        }]
    });
    client::agent_put(&format!("/nginx/proxy-routes/{domain}"), &body, token).await?;
    println!("\x1b[32m✓\x1b[0m Synced sub-path proxy route {prefix} for {domain}");
    Ok(())
}

pub async fn cmd_sites_proxy_routes_clear(token: &str, domain: &str) -> Result<(), String> {
    client::agent_put(
        &format!("/nginx/proxy-routes/{domain}"),
        &json!({ "routes": [] }),
        token,
    )
    .await?;
    println!("\x1b[32m✓\x1b[0m Cleared sub-path proxy routes for {domain}");
    Ok(())
}

pub async fn cmd_sites_redirects_list(token: &str, domain: &str, output: &str) -> Result<(), String> {
    let resp = client::agent_get(&format!("/nginx/redirects/{domain}"), token).await?;
    if output == "json" {
        println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        return Ok(());
    }
    let rules = resp["redirects"].as_array().cloned().unwrap_or_default();
    if rules.is_empty() {
        println!("No redirects configured for {domain}.");
        return Ok(());
    }
    println!("\x1b[1m{:<6} {:<8} {:<24} TARGET\x1b[0m", "CODE", "MATCH", "SOURCE");
    for r in &rules {
        let code = r["type"].as_str().unwrap_or("301");
        let kind = r["match_type"].as_str().unwrap_or("exact");
        let src = r["source"].as_str().unwrap_or("/");
        let tgt = r["target"].as_str().unwrap_or("");
        let suffix = if r["preserve_path"].as_bool() == Some(true) { "$request_uri" } else { "" };
        println!("{:<6} {:<8} {:<24} {}{}", code, kind, src, tgt, suffix);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_sites_redirects_add(
    token: &str,
    domain: &str,
    source: &str,
    target: &str,
    redirect_type: &str,
    match_type: &str,
    preserve_path: bool,
) -> Result<(), String> {
    let body = json!({
        "domain": domain,
        "source": source,
        "target": target,
        "redirect_type": redirect_type,
        "match_type": match_type,
        "preserve_path": preserve_path,
    });
    client::agent_post("/nginx/redirects/add", &body, token).await?;
    println!("\x1b[32m✓\x1b[0m Added {redirect_type} [{match_type}] redirect {source} → {target} on {domain}");
    Ok(())
}

pub async fn cmd_sites_redirects_remove(
    token: &str,
    domain: &str,
    source: &str,
    match_type: Option<&str>,
) -> Result<(), String> {
    let mut body = json!({ "source": source });
    if let Some(mt) = match_type {
        body["match_type"] = json!(mt);
    }
    client::agent_post(&format!("/nginx/redirects/{domain}/remove"), &body, token).await?;
    println!("\x1b[32m✓\x1b[0m Removed redirect {source} from {domain}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::encode_query_component;

    #[test]
    fn encodes_rust_command_and_paths() {
        assert_eq!(encode_query_component("./opentopeople serve"), ".%2Fopentopeople%20serve");
        assert_eq!(encode_query_component("storage,uploads"), "storage%2Cuploads");
        assert_eq!(encode_query_component("v1.2.3-rc_1"), "v1.2.3-rc_1");
    }
}
