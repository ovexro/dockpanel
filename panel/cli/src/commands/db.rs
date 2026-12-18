use crate::client;
use serde_json::json;

/// Read one byte from `/dev/urandom`. Errors rather than silently returning 0 —
/// a swallowed failure here used to make every generated password come back as
/// the fully predictable `"aaaaaaaaaaaaaaaa"` with no signal to the operator.
pub(crate) fn rand_byte() -> Result<u8, String> {
    use std::io::Read;
    let mut buf = [0u8; 1];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("Cannot open /dev/urandom for password generation: {e}"))?;
    f.read_exact(&mut buf)
        .map_err(|e| format!("Cannot read /dev/urandom for password generation: {e}"))?;
    Ok(buf[0])
}

pub async fn cmd_db_list(token: &str, output: &str, filter: Option<&str>) -> Result<(), String> {
    let dbs = client::agent_get("/databases", token).await?;
    let dbs = dbs.as_array().ok_or("Expected array from /databases")?;

    // Apply filter
    let filtered: Vec<_> = if let Some(f) = filter {
        let f_lower = f.to_lowercase();
        dbs.iter()
            .filter(|db| {
                db["name"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .contains(&f_lower)
            })
            .collect()
    } else {
        dbs.iter().collect()
    };

    if output == "json" {
        let json_arr: Vec<_> = filtered.into_iter().cloned().collect();
        println!("{}", serde_json::to_string_pretty(&json_arr).unwrap_or_default());
        return Ok(());
    }

    if filtered.is_empty() {
        println!("No databases.");
        return Ok(());
    }

    println!(
        "\x1b[1m{:<20} {:<12} {:<8} {:<12}\x1b[0m",
        "NAME", "ENGINE", "PORT", "STATUS"
    );

    for db in &filtered {
        let name = db["name"].as_str().unwrap_or("-");
        let engine = db["engine"].as_str().unwrap_or("-");
        let port = db["port"].as_u64().unwrap_or(0);
        let status = db["status"].as_str().unwrap_or("-");

        let color = if status == "running" {
            "\x1b[32m"
        } else {
            "\x1b[31m"
        };

        println!(
            "{:<20} {:<12} {:<8} {color}{:<12}\x1b[0m",
            name, engine, port, status
        );
    }

    println!("\n{} database(s)", filtered.len());
    Ok(())
}

pub async fn cmd_db_create(
    token: &str,
    name: &str,
    engine: &str,
    password: Option<String>,
    password_stdin: bool,
    port: u16,
) -> Result<(), String> {
    match engine {
        "mysql" | "mariadb" | "postgres" => {}
        _ => return Err(format!("Invalid engine '{engine}'. Use: mysql, mariadb, or postgres")),
    }
    let password = crate::commands::resolve_password(password, password_stdin, "Root/admin password: ")?;

    println!("Creating {engine} database '{name}' on port {port}...");
    let body = json!({
        "name": name,
        "engine": engine,
        "password": password,
        "port": port,
    });

    let result = client::agent_post("/databases", &body, token).await?;

    if result["success"].as_bool() == Some(true) {
        let cid = result["container_id"].as_str().unwrap_or("unknown");
        println!("\x1b[32m✓\x1b[0m Database created");
        println!("  Name:         {name}");
        println!("  Engine:       {engine}");
        println!("  Port:         {port}");
        println!("  Container:    {}", &cid[..cid.len().min(12)]);
    } else {
        let msg = result["message"].as_str().unwrap_or("Unknown error");
        return Err(format!("Failed to create database: {msg}"));
    }

    Ok(())
}

pub async fn cmd_db_delete(token: &str, container_id: &str) -> Result<(), String> {
    println!("Deleting database container {container_id}...");
    let result = client::agent_delete(&format!("/databases/{container_id}"), token).await?;

    if result["success"].as_bool() == Some(true) {
        println!("\x1b[32m✓\x1b[0m Database deleted");
    } else {
        let msg = result["message"].as_str().unwrap_or("Unknown error");
        return Err(format!("Failed to delete database: {msg}"));
    }

    Ok(())
}

pub async fn cmd_db_mysql_status(token: &str, output: &str) -> Result<(), String> {
    let status = client::agent_get("/services/install-status", token).await?;
    let mysql = &status["mysql"];
    if output == "json" {
        println!("{}", serde_json::to_string_pretty(mysql).unwrap_or_default());
        return Ok(());
    }
    let installed = mysql["installed"].as_bool().unwrap_or(false);
    let running = mysql["running"].as_bool().unwrap_or(false);
    let version = mysql["version"].as_str().unwrap_or("-");
    let listen = match (mysql["bind_address"].as_str(), mysql["port"].as_u64()) {
        (Some(b), Some(p)) => format!("{b}:{p}"),
        (Some(b), None) => b.to_string(),
        (None, Some(p)) => format!("unknown:{p}"),
        (None, None) => "unknown".to_string(),
    };
    let native_cli = mysql["client_native"].as_bool().unwrap_or(false);
    let mariadb_conflict = mysql["mariadb_conflict"].as_bool().unwrap_or(false);
    let availability = mysql["availability"].as_str().unwrap_or("unknown");

    println!("\x1b[1mNative MySQL\x1b[0m");
    println!("  Installed:     {}", if installed { "yes" } else { "no" });
    println!("  Running:       {}", if running { "yes" } else { "no" });
    println!("  Version:       {version}");
    println!("  Listen:        {listen}");
    println!("  Native CLI:    {}", if native_cli { "yes" } else { "no" });
    println!("  Availability:  {availability}");
    if mariadb_conflict {
        println!("  Conflict:      MariaDB server is installed on this host");
    }
    if let Some(reason) = mysql["unavailable_reason"].as_str() {
        println!("  Note:          {reason}");
    }
    Ok(())
}

fn read_optional_stdin_line(enabled: bool) -> Result<Option<String>, String> {
    if !enabled {
        return Ok(None);
    }
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read password from stdin: {e}"))?;
    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        return Err("Password from stdin was empty".to_string());
    }
    Ok(Some(trimmed))
}

pub async fn cmd_db_mysql_install(
    token: &str,
    root_password_stdin: bool,
) -> Result<(), String> {
    let root_password = read_optional_stdin_line(root_password_stdin)?;
    if let Ok(backend_token) = crate::backend_client::load_token() {
        println!("Installing and registering native MySQL via panel...");
        let body = json!({ "root_password": root_password, "auto_register": true });
        let started = crate::backend_client::post("/api/services/install/mysql", &body, &backend_token).await?;
        if let Some(install_id) = started["install_id"].as_str() {
            crate::backend_client::follow_progress(install_id, &backend_token).await?;
        }
        println!("\x1b[32m✓\x1b[0m Native MySQL ready");
        return Ok(());
    }

    println!("Installing native MySQL via local agent (run `dockpanel db mysql connect` with backend.token to register in panel)...");
    let body = json!({ "bootstrap_admin": false, "root_password": root_password });
    let res = client::agent_post("/services/install/mysql", &body, token).await?;
    let msg = res["message"].as_str().unwrap_or("Native MySQL installed and started");
    println!("\x1b[32m✓\x1b[0m {msg}");
    Ok(())
}

pub async fn cmd_db_mysql_connect(root_password_stdin: bool) -> Result<(), String> {
    let backend_token = crate::backend_client::load_token()?;
    let root_password = read_optional_stdin_line(root_password_stdin)?;
    println!("Connecting local native MySQL to DockPanel...");
    let body = json!({ "root_password": root_password });
    let res = crate::backend_client::post("/api/services/mysql/connect", &body, &backend_token).await?;
    let msg = res["message"].as_str().unwrap_or("Connected local MySQL");
    let name = res["server"]["name"].as_str().unwrap_or("Local MySQL");
    println!("\x1b[32m✓\x1b[0m {msg} (registered as '{name}')");
    Ok(())
}

pub async fn cmd_db_mysql_uninstall() -> Result<(), String> {
    let backend_token = crate::backend_client::load_token().map_err(|e| {
        format!(
            "Refusing to uninstall native MySQL without the panel backend token ({e}): \
             the panel must verify that no managed databases still depend on Local MySQL."
        )
    })?;
    println!("Uninstalling native MySQL via panel (/var/lib/mysql preserved)...");
    let started = crate::backend_client::post_empty("/api/services/uninstall/mysql", &backend_token).await?;
    if let Some(install_id) = started["install_id"].as_str() {
        crate::backend_client::follow_progress(install_id, &backend_token).await?;
    }
    println!("\x1b[32m✓\x1b[0m Native MySQL uninstalled (/var/lib/mysql preserved)");
    Ok(())
}
