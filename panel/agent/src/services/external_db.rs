//! Databases on servers DockPanel did not create (GH #225).
//!
//! The container path reaches a database by `docker exec dockpanel-db-{name}`.
//! An external server has no container on this host, so every operation here
//! runs the engine's own client in a short-lived container instead:
//! `docker run --rm --network host <client image> <tool> -h <host> ...`. Host
//! networking means the client reaches exactly what this host can reach, which
//! is the point: the check proves the path the site or stack will use.
//!
//! Rules this module keeps:
//! - [`client_command`] is the ONLY place a client child is built.
//! - A password never goes on argv. The login travels in a `DockerEnvFile`
//!   (`PGPASSWORD` / `MYSQL_PWD`), and SQL that carries a secret (CREATE ROLE,
//!   ALTER USER) goes in on stdin.
//! - Provisioning never adopts or overwrites: no `IF NOT EXISTS`, so an existing
//!   name is a refusal, and a failure undoes only what this call created.

use std::time::Duration;

use tokio::io::AsyncWriteExt;

use crate::routes::is_valid_name;
use crate::safe_cmd::{DockerEnvFile, safe_command};
use crate::services::backups::{BackupInfo, compute_file_sha256};
use crate::services::database::{QueryResult, mysql_string_escape, pg_string_escape, run_query};
use crate::services::database_backup::{
    archive_to_blame, backup_dir, client_failure_text, create_dump_dir, dump_open_options,
    is_db_dir_name,
};

const ADMIN_TIMEOUT_SECS: u64 = 60;
const PROBE_TIMEOUT_SECS: u64 = 30;
const DUMP_TIMEOUT_SECS: u64 = 600;

/// Where an external database server is and how to talk to it. No credential.
#[derive(serde::Deserialize, serde::Serialize, Clone, Debug)]
pub struct RemoteTarget {
    pub engine: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_tls")]
    pub tls_mode: String,
    /// The server's major version, when a test has learned it. Picks the
    /// PostgreSQL client image (`pg_dump` must be at least the server major).
    #[serde(default)]
    pub server_major: Option<u32>,
}

fn default_tls() -> String {
    "prefer".to_string()
}

/// An administrator login, for test / provision / drop only.
#[derive(serde::Deserialize, Clone)]
pub struct AdminLogin {
    pub user: String,
    pub password: String,
    #[serde(default = "default_maintenance_db")]
    pub maintenance_db: String,
    #[serde(default = "default_user_host")]
    pub user_host: String,
}

fn default_maintenance_db() -> String {
    "postgres".to_string()
}
fn default_user_host() -> String {
    "%".to_string()
}

/// An IP literal, or a DNS name of letters, digits, dots and dashes. It lands on
/// the client's argv after `-h`, so it may never begin with `-`.
pub fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !host.starts_with('.')
        && !host.contains("..")
}

/// A login name: the shared resource-name rule, plus `.` (managed services use
/// it) and the PostgreSQL 63-byte identifier cap.
pub fn is_valid_login(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// A password that can travel in a `--env-file` and a SQL string literal.
pub fn is_valid_password(p: &str) -> bool {
    !p.is_empty() && p.len() <= 128 && !p.contains(['\n', '\r', '\0'])
}

fn is_valid_user_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_%:/".contains(c))
}

impl RemoteTarget {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.engine.as_str(), "postgres" | "mysql" | "mariadb") {
            return Err("Engine must be postgres, mysql or mariadb".into());
        }
        if !is_valid_host(&self.host) {
            return Err("Invalid host".into());
        }
        if self.port == 0 {
            return Err("Invalid port".into());
        }
        if !matches!(
            self.tls_mode.as_str(),
            "disable" | "prefer" | "require" | "verify-full"
        ) {
            return Err("Invalid TLS mode".into());
        }
        Ok(())
    }

    fn is_pg(&self) -> bool {
        self.engine == "postgres"
    }
}

impl AdminLogin {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_login(&self.user) {
            return Err("Invalid admin user".into());
        }
        if !is_valid_password(&self.password) {
            return Err("Invalid admin password".into());
        }
        if !is_valid_login(&self.maintenance_db) {
            return Err("Invalid maintenance database".into());
        }
        if !is_valid_user_host(&self.user_host) {
            return Err("Invalid user host pattern".into());
        }
        Ok(())
    }
}

/// The client image for a target.
///
/// PostgreSQL: `pg_dump` refuses a server newer than itself and reads older ones
/// fine, so the client tracks the server major, clamped to 16..=18. 16 is the
/// floor because `PGSSLROOTCERT=system` (verify-full against the public CA
/// bundle) needs a 16+ libpq.
pub fn client_image(t: &RemoteTarget) -> String {
    match t.engine.as_str() {
        "postgres" => {
            let major = t.server_major.unwrap_or(17).clamp(16, 18);
            format!("postgres:{major}-alpine")
        }
        "mysql" => "mysql:8.4".to_string(),
        _ => "mariadb:11".to_string(),
    }
}

#[derive(Clone, Copy)]
pub enum Tool {
    Shell,
    Dump,
    Ping,
}

fn tool_name(t: &RemoteTarget, tool: Tool) -> &'static str {
    match (t.engine.as_str(), tool) {
        ("postgres", Tool::Shell) => "psql",
        ("postgres", Tool::Dump) => "pg_dump",
        ("postgres", Tool::Ping) => "pg_isready",
        ("mysql", Tool::Shell) => "mysql",
        ("mysql", Tool::Dump) => "mysqldump",
        ("mysql", Tool::Ping) => "mysqladmin",
        (_, Tool::Shell) => "mariadb",
        (_, Tool::Dump) => "mariadb-dump",
        (_, Tool::Ping) => "mariadb-admin",
    }
}

/// The password variable and any TLS variables for the env-file.
fn env_vars(t: &RemoteTarget, password: Option<&str>) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    if t.is_pg() {
        if let Some(p) = password {
            v.push(("PGPASSWORD", p.to_string()));
        }
        v.push(("PGSSLMODE", t.tls_mode.clone()));
        if t.tls_mode == "verify-full" {
            v.push(("PGSSLROOTCERT", "system".to_string()));
        }
        v.push(("PGCONNECT_TIMEOUT", "10".to_string()));
    } else if let Some(p) = password {
        v.push(("MYSQL_PWD", p.to_string()));
    }
    v
}

pub fn make_env_file(t: &RemoteTarget, password: Option<&str>) -> Result<DockerEnvFile, String> {
    let vars = env_vars(t, password);
    let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (*k, v.as_str())).collect();
    DockerEnvFile::new(&pairs).map_err(|e| format!("Failed to prepare credentials: {e}"))
}

/// Host, port and TLS arguments for the client.
fn connection_args(t: &RemoteTarget, tool: Tool) -> Vec<String> {
    let mut a = vec!["-h".to_string(), t.host.clone()];
    if t.is_pg() {
        a.extend(["-p".to_string(), t.port.to_string()]);
        return a;
    }
    a.extend([
        "-P".to_string(),
        t.port.to_string(),
        "--protocol=TCP".to_string(),
    ]);
    // mysqldump / mariadb-dump do not accept --connect-timeout (they refuse
    // to start), so only the shell and admin tools get it.
    if !matches!(tool, Tool::Dump) {
        a.push("--connect-timeout=10".to_string());
    }
    if t.engine == "mysql" {
        let mode = match t.tls_mode.as_str() {
            "disable" => "DISABLED",
            "require" => "REQUIRED",
            "verify-full" => "VERIFY_IDENTITY",
            _ => "PREFERRED",
        };
        a.push(format!("--ssl-mode={mode}"));
    } else {
        // MariaDB 11.4+ clients verify the server certificate by default, which
        // breaks prefer/require against a self-signed server. Say it plainly.
        match t.tls_mode.as_str() {
            "disable" => a.push("--skip-ssl".to_string()),
            "verify-full" => {
                a.extend(["--ssl".to_string(), "--ssl-verify-server-cert".to_string()])
            }
            "require" => a.extend([
                "--ssl".to_string(),
                "--skip-ssl-verify-server-cert".to_string(),
            ]),
            _ => a.push("--skip-ssl-verify-server-cert".to_string()),
        }
    }
    a
}

/// Build a client child. THE ONE builder: every external operation comes here.
///
/// `docker run --rm [-i] --network host --env-file F <image> <tool> <conn args>`.
/// The caller appends the tool's own arguments.
pub fn client_command(
    t: &RemoteTarget,
    env_file: &DockerEnvFile,
    tool: Tool,
    interactive: bool,
) -> tokio::process::Command {
    let mut cmd = safe_command("docker");
    cmd.arg("run").arg("--rm");
    if interactive {
        cmd.arg("-i");
    }
    cmd.args(["--network", "host", "--memory=256m", "--cpus=1.0"])
        .args(["--label", "dockpanel.external_db_client=true"])
        .arg("--env-file")
        .arg(env_file.path())
        .arg(client_image(t))
        .arg(tool_name(t, tool))
        .args(connection_args(t, tool))
        .kill_on_drop(true);
    cmd
}

/// Pull the client image once, so a 15-second query never pays for a pull.
pub async fn ensure_client_image(t: &RemoteTarget) -> Result<(), String> {
    use bollard::image::CreateImageOptions;
    use tokio_stream::StreamExt;
    let image = client_image(t);
    let docker = bollard::Docker::connect_with_local_defaults()
        .map_err(|e| format!("Docker connect failed: {e}"))?;
    if docker.inspect_image(&image).await.is_ok() {
        return Ok(());
    }
    let mut pull = docker.create_image(
        Some(CreateImageOptions {
            from_image: image.as_str(),
            ..Default::default()
        }),
        None,
        None,
    );
    while let Some(r) = pull.next().await {
        if let Err(e) = r {
            return Err(format!("Could not pull the {image} client image: {e}"));
        }
    }
    Ok(())
}

/// Run SQL as `login` over stdin and return what the client printed.
async fn run_sql(
    t: &RemoteTarget,
    user: &str,
    password: &str,
    database: Option<&str>,
    sql: &str,
    timeout_secs: u64,
) -> Result<String, String> {
    let env_file = make_env_file(t, Some(password))?;
    let mut cmd = client_command(t, &env_file, Tool::Shell, true);
    if t.is_pg() {
        cmd.args(["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", user]);
        cmd.args(["-d", database.unwrap_or("postgres")]);
    } else {
        cmd.args(["-u", user, "--batch", "--skip-column-names"]);
        if let Some(db) = database {
            cmd.arg(db);
        }
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let run = async {
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start the database client: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sql.as_bytes())
                .await
                .map_err(|e| format!("Failed to send SQL: {e}"))?;
            // Dropping stdin closes it, so the client sees EOF and exits.
        }
        child
            .wait_with_output()
            .await
            .map_err(|e| format!("Database client wait error: {e}"))
    };
    let out = match tokio::time::timeout(Duration::from_secs(timeout_secs), run).await {
        Ok(r) => r?,
        Err(_) => {
            return Err(format!(
                "The database server did not answer within {timeout_secs}s"
            ));
        }
    };
    drop(env_file);
    if !out.status.success() {
        let msg = client_failure_text(&out);
        return Err(if msg.is_empty() {
            format!("Database client exited with {}", out.status)
        } else {
            msg
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn pg_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
fn my_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

// ── test ──────────────────────────────────────────────────────────────────

#[derive(serde::Serialize, Default)]
pub struct TestReport {
    pub reachable: bool,
    pub authenticated: bool,
    pub version: Option<String>,
    pub server_major: Option<u32>,
    pub can_provision: Option<bool>,
    pub message: String,
}

/// Can this host reach the server, and (with a login) sign in and provision?
/// Never an error for "unreachable": that is an answer, reported in the body.
pub async fn test(t: &RemoteTarget, admin: Option<&AdminLogin>) -> Result<TestReport, String> {
    ensure_client_image(t).await?;
    let mut report = TestReport::default();

    // 1. Reachability without a login.
    let env_file = make_env_file(t, None)?;
    let mut cmd = client_command(t, &env_file, Tool::Ping, false);
    if t.is_pg() {
        cmd.args(["-t", "10"]);
    } else {
        // Answers "alive" even when access is denied, which is what we want.
        cmd.arg("ping");
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let out = tokio::time::timeout(Duration::from_secs(PROBE_TIMEOUT_SECS), cmd.output()).await;
    drop(env_file);
    let out = match out {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(format!("Failed to start the database client: {e}")),
        Err(_) => {
            report.message = format!(
                "No answer from {}:{} within {PROBE_TIMEOUT_SECS}s",
                t.host, t.port
            );
            return Ok(report);
        }
    };
    // pg_isready: 0 accepting, 1 rejecting (reachable but starting up), 2 no
    // response, 3 bad parameters.
    report.reachable = if t.is_pg() {
        matches!(out.status.code(), Some(0) | Some(1))
    } else {
        out.status.success()
    };
    if !report.reachable {
        let detail = client_failure_text(&out);
        report.message = if detail.is_empty() {
            format!("{}:{} did not answer", t.host, t.port)
        } else {
            detail
        };
        return Ok(report);
    }

    let Some(admin) = admin else {
        report.message = "Reachable".to_string();
        return Ok(report);
    };

    // 2. Sign in and read the version and privileges.
    if t.is_pg() {
        let sql = "SELECT current_setting('server_version_num') || '|' || r.rolsuper || '|' || \
                   r.rolcreatedb || '|' || r.rolcreaterole FROM pg_roles r WHERE r.rolname = current_user;";
        match run_sql(
            t,
            &admin.user,
            &admin.password,
            Some(&admin.maintenance_db),
            sql,
            PROBE_TIMEOUT_SECS,
        )
        .await
        {
            Ok(out) => {
                let f: Vec<&str> = out.lines().next().unwrap_or("").split('|').collect();
                let num: u32 = f.first().and_then(|v| v.parse().ok()).unwrap_or(0);
                let yes = |i: usize| f.get(i).map(|v| *v == "true" || *v == "t").unwrap_or(false);
                report.authenticated = true;
                report.server_major = (num > 0).then_some(num / 10_000);
                report.version =
                    (num > 0).then(|| format!("PostgreSQL {}.{}", num / 10_000, num % 100));
                report.can_provision = Some(yes(1) || (yes(2) && yes(3)));
            }
            Err(e) => report.message = format!("Reached the server but could not sign in: {e}"),
        }
    } else {
        // GRANTEE in information_schema is written 'user'@'host'.
        let sql = "SELECT VERSION(), \
             (SELECT COUNT(DISTINCT PRIVILEGE_TYPE) FROM information_schema.USER_PRIVILEGES \
               WHERE GRANTEE = CONCAT('''', REPLACE(CURRENT_USER(), '@', '''@'''), '''') \
               AND PRIVILEGE_TYPE IN ('CREATE USER', 'CREATE')), \
             (SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES \
               WHERE GRANTEE = CONCAT('''', REPLACE(CURRENT_USER(), '@', '''@'''), '''') \
               AND IS_GRANTABLE = 'YES');";
        match run_sql(
            t,
            &admin.user,
            &admin.password,
            None,
            sql,
            PROBE_TIMEOUT_SECS,
        )
        .await
        {
            Ok(out) => {
                let f: Vec<&str> = out.lines().next().unwrap_or("").split('\t').collect();
                let version = f.first().copied().unwrap_or("").to_string();
                report.authenticated = true;
                report.server_major = version
                    .split(|c: char| !c.is_ascii_digit())
                    .find(|p| !p.is_empty())
                    .and_then(|p| p.parse().ok());
                let label = if version.contains("MariaDB") {
                    "MariaDB"
                } else {
                    "MySQL"
                };
                report.version = Some(format!("{label} {version}"));
                let both = f.get(1).and_then(|v| v.parse::<u32>().ok()) == Some(2);
                let grantable = f.get(2).and_then(|v| v.parse::<u32>().ok()).unwrap_or(0) > 0;
                report.can_provision = Some(both && grantable);
            }
            Err(e) => report.message = format!("Reached the server but could not sign in: {e}"),
        }
    }
    if report.authenticated {
        report.message = match report.can_provision {
            Some(true) => "Connected; the admin login can create databases and users".to_string(),
            _ => "Connected; the admin login cannot create databases and users (link existing databases instead)".to_string(),
        };
    }
    Ok(report)
}

// ── provision / drop ──────────────────────────────────────────────────────

/// What a provisioning run created, so a failure undoes exactly that.
#[derive(Default)]
struct Created {
    role: bool,
    database: bool,
}

/// The statements that create database `name` owned by a new login `name`.
/// Each entry is (sql, must_succeed). Pure, so the quoting can be tested.
pub fn provision_sql(
    t: &RemoteTarget,
    name: &str,
    password: &str,
    user_host: &str,
) -> Vec<(String, bool)> {
    if t.is_pg() {
        let id = pg_ident(name);
        vec![
            (
                format!(
                    "CREATE ROLE {id} LOGIN PASSWORD '{}' NOSUPERUSER NOCREATEDB NOCREATEROLE;",
                    pg_string_escape(password)
                ),
                true,
            ),
            // Managed PostgreSQL admins are not superusers: they must be a member
            // of the role to hand it a database. PG16 grants this automatically,
            // so a failure here is tolerated.
            (format!("GRANT {id} TO CURRENT_USER;"), false),
            (format!("CREATE DATABASE {id} OWNER {id};"), true),
            // Shared server: other logins must not connect to this database.
            (
                format!("REVOKE CONNECT ON DATABASE {id} FROM PUBLIC;"),
                true,
            ),
        ]
    } else {
        let db = my_ident(name);
        let acct = format!(
            "'{}'@'{}'",
            mysql_string_escape(name),
            mysql_string_escape(user_host)
        );
        vec![
            (
                format!("CREATE DATABASE {db} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"),
                true,
            ),
            (
                format!(
                    "CREATE USER {acct} IDENTIFIED BY '{}';",
                    mysql_string_escape(password)
                ),
                true,
            ),
            (format!("GRANT ALL PRIVILEGES ON {db}.* TO {acct};"), true),
        ]
    }
}

pub fn drop_sql(t: &RemoteTarget, name: &str, user_host: &str) -> Vec<String> {
    if t.is_pg() {
        let id = pg_ident(name);
        let drop_db = if t.server_major.unwrap_or(13) >= 13 {
            format!("DROP DATABASE IF EXISTS {id} WITH (FORCE);")
        } else {
            format!("DROP DATABASE IF EXISTS {id};")
        };
        vec![drop_db, format!("DROP ROLE IF EXISTS {id};")]
    } else {
        let acct = format!(
            "'{}'@'{}'",
            mysql_string_escape(name),
            mysql_string_escape(user_host)
        );
        vec![
            format!("DROP DATABASE IF EXISTS {};", my_ident(name)),
            format!("DROP USER IF EXISTS {acct};"),
        ]
    }
}

/// Create database `name` and a login `name` that owns only it.
pub async fn provision(
    t: &RemoteTarget,
    admin: &AdminLogin,
    name: &str,
    password: &str,
) -> Result<(), String> {
    ensure_client_image(t).await?;
    let maint = if t.is_pg() {
        Some(admin.maintenance_db.as_str())
    } else {
        None
    };
    let mut created = Created::default();

    for (i, (sql, required)) in provision_sql(t, name, password, &admin.user_host)
        .iter()
        .enumerate()
    {
        match run_sql(
            t,
            &admin.user,
            &admin.password,
            maint,
            sql,
            ADMIN_TIMEOUT_SECS,
        )
        .await
        {
            Ok(_) => {
                // Index order matches provision_sql: pg role=0 db=2; mysql db=0 user=1.
                match (t.is_pg(), i) {
                    (true, 0) | (false, 1) => created.role = true,
                    (true, 2) | (false, 0) => created.database = true,
                    _ => {}
                }
            }
            Err(e) if !required => {
                tracing::info!("external db provision {name}: optional step skipped: {e}");
            }
            Err(e) => {
                undo(t, admin, name, &created).await;
                return Err(format!("Could not create the database on {}: {e}", t.host));
            }
        }
    }

    // PostgreSQL < 15 still grants CREATE on `public` to PUBLIC, and its owner
    // is the bootstrap superuser. Give the new owner the schema; tolerated on 15+.
    if t.is_pg() {
        let sql = format!("GRANT ALL ON SCHEMA public TO {};", pg_ident(name));
        if let Err(e) = run_sql(
            t,
            &admin.user,
            &admin.password,
            Some(name),
            &sql,
            ADMIN_TIMEOUT_SECS,
        )
        .await
        {
            tracing::info!("external db provision {name}: schema grant skipped: {e}");
        }
    }
    tracing::info!(
        "External database {name} provisioned on {}:{}",
        t.host,
        t.port
    );
    Ok(())
}

async fn undo(t: &RemoteTarget, admin: &AdminLogin, name: &str, created: &Created) {
    let maint = if t.is_pg() {
        Some(admin.maintenance_db.as_str())
    } else {
        None
    };
    let stmts = drop_sql(t, name, &admin.user_host);
    // drop_sql is [database, role/user]; undo only what this run created.
    for (made, sql, what) in [
        (created.database, &stmts[0], "the database"),
        (created.role, &stmts[1], "the login"),
    ] {
        if made
            && let Err(e) = run_sql(
                t,
                &admin.user,
                &admin.password,
                maint,
                sql,
                ADMIN_TIMEOUT_SECS,
            )
            .await
        {
            tracing::warn!("external db provision {name}: could not undo {what}: {e}");
        }
    }
}

/// Drop database `name` and its login. Only ever called for a database this
/// panel provisioned, and only when an admin asked for it.
pub async fn drop_database(t: &RemoteTarget, admin: &AdminLogin, name: &str) -> Result<(), String> {
    ensure_client_image(t).await?;
    let maint = if t.is_pg() {
        Some(admin.maintenance_db.as_str())
    } else {
        None
    };
    for sql in drop_sql(t, name, &admin.user_host) {
        run_sql(
            t,
            &admin.user,
            &admin.password,
            maint,
            &sql,
            ADMIN_TIMEOUT_SECS,
        )
        .await
        .map_err(|e| format!("Could not drop {name} on {}: {e}", t.host))?;
    }
    tracing::info!("External database {name} dropped on {}:{}", t.host, t.port);
    Ok(())
}

// ── query / reset ─────────────────────────────────────────────────────────

/// Run one SQL statement as the database's own login. Same cap, timeout and
/// parsing as the container path (`database::run_query`).
pub async fn query(
    t: &RemoteTarget,
    user: &str,
    password: &str,
    database: &str,
    sql: &str,
) -> Result<QueryResult, String> {
    ensure_client_image(t).await?;
    let start = std::time::Instant::now();
    let env_file = make_env_file(t, Some(password))?;
    let mut cmd = client_command(t, &env_file, Tool::Shell, false);
    if t.is_pg() {
        cmd.args(["-X", "-U", user, "-d", database, "-c", sql, "--csv"]);
    } else {
        cmd.args(["-u", user, database, "-e", sql, "--batch", "--column-names"]);
    }
    let parser = if t.is_pg() { "postgres" } else { "mysql" };
    let result = run_query(cmd, parser, start).await;
    drop(env_file);
    result
}

/// Change the database login's own password, signing in with the current one.
/// Works for provisioned and linked databases alike; needs no admin login.
pub async fn reset_password(
    t: &RemoteTarget,
    user: &str,
    database: &str,
    old_password: &str,
    new_password: &str,
) -> Result<(), String> {
    ensure_client_image(t).await?;
    // Each engine's self-service form, which needs no privilege beyond being the
    // account: MariaDB requires CREATE USER for ALTER USER even on yourself, and
    // MySQL 8 removed the PASSWORD() function SET PASSWORD used to take.
    let sql = match t.engine.as_str() {
        "postgres" => format!(
            "ALTER ROLE CURRENT_USER WITH PASSWORD '{}';",
            pg_string_escape(new_password)
        ),
        "mysql" => format!(
            "ALTER USER CURRENT_USER() IDENTIFIED BY '{}';",
            mysql_string_escape(new_password)
        ),
        _ => format!(
            "SET PASSWORD = PASSWORD('{}');",
            mysql_string_escape(new_password)
        ),
    };
    run_sql(
        t,
        user,
        old_password,
        Some(database),
        &sql,
        ADMIN_TIMEOUT_SECS,
    )
    .await
    .map(|_| ())
    .map_err(|e| {
        // 1045 is a refused LOGIN; a refused statement (1227, privileges) is
        // a different problem and must not be reported as stale credentials.
        if e.contains("ERROR 1045") || e.contains("password authentication failed") {
            format!(
                "Password reset failed: the database rejected the current password stored by \
                     the panel, so the two are out of sync (this happens if the password was \
                     changed outside the panel). Original error: {e}"
            )
        } else {
            format!("Password reset failed: {e}")
        }
    })
}

// ── dump / restore ────────────────────────────────────────────────────────

/// The per-database dump directory. Tests write under the temp dir instead, the
/// same `cfg!(test)` switch `safe_cmd::capture_dir` uses, so the live tests
/// below run without root.
fn dump_dir(db_name: &str) -> std::path::PathBuf {
    if cfg!(test) {
        std::env::temp_dir()
            .join("dockpanel-test-dumps")
            .join(db_name)
    } else {
        backup_dir(db_name)
    }
}

/// Dump an external database into the same per-database directory the
/// container path uses, so listing, import, upload, retention, the verifier and
/// drills all treat it like any other dump.
pub async fn dump(
    t: &RemoteTarget,
    db_name: &str,
    user: &str,
    password: &str,
) -> Result<BackupInfo, String> {
    if !is_db_dir_name(db_name) {
        return Err("Invalid database name".into());
    }
    if !is_valid_login(user) {
        return Err("Invalid username".into());
    }
    ensure_client_image(t).await?;

    let dest_dir = dump_dir(db_name);
    create_dump_dir(&dest_dir)?;
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("{db_name}-{timestamp}.sql.gz");
    let filepath = dest_dir.join(&filename);

    let env_file = make_env_file(t, Some(password))?;
    let mut cmd = client_command(t, &env_file, Tool::Dump, false);
    if t.is_pg() {
        // Same flags as the container dump, so a restore overwrites, not merges.
        cmd.args([
            "-U",
            user,
            "-d",
            db_name,
            "--no-owner",
            "--no-acl",
            "--clean",
            "--if-exists",
        ]);
    } else {
        cmd.args([
            "-u",
            user,
            "--single-transaction",
            "--routines",
            "--triggers",
            "--no-tablespaces",
        ]);
        if t.engine == "mysql" {
            // GTID statements in a dump need SUPER to restore on a managed server.
            cmd.arg("--set-gtid-purged=OFF");
        }
        cmd.arg(db_name);
    }
    let mut client = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start the dump client: {e}"))?;
    let client_stdout = client
        .stdout
        .take()
        .ok_or("Failed to capture dump output")?;

    let mut gzip = safe_command("gzip")
        .stdin(
            client_stdout
                .into_owned_fd()
                .map_err(|_| "Failed to get fd")?,
        )
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to spawn gzip: {e}"))?;
    let gzip_stdout = gzip.stdout.take().ok_or("Failed to capture gzip output")?;

    let path_for_writer = filepath.clone();
    let writer = tokio::spawn(async move {
        let mut reader = gzip_stdout;
        let mut file = tokio::fs::OpenOptions::from(dump_open_options())
            .open(&path_for_writer)
            .await?;
        tokio::io::copy(&mut reader, &mut file).await?;
        file.flush().await?;
        Ok::<_, std::io::Error>(())
    });

    let result = tokio::time::timeout(Duration::from_secs(DUMP_TIMEOUT_SECS), async {
        // wait_with_output drains stderr, so a chatty dump cannot block on a full pipe.
        let out = client
            .wait_with_output()
            .await
            .map_err(|e| format!("dump wait error: {e}"))?;
        gzip.wait()
            .await
            .map_err(|e| format!("gzip wait error: {e}"))?;
        writer
            .await
            .map_err(|e| format!("write task error: {e}"))?
            .map_err(|e| format!("file write error: {e}"))?;
        if !out.status.success() {
            let msg = client_failure_text(&out);
            return Err(format!("Dump of {db_name} from {} failed: {msg}", t.host));
        }
        Ok(())
    })
    .await
    .map_err(|_| "Database dump timed out (10 minutes)".to_string());
    drop(env_file);

    if let Err(e) = result.and_then(|r| r) {
        std::fs::remove_file(&filepath).ok();
        return Err(e);
    }

    let meta =
        std::fs::metadata(&filepath).map_err(|e| format!("Failed to read dump metadata: {e}"))?;
    if meta.len() < 30 {
        std::fs::remove_file(&filepath).ok();
        return Err("Database dump produced empty output".to_string());
    }
    let sha256 = compute_file_sha256(filepath.to_str().ok_or("Invalid path encoding")?).await;
    tracing::info!(
        "External dump created: {filename} ({} bytes) from {}",
        meta.len(),
        t.host
    );

    Ok(BackupInfo {
        filename,
        size_bytes: meta.len(),
        created_at: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        sha256,
        ..Default::default()
    })
}

/// Restore a gzipped SQL dump into an external database, as its own login.
/// Fails (and, on PostgreSQL, rolls back) on the first statement error.
pub async fn restore(
    t: &RemoteTarget,
    db_name: &str,
    user: &str,
    password: &str,
    filepath: &str,
) -> Result<(), String> {
    if !is_db_dir_name(db_name) || !is_valid_name(db_name) {
        return Err("Invalid database name".into());
    }
    if !is_valid_login(user) {
        return Err("Invalid username".into());
    }
    ensure_client_image(t).await?;

    let mut gunzip = safe_command("gunzip")
        .args(["-c", filepath])
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to spawn gunzip: {e}"))?;
    let gunzip_stdout = gunzip
        .stdout
        .take()
        .ok_or("Failed to capture gunzip output")?;

    let env_file = make_env_file(t, Some(password))?;
    let mut cmd = client_command(t, &env_file, Tool::Shell, true);
    if t.is_pg() {
        cmd.args([
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "--single-transaction",
            "-U",
            user,
            "-d",
            db_name,
        ]);
    } else {
        cmd.args(["-u", user, db_name]);
    }
    let client = cmd
        .stdin(
            gunzip_stdout
                .into_owned_fd()
                .map_err(|_| "Failed to get fd")?,
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start the restore client: {e}"))?;

    let result = tokio::time::timeout(Duration::from_secs(DUMP_TIMEOUT_SECS), async {
        let gunzip_status = gunzip
            .wait()
            .await
            .map_err(|e| format!("gunzip wait error: {e}"))?;
        let out = client
            .wait_with_output()
            .await
            .map_err(|e| format!("restore wait error: {e}"))?;
        if archive_to_blame(gunzip_status, out.status.success()) {
            return Err(
                "Restore failed: backup decompression error (truncated/corrupt archive)"
                    .to_string(),
            );
        }
        if !out.status.success() {
            let msg = client_failure_text(&out);
            return Err(if msg.is_empty() {
                format!(
                    "Restore failed: the client exited with {} and produced no error output",
                    out.status
                )
            } else {
                format!("Restore failed: {msg}")
            });
        }
        Ok(())
    })
    .await
    .map_err(|_| "Database restore timed out (10 minutes)".to_string());
    drop(env_file);

    result??;
    tracing::info!(
        "External database {db_name} on {} restored from {filepath}",
        t.host
    );
    Ok(())
}

/// The PostgreSQL major that wrote a gzipped dump, from its
/// `-- Dumped by pg_dump version N.x` header.
pub fn pg_major_from_header(head: &str) -> Option<u32> {
    head.lines()
        .find_map(|l| l.strip_prefix("-- Dumped by pg_dump version "))
        .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|n| n.parse().ok())
}

/// The scratch image a restore check should use for a PostgreSQL dump.
///
/// Verification and drills restore into a throwaway container. A dump from a
/// newer `pg_dump` (an external PG17 server) can carry settings an older server
/// rejects, which would fail the check for a reason unrelated to the backup. So
/// the scratch server is at least the dump's major. 16 stays the floor, so
/// every container dump keeps the image it always used.
pub async fn pg_scratch_image(dump_gz_path: &str) -> String {
    use tokio::io::AsyncReadExt;
    let mut major = None;
    if let Ok(mut child) = safe_command("gzip")
        .args(["-dc", dump_gz_path])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        if let Some(out) = child.stdout.take() {
            let mut buf = Vec::with_capacity(4096);
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                out.take(4096).read_to_end(&mut buf),
            )
            .await;
            major = pg_major_from_header(&String::from_utf8_lossy(&buf));
        }
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
    format!("postgres:{}-alpine", major.unwrap_or(16).clamp(16, 18))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pg() -> RemoteTarget {
        RemoteTarget {
            engine: "postgres".into(),
            host: "db.example.com".into(),
            port: 5432,
            tls_mode: "require".into(),
            server_major: Some(17),
        }
    }
    fn my(engine: &str) -> RemoteTarget {
        RemoteTarget {
            engine: engine.into(),
            host: "10.0.0.5".into(),
            port: 3306,
            tls_mode: "prefer".into(),
            server_major: None,
        }
    }

    #[test]
    fn hosts_and_targets() {
        assert!(pg().validate().is_ok());
        for bad in ["-oProxyCommand", "a b", "db;id", "", "a..b"] {
            let mut t = pg();
            t.host = bad.into();
            assert!(t.validate().is_err(), "{bad}");
        }
        let mut t = pg();
        t.tls_mode = "maybe".into();
        assert!(t.validate().is_err());
        let mut t = pg();
        t.engine = "mongo".into();
        assert!(t.validate().is_err());
    }

    #[test]
    fn pg_client_tracks_server_major_within_bounds() {
        let mut t = pg();
        assert_eq!(client_image(&t), "postgres:17-alpine");
        t.server_major = Some(12);
        assert_eq!(client_image(&t), "postgres:16-alpine");
        t.server_major = Some(25);
        assert_eq!(client_image(&t), "postgres:18-alpine");
        t.server_major = None;
        assert_eq!(client_image(&t), "postgres:17-alpine");
        assert_eq!(client_image(&my("mysql")), "mysql:8.4");
        assert_eq!(client_image(&my("mariadb")), "mariadb:11");
    }

    #[test]
    fn the_password_never_reaches_argv() {
        let t = pg();
        let env = make_env_file(&t, Some("s3cret-pw")).unwrap();
        let cmd = client_command(&t, &env, Tool::Shell, false);
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!argv.iter().any(|a| a.contains("s3cret-pw")));
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--network" && w[1] == "host")
        );
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "-h" && w[1] == "db.example.com")
        );
        assert!(argv.windows(2).any(|w| w[0] == "-p" && w[1] == "5432"));
        assert!(argv.contains(&"--env-file".to_string()));
    }

    #[test]
    fn mysql_uses_tcp_and_capital_p() {
        let t = my("mysql");
        let env = make_env_file(&t, Some("x")).unwrap();
        let argv: Vec<String> = client_command(&t, &env, Tool::Dump, false)
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(argv.windows(2).any(|w| w[0] == "-P" && w[1] == "3306"));
        assert!(argv.contains(&"--protocol=TCP".to_string()));
        assert!(argv.contains(&"mysqldump".to_string()));
        assert!(argv.contains(&"--ssl-mode=PREFERRED".to_string()));
    }

    #[test]
    fn tls_mode_reaches_libpq() {
        let mut t = pg();
        t.tls_mode = "verify-full".into();
        let vars = env_vars(&t, Some("p"));
        assert!(vars.contains(&("PGSSLMODE", "verify-full".to_string())));
        assert!(vars.contains(&("PGSSLROOTCERT", "system".to_string())));
    }

    #[test]
    fn provisioning_sql_is_quoted_and_never_adopts() {
        let stmts = provision_sql(&pg(), "shop", "pa'ss", "%");
        assert!(
            stmts[0]
                .0
                .starts_with("CREATE ROLE \"shop\" LOGIN PASSWORD 'pa''ss'")
        );
        assert!(
            stmts
                .iter()
                .any(|(s, _)| s == "CREATE DATABASE \"shop\" OWNER \"shop\";")
        );
        assert!(!stmts.iter().any(|(s, _)| s.contains("IF NOT EXISTS")));

        let stmts = provision_sql(&my("mariadb"), "shop", "a\\b'c", "10.0.%");
        assert!(stmts[0].0.starts_with("CREATE DATABASE `shop`"));
        assert!(
            stmts[1]
                .0
                .contains("'shop'@'10.0.%' IDENTIFIED BY 'a\\\\b''c'")
        );
        assert!(!stmts.iter().any(|(s, _)| s.contains("IF NOT EXISTS")));
    }

    #[test]
    fn drop_uses_force_only_where_supported() {
        let mut t = pg();
        assert!(drop_sql(&t, "shop", "%")[0].contains("WITH (FORCE)"));
        t.server_major = Some(12);
        assert!(!drop_sql(&t, "shop", "%")[0].contains("FORCE"));
        assert_eq!(
            drop_sql(&my("mysql"), "shop", "%")[1],
            "DROP USER IF EXISTS 'shop'@'%';"
        );
    }

    #[test]
    fn dump_header_major() {
        let head = "--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 17.2\n-- Dumped by pg_dump version 17.2\n";
        assert_eq!(pg_major_from_header(head), Some(17));
        assert_eq!(pg_major_from_header("-- MariaDB dump 10.19"), None);
    }

    #[test]
    fn logins() {
        assert!(is_valid_login("app_user"));
        assert!(is_valid_login("svc.app-1"));
        assert!(!is_valid_login("-u"));
        assert!(!is_valid_login("a'b"));
        assert!(!is_valid_login(&"x".repeat(64)));
    }

    // ── live tests ────────────────────────────────────────────────────────
    // Need Docker and three throwaway servers on the host:
    //   docker run -d --rm --name dp225-pg    -e POSTGRES_PASSWORD=adminpw      -p 127.0.0.1:55432:5432 postgres:17-alpine
    //   docker run -d --rm --name dp225-mysql -e MYSQL_ROOT_PASSWORD=adminpw    -p 127.0.0.1:53306:3306 mysql:8.4
    //   docker run -d --rm --name dp225-maria -e MARIADB_ROOT_PASSWORD=adminpw  -p 127.0.0.1:53307:3306 mariadb:11
    // Run: cargo test external_db::tests::live -- --ignored --test-threads=1

    fn live_target(engine: &str) -> (RemoteTarget, AdminLogin) {
        let (port, user) = match engine {
            "postgres" => (55432, "postgres"),
            "mysql" => (53306, "root"),
            _ => (53307, "root"),
        };
        (
            RemoteTarget {
                engine: engine.into(),
                host: "127.0.0.1".into(),
                port,
                tls_mode: "prefer".into(),
                server_major: None,
            },
            AdminLogin {
                user: user.into(),
                password: "adminpw".into(),
                maintenance_db: "postgres".into(),
                user_host: "%".into(),
            },
        )
    }

    async fn count(t: &RemoteTarget, user: &str, pw: &str, db: &str) -> Result<String, String> {
        let r = query(t, user, pw, db, "SELECT COUNT(*) AS n FROM items").await?;
        Ok(r.rows
            .first()
            .and_then(|r| r.first())
            .cloned()
            .unwrap_or_default())
    }

    async fn live_journey(engine: &str) {
        let (mut t, admin) = live_target(engine);
        let name = "dp225_app";
        let pw = "Pw'quote\\1";
        // Leftovers from an earlier failed run.
        let _ = drop_database(&t, &admin, name).await;

        // Reachable without a login; with one, signed in and allowed to provision.
        let r = test(&t, None).await.unwrap();
        assert!(r.reachable, "{engine}: {}", r.message);
        let r = test(&t, Some(&admin)).await.unwrap();
        assert!(
            r.authenticated && r.can_provision == Some(true),
            "{engine}: {}",
            r.message
        );
        t.server_major = r.server_major;

        // A closed port is an answer, not an error.
        let mut closed = t.clone();
        closed.port = 1;
        assert!(!test(&closed, None).await.unwrap().reachable);

        provision(&t, &admin, name, pw).await.unwrap();
        // Never adopt: a second provision of the same name is refused...
        assert!(provision(&t, &admin, name, "other").await.is_err());
        // ...and leaves the first database and its login intact.
        query(
            &t,
            name,
            pw,
            name,
            "CREATE TABLE items (id INT PRIMARY KEY)",
        )
        .await
        .unwrap();
        query(&t, name, pw, name, "INSERT INTO items VALUES (1), (2), (3)")
            .await
            .unwrap();
        assert_eq!(count(&t, name, pw, name).await.unwrap(), "3");

        // Dump, damage, restore.
        let info = dump(&t, name, name, pw).await.unwrap();
        query(&t, name, pw, name, "DELETE FROM items WHERE id > 1")
            .await
            .unwrap();
        assert_eq!(count(&t, name, pw, name).await.unwrap(), "1");
        let file = dump_dir(name).join(&info.filename);
        restore(&t, name, name, pw, file.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(count(&t, name, pw, name).await.unwrap(), "3");
        if t.is_pg() {
            let head = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("gzip -dc {} | head -c 4096", file.display()))
                .output()
                .unwrap();
            assert_eq!(
                pg_major_from_header(&String::from_utf8_lossy(&head.stdout)),
                t.server_major
            );
            assert_eq!(
                pg_scratch_image(file.to_str().unwrap()).await,
                "postgres:17-alpine"
            );
        }
        std::fs::remove_file(&file).ok();

        // The login changes its own password; the old one stops working.
        reset_password(&t, name, name, pw, "N3w-pass")
            .await
            .unwrap();
        assert!(query(&t, name, pw, name, "SELECT 1").await.is_err());
        query(&t, name, "N3w-pass", name, "SELECT 1").await.unwrap();

        // A failed provision undoes only what it created: the login already
        // exists under a different database name, so the run fails at the
        // login step (mysql) or the role step (pg) and drops nothing of the
        // first database.
        let clash = provision(&t, &admin, name, "x").await;
        assert!(clash.is_err());
        assert_eq!(count(&t, name, "N3w-pass", name).await.unwrap(), "3");

        drop_database(&t, &admin, name).await.unwrap();
        assert!(query(&t, name, "N3w-pass", name, "SELECT 1").await.is_err());

        // Half-way failure: something with the name already exists, but not
        // the thing created first. The run must fail and undo only its own
        // first step, leaving the pre-existing object untouched.
        let clash = "dp225_clash";
        let maint = if t.is_pg() { Some("postgres") } else { None };
        let _ = drop_database(&t, &admin, clash).await;
        let (pre_make, still_there, gone_check) = if t.is_pg() {
            // pg creates the ROLE first; a pre-existing DATABASE makes step 3 fail.
            (
                format!("CREATE DATABASE {clash};"),
                format!("SELECT COUNT(*) FROM pg_database WHERE datname = '{clash}';"),
                format!("SELECT COUNT(*) FROM pg_roles WHERE rolname = '{clash}';"),
            )
        } else {
            // mysql creates the DATABASE first; a pre-existing USER makes step 2 fail.
            (
                format!("CREATE USER '{clash}'@'%' IDENTIFIED BY 'x';"),
                format!("SELECT COUNT(*) FROM mysql.user WHERE user = '{clash}';"),
                format!(
                    "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{clash}';"
                ),
            )
        };
        run_sql(&t, &admin.user, &admin.password, maint, &pre_make, 30)
            .await
            .unwrap();
        assert!(
            provision(&t, &admin, clash, "pw").await.is_err(),
            "{engine}: clash must fail"
        );
        let kept = run_sql(&t, &admin.user, &admin.password, maint, &still_there, 30)
            .await
            .unwrap();
        assert_eq!(
            kept.trim(),
            "1",
            "{engine}: the pre-existing object must survive"
        );
        let undone = run_sql(&t, &admin.user, &admin.password, maint, &gone_check, 30)
            .await
            .unwrap();
        assert_eq!(
            undone.trim(),
            "0",
            "{engine}: what the run created must be undone"
        );
        let _ = drop_database(&t, &admin, clash).await;
    }

    #[tokio::test]
    #[ignore]
    async fn live_postgres() {
        live_journey("postgres").await;
    }

    #[tokio::test]
    #[ignore]
    async fn live_mysql() {
        live_journey("mysql").await;
    }

    #[tokio::test]
    #[ignore]
    async fn live_mariadb() {
        live_journey("mariadb").await;
    }
}
