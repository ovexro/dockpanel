mod backend_client;
mod client;
mod commands;

use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "dockpanel",
    about = "DockPanel CLI — self-hosted server management",
    version
)]
struct Cli {
    /// Output format: table (default) or json
    #[arg(short, long, default_value = "table", global = true)]
    output: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show server status (CPU, memory, disk, uptime)
    Status,
    /// Manage nginx sites
    Sites {
        /// Filter sites by domain substring (case-insensitive)
        #[arg(short, long)]
        filter: Option<String>,
        #[command(subcommand)]
        command: Option<SitesCmd>,
    },
    /// Manage databases
    Db {
        /// Filter databases by name substring (case-insensitive)
        #[arg(short, long)]
        filter: Option<String>,
        #[command(subcommand)]
        command: Option<DbCmd>,
    },
    /// Manage Docker apps
    Apps {
        /// Filter apps by name/domain substring (case-insensitive)
        #[arg(short, long)]
        filter: Option<String>,
        #[command(subcommand)]
        command: Option<AppsCmd>,
    },
    /// Check service health
    Services {
        /// Filter services by name substring (case-insensitive)
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// SSL certificate management
    Ssl {
        #[command(subcommand)]
        command: SslCmd,
    },
    /// Backup management
    Backup {
        #[command(subcommand)]
        command: BackupCmd,
    },
    /// View system and site logs
    Logs {
        /// Domain for site-specific logs
        #[arg(long, short = 'd')]
        domain: Option<String>,
        /// Log type (syslog, nginx, auth, php, mysql)
        #[arg(long, short = 't', default_value = "syslog")]
        r#type: String,
        /// Number of lines
        #[arg(long, short = 'n', default_value = "50")]
        lines: u32,
        /// Filter text
        #[arg(long, short = 'f')]
        filter: Option<String>,
        /// Search pattern (regex)
        #[arg(long, short = 's')]
        search: Option<String>,
    },
    /// Security overview and management
    Security {
        #[command(subcommand)]
        command: Option<SecurityCmd>,
    },
    /// Show top processes by CPU usage
    Top,
    /// PHP version management
    Php {
        #[command(subcommand)]
        command: Option<PhpCmd>,
    },
    /// Run server diagnostics (nginx, resources, SSL, security, logs)
    Diagnose,
    /// Export server configuration as YAML (Infrastructure as Code)
    Export {
        /// Output file (default: stdout)
        #[arg(long, short = 'O')]
        output: Option<String>,
    },
    /// Apply server configuration from YAML file
    Apply {
        /// Path to YAML config file
        file: String,
        /// Show what would change without applying
        #[arg(long)]
        dry_run: bool,
        /// Email for Let's Encrypt SSL provisioning
        #[arg(long)]
        email: Option<String>,
    },
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum SitesCmd {
    /// Create a new site
    Create {
        /// Domain name
        domain: String,
        /// Runtime type: static, php, proxy, node, python, or rust
        #[arg(long, default_value = "static")]
        runtime: String,
        /// Proxy port (required for proxy, node, python, or rust)
        #[arg(long)]
        proxy_port: Option<u16>,
        /// Start command (required for node, python, or rust — e.g. './app serve')
        #[arg(long)]
        app_command: Option<String>,
        /// App systemd MemoryMax limit in MB (64-16384, default 512)
        #[arg(long)]
        memory_mb: Option<u32>,
        /// App systemd CPUQuota percent (10-800, default 100)
        #[arg(long)]
        cpu_quota: Option<u32>,
        /// X-Frame-Options header: SAMEORIGIN (default), DENY, or off
        #[arg(long)]
        x_frame_options: Option<String>,
        /// Enable SSL (auto-provision with Let's Encrypt)
        #[arg(long)]
        ssl: bool,
        /// Email for Let's Encrypt (required with --ssl)
        #[arg(long)]
        ssl_email: Option<String>,
    },
    /// Deploy a prebuilt .tar.gz release archive atomically
    DeployRelease {
        /// Domain name
        domain: String,
        /// Path to the .tar.gz release archive
        archive: String,
        /// Runtime type (default: rust)
        #[arg(long, default_value = "rust")]
        runtime: String,
        /// Start command to verify binary in archive (e.g. './opentopeople serve')
        #[arg(long)]
        app_command: Option<String>,
        /// Optional commit or version label
        #[arg(long)]
        commit: Option<String>,
        /// Comma-separated persistent paths under shared/ (default: storage for rust)
        #[arg(long)]
        shared_dirs: Option<String>,
        /// Run `./<binary> migrate --force` before activating the release
        #[arg(long)]
        migrate: bool,
        /// Number of releases to retain (2-20)
        #[arg(long, default_value_t = 5)]
        keep_releases: u32,
    },
    /// Delete a site
    Delete {
        /// Domain name
        domain: String,
    },
    /// Show site details
    Info {
        /// Domain name
        domain: String,
    },
    /// Manage per-site background workers
    Workers {
        #[command(subcommand)]
        command: SiteWorkersCmd,
    },
    /// Manage structured same-origin sub-path reverse-proxy routes
    ProxyRoutes {
        #[command(subcommand)]
        command: SiteProxyRoutesCmd,
    },
    /// Manage HTTP redirects (exact, prefix, or whole-domain)
    Redirects {
        #[command(subcommand)]
        command: SiteRedirectsCmd,
    },
}

#[derive(Subcommand)]
enum SiteWorkersCmd {
    /// List background workers for a site
    List {
        /// Domain name
        domain: String,
    },
    /// Create or update a background worker systemd service
    Set {
        /// Domain name
        domain: String,
        /// Worker name / ID (e.g. queue, scheduler, reverb)
        name: String,
        /// Command to run (e.g. './opentopeople queue:work database --queue=default,webpush --sleep=3')
        #[arg(long)]
        command: String,
        /// Worker runtime: rust, node, python, or php
        #[arg(long, default_value = "rust")]
        runtime: String,
        /// Number of worker processes (1-8)
        #[arg(long, default_value_t = 1)]
        numprocs: u32,
        /// Memory limit per process in MB (64-4096)
        #[arg(long, default_value_t = 512)]
        memory_mb: u32,
        /// CPU quota per process in percent (10-400)
        #[arg(long, default_value_t = 100)]
        cpu_quota: u32,
        /// Graceful stop timeout in seconds (5-300)
        #[arg(long, default_value_t = 30)]
        stop_grace_secs: u32,
        /// Skip automatic restart on deploys and rollbacks
        #[arg(long)]
        no_restart_on_deploy: bool,
        /// Create in disabled/stopped state
        #[arg(long)]
        disabled: bool,
        /// Optional site-local Unix socket path relative to site root (e.g. shared/run/peerjs.sock; enforces numprocs=1)
        #[arg(long)]
        socket_path: Option<String>,
    },
    /// Remove a background worker
    Remove {
        /// Domain name
        domain: String,
        /// Worker ID / name
        worker_id: String,
    },
    /// Start, stop, or restart a worker (or restart all workers when worker_id is omitted)
    Action {
        /// Domain name
        domain: String,
        /// Action: start, stop, or restart
        action: String,
        /// Worker ID / name (omit with 'restart' to restart all enabled workers)
        worker_id: Option<String>,
    },
    /// Show journal logs for a worker
    Logs {
        /// Domain name
        domain: String,
        /// Worker ID / name
        worker_id: String,
        /// Number of log lines (1-500)
        #[arg(long, short = 'n', default_value_t = 100)]
        lines: u32,
        /// Specific process index (0-based)
        #[arg(long)]
        instance: Option<u32>,
    },
}

#[derive(Subcommand)]
enum SiteProxyRoutesCmd {
    /// Replace a site's sub-path proxy route file with a single structured route
    Set {
        /// Domain name
        domain: String,
        /// Path prefix (e.g. /peerjs/)
        #[arg(long)]
        prefix: String,
        /// Site-local Unix socket relative path (e.g. shared/run/peerjs.sock)
        #[arg(long, conflicts_with = "port")]
        socket: Option<String>,
        /// Loopback TCP port (1024-65535)
        #[arg(long, conflicts_with = "socket")]
        port: Option<u16>,
        /// Disable WebSocket upgrade headers
        #[arg(long)]
        no_websocket: bool,
        /// Enable proxy buffering (disabled by default)
        #[arg(long)]
        buffering: bool,
        /// Disable nginx access and error logs for this location
        #[arg(long)]
        no_logs: bool,
        /// Add Cache-Control: no-store always
        #[arg(long)]
        no_store: bool,
        /// Maximum request body size in KB (default 1024)
        #[arg(long, default_value_t = 1024)]
        max_body_kb: u32,
        /// Proxy read/send timeout in seconds (default 75)
        #[arg(long, default_value_t = 75)]
        read_timeout: u32,
    },
    /// Clear all sub-path proxy routes for a site
    Clear {
        /// Domain name
        domain: String,
    },
}

#[derive(Subcommand)]
enum SiteRedirectsCmd {
    /// List configured redirects for a site
    List {
        /// Domain name
        domain: String,
    },
    /// Add an exact, prefix, or whole-domain redirect
    Add {
        /// Domain name
        domain: String,
        /// Target URL (e.g. https://example.com) or path
        #[arg(long)]
        target: String,
        /// Source path (e.g. /old-page, /old/; defaults to / for whole-domain)
        #[arg(long, default_value = "/")]
        source: String,
        /// Redirect status: 301 or 302
        #[arg(long, default_value = "301")]
        code: String,
        /// Match mode: exact, prefix, or domain
        #[arg(long, default_value = "exact")]
        match_type: String,
        /// Append $request_uri to the target URL
        #[arg(long)]
        preserve_path: bool,
    },
    /// Remove a redirect rule
    Remove {
        /// Domain name
        domain: String,
        /// Source path (use / for whole-domain redirects)
        #[arg(long, default_value = "/")]
        source: String,
        /// Optional match mode filter: exact, prefix, or domain
        #[arg(long)]
        match_type: Option<String>,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Create a new database
    Create {
        /// Database name
        name: String,
        /// Engine: mysql, mariadb, or postgres
        #[arg(long)]
        engine: String,
        /// Root/admin password. Prefer --password-stdin or the interactive
        /// prompt — a value given here is visible to other local users via
        /// `ps`/`/proc` for the life of the process and lands in shell history.
        #[arg(long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Read the root/admin password from stdin (one line) instead of
        /// passing it on the command line.
        #[arg(long)]
        password_stdin: bool,
        /// Host port
        #[arg(long)]
        port: u16,
    },
    /// Delete a database
    Delete {
        /// Container ID
        container_id: String,
    },
    /// Manage native bare-metal host MySQL (no Docker required)
    Mysql {
        #[command(subcommand)]
        command: MysqlCmd,
    },
}

#[derive(Subcommand)]
enum MysqlCmd {
    /// Show native MySQL status on this server
    Status,
    /// Install native MySQL bound to 127.0.0.1 and register it in DockPanel
    Install {
        /// Read an existing MySQL root password from stdin (one line) if socket auth is disabled
        #[arg(long)]
        root_password_stdin: bool,
    },
    /// Register an already-installed native MySQL server in DockPanel
    Connect {
        /// Read MySQL root password from stdin (one line) if socket auth is disabled
        #[arg(long)]
        root_password_stdin: bool,
    },
    /// Uninstall native MySQL server packages (preserves /var/lib/mysql)
    Uninstall,
}

#[derive(Subcommand)]
enum AppsCmd {
    /// List available app templates
    Templates,
    /// Deploy an app from a template
    Deploy {
        /// Template ID
        template: String,
        /// App name
        #[arg(long)]
        name: String,
        /// Host port
        #[arg(long)]
        port: u16,
        /// Domain for auto reverse proxy
        #[arg(long)]
        domain: Option<String>,
        /// Email for Let's Encrypt SSL (requires --domain)
        #[arg(long)]
        ssl_email: Option<String>,
    },
    /// Stop a running app
    Stop {
        /// Container ID
        container_id: String,
    },
    /// Start a stopped app
    Start {
        /// Container ID
        container_id: String,
    },
    /// Restart an app
    Restart {
        /// Container ID
        container_id: String,
    },
    /// Remove an app
    Remove {
        /// Container ID
        container_id: String,
    },
    /// View app logs
    Logs {
        /// Container ID
        container_id: String,
    },
    /// Deploy from a docker-compose.yml file
    Compose {
        /// Path to docker-compose.yml
        file: String,
    },
}

#[derive(Subcommand)]
enum SslCmd {
    /// Check certificate status
    Status {
        /// Domain name
        domain: String,
    },
    /// Provision Let's Encrypt certificate
    Provision {
        /// Domain name
        domain: String,
        /// Email for Let's Encrypt
        #[arg(long)]
        email: String,
        /// Site runtime type: static, php, or proxy
        #[arg(long, default_value = "static")]
        runtime: String,
        /// Proxy port (for proxy runtime)
        #[arg(long)]
        proxy_port: Option<u16>,
        /// Issue even if the certificate already installed for this domain was
        /// obtained somewhere else — it will be REPLACED.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Create a backup
    Create {
        /// Domain name
        domain: String,
    },
    /// List backups for a domain
    List {
        /// Domain name
        domain: String,
    },
    /// Restore from a backup
    Restore {
        /// Domain name
        domain: String,
        /// Backup filename
        filename: String,
    },
    /// Delete a backup
    Delete {
        /// Domain name
        domain: String,
        /// Backup filename
        filename: String,
    },
    /// Create a database backup
    DbCreate {
        /// Container name (e.g., dockpanel-db-mydb)
        container: String,
        /// Database name
        db_name: String,
        /// Database type: mysql, postgres, mongo
        #[arg(long, default_value = "postgres")]
        db_type: String,
        /// Database user
        #[arg(long, default_value = "root")]
        user: String,
        /// Database password. Prefer --password-stdin or the interactive
        /// prompt — a value given here is visible to other local users via
        /// `ps`/`/proc` for the life of the process and lands in shell history.
        #[arg(long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Read the database password from stdin (one line) instead of
        /// passing it on the command line.
        #[arg(long)]
        password_stdin: bool,
    },
    /// List database backups
    DbList {
        /// Database name
        db_name: String,
    },
    /// Create a volume backup
    VolCreate {
        /// Docker volume name
        volume: String,
        /// Container name (for organizing backups)
        container: String,
    },
    /// List volume backups
    VolList {
        /// Container name
        container: String,
    },
    /// Verify a backup
    Verify {
        /// Backup type: site, database, volume
        #[arg(long)]
        r#type: String,
        /// Resource name (domain for site, db_name for database, container for volume)
        name: String,
        /// Backup filename
        filename: String,
        /// Database type, only used when --type database: mysql, mariadb, or postgres
        #[arg(long, default_value = "postgres")]
        db_type: String,
    },
    /// Show backup health overview
    Health,
}

#[derive(Subcommand)]
enum SecurityCmd {
    /// Run a security scan
    Scan,
    /// Firewall management
    Firewall {
        #[command(subcommand)]
        command: Option<FirewallCmd>,
    },
}

#[derive(Subcommand)]
enum FirewallCmd {
    /// Add a firewall rule
    Add {
        /// Port number
        #[arg(long)]
        port: u16,
        /// Protocol: tcp or udp
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// Action: allow or deny
        #[arg(long, default_value = "allow")]
        action: String,
        /// Source IP/CIDR
        #[arg(long)]
        from: Option<String>,
    },
    /// Remove a firewall rule by number
    Remove {
        /// Rule number
        number: u32,
    },
}

#[derive(Subcommand)]
enum PhpCmd {
    /// Install a PHP version
    Install {
        /// PHP version (8.1, 8.2, 8.3, 8.4, 8.5)
        version: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let output = cli.output.clone();

    // Handle completions before token loading (no agent needed)
    if let Commands::Completions { shell } = cli.command {
        clap_complete::generate(shell, &mut Cli::command(), "dockpanel", &mut std::io::stdout());
        return;
    }

    let token = match client::load_token() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("\x1b[31merror:\x1b[0m {e}");
            std::process::exit(1);
        }
    };

    let result = match cli.command {
        Commands::Status => commands::status::cmd_status(&token, &output).await,
        Commands::Sites { filter, command } => match command {
            None => commands::sites::cmd_sites_list(&token, &output, filter.as_deref()).await,
            Some(SitesCmd::Create {
                domain,
                runtime,
                proxy_port,
                app_command,
                memory_mb,
                cpu_quota,
                x_frame_options,
                ssl,
                ssl_email,
            }) => commands::sites::cmd_sites_create(
                &token,
                &domain,
                &runtime,
                proxy_port,
                app_command.as_deref(),
                memory_mb,
                cpu_quota,
                x_frame_options.as_deref(),
                ssl,
                ssl_email.as_deref(),
            )
            .await,
            Some(SitesCmd::DeployRelease {
                domain,
                archive,
                runtime,
                app_command,
                commit,
                shared_dirs,
                migrate,
                keep_releases,
            }) => commands::sites::cmd_sites_deploy_release(
                &token,
                &domain,
                &archive,
                &runtime,
                app_command.as_deref(),
                commit.as_deref(),
                shared_dirs.as_deref(),
                migrate,
                keep_releases,
            )
            .await,
            Some(SitesCmd::Delete { domain }) => commands::sites::cmd_sites_delete(&token, &domain).await,
            Some(SitesCmd::Info { domain }) => commands::sites::cmd_sites_info(&token, &domain).await,
            Some(SitesCmd::Workers { command }) => match command {
                SiteWorkersCmd::List { domain } => {
                    commands::sites::cmd_sites_workers_list(&token, &domain, &output).await
                }
                SiteWorkersCmd::Set {
                    domain,
                    name,
                    command,
                    runtime,
                    numprocs,
                    memory_mb,
                    cpu_quota,
                    stop_grace_secs,
                    no_restart_on_deploy,
                    disabled,
                    socket_path,
                } => {
                    commands::sites::cmd_sites_workers_set(
                        &token,
                        &domain,
                        &name,
                        &command,
                        &runtime,
                        numprocs,
                        memory_mb,
                        cpu_quota,
                        stop_grace_secs,
                        !no_restart_on_deploy,
                        !disabled,
                        socket_path.as_deref(),
                    )
                    .await
                }
                SiteWorkersCmd::Remove { domain, worker_id } => {
                    commands::sites::cmd_sites_workers_remove(&token, &domain, &worker_id).await
                }
                SiteWorkersCmd::Action {
                    domain,
                    action,
                    worker_id,
                } => {
                    commands::sites::cmd_sites_workers_action(
                        &token,
                        &domain,
                        &action,
                        worker_id.as_deref(),
                    )
                    .await
                }
                SiteWorkersCmd::Logs {
                    domain,
                    worker_id,
                    lines,
                    instance,
                } => {
                    commands::sites::cmd_sites_workers_logs(&token, &domain, &worker_id, lines, instance)
                        .await
                }
            },
            Some(SitesCmd::ProxyRoutes { command }) => match command {
                SiteProxyRoutesCmd::Set {
                    domain,
                    prefix,
                    socket,
                    port,
                    no_websocket,
                    buffering,
                    no_logs,
                    no_store,
                    max_body_kb,
                    read_timeout,
                } => {
                    commands::sites::cmd_sites_proxy_routes_set(
                        &token,
                        &domain,
                        &prefix,
                        socket.as_deref(),
                        port,
                        !no_websocket,
                        buffering,
                        no_logs,
                        no_store,
                        max_body_kb,
                        read_timeout,
                    )
                    .await
                }
                SiteProxyRoutesCmd::Clear { domain } => {
                    commands::sites::cmd_sites_proxy_routes_clear(&token, &domain).await
                }
            },
            Some(SitesCmd::Redirects { command }) => match command {
                SiteRedirectsCmd::List { domain } => {
                    commands::sites::cmd_sites_redirects_list(&token, &domain, &output).await
                }
                SiteRedirectsCmd::Add {
                    domain,
                    target,
                    source,
                    code,
                    match_type,
                    preserve_path,
                } => {
                    commands::sites::cmd_sites_redirects_add(
                        &token,
                        &domain,
                        &source,
                        &target,
                        &code,
                        &match_type,
                        preserve_path,
                    )
                    .await
                }
                SiteRedirectsCmd::Remove {
                    domain,
                    source,
                    match_type,
                } => {
                    commands::sites::cmd_sites_redirects_remove(
                        &token,
                        &domain,
                        &source,
                        match_type.as_deref(),
                    )
                    .await
                }
            },
        },
        Commands::Db { filter, command } => match command {
            None => commands::db::cmd_db_list(&token, &output, filter.as_deref()).await,
            Some(DbCmd::Create {
                name,
                engine,
                password,
                password_stdin,
                port,
            }) => commands::db::cmd_db_create(&token, &name, &engine, password, password_stdin, port).await,
            Some(DbCmd::Delete { container_id }) => commands::db::cmd_db_delete(&token, &container_id).await,
            Some(DbCmd::Mysql { command }) => match command {
                MysqlCmd::Status => commands::db::cmd_db_mysql_status(&token, &output).await,
                MysqlCmd::Install { root_password_stdin } => {
                    commands::db::cmd_db_mysql_install(&token, root_password_stdin).await
                }
                MysqlCmd::Connect { root_password_stdin } => {
                    commands::db::cmd_db_mysql_connect(root_password_stdin).await
                }
                MysqlCmd::Uninstall => commands::db::cmd_db_mysql_uninstall(&token).await,
            },
        },
        Commands::Apps { filter, command } => match command {
            None => commands::apps::cmd_apps_list(&token, &output, filter.as_deref()).await,
            Some(AppsCmd::Templates) => commands::apps::cmd_apps_templates(&token, &output).await,
            Some(AppsCmd::Deploy {
                template,
                name,
                port,
                domain,
                ssl_email,
            }) => commands::apps::cmd_apps_deploy(&token, &template, &name, port, domain.as_deref(), ssl_email.as_deref()).await,
            Some(AppsCmd::Stop { container_id }) => commands::apps::cmd_apps_action(&token, &container_id, "stop").await,
            Some(AppsCmd::Start { container_id }) => commands::apps::cmd_apps_action(&token, &container_id, "start").await,
            Some(AppsCmd::Restart { container_id }) => commands::apps::cmd_apps_action(&token, &container_id, "restart").await,
            Some(AppsCmd::Remove { container_id }) => commands::apps::cmd_apps_remove(&token, &container_id).await,
            Some(AppsCmd::Logs { container_id }) => commands::apps::cmd_apps_logs(&token, &container_id).await,
            Some(AppsCmd::Compose { file }) => commands::apps::cmd_apps_compose(&token, &file).await,
        },
        Commands::Services { filter } => commands::status::cmd_services(&token, &output, filter.as_deref()).await,
        Commands::Ssl { command } => match command {
            SslCmd::Status { domain } => commands::ssl::cmd_ssl_status(&token, &domain).await,
            SslCmd::Provision {
                domain,
                email,
                runtime,
                proxy_port,
                force,
            } => commands::ssl::cmd_ssl_provision(&token, &domain, &email, &runtime, proxy_port, force).await,
        },
        Commands::Backup { command } => match command {
            BackupCmd::Create { domain } => commands::backup::cmd_backup_create(&token, &domain).await,
            BackupCmd::List { domain } => commands::backup::cmd_backup_list(&token, &domain, &output).await,
            BackupCmd::Restore { domain, filename } => {
                commands::backup::cmd_backup_restore(&token, &domain, &filename).await
            }
            BackupCmd::Delete { domain, filename } => {
                commands::backup::cmd_backup_delete(&token, &domain, &filename).await
            }
            BackupCmd::DbCreate { container, db_name, db_type, user, password, password_stdin } => {
                commands::backup::cmd_db_backup_create(&token, &container, &db_name, &db_type, &user, password, password_stdin).await
            }
            BackupCmd::DbList { db_name } => {
                commands::backup::cmd_db_backup_list(&token, &db_name, &output).await
            }
            BackupCmd::VolCreate { volume, container } => {
                commands::backup::cmd_vol_backup_create(&token, &volume, &container).await
            }
            BackupCmd::VolList { container } => {
                commands::backup::cmd_vol_backup_list(&token, &container, &output).await
            }
            BackupCmd::Verify { r#type, name, filename, db_type } => {
                commands::backup::cmd_backup_verify(&token, &r#type, &name, &filename, &db_type).await
            }
            BackupCmd::Health => {
                commands::backup::cmd_backup_health(&token).await
            }
        },
        Commands::Logs {
            domain,
            r#type,
            lines,
            filter,
            search,
        } => commands::logs::cmd_logs(&token, domain.as_deref(), &r#type, lines, filter.as_deref(), search.as_deref()).await,
        Commands::Security { command } => match command {
            None => commands::security::cmd_security_overview(&token, &output).await,
            Some(SecurityCmd::Scan) => commands::security::cmd_security_scan(&token, &output).await,
            Some(SecurityCmd::Firewall { command }) => match command {
                None => commands::security::cmd_firewall_list(&token, &output).await,
                Some(FirewallCmd::Add {
                    port,
                    proto,
                    action,
                    from,
                }) => commands::security::cmd_firewall_add(&token, port, &proto, &action, from.as_deref()).await,
                Some(FirewallCmd::Remove { number }) => commands::security::cmd_firewall_remove(&token, number).await,
            },
        },
        Commands::Top => commands::status::cmd_top(&token, &output).await,
        Commands::Php { command } => match command {
            None => commands::php::cmd_php_list(&token, &output).await,
            Some(PhpCmd::Install { version }) => commands::php::cmd_php_install(&token, &version).await,
        },
        Commands::Diagnose => commands::status::cmd_diagnose(&token, &output).await,
        Commands::Export { output: out_file } => commands::iac::cmd_export(&token, out_file.as_deref()).await,
        Commands::Apply { file, dry_run, email } => commands::iac::cmd_apply(&token, &file, dry_run, email.as_deref()).await,
        Commands::Completions { .. } => unreachable!(),
    };

    if let Err(e) = result {
        eprintln!("\x1b[31merror:\x1b[0m {e}");
        std::process::exit(1);
    }
}
