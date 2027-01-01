#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod routes;
pub mod safe_cmd;
mod services;
pub mod site_lock;
mod tls;

use axum::{middleware, Router};
use bollard::Docker;
use std::path::Path;
use std::sync::Arc;
use sysinfo::System;
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use tracing_subscriber::EnvFilter;

const SOCKET_PATH: &str = "/var/run/dockpanel/agent.sock";
const CONFIG_DIR: &str = "/etc/dockpanel";

/// Write the agent token owner-only FROM CREATION. A plain `fs::write` followed by
/// a chmod leaves the token readable at the process umask in between, and the
/// chmod's failure was thrown away; an existing looser file is re-chmodded here
/// and that failure is returned.
fn write_token_file(path: &str, token: &str) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(token.as_bytes())?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        std::fs::File::create(path)?.write_all(token.as_bytes())
    }
}

#[tokio::main]
async fn main() {
    // `--print-unit` emits the compiled-in systemd unit and exits. This is how
    // `install-agent.sh` obtains the unit for a fleet member: it already
    // downloads this binary, and the unit travels inside it, so the two can
    // never disagree. It used to hand-write its own copy with the sandbox
    // switched off, and that copy is what every fleet member has been running.
    //
    // Handled before anything else runs. Note the standing hazard this does NOT
    // change: an UNRECOGNISED argument still falls through to the daemon, which
    // binds the agent socket — never run this binary by hand on a box that is
    // already serving one (there is still no `--version`; read /health instead).
    if std::env::args().skip(1).any(|a| a == "--print-unit") {
        print!("{}", services::agent_unit::AGENT_UNIT);
        std::process::exit(0);
    }
    // A site app's start: runs as the web user, never as the daemon.
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == services::env_exec::FLAG) {
        std::process::exit(services::env_exec::run(&argv[1..]));
    }
    // An unrecognised option must be an ERROR, not a daemon. Every version
    // before this one ignored its arguments entirely and went straight to
    // binding the agent socket, so `dockpanel-agent --anything` silently
    // started a second agent — and an installer asking an older binary for
    // `--print-unit` hung for ever instead of being refused (measured, s271).
    // Only `--`-prefixed arguments are judged; bare arguments keep their old
    // behaviour, since nothing passes any.
    if let Some(bad) = std::env::args().skip(1).find(|a| a.starts_with("--")) {
        eprintln!("dockpanel-agent: unknown option '{bad}'");
        eprintln!("The only option is --print-unit, which prints the systemd unit and exits.");
        eprintln!("Running it with no arguments starts the agent daemon.");
        std::process::exit(2);
    }

    // Install rustls CryptoProvider before any TLS usage
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let log_format = std::env::var("LOG_FORMAT").unwrap_or_default();
    if log_format == "json" {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .init();
    }

    // Ensure directories exist
    std::fs::create_dir_all("/var/run/dockpanel").ok();
    std::fs::create_dir_all(CONFIG_DIR).ok();
    std::fs::create_dir_all("/etc/dockpanel/ssl").ok();
    std::fs::create_dir_all("/var/backups/dockpanel").ok();
    std::fs::create_dir_all("/var/backups/dockpanel/databases").ok();
    services::encryption::clear_scratch(std::path::Path::new("/var/backups/dockpanel/databases"));
    std::fs::create_dir_all("/var/backups/dockpanel/volumes").ok();
    std::fs::create_dir_all("/var/backups/dockpanel/nginx-vhosts").ok();

    // The backup tree is root-only, and this repairs what is already on disk.
    // `create_dir_all` above made these 0755 and every writer's redirect made
    // the files 0644, so on a panel host that also serves sites the panel's own
    // database dump — agent tokens in cleartext — was readable by www-data, the
    // uid every hosted site's PHP runs as. Both panel services run as root, so
    // nothing legitimate loses access. See the function's own docs.
    services::backups::secure_backup_tree();
    services::backups::cleanup_stale_sqlite_staging();
    std::fs::create_dir_all("/var/www/acme/.well-known/acme-challenge").ok();

    // One-shot migration, idempotent: give static vhosts already on disk the denies
    // v2.68.0 added to the template. The template alone reaches a site only when
    // something re-renders its vhost, and nothing re-renders on upgrade — so an
    // already-switched site keeps serving its PHP source. update.sh carries the same
    // retrofit, but its own header records that an agent-only box never runs it, so
    // this is the copy that reaches a fleet member. Awaited deliberately: it must
    // finish before the agent starts serving vhost writes of its own.
    services::nginx::retrofit_static_denies().await;

    // Every site vhost refuses a link owned by someone other than its target (the
    // templates say so; this brings the ones on disk along). Links first: an
    // atomic deploy from an earlier version is root's, and would answer 403.
    services::deploy::heal_link_owners().await;
    services::nginx::retrofit_symlink_guard().await;
    services::nginx::retrofit_challenge_page().await;

    // Single-writer version-disclosure hardening: ensure the global nginx
    // drop-in and PHP expose_php = Off ini exist at startup (covering
    // panel hosts, remote fleet members, and manually installed PHP versions).
    services::nginx::ensure_hardening_conf().await;
    routes::crons::heal_percent_in_crontab().await;
    routes::php::write_php_security_ini().await;

    // Load auth token: prefer AGENT_TOKEN env var, then file, then generate new
    let token_path = format!("{CONFIG_DIR}/agent.token");
    let token = if let Ok(env_token) = std::env::var("AGENT_TOKEN") {
        let env_token = env_token.trim().to_string();
        if !env_token.is_empty() {
            // Sync env token to file so both sources stay consistent
            if let Err(e) = write_token_file(&token_path, &env_token) {
                tracing::error!("Could not sync AGENT_TOKEN to {token_path}: {e}; readers of the file will see a stale token");
            }
            tracing::info!("Using agent token from AGENT_TOKEN env var");
            env_token
        } else {
            // Empty env var — fall through to file
            match std::fs::read_to_string(&token_path) {
                Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
                _ => {
                    let t = uuid::Uuid::new_v4().to_string();
                    write_token_file(&token_path, &t).expect("Failed to write agent token");
                    tracing::info!("Generated new agent token (saved to {token_path})");
                    t
                }
            }
        }
    } else {
        // No env var — use file or generate
        match std::fs::read_to_string(&token_path) {
            Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
            _ => {
                let t = uuid::Uuid::new_v4().to_string();
                write_token_file(&token_path, &t).expect("Failed to write agent token");
                tracing::info!("Generated new agent token (saved to {token_path})");
                t
            }
        }
    };

    // Ensure token file permissions are restrictive
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&token_path) {
            let perms = meta.permissions();
            if perms.mode() & 0o777 != 0o600
                && let Err(e) = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))
            {
                tracing::error!("Could not restrict {token_path} to 0600: {e}; the agent token may be readable beyond root");
            }
        }
    }

    // Initialize Tera templates
    let templates = services::nginx::init_templates();

    // Initialize cached System instance (refreshed per request instead of rebuilt)
    let mut sys = System::new_all().expect("sysinfo is unsupported on this platform");
    sys.refresh_all();

    // CPU usage is sampled on its own fixed cadence rather than inside request
    // handlers — a per-request refresh measures the gap since some unrelated
    // caller, which is why an idle box could report ~99%. See the module docs.
    let cpu_sampler = services::cpu_sampler::CpuSampler::new();
    cpu_sampler.spawn();

    // Initialize shared Docker client
    let docker = Docker::connect_with_local_defaults()
        .expect("Failed to connect to Docker daemon");

    // Build shared state
    let state = routes::AppState {
        token: Arc::new(tokio::sync::RwLock::new(token)),
        previous_token: Arc::new(tokio::sync::RwLock::new(None)),
        templates,
        system: Arc::new(Mutex::new(sys)),
        cpu: cpu_sampler.clone(),
        docker,
        network_snapshot: Arc::new(Mutex::new(None)),
    };

    // Build router with auth middleware
    // Terminal WS validates its own token via query param, so it's outside the middleware.
    let app = Router::new()
        .merge(routes::health::router())
        .merge(routes::system::router())
        .merge(routes::nginx::router())
        .merge(routes::ssl::router())
        .merge(routes::ssl_registry::router())
        .merge(routes::database::router())
        .merge(routes::external_db::router())
        .merge(routes::files::router())
        .merge(routes::backups::router())
        .merge(routes::logs::router())
        .merge(routes::docker_apps::router())
        .merge(routes::image_scan::router())
        .merge(routes::sbom::router())
        .merge(routes::security::router())
        .merge(routes::crons::router())
        .merge(routes::php::router())
        .merge(routes::remote_backup::router())
        .merge(routes::database_backup::router())
        .merge(routes::volume_backup::router())
        .merge(routes::backup_verify::router())
        .merge(routes::backup_drill::router())
        .merge(routes::deploy::router())
        .merge(routes::git_build::router())
        .merge(routes::smtp::router())
        .merge(routes::wordpress::router())
        .merge(routes::cms::router())
        .merge(routes::staging::router())
        .merge(routes::services::router())
        .merge(routes::iac::router())
        .merge(routes::updates::router())
        .merge(routes::panel_update::router())
        .merge(routes::diagnostics::router())
        .merge(routes::mail::router())
        .merge(routes::sftp::router())
        .merge(routes::migration::router())
        .merge(routes::service_installer::router())
        .merge(routes::server_utils::router())
        .merge(routes::telemetry::router())
        .route("/auth/rotate-token", axum::routing::post(routes::rotate_token))
        .layer(middleware::from_fn_with_state(state.clone(), routes::auth_middleware))
        .layer(middleware::from_fn(routes::audit_middleware))
        .merge(routes::terminal::router())
        .merge(routes::logs::stream_router())
        .with_state(state);

    // Remove stale socket
    if Path::new(SOCKET_PATH).exists() {
        std::fs::remove_file(SOCKET_PATH).ok();
    }

    let listener = UnixListener::bind(SOCKET_PATH).expect("Failed to bind Unix socket");

    // Socket needs to be reachable from nginx (running as www-data on Debian/Ubuntu,
    // nginx on RHEL-likes) so the panel's `proxy_pass http://unix:.../agent.sock` works.
    // The systemd unit's ExecStartPost previously did this, but it occasionally failed
    // silently (e.g. on rapid restarts), leaving the socket 0600 root:root and the
    // panel toasting "Failed to load system update status". Doing it inline here makes
    // the agent self-sufficient (#54 followup, v2.8.14); the unit's ExecStartPost stays
    // as belt-and-suspenders.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let group_gid = ["www-data", "nginx"]
            .into_iter()
            .find_map(services::accounts::group_id);
        if let Some(gid) = group_gid {
            let path = std::ffi::CString::new(SOCKET_PATH).expect("socket path null");
            // chown(socket, -1 (keep owner), gid) — sets group only.
            unsafe { libc::chown(path.as_ptr(), libc::uid_t::MAX, gid) };
        }
        // Group-readable/writable so nginx (in the resolved group) can connect.
        std::fs::set_permissions(SOCKET_PATH, std::fs::Permissions::from_mode(0o660)).ok();
    }

    // Load or generate the agent TLS cert now, so the fingerprint is available
    // for both the inbound TLS listener and the outbound phone-home payload.
    let (tls_config, cert_fingerprint) = match tls::load_or_generate().await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::error!("Failed to load/generate agent TLS cert: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("Agent TLS cert fingerprint (SHA-256): {cert_fingerprint}");

    // Bring a pre-existing /webmail/ nginx fragment up to the current template.
    // The fragment is written only on the Install click, so without this an
    // existing install never receives a fix to its contents — which is how
    // s262's header fix reached no box at all until s270. No-op when webmail
    // was never installed.
    tokio::spawn(routes::mail::heal_webmail_nginx());

    // Bring pre-existing DockPanel mail servers up to date with an active
    // SMTPS (port 465) service in Postfix master.cf. No-op when Postfix is
    // absent, unmanaged by DockPanel, or already has 465/submissions enabled.
    tokio::spawn(routes::mail::heal_postfix_submissions());

    // Earlier versions pointed PHP `mail()` at a relay it could not use (#193).
    tokio::spawn(services::smtp::remove_php_sendmail_override());

    // Give nginx back its way into SFTP sites' PHP-FPM pools. No-op without one.
    // One after the other: both rewrite SFTP sites' pools.
    tokio::spawn(async {
        services::nginx::heal_sftp_pool_sockets().await;
        services::sftp_accounts::heal_renamed_accounts().await;
        services::sftp_accounts::heal_web_owned_files().await;
    });

    // Same shape, one file over: the agent's OWN unit is written only by an
    // installer, so the sandbox `install-agent.sh` never applied could not
    // reach a single fleet member that already existed. The binary is the one
    // thing that does reach them (six-hourly self-update), so it carries the
    // unit. No-op when the bytes already match, which is every panel box.
    tokio::spawn(services::agent_unit::heal_agent_unit());

    // App units written by earlier versions have PID1 read the tenant's .env.
    tokio::task::spawn_blocking(|| match services::app_process::migrate_env_file_units() {
        Ok(0) => {}
        Ok(n) => tracing::info!("Moved {n} app unit(s) off EnvironmentFile"),
        Err(e) => tracing::error!("Could not move app units off EnvironmentFile: {e}"),
    });

    // Auto-update lines written by earlier versions run wp-cli as root.
    tokio::spawn(async {
        match services::wordpress::migrate_auto_update_lines().await {
            Ok(0) => {}
            Ok(n) => tracing::info!("Moved {n} WordPress auto-update cron line(s) off root"),
            Err(e) => tracing::error!("Could not move WordPress auto-update cron lines off root: {e}"),
        }
    });

    // Start phone-home if configured (remote agent mode)
    if let Some(mut ph_config) = services::phone_home::PhoneHomeConfig::from_env() {
        ph_config.cert_fingerprint = Some(cert_fingerprint.clone());
        tokio::spawn(services::phone_home::run(ph_config, cpu_sampler.clone()));
    }

    // A member used to ALSO bind 127.0.0.1:9090 and serve the ENTIRE router
    // there — `app.clone()`, so files, terminal, exec, databases and the SSH
    // hardening routes all answered on it. Its only caller in the tree was the
    // command poller removed in s305, which could never execute anything, so
    // the port was a second full-surface door that existed to serve nothing.
    // Both are gone; a member is reached on :9443 with TLS and fingerprint
    // pinning, and locally on the unix socket. Do not reintroduce a plaintext
    // loopback copy of the whole router to make some future forwarder easier.

    // Multi-server: start TLS-wrapped TCP listener for remote panel connections.
    // Set AGENT_LISTEN_TCP=0.0.0.0:9443 to enable. The listener always terminates
    // TLS using the self-signed cert at /etc/dockpanel/ssl/agent.{crt,key}; the
    // central panel pins the cert's SHA-256 fingerprint on first checkin (TOFU).
    if let Ok(tcp_addr) = std::env::var("AGENT_LISTEN_TCP") {
        let parsed_addr: std::net::SocketAddr = match tcp_addr.parse() {
            Ok(a) => a,
            Err(e) => {
                tracing::error!("AGENT_LISTEN_TCP {tcp_addr} is not a valid socket address: {e}");
                std::process::exit(1);
            }
        };
        let tcp_app = app.clone();
        let cfg = tls_config.clone();
        tokio::spawn(async move {
            tracing::info!("Agent TLS listener on {parsed_addr} (multi-server remote access)");
            if let Err(e) = axum_server::bind_rustls(parsed_addr, cfg)
                .serve(tcp_app.into_make_service())
                .await
            {
                tracing::error!("Multi-server TLS server error: {e}");
            }
        });
    }

    tracing::info!(
        "DockPanel Agent v{} listening on {SOCKET_PATH}",
        env!("CARGO_PKG_VERSION")
    );

    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!("Agent server error: {e}");
    }

    tracing::info!("DockPanel Agent shut down gracefully");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("Received Ctrl+C, shutting down..."),
        _ = terminate => tracing::info!("Received SIGTERM, shutting down..."),
    }
}
