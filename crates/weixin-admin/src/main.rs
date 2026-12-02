use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use client_core::envelope::{
    client_secret_aad, encrypt_envelope, generate_keypair, SYSTEM_WEIXIN_SECRET_AAD,
    SYSTEM_WEIXIN_TOKEN_AAD,
};
use client_core::models::{AuditContext, CreateClientInput};
use client_core::password::hash_password;
use client_core::pg_repo::{run_migrations, PgAdminRepo};
use client_core::repo::{AdminRepo, BootstrapImportClient, BootstrapImportSystem};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use weixin_admin::auth::LoginRateLimiter;
use weixin_admin::config::{
    env_or_file, load_database_url, load_recipient_public_key, AdminServeConfig,
};
use weixin_admin::server::{handle_request, AdminAppState};

#[derive(Parser)]
#[command(
    name = "weixin-admin",
    version,
    about = "WeChat OAuth2 Admin Server & CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP Admin Web UI & API server (default)
    Serve,
    /// Generate an X25519 keypair for envelope encryption
    Keygen {
        #[arg(long, default_value = "k1")]
        key_id: String,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Execute PostgreSQL schema migrations
    Migrate,
    /// Create an initial admin account if missing
    BootstrapAdmin {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "系统管理员")]
        display_name: String,
        #[arg(long, default_value = "ADMIN_BOOTSTRAP_PASSWORD")]
        password_env: String,
    },
    /// Import system config and clients from an existing YAML file into PostgreSQL
    ImportYaml {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, default_value = "bootstrap-cli")]
        actor: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Serve => run_serve().await,
        Commands::Keygen { key_id, out_dir } => run_keygen(&key_id, out_dir),
        Commands::Migrate => run_migrate().await,
        Commands::BootstrapAdmin {
            username,
            display_name,
            password_env,
        } => run_bootstrap_admin(&username, &display_name, &password_env).await,
        Commands::ImportYaml { config, actor } => run_import_yaml(&config, &actor).await,
    }
}

async fn run_serve() -> Result<()> {
    let cfg = AdminServeConfig::load_from_env()?;
    let addr: SocketAddr = format!("{}:{}", cfg.address, cfg.port)
        .parse()
        .context("invalid ADMIN_ADDRESS / ADMIN_PORT")?;

    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(&cfg.database_url)
        .await
        .context("failed to connect to PostgreSQL")?;

    if cfg.auto_migrate {
        run_migrations(&pool).await?;
    }

    let repo = Arc::new(PgAdminRepo::new(pool)) as Arc<dyn AdminRepo>;

    if let (Some(username), Some(password)) = (&cfg.bootstrap_username, &cfg.bootstrap_password) {
        let count = repo.count_admin_users().await?;
        if count == 0 {
            if password.len() < 12 {
                bail!("ADMIN_BOOTSTRAP_PASSWORD must be at least 12 characters long");
            }
            let pw_hash = hash_password(password)?;
            repo.create_admin_user(username, "系统管理员", &pw_hash, true)
                .await?;
            info!("created bootstrap admin user '{username}' (must_change_password=true)");
        }
    }

    let state = Arc::new(AdminAppState {
        repo,
        recipient_pub: cfg.recipient_pub,
        rate_limiter: Arc::new(LoginRateLimiter::default()),
        session_ttl_secs: cfg.session_ttl_secs,
        cookie_secure: cfg.cookie_secure,
        online_window_secs: cfg.online_window_secs,
    });

    let listener = TcpListener::bind(addr).await?;
    info!("weixin-admin listening on http://{addr}");

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received, stopping weixin-admin");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let io = TokioIo::new(stream);
                        let conn_state = state.clone();
                        let peer_ip = peer.ip().to_string();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                handle_request(conn_state.clone(), req, Some(peer_ip.clone()))
                            });
                            if let Err(err) = http1::Builder::new().serve_connection(io, svc).await {
                                error!("HTTP connection error: {err}");
                            }
                        });
                    }
                    Err(err) => {
                        error!("TCP accept error: {err}");
                    }
                }
            }
        }
    }

    Ok(())
}

fn run_keygen(key_id: &str, out_dir: Option<PathBuf>) -> Result<()> {
    let (pub_k, priv_k) = generate_keypair(key_id)?;
    if let Some(dir) = out_dir {
        fs::create_dir_all(&dir)?;
        let pub_path = dir.join("auth_x25519_public");
        let priv_path = dir.join("auth_x25519_private");
        fs::write(&pub_path, format!("{}\n", pub_k.encode()))?;
        fs::write(&priv_path, format!("{}\n", priv_k.encode().as_str()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
        }
        println!("Wrote public key  -> {}", pub_path.display());
        println!("Wrote private key -> {}", priv_path.display());
    } else {
        println!("CLIENT_KEY_PUBLIC={}", pub_k.encode());
        println!("CLIENT_KEY_PRIVATE={}", priv_k.encode().as_str());
    }
    Ok(())
}

async fn run_migrate() -> Result<()> {
    let db_url = load_database_url()?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await?;
    run_migrations(&pool).await?;
    println!("Migrations applied successfully.");
    Ok(())
}

async fn run_bootstrap_admin(username: &str, display_name: &str, password_env: &str) -> Result<()> {
    let password = env_or_file(password_env)?
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing password env/file: {password_env}"))?;
    if password.len() < 12 {
        bail!("admin password must be at least 12 characters");
    }
    let db_url = load_database_url()?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await?;
    let repo = PgAdminRepo::new(pool);
    let pw_hash = hash_password(&password)?;
    repo.create_admin_user(username.trim(), display_name.trim(), &pw_hash, false)
        .await?;
    println!("Created admin user '{}'.", username.trim());
    Ok(())
}

async fn run_import_yaml(config_path: &PathBuf, actor: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct YamlRoot {
        web: YamlWeb,
        weixin: YamlWeixin,
    }
    #[derive(Deserialize)]
    struct YamlWeb {
        security: YamlSec,
        #[serde(default)]
        clients: Vec<YamlClient>,
    }
    #[derive(Deserialize)]
    struct YamlSec {
        hostname: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct YamlClient {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        description: Option<String>,
        secret_id: String,
        secret_key: String,
        #[serde(default)]
        scopes: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct YamlWeixin {
        appid: String,
        secret: String,
        #[serde(default)]
        token: String,
        #[serde(default = "d300")]
        qr_expire_seconds: u64,
        #[serde(default = "d120")]
        qr_confirm_min_seconds: u64,
        #[serde(default = "d300")]
        qr_completed_keep_seconds: u64,
        #[serde(default = "dreply")]
        qr_login_reply: String,
    }
    fn d300() -> u64 {
        300
    }
    fn d120() -> u64 {
        120
    }
    fn dreply() -> String {
        "登录成功，请返回网页继续操作".to_string()
    }

    let raw = fs::read_to_string(config_path)?;
    let parsed: YamlRoot = serde_norway::from_str(&raw)?;
    let recipient_pub = load_recipient_public_key()?;
    let db_url = load_database_url()?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await?;
    let repo = PgAdminRepo::new(pool);

    let secret_envelope = if parsed.weixin.secret.trim().is_empty() {
        None
    } else {
        Some(encrypt_envelope(
            &recipient_pub,
            SYSTEM_WEIXIN_SECRET_AAD,
            parsed.weixin.secret.trim().as_bytes(),
        )?)
    };
    let token_envelope = if parsed.weixin.token.trim().is_empty() {
        None
    } else {
        Some(encrypt_envelope(
            &recipient_pub,
            SYSTEM_WEIXIN_TOKEN_AAD,
            parsed.weixin.token.trim().as_bytes(),
        )?)
    };

    let mut clients = Vec::new();
    for c in parsed.web.clients {
        let env = encrypt_envelope(
            &recipient_pub,
            &client_secret_aad(&c.secret_id),
            c.secret_key.as_bytes(),
        )?;
        clients.push(BootstrapImportClient {
            input: CreateClientInput {
                secret_id: c.secret_id.clone(),
                name: c.name.unwrap_or_else(|| c.secret_id.clone()),
                description: c.description.unwrap_or_default(),
                scopes: c
                    .scopes
                    .unwrap_or_else(|| "qrcode,redirection,jsconfig".to_string()),
            },
            secret_envelope: env,
        });
    }

    let (imported, version) = repo
        .import_bootstrap(
            BootstrapImportSystem {
                hostname: parsed
                    .web
                    .security
                    .hostname
                    .trim()
                    .trim_end_matches('/')
                    .to_string(),
                weixin_appid: parsed.weixin.appid.trim().to_string(),
                secret_envelope,
                token_envelope,
                qr_expire_seconds: parsed.weixin.qr_expire_seconds,
                qr_confirm_min_seconds: parsed.weixin.qr_confirm_min_seconds,
                qr_completed_keep_seconds: parsed.weixin.qr_completed_keep_seconds,
                qr_login_reply: parsed.weixin.qr_login_reply,
            },
            clients,
            &AuditContext {
                actor: actor.to_string(),
                actor_ip: "cli".to_string(),
                reason: format!("import YAML from {}", config_path.display()),
            },
        )
        .await?;

    println!(
        "Imported {imported} new client(s) and updated system_config (config_version={version})."
    );
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
