use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use client_core::pg_repo::PgAuthRepo;
use client_core::repo::AuthReadRepo;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use weixin_auth::config::{AppConfig, AuthSourceMode};
use weixin_auth::redis_client::RedisStateStore;
use weixin_auth::server::{handle_request, AppState};
use weixin_auth::sync::SnapshotManager;
use weixin_auth::weixin::HttpWeixinClient;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let loaded = AppConfig::load_with_mode()?;
    let addr: SocketAddr = format!("{}:{}", loaded.base.server.address, loaded.base.server.port)
        .parse()
        .context("invalid server listen address")?;

    let store = Arc::new(RedisStateStore::new(loaded.base.spring.redis.clone()));
    let weixin = Arc::new(HttpWeixinClient::new()?);

    let snapshot = match loaded.mode {
        AuthSourceMode::StaticYaml => {
            info!(
                "running in static YAML mode with {} client(s)",
                loaded.base.web.clients.len()
            );
            Arc::new(ArcSwap::from_pointee(loaded.base.to_runtime_snapshot()))
        }
        AuthSourceMode::PostgresDb(db) => {
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .connect(&db.database_url)
                .await
                .context("failed to connect to PostgreSQL (fail-fast)")?;
            let repo = Arc::new(PgAuthRepo::new(pool)) as Arc<dyn AuthReadRepo>;
            let mgr = SnapshotManager::initial_load(
                repo,
                Arc::new(db.keyring),
                store.clone(),
                db.instance_id,
            )
            .await
            .context("failed to load initial config snapshot from PostgreSQL")?;
            mgr.clone()
                .spawn_background_sync(db.database_url.as_str().to_string());
            mgr.snapshot.clone()
        }
    };

    let state = Arc::new(AppState {
        snapshot,
        store,
        weixin,
    });

    let listener = TcpListener::bind(addr).await?;
    info!("weixin-auth listening on http://{addr}");

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received, stopping weixin-auth");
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
