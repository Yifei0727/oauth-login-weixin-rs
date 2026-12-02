use anyhow::{Context, Result};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use oauth_login_weixin_rs::config::AppConfig;
use oauth_login_weixin_rs::redis_client::RedisStateStore;
use oauth_login_weixin_rs::server::{handle_request, AppState};
use oauth_login_weixin_rs::weixin::HttpWeixinClient;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = AppConfig::load()?;
    let addr: SocketAddr = format!("{}:{}", config.server.address, config.server.port)
        .parse()
        .context("invalid server listen address")?;

    let store = Arc::new(RedisStateStore::new(config.spring.redis.clone()));
    let weixin = Arc::new(HttpWeixinClient::new(
        config.weixin.appid.clone(),
        config.weixin.secret.clone(),
    )?);

    let state = Arc::new(AppState {
        config,
        store,
        weixin,
    });

    let listener = TcpListener::bind(addr).await?;
    info!("weixin-web-oauth2-server (rust) listening on http://{addr}");

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received, stopping server");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let io = TokioIo::new(stream);
                        let conn_state = state.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| handle_request(conn_state.clone(), req));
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
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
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
