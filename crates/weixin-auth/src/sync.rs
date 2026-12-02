use crate::redis_client::StateStore;
use anyhow::Result;
use arc_swap::ArcSwap;
use client_core::envelope::KeyRing;
use client_core::models::{RuntimeSnapshot, CONFIG_CHANGED_CHANNEL};
use client_core::repo::{decrypt_runtime_snapshot, AuthReadRepo};
use sqlx::postgres::PgListener;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

pub struct SnapshotManager {
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    pub repo: Arc<dyn AuthReadRepo>,
    pub keyring: Arc<KeyRing>,
    pub store: Arc<dyn StateStore>,
    pub instance_id: String,
}

impl SnapshotManager {
    pub async fn initial_load(
        repo: Arc<dyn AuthReadRepo>,
        keyring: Arc<KeyRing>,
        store: Arc<dyn StateStore>,
        instance_id: String,
    ) -> Result<Arc<Self>> {
        let raw = repo.load_raw_snapshot().await?;
        let initial = decrypt_runtime_snapshot(&raw, &keyring)?;
        let version = initial.config_version;
        let client_count = initial.clients.len();
        let snapshot = Arc::new(ArcSwap::from_pointee(initial));
        if let Err(e) = repo.upsert_auth_heartbeat(&instance_id, version).await {
            warn!("initial auth_instances heartbeat failed: {e:#}");
        }
        info!(
            "loaded initial config snapshot version={version}, active_clients={client_count}, instance_id={instance_id}"
        );
        Ok(Arc::new(Self {
            snapshot,
            repo,
            keyring,
            store,
            instance_id,
        }))
    }

    pub async fn reload_snapshot(&self) -> Result<i64> {
        let prev = self.snapshot.load_full();
        let raw = self.repo.load_raw_snapshot().await?;
        let next = decrypt_runtime_snapshot(&raw, &self.keyring)?;
        let new_version = next.config_version;
        let client_count = next.clients.len();

        let weixin_cred_changed = prev.system.weixin_appid != next.system.weixin_appid
            || prev.system.weixin_secret_fingerprint != next.system.weixin_secret_fingerprint;

        self.snapshot.store(Arc::new(next));

        if weixin_cred_changed {
            info!("WeChat AppID/AppSecret changed at version={new_version}, evicting cached access_token & jsapi_ticket");
            if let Err(e) = self.store.evict_server_access_token().await {
                warn!("failed to evict server access_token from Redis: {e:#}");
            }
            if let Err(e) = self.store.evict_js_ticket().await {
                warn!("failed to evict jsapi_ticket from Redis: {e:#}");
            }
        }

        if let Err(e) = self
            .repo
            .upsert_auth_heartbeat(&self.instance_id, new_version)
            .await
        {
            warn!("failed to update auth_instances heartbeat after reload: {e:#}");
        }

        info!(
            "reloaded config snapshot version={new_version}, active_clients={client_count}, instance_id={}",
            self.instance_id
        );
        Ok(new_version)
    }

    pub fn spawn_background_sync(self: Arc<Self>, database_url: String) {
        let listen_mgr = self.clone();
        tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                match PgListener::connect(&database_url).await {
                    Ok(mut listener) => {
                        if let Err(e) = listener.listen(CONFIG_CHANGED_CHANNEL).await {
                            error!("PostgreSQL LISTEN {CONFIG_CHANGED_CHANNEL} failed: {e}");
                        } else {
                            info!("listening on PostgreSQL channel '{CONFIG_CHANGED_CHANNEL}'");
                            backoff_secs = 1;
                            if let Err(e) = listen_mgr.reload_snapshot().await {
                                warn!("reload after LISTEN connect failed (keeping cached snapshot): {e:#}");
                            }
                            loop {
                                match listener.recv().await {
                                    Ok(notif) => {
                                        info!(
                                            "received NOTIFY {CONFIG_CHANGED_CHANNEL}: {}",
                                            notif.payload()
                                        );
                                        if let Err(e) = listen_mgr.reload_snapshot().await {
                                            error!("snapshot reload after NOTIFY failed (keeping cached snapshot): {e:#}");
                                        }
                                    }
                                    Err(e) => {
                                        warn!("PostgreSQL LISTEN connection dropped: {e}; reconnecting");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("PostgreSQL LISTEN connect failed: {e}; retrying in {backoff_secs}s");
                    }
                }
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
            }
        });

        let poll_mgr = self;
        tokio::spawn(async move {
            let mut version_tick = tokio::time::interval(Duration::from_secs(15));
            let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(10));
            // Skip immediate first ticks since initial_load already synced & sent heartbeat
            version_tick.tick().await;
            heartbeat_tick.tick().await;

            loop {
                tokio::select! {
                    _ = version_tick.tick() => {
                        match poll_mgr.repo.get_config_version().await {
                            Ok(remote_ver) => {
                                let local_ver = poll_mgr.snapshot.load().config_version;
                                if remote_ver != local_ver {
                                    info!("version poll detected change local={local_ver} -> remote={remote_ver}");
                                    if let Err(e) = poll_mgr.reload_snapshot().await {
                                        warn!("poll reload failed (keeping cached snapshot): {e:#}");
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("fallback version poll failed (keeping cached snapshot): {e:#}");
                            }
                        }
                    }
                    _ = heartbeat_tick.tick() => {
                        let local_ver = poll_mgr.snapshot.load().config_version;
                        if let Err(e) = poll_mgr.repo.upsert_auth_heartbeat(&poll_mgr.instance_id, local_ver).await {
                            warn!("auth_instances heartbeat failed: {e:#}");
                        }
                    }
                }
            }
        });
    }
}
