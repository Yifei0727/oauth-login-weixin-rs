use crate::audit::{compute_audit_hash, AuditHashInput, GENESIS_HASH};
use crate::envelope::{
    client_secret_aad, EncryptedEnvelope, KeyRing, SYSTEM_WEIXIN_SECRET_AAD,
    SYSTEM_WEIXIN_TOKEN_AAD,
};
use crate::models::{
    parse_and_validate_scopes, validate_secret_id, AdminSessionRecord, AdminUserRecord,
    AdminUserStatus, AuditContext, AuditLogRecord, AuditQuery, AuthInstanceRecord, ClientRecord,
    ClientSecretSummary, ClientStatus, ClientWithSecrets, CreateClientInput, RawClientWithSecrets,
    RawConfigSnapshot, RawEncryptedSecret, RuntimeClient, RuntimeSecret, RuntimeSnapshot,
    RuntimeSystemConfig, SecretStatus, SyncStatusResponse, SystemConfigRow, SystemConfigView,
    UpdateClientInput, UpdateSystemConfigInput,
};
use anyhow::Context;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use tokio::sync::{broadcast, RwLock};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug)]
pub enum RepoError {
    NotFound(String),
    Conflict(String),
    InvalidInput(String),
    Internal(anyhow::Error),
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepoError::NotFound(m) => write!(f, "not found: {m}"),
            RepoError::Conflict(m) => write!(f, "conflict: {m}"),
            RepoError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            RepoError::Internal(e) => write!(f, "internal error: {e:#}"),
        }
    }
}

impl std::error::Error for RepoError {}

impl From<anyhow::Error> for RepoError {
    fn from(err: anyhow::Error) -> Self {
        RepoError::Internal(err)
    }
}

impl From<sqlx::Error> for RepoError {
    fn from(err: sqlx::Error) -> Self {
        RepoError::Internal(anyhow::Error::new(err))
    }
}

pub type RepoResult<T> = Result<T, RepoError>;

#[derive(Debug, Clone)]
pub struct BootstrapImportSystem {
    pub hostname: String,
    pub weixin_appid: String,
    pub secret_envelope: Option<EncryptedEnvelope>,
    pub token_envelope: Option<EncryptedEnvelope>,
    pub qr_expire_seconds: u64,
    pub qr_confirm_min_seconds: u64,
    pub qr_completed_keep_seconds: u64,
    pub qr_login_reply: String,
}

#[derive(Debug, Clone)]
pub struct BootstrapImportClient {
    pub input: CreateClientInput,
    pub secret_envelope: EncryptedEnvelope,
}

/// Read-only runtime repository interface used by `weixin-auth`.
#[async_trait]
pub trait AuthReadRepo: Send + Sync {
    async fn load_raw_snapshot(&self) -> anyhow::Result<RawConfigSnapshot>;
    async fn get_config_version(&self) -> anyhow::Result<i64>;
    async fn upsert_auth_heartbeat(
        &self,
        instance_id: &str,
        loaded_version: i64,
    ) -> anyhow::Result<()>;
}

/// Read-write repository interface used by `weixin-admin`.
#[async_trait]
pub trait AdminRepo: Send + Sync {
    async fn get_system_config(&self) -> RepoResult<(SystemConfigView, i64)>;

    async fn update_system_config(
        &self,
        input: UpdateSystemConfigInput,
        audit: &AuditContext,
    ) -> RepoResult<(SystemConfigView, i64)>;

    async fn list_clients(&self, include_deleted: bool) -> RepoResult<Vec<ClientWithSecrets>>;

    async fn get_client(&self, secret_id: &str) -> RepoResult<ClientWithSecrets>;

    async fn create_client(
        &self,
        input: CreateClientInput,
        secret_envelope: EncryptedEnvelope,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)>;

    async fn update_client(
        &self,
        secret_id: &str,
        input: UpdateClientInput,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)>;

    async fn set_client_status(
        &self,
        secret_id: &str,
        status: ClientStatus,
        expected_row_version: Option<i64>,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)>;

    async fn rotate_client_secret(
        &self,
        secret_id: &str,
        new_envelope: EncryptedEnvelope,
        grace_seconds: u64,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)>;

    async fn revoke_client_secret(
        &self,
        secret_id: &str,
        fingerprint: &str,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)>;

    async fn import_bootstrap(
        &self,
        system: BootstrapImportSystem,
        clients: Vec<BootstrapImportClient>,
        audit: &AuditContext,
    ) -> RepoResult<(usize, i64)>;

    async fn list_audit_logs(&self, query: AuditQuery) -> RepoResult<Vec<AuditLogRecord>>;

    async fn load_all_audit_logs_for_verify(&self) -> RepoResult<Vec<AuditLogRecord>>;

    async fn record_standalone_audit(
        &self,
        audit: &AuditContext,
        action: &str,
        target_secret_id: &str,
        before_json: Option<serde_json::Value>,
        after_json: Option<serde_json::Value>,
    ) -> RepoResult<()>;

    async fn get_sync_status(&self, online_window_secs: i64) -> RepoResult<SyncStatusResponse>;

    async fn count_admin_users(&self) -> RepoResult<i64>;

    async fn create_admin_user(
        &self,
        username: &str,
        display_name: &str,
        password_hash: &str,
        must_change_password: bool,
    ) -> RepoResult<AdminUserRecord>;

    async fn find_admin_user_by_username(
        &self,
        username: &str,
    ) -> RepoResult<Option<AdminUserRecord>>;

    async fn find_admin_user_by_id(&self, id: Uuid) -> RepoResult<Option<AdminUserRecord>>;

    async fn update_admin_password(
        &self,
        user_id: Uuid,
        new_password_hash: &str,
        keep_session_hash: Option<&str>,
        audit: &AuditContext,
    ) -> RepoResult<()>;

    async fn create_session(&self, session: AdminSessionRecord) -> RepoResult<()>;

    async fn get_session_with_user(
        &self,
        token_hash: &str,
    ) -> RepoResult<Option<(AdminSessionRecord, AdminUserRecord)>>;

    async fn touch_session(&self, token_hash: &str) -> RepoResult<()>;

    async fn delete_session(&self, token_hash: &str) -> RepoResult<()>;
}

/// Decrypt a raw DB snapshot using `weixin-auth`'s X25519 keyring into an immutable runtime snapshot.
pub fn decrypt_runtime_snapshot(
    raw: &RawConfigSnapshot,
    keyring: &KeyRing,
) -> anyhow::Result<RuntimeSnapshot> {
    let weixin_secret = match &raw.system.weixin_secret_envelope {
        Some(env) => keyring
            .decrypt_envelope(env, SYSTEM_WEIXIN_SECRET_AAD)
            .context("failed to decrypt system weixin_secret")?,
        None => Zeroizing::new(String::new()),
    };

    let weixin_token = match &raw.system.weixin_token_envelope {
        Some(env) => keyring
            .decrypt_envelope(env, SYSTEM_WEIXIN_TOKEN_AAD)
            .context("failed to decrypt system weixin_token")?,
        None => Zeroizing::new(String::new()),
    };

    let system = RuntimeSystemConfig {
        hostname: raw.system.hostname.clone(),
        weixin_appid: raw.system.weixin_appid.clone(),
        weixin_secret,
        weixin_secret_fingerprint: raw.system.weixin_secret_fingerprint.clone(),
        weixin_token,
        qr_expire_seconds: raw.system.qr_expire_seconds,
        qr_confirm_min_seconds: raw.system.qr_confirm_min_seconds,
        qr_completed_keep_seconds: raw.system.qr_completed_keep_seconds,
        qr_login_reply: raw.system.qr_login_reply.clone(),
    };

    let mut clients = HashMap::new();
    for entry in &raw.clients {
        if entry.client.status != ClientStatus::ACTIVE {
            continue;
        }
        let aad = client_secret_aad(&entry.client.secret_id);
        let mut runtime_secrets = Vec::new();
        for s in &entry.secrets {
            if s.status == SecretStatus::REVOKED {
                continue;
            }
            let plaintext = keyring
                .decrypt_envelope(&s.envelope, &aad)
                .with_context(|| {
                    format!(
                        "failed to decrypt secret fingerprint={} for client={}",
                        s.envelope.fingerprint, entry.client.secret_id
                    )
                })?;
            runtime_secrets.push(RuntimeSecret {
                fingerprint: s.envelope.fingerprint.clone(),
                secret_key: plaintext,
                status: s.status,
                not_after: s.not_after,
            });
        }
        let scopes: Vec<String> = entry
            .client
            .scopes
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        clients.insert(
            entry.client.secret_id.clone(),
            Arc::new(RuntimeClient {
                secret_id: entry.client.secret_id.clone(),
                name: entry.client.name.clone(),
                description: entry.client.description.clone(),
                scopes,
                secrets: runtime_secrets,
            }),
        );
    }

    Ok(RuntimeSnapshot {
        config_version: raw.config_version,
        system,
        clients,
    })
}

pub fn redact_system_config_for_audit(row: &SystemConfigRow) -> serde_json::Value {
    json!({
        "hostname": row.hostname,
        "weixinAppid": row.weixin_appid,
        "weixinSecretConfigured": row.weixin_secret_envelope.is_some(),
        "weixinSecretFingerprint": row.weixin_secret_fingerprint,
        "weixinTokenConfigured": row.weixin_token_envelope.is_some(),
        "weixinTokenFingerprint": row.weixin_token_fingerprint,
        "qrExpireSeconds": row.qr_expire_seconds,
        "qrConfirmMinSeconds": row.qr_confirm_min_seconds,
        "qrCompletedKeepSeconds": row.qr_completed_keep_seconds,
        "qrLoginReply": row.qr_login_reply,
        "rowVersion": row.row_version,
    })
}

pub fn redact_client_for_audit(
    client: &ClientRecord,
    secrets: &[RawEncryptedSecret],
) -> serde_json::Value {
    let secret_summaries: Vec<serde_json::Value> = secrets
        .iter()
        .map(|s| {
            json!({
                "fingerprint": s.envelope.fingerprint,
                "status": s.status.as_str(),
                "notAfter": s.not_after.map(|t| t.timestamp_millis()),
            })
        })
        .collect();
    json!({
        "secretId": client.secret_id,
        "name": client.name,
        "description": client.description,
        "status": client.status.as_str(),
        "scopes": client.scopes,
        "rowVersion": client.row_version,
        "secrets": secret_summaries,
    })
}

// ---------------------------------------------------------------------------
// Thread-safe InMemoryRepo implementing both AuthReadRepo and AdminRepo for tests
// ---------------------------------------------------------------------------

struct MemoryState {
    config_version: i64,
    config_updated_at: DateTime<Utc>,
    system: SystemConfigRow,
    clients: HashMap<String, ClientRecord>,
    secrets: HashMap<String, Vec<RawEncryptedSecret>>,
    instances: HashMap<String, (i64, DateTime<Utc>, DateTime<Utc>)>,
    audit_logs: Vec<AuditLogRecord>,
    admin_users: HashMap<Uuid, AdminUserRecord>,
    admin_sessions: HashMap<String, AdminSessionRecord>,
}

pub struct InMemoryRepo {
    state: RwLock<MemoryState>,
    notify_tx: broadcast::Sender<i64>,
}

impl Default for InMemoryRepo {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRepo {
    pub fn new() -> Self {
        let (notify_tx, _) = broadcast::channel(64);
        Self {
            state: RwLock::new(MemoryState {
                config_version: 1,
                config_updated_at: Utc::now(),
                system: SystemConfigRow::default(),
                clients: HashMap::new(),
                secrets: HashMap::new(),
                instances: HashMap::new(),
                audit_logs: Vec::new(),
                admin_users: HashMap::new(),
                admin_sessions: HashMap::new(),
            }),
            notify_tx,
        }
    }

    pub fn subscribe_notifications(&self) -> broadcast::Receiver<i64> {
        self.notify_tx.subscribe()
    }

    pub async fn corrupt_audit_entry_for_test(&self, seq: i64, tampered_reason: &str) {
        let mut st = self.state.write().await;
        if let Some(entry) = st.audit_logs.iter_mut().find(|r| r.seq == seq) {
            entry.reason = tampered_reason.to_string();
        }
    }

    fn append_audit_locked(
        st: &mut MemoryState,
        audit: &AuditContext,
        action: &str,
        target_secret_id: &str,
        before_json: Option<serde_json::Value>,
        after_json: Option<serde_json::Value>,
        config_version: i64,
    ) {
        let seq = (st.audit_logs.len() as i64) + 1;
        let ts = Utc::now();
        let prev_hash = st
            .audit_logs
            .last()
            .map(|r| r.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let hash = compute_audit_hash(
            &prev_hash,
            &AuditHashInput {
                ts,
                actor: &audit.actor,
                actor_ip: &audit.actor_ip,
                action,
                target_secret_id,
                reason: &audit.reason,
                before_json: before_json.as_ref(),
                after_json: after_json.as_ref(),
                config_version,
            },
        );
        st.audit_logs.push(AuditLogRecord {
            seq,
            ts,
            actor: audit.actor.clone(),
            actor_ip: audit.actor_ip.clone(),
            action: action.to_string(),
            target_secret_id: target_secret_id.to_string(),
            reason: audit.reason.clone(),
            before_json,
            after_json,
            config_version,
            prev_hash,
            hash,
        });
    }

    fn build_client_with_secrets(st: &MemoryState, secret_id: &str) -> Option<ClientWithSecrets> {
        let client = st.clients.get(secret_id)?.clone();
        let secrets = st
            .secrets
            .get(secret_id)
            .map(|list| list.iter().map(ClientSecretSummary::from).collect())
            .unwrap_or_default();
        Some(ClientWithSecrets { client, secrets })
    }
}

#[async_trait]
impl AuthReadRepo for InMemoryRepo {
    async fn load_raw_snapshot(&self) -> anyhow::Result<RawConfigSnapshot> {
        let st = self.state.read().await;
        let mut clients = Vec::new();
        for c in st.clients.values() {
            if c.status == ClientStatus::ACTIVE {
                let secrets = st
                    .secrets
                    .get(&c.secret_id)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| s.status != SecretStatus::REVOKED)
                    .collect();
                clients.push(RawClientWithSecrets {
                    client: c.clone(),
                    secrets,
                });
            }
        }
        Ok(RawConfigSnapshot {
            config_version: st.config_version,
            system: st.system.clone(),
            clients,
        })
    }

    async fn get_config_version(&self) -> anyhow::Result<i64> {
        Ok(self.state.read().await.config_version)
    }

    async fn upsert_auth_heartbeat(
        &self,
        instance_id: &str,
        loaded_version: i64,
    ) -> anyhow::Result<()> {
        let mut st = self.state.write().await;
        let now = Utc::now();
        let prev = st.instances.get(instance_id).copied();
        let last_sync = match prev {
            Some((v, old_sync, _)) if v == loaded_version => old_sync,
            _ => now,
        };
        st.instances
            .insert(instance_id.to_string(), (loaded_version, last_sync, now));
        Ok(())
    }
}

#[async_trait]
impl AdminRepo for InMemoryRepo {
    async fn get_system_config(&self) -> RepoResult<(SystemConfigView, i64)> {
        let st = self.state.read().await;
        Ok((SystemConfigView::from(&st.system), st.config_version))
    }

    async fn update_system_config(
        &self,
        input: UpdateSystemConfigInput,
        audit: &AuditContext,
    ) -> RepoResult<(SystemConfigView, i64)> {
        let mut st = self.state.write().await;
        if let Some(expected) = input.expected_row_version {
            if st.system.row_version != expected {
                return Err(RepoError::Conflict(
                    "系统配置已被其他管理员更新，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_system_config_for_audit(&st.system);
        st.system.hostname = input.hostname;
        st.system.weixin_appid = input.weixin_appid;
        if let Some(sec_env) = input.new_secret_envelope {
            st.system.weixin_secret_fingerprint = sec_env.fingerprint.clone();
            st.system.weixin_secret_envelope = Some(sec_env);
        }
        if input.clear_weixin_token {
            st.system.weixin_token_envelope = None;
            st.system.weixin_token_fingerprint.clear();
        } else if let Some(tok_env) = input.new_token_envelope {
            st.system.weixin_token_fingerprint = tok_env.fingerprint.clone();
            st.system.weixin_token_envelope = Some(tok_env);
        }
        st.system.qr_expire_seconds = input.qr_expire_seconds;
        st.system.qr_confirm_min_seconds = input.qr_confirm_min_seconds;
        st.system.qr_completed_keep_seconds = input.qr_completed_keep_seconds;
        st.system.qr_login_reply = input.qr_login_reply;
        st.system.row_version += 1;
        st.system.updated_at = Utc::now();
        st.system.updated_by = audit.actor.clone();

        st.config_version += 1;
        st.config_updated_at = Utc::now();
        let ver = st.config_version;
        let after = redact_system_config_for_audit(&st.system);
        Self::append_audit_locked(
            &mut st,
            audit,
            "SYSTEM_CONFIG_UPDATE",
            "system_config",
            Some(before),
            Some(after),
            ver,
        );
        let view = SystemConfigView::from(&st.system);
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((view, ver))
    }

    async fn list_clients(&self, include_deleted: bool) -> RepoResult<Vec<ClientWithSecrets>> {
        let st = self.state.read().await;
        let mut out: Vec<ClientWithSecrets> = st
            .clients
            .keys()
            .filter_map(|id| Self::build_client_with_secrets(&st, id))
            .filter(|c| include_deleted || c.client.status != ClientStatus::DELETED)
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.client.created_at));
        Ok(out)
    }

    async fn get_client(&self, secret_id: &str) -> RepoResult<ClientWithSecrets> {
        let st = self.state.read().await;
        Self::build_client_with_secrets(&st, secret_id)
            .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))
    }

    async fn create_client(
        &self,
        input: CreateClientInput,
        secret_envelope: EncryptedEnvelope,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        validate_secret_id(&input.secret_id).map_err(|e| RepoError::InvalidInput(e.to_string()))?;
        let scopes = parse_and_validate_scopes(&input.scopes)
            .map_err(|e| RepoError::InvalidInput(e.to_string()))?;
        if input.name.trim().is_empty() {
            return Err(RepoError::InvalidInput("应用名称不能为空".to_string()));
        }

        let mut st = self.state.write().await;
        if st.clients.contains_key(&input.secret_id) {
            return Err(RepoError::Conflict(format!(
                "secretId 已存在: {}",
                input.secret_id
            )));
        }
        let now = Utc::now();
        let client = ClientRecord {
            secret_id: input.secret_id.clone(),
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            status: ClientStatus::ACTIVE,
            scopes,
            row_version: 1,
            created_at: now,
            updated_at: now,
            updated_by: audit.actor.clone(),
        };
        let raw_secret = RawEncryptedSecret {
            id: Uuid::new_v4(),
            secret_id: input.secret_id.clone(),
            envelope: secret_envelope,
            status: SecretStatus::ACTIVE,
            not_after: None,
            created_at: now,
            revoked_at: None,
        };
        st.clients.insert(input.secret_id.clone(), client.clone());
        st.secrets
            .insert(input.secret_id.clone(), vec![raw_secret.clone()]);

        st.config_version += 1;
        st.config_updated_at = now;
        let ver = st.config_version;
        let after = redact_client_for_audit(&client, &[raw_secret]);
        Self::append_audit_locked(
            &mut st,
            audit,
            "CLIENT_CREATE",
            &input.secret_id,
            None,
            Some(after),
            ver,
        );
        let result = Self::build_client_with_secrets(&st, &input.secret_id).unwrap();
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((result, ver))
    }

    async fn update_client(
        &self,
        secret_id: &str,
        input: UpdateClientInput,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut st = self.state.write().await;
        let current_secrets = st.secrets.get(secret_id).cloned().unwrap_or_default();
        let client = st
            .clients
            .get_mut(secret_id)
            .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        if client.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict("已删除的接入方不可修改".to_string()));
        }
        if let Some(expected) = input.expected_row_version {
            if client.row_version != expected {
                return Err(RepoError::Conflict(
                    "接入方信息已被其他人修改，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_client_for_audit(client, &current_secrets);
        if let Some(name) = input.name {
            if name.trim().is_empty() {
                return Err(RepoError::InvalidInput("应用名称不能为空".to_string()));
            }
            client.name = name.trim().to_string();
        }
        if let Some(desc) = input.description {
            client.description = desc.trim().to_string();
        }
        if let Some(raw_scopes) = input.scopes {
            client.scopes = parse_and_validate_scopes(&raw_scopes)
                .map_err(|e| RepoError::InvalidInput(e.to_string()))?;
        }
        client.row_version += 1;
        client.updated_at = Utc::now();
        client.updated_by = audit.actor.clone();
        let updated_client = client.clone();

        st.config_version += 1;
        st.config_updated_at = Utc::now();
        let ver = st.config_version;
        let after = redact_client_for_audit(&updated_client, &current_secrets);
        Self::append_audit_locked(
            &mut st,
            audit,
            "CLIENT_UPDATE",
            secret_id,
            Some(before),
            Some(after),
            ver,
        );
        let result = Self::build_client_with_secrets(&st, secret_id).unwrap();
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((result, ver))
    }

    async fn set_client_status(
        &self,
        secret_id: &str,
        status: ClientStatus,
        expected_row_version: Option<i64>,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut st = self.state.write().await;
        let secrets_before = st.secrets.get(secret_id).cloned().unwrap_or_default();
        let client = st
            .clients
            .get_mut(secret_id)
            .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        if client.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict(
                "已删除的接入方不可更改状态".to_string(),
            ));
        }
        if let Some(expected) = expected_row_version {
            if client.row_version != expected {
                return Err(RepoError::Conflict(
                    "接入方信息已被其他人修改，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_client_for_audit(client, &secrets_before);
        let now = Utc::now();
        client.status = status;
        client.row_version += 1;
        client.updated_at = now;
        client.updated_by = audit.actor.clone();
        let updated_client = client.clone();

        if status == ClientStatus::DELETED {
            if let Some(list) = st.secrets.get_mut(secret_id) {
                for s in list.iter_mut() {
                    if s.status != SecretStatus::REVOKED {
                        s.status = SecretStatus::REVOKED;
                        s.revoked_at = Some(now);
                    }
                }
            }
        }

        let secrets_after = st.secrets.get(secret_id).cloned().unwrap_or_default();
        st.config_version += 1;
        st.config_updated_at = now;
        let ver = st.config_version;
        let action = match status {
            ClientStatus::DISABLED => "CLIENT_DISABLE",
            ClientStatus::ACTIVE => "CLIENT_ENABLE",
            ClientStatus::DELETED => "CLIENT_DELETE",
        };
        let after = redact_client_for_audit(&updated_client, &secrets_after);
        Self::append_audit_locked(
            &mut st,
            audit,
            action,
            secret_id,
            Some(before),
            Some(after),
            ver,
        );
        let result = Self::build_client_with_secrets(&st, secret_id).unwrap();
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((result, ver))
    }

    async fn rotate_client_secret(
        &self,
        secret_id: &str,
        new_envelope: EncryptedEnvelope,
        grace_seconds: u64,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut st = self.state.write().await;
        let secrets_before = st.secrets.get(secret_id).cloned().unwrap_or_default();
        let client = st
            .clients
            .get_mut(secret_id)
            .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        if client.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict(
                "已删除的接入方不可轮换密钥".to_string(),
            ));
        }
        let before = redact_client_for_audit(client, &secrets_before);
        let now = Utc::now();
        client.row_version += 1;
        client.updated_at = now;
        client.updated_by = audit.actor.clone();
        let updated_client = client.clone();

        let list = st.secrets.entry(secret_id.to_string()).or_default();
        for s in list.iter_mut() {
            if s.status == SecretStatus::ACTIVE {
                if grace_seconds == 0 {
                    s.status = SecretStatus::REVOKED;
                    s.revoked_at = Some(now);
                } else {
                    s.status = SecretStatus::RETIRING;
                    s.not_after = Some(now + Duration::seconds(grace_seconds as i64));
                }
            }
        }
        list.push(RawEncryptedSecret {
            id: Uuid::new_v4(),
            secret_id: secret_id.to_string(),
            envelope: new_envelope,
            status: SecretStatus::ACTIVE,
            not_after: None,
            created_at: now,
            revoked_at: None,
        });
        let secrets_after = list.clone();

        st.config_version += 1;
        st.config_updated_at = now;
        let ver = st.config_version;
        let after = redact_client_for_audit(&updated_client, &secrets_after);
        Self::append_audit_locked(
            &mut st,
            audit,
            "SECRET_ROTATE",
            secret_id,
            Some(before),
            Some(after),
            ver,
        );
        let result = Self::build_client_with_secrets(&st, secret_id).unwrap();
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((result, ver))
    }

    async fn revoke_client_secret(
        &self,
        secret_id: &str,
        fingerprint: &str,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut st = self.state.write().await;
        let secrets_before = st.secrets.get(secret_id).cloned().unwrap_or_default();
        let client = st
            .clients
            .get_mut(secret_id)
            .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        let before = redact_client_for_audit(client, &secrets_before);
        let now = Utc::now();
        let updated_client = {
            client.row_version += 1;
            client.updated_at = now;
            client.updated_by = audit.actor.clone();
            client.clone()
        };

        let list = st
            .secrets
            .get_mut(secret_id)
            .ok_or_else(|| RepoError::NotFound("未找到密钥记录".to_string()))?;
        let target = list
            .iter_mut()
            .find(|s| s.envelope.fingerprint == fingerprint)
            .ok_or_else(|| RepoError::NotFound(format!("未找到指纹为 {fingerprint} 的密钥")))?;
        target.status = SecretStatus::REVOKED;
        target.revoked_at = Some(now);
        let secrets_after = list.clone();

        st.config_version += 1;
        st.config_updated_at = now;
        let ver = st.config_version;
        let after = redact_client_for_audit(&updated_client, &secrets_after);
        Self::append_audit_locked(
            &mut st,
            audit,
            "SECRET_REVOKE",
            secret_id,
            Some(before),
            Some(after),
            ver,
        );
        let result = Self::build_client_with_secrets(&st, secret_id).unwrap();
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((result, ver))
    }

    async fn import_bootstrap(
        &self,
        system: BootstrapImportSystem,
        clients: Vec<BootstrapImportClient>,
        audit: &AuditContext,
    ) -> RepoResult<(usize, i64)> {
        let mut st = self.state.write().await;
        let now = Utc::now();
        st.system.hostname = system.hostname;
        st.system.weixin_appid = system.weixin_appid;
        if let Some(sec) = system.secret_envelope {
            st.system.weixin_secret_fingerprint = sec.fingerprint.clone();
            st.system.weixin_secret_envelope = Some(sec);
        }
        if let Some(tok) = system.token_envelope {
            st.system.weixin_token_fingerprint = tok.fingerprint.clone();
            st.system.weixin_token_envelope = Some(tok);
        }
        st.system.qr_expire_seconds = system.qr_expire_seconds;
        st.system.qr_confirm_min_seconds = system.qr_confirm_min_seconds;
        st.system.qr_completed_keep_seconds = system.qr_completed_keep_seconds;
        st.system.qr_login_reply = system.qr_login_reply;
        st.system.row_version += 1;
        st.system.updated_at = now;
        st.system.updated_by = audit.actor.clone();

        let mut imported = 0usize;
        for item in clients {
            if st.clients.contains_key(&item.input.secret_id) {
                continue;
            }
            let client = ClientRecord {
                secret_id: item.input.secret_id.clone(),
                name: item.input.name,
                description: item.input.description,
                status: ClientStatus::ACTIVE,
                scopes: parse_and_validate_scopes(&item.input.scopes)
                    .map_err(|e| RepoError::InvalidInput(e.to_string()))?,
                row_version: 1,
                created_at: now,
                updated_at: now,
                updated_by: audit.actor.clone(),
            };
            let raw_sec = RawEncryptedSecret {
                id: Uuid::new_v4(),
                secret_id: item.input.secret_id.clone(),
                envelope: item.secret_envelope,
                status: SecretStatus::ACTIVE,
                not_after: None,
                created_at: now,
                revoked_at: None,
            };
            st.clients.insert(item.input.secret_id.clone(), client);
            st.secrets.insert(item.input.secret_id, vec![raw_sec]);
            imported += 1;
        }
        st.config_version += 1;
        st.config_updated_at = now;
        let ver = st.config_version;
        let after = redact_system_config_for_audit(&st.system);
        Self::append_audit_locked(
            &mut st,
            audit,
            "BOOTSTRAP_IMPORT",
            "system_config",
            None,
            Some(json!({"importedClients": imported, "system": after})),
            ver,
        );
        drop(st);
        let _ = self.notify_tx.send(ver);
        Ok((imported, ver))
    }

    async fn list_audit_logs(&self, query: AuditQuery) -> RepoResult<Vec<AuditLogRecord>> {
        let st = self.state.read().await;
        let limit = query.limit.clamp(1, 200) as usize;
        let offset = query.offset.max(0) as usize;
        let filtered: Vec<AuditLogRecord> = st
            .audit_logs
            .iter()
            .rev()
            .filter(|r| {
                query
                    .action
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|a| r.action == a)
                    .unwrap_or(true)
            })
            .filter(|r| {
                query
                    .target_secret_id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|t| r.target_secret_id == t)
                    .unwrap_or(true)
            })
            .skip(offset)
            .take(limit)
            .cloned()
            .collect();
        Ok(filtered)
    }

    async fn load_all_audit_logs_for_verify(&self) -> RepoResult<Vec<AuditLogRecord>> {
        let st = self.state.read().await;
        Ok(st.audit_logs.clone())
    }

    async fn record_standalone_audit(
        &self,
        audit: &AuditContext,
        action: &str,
        target_secret_id: &str,
        before_json: Option<serde_json::Value>,
        after_json: Option<serde_json::Value>,
    ) -> RepoResult<()> {
        let mut st = self.state.write().await;
        let ver = st.config_version;
        Self::append_audit_locked(
            &mut st,
            audit,
            action,
            target_secret_id,
            before_json,
            after_json,
            ver,
        );
        Ok(())
    }

    async fn get_sync_status(&self, online_window_secs: i64) -> RepoResult<SyncStatusResponse> {
        let st = self.state.read().await;
        let now = Utc::now();
        let cutoff = now - Duration::seconds(online_window_secs);
        let mut instances = Vec::new();
        let mut all_online_synced = true;
        for (id, (loaded_ver, last_sync, hb)) in &st.instances {
            let status = if *hb < cutoff {
                "OFFLINE"
            } else if *loaded_ver >= st.config_version {
                "SYNCED"
            } else {
                all_online_synced = false;
                "SYNCING"
            };
            instances.push(AuthInstanceRecord {
                instance_id: id.clone(),
                loaded_version: *loaded_ver,
                last_sync_at: *last_sync,
                heartbeat_at: *hb,
                status: status.to_string(),
            });
        }
        instances.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        Ok(SyncStatusResponse {
            config_version: st.config_version,
            updated_at: st.config_updated_at,
            all_online_synced,
            instances,
        })
    }

    async fn count_admin_users(&self) -> RepoResult<i64> {
        Ok(self.state.read().await.admin_users.len() as i64)
    }

    async fn create_admin_user(
        &self,
        username: &str,
        display_name: &str,
        password_hash: &str,
        must_change_password: bool,
    ) -> RepoResult<AdminUserRecord> {
        let mut st = self.state.write().await;
        if st.admin_users.values().any(|u| u.username == username) {
            return Err(RepoError::Conflict(format!(
                "管理员用户名已存在: {username}"
            )));
        }
        let now = Utc::now();
        let user = AdminUserRecord {
            id: Uuid::new_v4(),
            username: username.to_string(),
            password_hash: password_hash.to_string(),
            display_name: display_name.to_string(),
            status: AdminUserStatus::ACTIVE,
            must_change_password,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };
        st.admin_users.insert(user.id, user.clone());
        Ok(user)
    }

    async fn find_admin_user_by_username(
        &self,
        username: &str,
    ) -> RepoResult<Option<AdminUserRecord>> {
        let st = self.state.read().await;
        Ok(st
            .admin_users
            .values()
            .find(|u| u.username == username)
            .cloned())
    }

    async fn find_admin_user_by_id(&self, id: Uuid) -> RepoResult<Option<AdminUserRecord>> {
        Ok(self.state.read().await.admin_users.get(&id).cloned())
    }

    async fn update_admin_password(
        &self,
        user_id: Uuid,
        new_password_hash: &str,
        keep_session_hash: Option<&str>,
        audit: &AuditContext,
    ) -> RepoResult<()> {
        let mut st = self.state.write().await;
        let username = {
            let u = st
                .admin_users
                .get_mut(&user_id)
                .ok_or_else(|| RepoError::NotFound("管理员账号不存在".to_string()))?;
            u.password_hash = new_password_hash.to_string();
            u.must_change_password = false;
            u.updated_at = Utc::now();
            u.username.clone()
        };
        st.admin_sessions
            .retain(|tok, s| s.user_id != user_id || keep_session_hash == Some(tok.as_str()));
        let ver = st.config_version;
        Self::append_audit_locked(
            &mut st,
            audit,
            "ADMIN_PASSWORD_CHANGE",
            &username,
            None,
            Some(json!({"username": username})),
            ver,
        );
        Ok(())
    }

    async fn create_session(&self, session: AdminSessionRecord) -> RepoResult<()> {
        let mut st = self.state.write().await;
        let user_id = session.user_id;
        let now = Utc::now();
        st.admin_sessions
            .insert(session.token_hash.clone(), session);
        if let Some(u) = st.admin_users.get_mut(&user_id) {
            u.last_login_at = Some(now);
        }
        Ok(())
    }

    async fn get_session_with_user(
        &self,
        token_hash: &str,
    ) -> RepoResult<Option<(AdminSessionRecord, AdminUserRecord)>> {
        let st = self.state.read().await;
        let Some(sess) = st.admin_sessions.get(token_hash) else {
            return Ok(None);
        };
        if sess.expires_at <= Utc::now() {
            return Ok(None);
        }
        let Some(user) = st.admin_users.get(&sess.user_id) else {
            return Ok(None);
        };
        if user.status != AdminUserStatus::ACTIVE {
            return Ok(None);
        }
        Ok(Some((sess.clone(), user.clone())))
    }

    async fn touch_session(&self, token_hash: &str) -> RepoResult<()> {
        let mut st = self.state.write().await;
        if let Some(sess) = st.admin_sessions.get_mut(token_hash) {
            sess.last_seen_at = Utc::now();
        }
        Ok(())
    }

    async fn delete_session(&self, token_hash: &str) -> RepoResult<()> {
        self.state.write().await.admin_sessions.remove(token_hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::verify_audit_chain;
    use crate::envelope::{encrypt_envelope, generate_keypair};

    #[tokio::test]
    async fn test_in_memory_repo_lifecycle_and_decryption() {
        let (pub_k, priv_k) = generate_keypair("k1").unwrap();
        let keyring = KeyRing::from_single(priv_k);
        let repo = InMemoryRepo::new();
        let audit = AuditContext {
            actor: "admin".to_string(),
            actor_ip: "127.0.0.1".to_string(),
            reason: "setup".to_string(),
        };

        // 1. Update system config
        let sec_env = encrypt_envelope(&pub_k, SYSTEM_WEIXIN_SECRET_AAD, b"wx_sec_val").unwrap();
        let tok_env = encrypt_envelope(&pub_k, SYSTEM_WEIXIN_TOKEN_AAD, b"wx_tok_val").unwrap();
        let (sys_view, ver1) = repo
            .update_system_config(
                UpdateSystemConfigInput {
                    hostname: "https://auth.example.com".to_string(),
                    weixin_appid: "wx1234567890abcdef".to_string(),
                    new_secret_envelope: Some(sec_env),
                    new_token_envelope: Some(tok_env),
                    clear_weixin_token: false,
                    qr_expire_seconds: 300,
                    qr_confirm_min_seconds: 120,
                    qr_completed_keep_seconds: 300,
                    qr_login_reply: "欢迎登录".to_string(),
                    expected_row_version: Some(1),
                },
                &audit,
            )
            .await
            .unwrap();
        assert!(sys_view.weixin_secret_configured);
        assert_eq!(ver1, 2);

        // 2. Create client + rotate secret
        let c_env1 = encrypt_envelope(
            &pub_k,
            &client_secret_aad("ak_app1"),
            b"sk_secret_one_123456",
        )
        .unwrap();
        let (_, ver2) = repo
            .create_client(
                CreateClientInput {
                    secret_id: "ak_app1".to_string(),
                    name: "App 1".to_string(),
                    description: "Desc 1".to_string(),
                    scopes: "qrcode,redirection".to_string(),
                },
                c_env1,
                &audit,
            )
            .await
            .unwrap();
        assert_eq!(ver2, 3);

        let c_env2 = encrypt_envelope(
            &pub_k,
            &client_secret_aad("ak_app1"),
            b"sk_secret_two_123456",
        )
        .unwrap();
        let (rotated, ver3) = repo
            .rotate_client_secret("ak_app1", c_env2, 600, &audit)
            .await
            .unwrap();
        assert_eq!(ver3, 4);
        assert_eq!(rotated.secrets.len(), 2);

        // 3. Auth read + decrypt snapshot
        let raw = repo.load_raw_snapshot().await.unwrap();
        let runtime = decrypt_runtime_snapshot(&raw, &keyring).unwrap();
        assert!(runtime.system.is_configured());
        assert_eq!(runtime.system.weixin_secret.as_str(), "wx_sec_val");
        assert_eq!(runtime.system.weixin_token.as_str(), "wx_tok_val");
        let app = runtime.clients.get("ak_app1").unwrap();
        assert_eq!(app.secrets.len(), 2);
        assert!(app.has_scope("qrcode"));
        assert!(!app.has_scope("jsconfig"));

        // 4. Audit chain valid, then detect tamper
        let logs = repo.load_all_audit_logs_for_verify().await.unwrap();
        assert_eq!(logs.len(), 3);
        assert!(verify_audit_chain(&logs).valid);

        repo.corrupt_audit_entry_for_test(2, "forged").await;
        let tampered_logs = repo.load_all_audit_logs_for_verify().await.unwrap();
        let res = verify_audit_chain(&tampered_logs);
        assert!(!res.valid);
        assert_eq!(res.broken_seq, Some(2));
    }
}
