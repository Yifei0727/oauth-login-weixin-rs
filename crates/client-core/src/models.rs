use crate::envelope::EncryptedEnvelope;
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const CONFIG_CHANGED_CHANNEL: &str = "config_changed";
pub const ALLOWED_SCOPES: &[&str] = &["qrcode", "redirection", "jsconfig"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ClientStatus {
    ACTIVE,
    DISABLED,
    DELETED,
}

impl ClientStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClientStatus::ACTIVE => "ACTIVE",
            ClientStatus::DISABLED => "DISABLED",
            ClientStatus::DELETED => "DELETED",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self> {
        match raw {
            "ACTIVE" => Ok(ClientStatus::ACTIVE),
            "DISABLED" => Ok(ClientStatus::DISABLED),
            "DELETED" => Ok(ClientStatus::DELETED),
            other => bail!("unknown client status: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SecretStatus {
    ACTIVE,
    RETIRING,
    REVOKED,
}

impl SecretStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecretStatus::ACTIVE => "ACTIVE",
            SecretStatus::RETIRING => "RETIRING",
            SecretStatus::REVOKED => "REVOKED",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self> {
        match raw {
            "ACTIVE" => Ok(SecretStatus::ACTIVE),
            "RETIRING" => Ok(SecretStatus::RETIRING),
            "REVOKED" => Ok(SecretStatus::REVOKED),
            other => bail!("unknown secret status: {other}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AdminUserStatus {
    ACTIVE,
    DISABLED,
}

impl AdminUserStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdminUserStatus::ACTIVE => "ACTIVE",
            AdminUserStatus::DISABLED => "DISABLED",
        }
    }

    pub fn from_db(raw: &str) -> Result<Self> {
        match raw {
            "ACTIVE" => Ok(AdminUserStatus::ACTIVE),
            "DISABLED" => Ok(AdminUserStatus::DISABLED),
            other => bail!("unknown admin user status: {other}"),
        }
    }
}

pub fn parse_and_validate_scopes(raw: &str) -> Result<String> {
    let mut normalized = Vec::new();
    for part in raw.split(',') {
        let s = part.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if !ALLOWED_SCOPES.contains(&s.as_str()) {
            bail!("不支持的权限范围: {s}（仅允许 qrcode, redirection, jsconfig）");
        }
        if !normalized.contains(&s) {
            normalized.push(s);
        }
    }
    if normalized.is_empty() {
        bail!("至少需要保留一项权限范围（qrcode, redirection, jsconfig）");
    }
    Ok(normalized.join(","))
}

pub fn validate_secret_id(secret_id: &str) -> Result<()> {
    let trimmed = secret_id.trim();
    if trimmed.len() < 4 || trimmed.len() > 64 {
        bail!("secretId 长度必须在 4 到 64 个字符之间");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("secretId 仅允许字母、数字、下划线和连字符");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SystemConfigRow {
    pub hostname: String,
    pub weixin_appid: String,
    pub weixin_secret_envelope: Option<EncryptedEnvelope>,
    pub weixin_secret_fingerprint: String,
    pub weixin_token_envelope: Option<EncryptedEnvelope>,
    pub weixin_token_fingerprint: String,
    pub qr_expire_seconds: u64,
    pub qr_confirm_min_seconds: u64,
    pub qr_completed_keep_seconds: u64,
    pub qr_login_reply: String,
    pub row_version: i64,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

impl Default for SystemConfigRow {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            weixin_appid: String::new(),
            weixin_secret_envelope: None,
            weixin_secret_fingerprint: String::new(),
            weixin_token_envelope: None,
            weixin_token_fingerprint: String::new(),
            qr_expire_seconds: 300,
            qr_confirm_min_seconds: 120,
            qr_completed_keep_seconds: 300,
            qr_login_reply: "登录成功，请返回网页继续操作".to_string(),
            row_version: 1,
            updated_at: Utc::now(),
            updated_by: "system".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemConfigView {
    pub hostname: String,
    pub weixin_appid: String,
    pub weixin_secret_configured: bool,
    pub weixin_secret_fingerprint: String,
    pub weixin_token_configured: bool,
    pub weixin_token_fingerprint: String,
    pub qr_expire_seconds: u64,
    pub qr_confirm_min_seconds: u64,
    pub qr_completed_keep_seconds: u64,
    pub qr_login_reply: String,
    pub row_version: i64,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

impl From<&SystemConfigRow> for SystemConfigView {
    fn from(row: &SystemConfigRow) -> Self {
        Self {
            hostname: row.hostname.clone(),
            weixin_appid: row.weixin_appid.clone(),
            weixin_secret_configured: row.weixin_secret_envelope.is_some(),
            weixin_secret_fingerprint: row.weixin_secret_fingerprint.clone(),
            weixin_token_configured: row.weixin_token_envelope.is_some(),
            weixin_token_fingerprint: row.weixin_token_fingerprint.clone(),
            qr_expire_seconds: row.qr_expire_seconds,
            qr_confirm_min_seconds: row.qr_confirm_min_seconds,
            qr_completed_keep_seconds: row.qr_completed_keep_seconds,
            qr_login_reply: row.qr_login_reply.clone(),
            row_version: row.row_version,
            updated_at: row.updated_at,
            updated_by: row.updated_by.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpdateSystemConfigInput {
    pub hostname: String,
    pub weixin_appid: String,
    pub new_secret_envelope: Option<EncryptedEnvelope>,
    pub new_token_envelope: Option<EncryptedEnvelope>,
    pub clear_weixin_token: bool,
    pub qr_expire_seconds: u64,
    pub qr_confirm_min_seconds: u64,
    pub qr_completed_keep_seconds: u64,
    pub qr_login_reply: String,
    pub expected_row_version: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RawEncryptedSecret {
    pub id: Uuid,
    pub secret_id: String,
    pub envelope: EncryptedEnvelope,
    pub status: SecretStatus,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct RawClientWithSecrets {
    pub client: ClientRecord,
    pub secrets: Vec<RawEncryptedSecret>,
}

#[derive(Debug, Clone)]
pub struct RawConfigSnapshot {
    pub config_version: i64,
    pub system: SystemConfigRow,
    pub clients: Vec<RawClientWithSecrets>,
}

#[derive(Clone)]
pub struct RuntimeSystemConfig {
    pub hostname: String,
    pub weixin_appid: String,
    pub weixin_secret: Zeroizing<String>,
    pub weixin_secret_fingerprint: String,
    pub weixin_token: Zeroizing<String>,
    pub qr_expire_seconds: u64,
    pub qr_confirm_min_seconds: u64,
    pub qr_completed_keep_seconds: u64,
    pub qr_login_reply: String,
}

impl RuntimeSystemConfig {
    pub fn is_configured(&self) -> bool {
        !self.hostname.trim().is_empty()
            && !self.weixin_appid.trim().is_empty()
            && !self.weixin_secret.trim().is_empty()
    }
}

#[derive(Clone)]
pub struct RuntimeSecret {
    pub fingerprint: String,
    pub secret_key: Zeroizing<String>,
    pub status: SecretStatus,
    pub not_after: Option<DateTime<Utc>>,
}

impl RuntimeSecret {
    pub fn is_usable_at(&self, now: DateTime<Utc>) -> bool {
        match self.status {
            SecretStatus::ACTIVE => !self.secret_key.trim().is_empty(),
            SecretStatus::RETIRING => {
                !self.secret_key.trim().is_empty()
                    && self.not_after.map(|exp| now < exp).unwrap_or(false)
            }
            SecretStatus::REVOKED => false,
        }
    }
}

#[derive(Clone)]
pub struct RuntimeClient {
    pub secret_id: String,
    pub name: String,
    pub description: String,
    pub scopes: Vec<String>,
    pub secrets: Vec<RuntimeSecret>,
}

impl RuntimeClient {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

#[derive(Clone)]
pub struct RuntimeSnapshot {
    pub config_version: i64,
    pub system: RuntimeSystemConfig,
    pub clients: HashMap<String, Arc<RuntimeClient>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientRecord {
    pub secret_id: String,
    pub name: String,
    pub description: String,
    pub status: ClientStatus,
    pub scopes: String,
    pub row_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSecretSummary {
    pub id: Uuid,
    pub recipient_key_id: String,
    pub fingerprint: String,
    pub status: SecretStatus,
    pub not_after: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<&RawEncryptedSecret> for ClientSecretSummary {
    fn from(s: &RawEncryptedSecret) -> Self {
        Self {
            id: s.id,
            recipient_key_id: s.envelope.recipient_key_id.clone(),
            fingerprint: s.envelope.fingerprint.clone(),
            status: s.status,
            not_after: s.not_after,
            created_at: s.created_at,
            revoked_at: s.revoked_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientWithSecrets {
    #[serde(flatten)]
    pub client: ClientRecord,
    pub secrets: Vec<ClientSecretSummary>,
}

#[derive(Debug, Clone)]
pub struct CreateClientInput {
    pub secret_id: String,
    pub name: String,
    pub description: String,
    pub scopes: String,
}

#[derive(Debug, Clone)]
pub struct UpdateClientInput {
    pub name: Option<String>,
    pub description: Option<String>,
    pub scopes: Option<String>,
    pub expected_row_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditContext {
    pub actor: String,
    pub actor_ip: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogRecord {
    pub seq: i64,
    pub ts: DateTime<Utc>,
    pub actor: String,
    pub actor_ip: String,
    pub action: String,
    pub target_secret_id: String,
    pub reason: String,
    pub before_json: Option<serde_json::Value>,
    pub after_json: Option<serde_json::Value>,
    pub config_version: i64,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub limit: i64,
    pub offset: i64,
    pub action: Option<String>,
    pub target_secret_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub checked_count: usize,
    pub broken_seq: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthInstanceRecord {
    pub instance_id: String,
    pub loaded_version: i64,
    pub last_sync_at: DateTime<Utc>,
    pub heartbeat_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatusResponse {
    pub config_version: i64,
    pub updated_at: DateTime<Utc>,
    pub all_online_synced: bool,
    pub instances: Vec<AuthInstanceRecord>,
}

#[derive(Debug, Clone)]
pub struct AdminUserRecord {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub display_name: String,
    pub status: AdminUserStatus,
    pub must_change_password: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUserPublic {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub must_change_password: bool,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl From<&AdminUserRecord> for AdminUserPublic {
    fn from(u: &AdminUserRecord) -> Self {
        Self {
            id: u.id,
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            must_change_password: u.must_change_password,
            last_login_at: u.last_login_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdminSessionRecord {
    pub token_hash: String,
    pub user_id: Uuid,
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub ip_address: String,
    pub user_agent: String,
}
