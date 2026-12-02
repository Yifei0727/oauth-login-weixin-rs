use crate::audit::{compute_audit_hash, AuditHashInput, GENESIS_HASH};
use crate::envelope::EncryptedEnvelope;
use crate::models::{
    parse_and_validate_scopes, validate_secret_id, AdminSessionRecord, AdminUserRecord,
    AdminUserStatus, AuditContext, AuditLogRecord, AuditQuery, AuthInstanceRecord, ClientRecord,
    ClientSecretSummary, ClientStatus, ClientWithSecrets, CreateClientInput, RawClientWithSecrets,
    RawConfigSnapshot, RawEncryptedSecret, SecretStatus, SyncStatusResponse, SystemConfigRow,
    SystemConfigView, UpdateClientInput, UpdateSystemConfigInput, CONFIG_CHANGED_CHANNEL,
};
use crate::repo::{
    redact_client_for_audit, redact_system_config_for_audit, AdminRepo, AuthReadRepo,
    BootstrapImportClient, BootstrapImportSystem, RepoError, RepoResult,
};
use anyhow::{anyhow, Context};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::HashMap;
use uuid::Uuid;

pub const INIT_SQL: &str = include_str!("../../../migrations/0001_init.sql");

pub async fn run_migrations(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::raw_sql(INIT_SQL)
        .execute(pool)
        .await
        .context("failed to execute schema migration SQL")?;
    Ok(())
}

pub struct PgAuthRepo {
    pool: PgPool,
}

impl PgAuthRepo {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AuthReadRepo for PgAuthRepo {
    async fn load_raw_snapshot(&self) -> anyhow::Result<RawConfigSnapshot> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;

        let config_version: i64 =
            sqlx::query_scalar("SELECT version FROM config_state WHERE id = 1")
                .fetch_one(&mut *tx)
                .await
                .context("missing config_state row (id=1)")?;

        let sys_row = sqlx::query(
            "SELECT hostname, weixin_appid,
                    weixin_secret_key_id, weixin_secret_ephemeral_pub, weixin_secret_nonce, weixin_secret_ciphertext, weixin_secret_fingerprint,
                    weixin_token_key_id, weixin_token_ephemeral_pub, weixin_token_nonce, weixin_token_ciphertext, weixin_token_fingerprint,
                    qr_expire_seconds, qr_confirm_min_seconds, qr_completed_keep_seconds, qr_login_reply,
                    row_version, updated_at, updated_by
             FROM system_config WHERE id = 1",
        )
        .fetch_one(&mut *tx)
        .await
        .context("missing system_config row (id=1)")?;
        let system = row_to_system_config(&sys_row)?;

        let client_rows = sqlx::query(
            "SELECT secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by
             FROM clients
             WHERE status = 'ACTIVE'",
        )
        .fetch_all(&mut *tx)
        .await?;

        let secret_rows = sqlx::query(
            "SELECT cs.id, cs.secret_id, cs.recipient_key_id, cs.ephemeral_pub, cs.nonce, cs.ciphertext,
                    cs.fingerprint, cs.status, cs.not_after, cs.created_at, cs.revoked_at
             FROM client_secrets cs
             INNER JOIN clients c ON c.secret_id = cs.secret_id
             WHERE c.status = 'ACTIVE' AND cs.status != 'REVOKED'",
        )
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let mut secrets_map: HashMap<String, Vec<RawEncryptedSecret>> = HashMap::new();
        for row in secret_rows {
            let sec = row_to_raw_secret(&row)?;
            secrets_map
                .entry(sec.secret_id.clone())
                .or_default()
                .push(sec);
        }

        let mut clients = Vec::with_capacity(client_rows.len());
        for row in client_rows {
            let client = row_to_client(&row)?;
            let secrets = secrets_map.remove(&client.secret_id).unwrap_or_default();
            clients.push(RawClientWithSecrets { client, secrets });
        }

        Ok(RawConfigSnapshot {
            config_version,
            system,
            clients,
        })
    }

    async fn get_config_version(&self) -> anyhow::Result<i64> {
        let ver: i64 = sqlx::query_scalar("SELECT version FROM config_state WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        Ok(ver)
    }

    async fn upsert_auth_heartbeat(
        &self,
        instance_id: &str,
        loaded_version: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO auth_instances (instance_id, loaded_version, last_sync_at, heartbeat_at)
             VALUES ($1, $2, NOW(), NOW())
             ON CONFLICT (instance_id) DO UPDATE SET
               last_sync_at = CASE
                   WHEN auth_instances.loaded_version <> EXCLUDED.loaded_version THEN NOW()
                   ELSE auth_instances.last_sync_at
               END,
               loaded_version = EXCLUDED.loaded_version,
               heartbeat_at = NOW()",
        )
        .bind(instance_id)
        .bind(loaded_version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

pub struct PgAdminRepo {
    pool: PgPool,
}

impl PgAdminRepo {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn lock_and_bump_config_version(tx: &mut Transaction<'_, Postgres>) -> RepoResult<i64> {
        let ver: i64 = sqlx::query_scalar(
            "UPDATE config_state SET version = version + 1, updated_at = NOW()
             WHERE id = 1
             RETURNING version",
        )
        .fetch_one(&mut **tx)
        .await
        .context("failed to increment config_state.version")?;
        Ok(ver)
    }

    async fn lock_config_state_for_audit(tx: &mut Transaction<'_, Postgres>) -> RepoResult<i64> {
        let ver: i64 =
            sqlx::query_scalar("SELECT version FROM config_state WHERE id = 1 FOR UPDATE")
                .fetch_one(&mut **tx)
                .await
                .context("failed to lock config_state")?;
        Ok(ver)
    }

    async fn append_audit_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        audit: &AuditContext,
        action: &str,
        target_secret_id: &str,
        before_json: Option<serde_json::Value>,
        after_json: Option<serde_json::Value>,
        config_version: i64,
    ) -> RepoResult<()> {
        let prev_hash: String =
            sqlx::query_scalar("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                .fetch_optional(&mut **tx)
                .await?
                .unwrap_or_else(|| GENESIS_HASH.to_string());

        let ts: DateTime<Utc> = sqlx::query_scalar("SELECT date_trunc('milliseconds', NOW())")
            .fetch_one(&mut **tx)
            .await?;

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

        sqlx::query(
            "INSERT INTO audit_log
             (ts, actor, actor_ip, action, target_secret_id, reason, before_json, after_json, config_version, prev_hash, hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(ts)
        .bind(&audit.actor)
        .bind(&audit.actor_ip)
        .bind(action)
        .bind(target_secret_id)
        .bind(&audit.reason)
        .bind(before_json)
        .bind(after_json)
        .bind(config_version)
        .bind(prev_hash)
        .bind(hash)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn notify_config_changed(
        tx: &mut Transaction<'_, Postgres>,
        version: i64,
    ) -> RepoResult<()> {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CONFIG_CHANGED_CHANNEL)
            .bind(version.to_string())
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    async fn load_system_config_in_tx(
        tx: &mut Transaction<'_, Postgres>,
    ) -> RepoResult<SystemConfigRow> {
        let row = sqlx::query(
            "SELECT hostname, weixin_appid,
                    weixin_secret_key_id, weixin_secret_ephemeral_pub, weixin_secret_nonce, weixin_secret_ciphertext, weixin_secret_fingerprint,
                    weixin_token_key_id, weixin_token_ephemeral_pub, weixin_token_nonce, weixin_token_ciphertext, weixin_token_fingerprint,
                    qr_expire_seconds, qr_confirm_min_seconds, qr_completed_keep_seconds, qr_login_reply,
                    row_version, updated_at, updated_by
             FROM system_config WHERE id = 1 FOR UPDATE",
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(row_to_system_config(&row)?)
    }

    async fn fetch_client_with_secrets_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        secret_id: &str,
    ) -> RepoResult<(ClientRecord, Vec<RawEncryptedSecret>)> {
        let client_row = sqlx::query(
            "SELECT secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by
             FROM clients WHERE secret_id = $1 FOR UPDATE",
        )
        .bind(secret_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        let client = row_to_client(&client_row)?;

        let secret_rows = sqlx::query(
            "SELECT id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint,
                    status, not_after, created_at, revoked_at
             FROM client_secrets WHERE secret_id = $1 ORDER BY created_at DESC",
        )
        .bind(secret_id)
        .fetch_all(&mut **tx)
        .await?;
        let mut secrets = Vec::with_capacity(secret_rows.len());
        for r in secret_rows {
            secrets.push(row_to_raw_secret(&r)?);
        }
        Ok((client, secrets))
    }
}

#[async_trait]
impl AdminRepo for PgAdminRepo {
    async fn get_system_config(&self) -> RepoResult<(SystemConfigView, i64)> {
        let row = sqlx::query(
            "SELECT s.hostname, s.weixin_appid,
                    s.weixin_secret_key_id, s.weixin_secret_ephemeral_pub, s.weixin_secret_nonce, s.weixin_secret_ciphertext, s.weixin_secret_fingerprint,
                    s.weixin_token_key_id, s.weixin_token_ephemeral_pub, s.weixin_token_nonce, s.weixin_token_ciphertext, s.weixin_token_fingerprint,
                    s.qr_expire_seconds, s.qr_confirm_min_seconds, s.qr_completed_keep_seconds, s.qr_login_reply,
                    s.row_version, s.updated_at, s.updated_by,
                    c.version AS config_version
             FROM system_config s
             CROSS JOIN config_state c
             WHERE s.id = 1 AND c.id = 1",
        )
        .fetch_one(&self.pool)
        .await?;
        let sys = row_to_system_config(&row)?;
        let config_version: i64 = row.try_get("config_version")?;
        Ok((SystemConfigView::from(&sys), config_version))
    }

    async fn update_system_config(
        &self,
        input: UpdateSystemConfigInput,
        audit: &AuditContext,
    ) -> RepoResult<(SystemConfigView, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let current = Self::load_system_config_in_tx(&mut tx).await?;
        if let Some(expected) = input.expected_row_version {
            if current.row_version != expected {
                return Err(RepoError::Conflict(
                    "系统配置已被其他管理员更新，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_system_config_for_audit(&current);

        let (sec_key_id, sec_pub, sec_nonce, sec_ct, sec_fp) = match &input.new_secret_envelope {
            Some(env) => (
                Some(env.recipient_key_id.clone()),
                Some(env.ephemeral_pub.clone()),
                Some(env.nonce.clone()),
                Some(env.ciphertext.clone()),
                env.fingerprint.clone(),
            ),
            None => match &current.weixin_secret_envelope {
                Some(env) => (
                    Some(env.recipient_key_id.clone()),
                    Some(env.ephemeral_pub.clone()),
                    Some(env.nonce.clone()),
                    Some(env.ciphertext.clone()),
                    current.weixin_secret_fingerprint.clone(),
                ),
                None => (None, None, None, None, String::new()),
            },
        };

        let (tok_key_id, tok_pub, tok_nonce, tok_ct, tok_fp) = if input.clear_weixin_token {
            (None, None, None, None, String::new())
        } else {
            match &input.new_token_envelope {
                Some(env) => (
                    Some(env.recipient_key_id.clone()),
                    Some(env.ephemeral_pub.clone()),
                    Some(env.nonce.clone()),
                    Some(env.ciphertext.clone()),
                    env.fingerprint.clone(),
                ),
                None => match &current.weixin_token_envelope {
                    Some(env) => (
                        Some(env.recipient_key_id.clone()),
                        Some(env.ephemeral_pub.clone()),
                        Some(env.nonce.clone()),
                        Some(env.ciphertext.clone()),
                        current.weixin_token_fingerprint.clone(),
                    ),
                    None => (None, None, None, None, String::new()),
                },
            }
        };

        let row = sqlx::query(
            "UPDATE system_config SET
                hostname = $1,
                weixin_appid = $2,
                weixin_secret_key_id = $3,
                weixin_secret_ephemeral_pub = $4,
                weixin_secret_nonce = $5,
                weixin_secret_ciphertext = $6,
                weixin_secret_fingerprint = $7,
                weixin_token_key_id = $8,
                weixin_token_ephemeral_pub = $9,
                weixin_token_nonce = $10,
                weixin_token_ciphertext = $11,
                weixin_token_fingerprint = $12,
                qr_expire_seconds = $13,
                qr_confirm_min_seconds = $14,
                qr_completed_keep_seconds = $15,
                qr_login_reply = $16,
                row_version = row_version + 1,
                updated_at = NOW(),
                updated_by = $17
             WHERE id = 1
             RETURNING hostname, weixin_appid,
                       weixin_secret_key_id, weixin_secret_ephemeral_pub, weixin_secret_nonce, weixin_secret_ciphertext, weixin_secret_fingerprint,
                       weixin_token_key_id, weixin_token_ephemeral_pub, weixin_token_nonce, weixin_token_ciphertext, weixin_token_fingerprint,
                       qr_expire_seconds, qr_confirm_min_seconds, qr_completed_keep_seconds, qr_login_reply,
                       row_version, updated_at, updated_by",
        )
        .bind(&input.hostname)
        .bind(&input.weixin_appid)
        .bind(sec_key_id)
        .bind(sec_pub)
        .bind(sec_nonce)
        .bind(sec_ct)
        .bind(sec_fp)
        .bind(tok_key_id)
        .bind(tok_pub)
        .bind(tok_nonce)
        .bind(tok_ct)
        .bind(tok_fp)
        .bind(input.qr_expire_seconds as i64)
        .bind(input.qr_confirm_min_seconds as i64)
        .bind(input.qr_completed_keep_seconds as i64)
        .bind(&input.qr_login_reply)
        .bind(&audit.actor)
        .fetch_one(&mut *tx)
        .await?;

        let updated = row_to_system_config(&row)?;
        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = redact_system_config_for_audit(&updated);
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "SYSTEM_CONFIG_UPDATE",
            "system_config",
            Some(before),
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((SystemConfigView::from(&updated), config_version))
    }

    async fn list_clients(&self, include_deleted: bool) -> RepoResult<Vec<ClientWithSecrets>> {
        let client_rows = sqlx::query(
            "SELECT secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by
             FROM clients
             WHERE ($1 OR status <> 'DELETED')
             ORDER BY created_at DESC",
        )
        .bind(include_deleted)
        .fetch_all(&self.pool)
        .await?;

        let secret_rows = sqlx::query(
            "SELECT id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint,
                    status, not_after, created_at, revoked_at
             FROM client_secrets
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut secrets_map: HashMap<String, Vec<ClientSecretSummary>> = HashMap::new();
        for r in secret_rows {
            let raw = row_to_raw_secret(&r)?;
            secrets_map
                .entry(raw.secret_id.clone())
                .or_default()
                .push(ClientSecretSummary::from(&raw));
        }

        let mut out = Vec::with_capacity(client_rows.len());
        for r in client_rows {
            let client = row_to_client(&r)?;
            let secrets = secrets_map.remove(&client.secret_id).unwrap_or_default();
            out.push(ClientWithSecrets { client, secrets });
        }
        Ok(out)
    }

    async fn get_client(&self, secret_id: &str) -> RepoResult<ClientWithSecrets> {
        let row = sqlx::query(
            "SELECT secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by
             FROM clients WHERE secret_id = $1",
        )
        .bind(secret_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| RepoError::NotFound(format!("未找到接入方: {secret_id}")))?;
        let client = row_to_client(&row)?;

        let secret_rows = sqlx::query(
            "SELECT id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint,
                    status, not_after, created_at, revoked_at
             FROM client_secrets WHERE secret_id = $1 ORDER BY created_at DESC",
        )
        .bind(secret_id)
        .fetch_all(&self.pool)
        .await?;
        let mut secrets = Vec::with_capacity(secret_rows.len());
        for r in secret_rows {
            let raw = row_to_raw_secret(&r)?;
            secrets.push(ClientSecretSummary::from(&raw));
        }
        Ok(ClientWithSecrets { client, secrets })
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

        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;

        let insert_res = sqlx::query(
            "INSERT INTO clients (secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by)
             VALUES ($1, $2, $3, 'ACTIVE', $4, 1, NOW(), NOW(), $5)
             RETURNING secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by",
        )
        .bind(input.secret_id.trim())
        .bind(input.name.trim())
        .bind(input.description.trim())
        .bind(&scopes)
        .bind(&audit.actor)
        .fetch_one(&mut *tx)
        .await;

        let client_row = match insert_res {
            Ok(r) => r,
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                return Err(RepoError::Conflict(format!(
                    "secretId 已存在: {}",
                    input.secret_id
                )));
            }
            Err(e) => return Err(RepoError::from(e)),
        };
        let client = row_to_client(&client_row)?;

        let secret_uuid = Uuid::new_v4();
        let sec_row = sqlx::query(
            "INSERT INTO client_secrets
             (id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint, status, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'ACTIVE', NOW())
             RETURNING id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint,
                       status, not_after, created_at, revoked_at",
        )
        .bind(secret_uuid)
        .bind(&client.secret_id)
        .bind(&secret_envelope.recipient_key_id)
        .bind(&secret_envelope.ephemeral_pub)
        .bind(&secret_envelope.nonce)
        .bind(&secret_envelope.ciphertext)
        .bind(&secret_envelope.fingerprint)
        .fetch_one(&mut *tx)
        .await?;
        let raw_sec = row_to_raw_secret(&sec_row)?;

        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = redact_client_for_audit(&client, std::slice::from_ref(&raw_sec));
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "CLIENT_CREATE",
            &client.secret_id,
            None,
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((
            ClientWithSecrets {
                client,
                secrets: vec![ClientSecretSummary::from(&raw_sec)],
            },
            config_version,
        ))
    }

    async fn update_client(
        &self,
        secret_id: &str,
        input: UpdateClientInput,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let (current, secrets) = Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        if current.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict("已删除的接入方不可修改".to_string()));
        }
        if let Some(expected) = input.expected_row_version {
            if current.row_version != expected {
                return Err(RepoError::Conflict(
                    "接入方信息已被其他人修改，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_client_for_audit(&current, &secrets);

        let new_name = match input.name {
            Some(n) if n.trim().is_empty() => {
                return Err(RepoError::InvalidInput("应用名称不能为空".to_string()));
            }
            Some(n) => n.trim().to_string(),
            None => current.name,
        };
        let new_desc = match input.description {
            Some(d) => d.trim().to_string(),
            None => current.description,
        };
        let new_scopes = match input.scopes {
            Some(s) => {
                parse_and_validate_scopes(&s).map_err(|e| RepoError::InvalidInput(e.to_string()))?
            }
            None => current.scopes,
        };

        let row = sqlx::query(
            "UPDATE clients SET
                name = $2,
                description = $3,
                scopes = $4,
                row_version = row_version + 1,
                updated_at = NOW(),
                updated_by = $5
             WHERE secret_id = $1
             RETURNING secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by",
        )
        .bind(secret_id)
        .bind(new_name)
        .bind(new_desc)
        .bind(new_scopes)
        .bind(&audit.actor)
        .fetch_one(&mut *tx)
        .await?;
        let updated = row_to_client(&row)?;

        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = redact_client_for_audit(&updated, &secrets);
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "CLIENT_UPDATE",
            secret_id,
            Some(before),
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((
            ClientWithSecrets {
                client: updated,
                secrets: secrets.iter().map(ClientSecretSummary::from).collect(),
            },
            config_version,
        ))
    }

    async fn set_client_status(
        &self,
        secret_id: &str,
        status: ClientStatus,
        expected_row_version: Option<i64>,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let (current, secrets_before) =
            Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        if current.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict(
                "已删除的接入方不可更改状态".to_string(),
            ));
        }
        if let Some(expected) = expected_row_version {
            if current.row_version != expected {
                return Err(RepoError::Conflict(
                    "接入方信息已被其他人修改，请刷新后重试".to_string(),
                ));
            }
        }
        let before = redact_client_for_audit(&current, &secrets_before);

        let row = sqlx::query(
            "UPDATE clients SET
                status = $2,
                row_version = row_version + 1,
                updated_at = NOW(),
                updated_by = $3
             WHERE secret_id = $1
             RETURNING secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by",
        )
        .bind(secret_id)
        .bind(status.as_str())
        .bind(&audit.actor)
        .fetch_one(&mut *tx)
        .await?;
        let updated = row_to_client(&row)?;

        if status == ClientStatus::DELETED {
            sqlx::query(
                "UPDATE client_secrets SET status = 'REVOKED', revoked_at = NOW()
                 WHERE secret_id = $1 AND status <> 'REVOKED'",
            )
            .bind(secret_id)
            .execute(&mut *tx)
            .await?;
        }

        let (_, secrets_after) = Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let action = match status {
            ClientStatus::DISABLED => "CLIENT_DISABLE",
            ClientStatus::ACTIVE => "CLIENT_ENABLE",
            ClientStatus::DELETED => "CLIENT_DELETE",
        };
        let after = redact_client_for_audit(&updated, &secrets_after);
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            action,
            secret_id,
            Some(before),
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((
            ClientWithSecrets {
                client: updated,
                secrets: secrets_after
                    .iter()
                    .map(ClientSecretSummary::from)
                    .collect(),
            },
            config_version,
        ))
    }

    async fn rotate_client_secret(
        &self,
        secret_id: &str,
        new_envelope: EncryptedEnvelope,
        grace_seconds: u64,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let (current, secrets_before) =
            Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        if current.status == ClientStatus::DELETED {
            return Err(RepoError::Conflict(
                "已删除的接入方不可轮换密钥".to_string(),
            ));
        }
        let before = redact_client_for_audit(&current, &secrets_before);

        if grace_seconds == 0 {
            sqlx::query(
                "UPDATE client_secrets SET status = 'REVOKED', revoked_at = NOW()
                 WHERE secret_id = $1 AND status = 'ACTIVE'",
            )
            .bind(secret_id)
            .execute(&mut *tx)
            .await?;
        } else {
            let not_after = Utc::now() + Duration::seconds(grace_seconds as i64);
            sqlx::query(
                "UPDATE client_secrets SET status = 'RETIRING', not_after = $2
                 WHERE secret_id = $1 AND status = 'ACTIVE'",
            )
            .bind(secret_id)
            .bind(not_after)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO client_secrets
             (id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint, status, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'ACTIVE', NOW())",
        )
        .bind(Uuid::new_v4())
        .bind(secret_id)
        .bind(&new_envelope.recipient_key_id)
        .bind(&new_envelope.ephemeral_pub)
        .bind(&new_envelope.nonce)
        .bind(&new_envelope.ciphertext)
        .bind(&new_envelope.fingerprint)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE clients SET row_version = row_version + 1, updated_at = NOW(), updated_by = $2
             WHERE secret_id = $1",
        )
        .bind(secret_id)
        .bind(&audit.actor)
        .execute(&mut *tx)
        .await?;

        let (updated, secrets_after) =
            Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = redact_client_for_audit(&updated, &secrets_after);
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "SECRET_ROTATE",
            secret_id,
            Some(before),
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((
            ClientWithSecrets {
                client: updated,
                secrets: secrets_after
                    .iter()
                    .map(ClientSecretSummary::from)
                    .collect(),
            },
            config_version,
        ))
    }

    async fn revoke_client_secret(
        &self,
        secret_id: &str,
        fingerprint: &str,
        audit: &AuditContext,
    ) -> RepoResult<(ClientWithSecrets, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let (current, secrets_before) =
            Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        let before = redact_client_for_audit(&current, &secrets_before);

        let res = sqlx::query(
            "UPDATE client_secrets SET status = 'REVOKED', revoked_at = NOW()
             WHERE secret_id = $1 AND fingerprint = $2",
        )
        .bind(secret_id)
        .bind(fingerprint)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Err(RepoError::NotFound(format!(
                "未找到指纹为 {fingerprint} 的密钥"
            )));
        }

        sqlx::query(
            "UPDATE clients SET row_version = row_version + 1, updated_at = NOW(), updated_by = $2
             WHERE secret_id = $1",
        )
        .bind(secret_id)
        .bind(&audit.actor)
        .execute(&mut *tx)
        .await?;

        let (updated, secrets_after) =
            Self::fetch_client_with_secrets_in_tx(&mut tx, secret_id).await?;
        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = redact_client_for_audit(&updated, &secrets_after);
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "SECRET_REVOKE",
            secret_id,
            Some(before),
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;

        Ok((
            ClientWithSecrets {
                client: updated,
                secrets: secrets_after
                    .iter()
                    .map(ClientSecretSummary::from)
                    .collect(),
            },
            config_version,
        ))
    }

    async fn import_bootstrap(
        &self,
        system: BootstrapImportSystem,
        clients: Vec<BootstrapImportClient>,
        audit: &AuditContext,
    ) -> RepoResult<(usize, i64)> {
        let mut tx = self.pool.begin().await?;
        Self::lock_config_state_for_audit(&mut tx).await?;
        let current = Self::load_system_config_in_tx(&mut tx).await?;

        let (sec_key_id, sec_pub, sec_nonce, sec_ct, sec_fp) = match &system.secret_envelope {
            Some(env) => (
                Some(env.recipient_key_id.clone()),
                Some(env.ephemeral_pub.clone()),
                Some(env.nonce.clone()),
                Some(env.ciphertext.clone()),
                env.fingerprint.clone(),
            ),
            None => match &current.weixin_secret_envelope {
                Some(env) => (
                    Some(env.recipient_key_id.clone()),
                    Some(env.ephemeral_pub.clone()),
                    Some(env.nonce.clone()),
                    Some(env.ciphertext.clone()),
                    current.weixin_secret_fingerprint.clone(),
                ),
                None => (None, None, None, None, String::new()),
            },
        };

        let (tok_key_id, tok_pub, tok_nonce, tok_ct, tok_fp) = match &system.token_envelope {
            Some(env) => (
                Some(env.recipient_key_id.clone()),
                Some(env.ephemeral_pub.clone()),
                Some(env.nonce.clone()),
                Some(env.ciphertext.clone()),
                env.fingerprint.clone(),
            ),
            None => match &current.weixin_token_envelope {
                Some(env) => (
                    Some(env.recipient_key_id.clone()),
                    Some(env.ephemeral_pub.clone()),
                    Some(env.nonce.clone()),
                    Some(env.ciphertext.clone()),
                    current.weixin_token_fingerprint.clone(),
                ),
                None => (None, None, None, None, String::new()),
            },
        };

        let sys_row = sqlx::query(
            "UPDATE system_config SET
                hostname = $1,
                weixin_appid = $2,
                weixin_secret_key_id = $3,
                weixin_secret_ephemeral_pub = $4,
                weixin_secret_nonce = $5,
                weixin_secret_ciphertext = $6,
                weixin_secret_fingerprint = $7,
                weixin_token_key_id = $8,
                weixin_token_ephemeral_pub = $9,
                weixin_token_nonce = $10,
                weixin_token_ciphertext = $11,
                weixin_token_fingerprint = $12,
                qr_expire_seconds = $13,
                qr_confirm_min_seconds = $14,
                qr_completed_keep_seconds = $15,
                qr_login_reply = $16,
                row_version = row_version + 1,
                updated_at = NOW(),
                updated_by = $17
             WHERE id = 1
             RETURNING hostname, weixin_appid,
                       weixin_secret_key_id, weixin_secret_ephemeral_pub, weixin_secret_nonce, weixin_secret_ciphertext, weixin_secret_fingerprint,
                       weixin_token_key_id, weixin_token_ephemeral_pub, weixin_token_nonce, weixin_token_ciphertext, weixin_token_fingerprint,
                       qr_expire_seconds, qr_confirm_min_seconds, qr_completed_keep_seconds, qr_login_reply,
                       row_version, updated_at, updated_by",
        )
        .bind(&system.hostname)
        .bind(&system.weixin_appid)
        .bind(sec_key_id)
        .bind(sec_pub)
        .bind(sec_nonce)
        .bind(sec_ct)
        .bind(sec_fp)
        .bind(tok_key_id)
        .bind(tok_pub)
        .bind(tok_nonce)
        .bind(tok_ct)
        .bind(tok_fp)
        .bind(system.qr_expire_seconds as i64)
        .bind(system.qr_confirm_min_seconds as i64)
        .bind(system.qr_completed_keep_seconds as i64)
        .bind(&system.qr_login_reply)
        .bind(&audit.actor)
        .fetch_one(&mut *tx)
        .await?;
        let updated_sys = row_to_system_config(&sys_row)?;

        let mut imported = 0usize;
        for item in clients {
            validate_secret_id(&item.input.secret_id)
                .map_err(|e| RepoError::InvalidInput(e.to_string()))?;
            let scopes = parse_and_validate_scopes(&item.input.scopes)
                .map_err(|e| RepoError::InvalidInput(e.to_string()))?;
            let res = sqlx::query(
                "INSERT INTO clients (secret_id, name, description, status, scopes, row_version, created_at, updated_at, updated_by)
                 VALUES ($1, $2, $3, 'ACTIVE', $4, 1, NOW(), NOW(), $5)
                 ON CONFLICT (secret_id) DO NOTHING",
            )
            .bind(item.input.secret_id.trim())
            .bind(item.input.name.trim())
            .bind(item.input.description.trim())
            .bind(scopes)
            .bind(&audit.actor)
            .execute(&mut *tx)
            .await?;

            if res.rows_affected() > 0 {
                sqlx::query(
                    "INSERT INTO client_secrets
                     (id, secret_id, recipient_key_id, ephemeral_pub, nonce, ciphertext, fingerprint, status, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 'ACTIVE', NOW())",
                )
                .bind(Uuid::new_v4())
                .bind(item.input.secret_id.trim())
                .bind(&item.secret_envelope.recipient_key_id)
                .bind(&item.secret_envelope.ephemeral_pub)
                .bind(&item.secret_envelope.nonce)
                .bind(&item.secret_envelope.ciphertext)
                .bind(&item.secret_envelope.fingerprint)
                .execute(&mut *tx)
                .await?;
                imported += 1;
            }
        }

        let config_version = Self::lock_and_bump_config_version(&mut tx).await?;
        let after = serde_json::json!({
            "importedClients": imported,
            "system": redact_system_config_for_audit(&updated_sys),
        });
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "BOOTSTRAP_IMPORT",
            "system_config",
            None,
            Some(after),
            config_version,
        )
        .await?;
        Self::notify_config_changed(&mut tx, config_version).await?;
        tx.commit().await?;
        Ok((imported, config_version))
    }

    async fn list_audit_logs(&self, query: AuditQuery) -> RepoResult<Vec<AuditLogRecord>> {
        let limit = query.limit.clamp(1, 200);
        let offset = query.offset.max(0);
        let action_filter = query.action.unwrap_or_default();
        let target_filter = query.target_secret_id.unwrap_or_default();

        let rows = sqlx::query(
            "SELECT seq, ts, actor, actor_ip, action, target_secret_id, reason, before_json, after_json,
                    config_version, prev_hash, hash
             FROM audit_log
             WHERE ($1 = '' OR action = $1)
               AND ($2 = '' OR target_secret_id = $2)
             ORDER BY seq DESC
             LIMIT $3 OFFSET $4",
        )
        .bind(action_filter)
        .bind(target_filter)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(row_to_audit_log(&r)?);
        }
        Ok(out)
    }

    async fn load_all_audit_logs_for_verify(&self) -> RepoResult<Vec<AuditLogRecord>> {
        let rows = sqlx::query(
            "SELECT seq, ts, actor, actor_ip, action, target_secret_id, reason, before_json, after_json,
                    config_version, prev_hash, hash
             FROM audit_log
             ORDER BY seq ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(row_to_audit_log(&r)?);
        }
        Ok(out)
    }

    async fn record_standalone_audit(
        &self,
        audit: &AuditContext,
        action: &str,
        target_secret_id: &str,
        before_json: Option<serde_json::Value>,
        after_json: Option<serde_json::Value>,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await?;
        let ver = Self::lock_config_state_for_audit(&mut tx).await?;
        Self::append_audit_in_tx(
            &mut tx,
            audit,
            action,
            target_secret_id,
            before_json,
            after_json,
            ver,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_sync_status(&self, online_window_secs: i64) -> RepoResult<SyncStatusResponse> {
        let state_row = sqlx::query("SELECT version, updated_at FROM config_state WHERE id = 1")
            .fetch_one(&self.pool)
            .await?;
        let config_version: i64 = state_row.try_get("version")?;
        let updated_at: DateTime<Utc> = state_row.try_get("updated_at")?;

        let rows = sqlx::query(
            "SELECT instance_id, loaded_version, last_sync_at, heartbeat_at
             FROM auth_instances
             ORDER BY instance_id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let cutoff = Utc::now() - Duration::seconds(online_window_secs);
        let mut all_online_synced = true;
        let mut instances = Vec::with_capacity(rows.len());
        for r in rows {
            let instance_id: String = r.try_get("instance_id")?;
            let loaded_version: i64 = r.try_get("loaded_version")?;
            let last_sync_at: DateTime<Utc> = r.try_get("last_sync_at")?;
            let heartbeat_at: DateTime<Utc> = r.try_get("heartbeat_at")?;
            let status = if heartbeat_at < cutoff {
                "OFFLINE"
            } else if loaded_version >= config_version {
                "SYNCED"
            } else {
                all_online_synced = false;
                "SYNCING"
            };
            instances.push(AuthInstanceRecord {
                instance_id,
                loaded_version,
                last_sync_at,
                heartbeat_at,
                status: status.to_string(),
            });
        }

        Ok(SyncStatusResponse {
            config_version,
            updated_at,
            all_online_synced,
            instances,
        })
    }

    async fn count_admin_users(&self) -> RepoResult<i64> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_users")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    async fn create_admin_user(
        &self,
        username: &str,
        display_name: &str,
        password_hash: &str,
        must_change_password: bool,
    ) -> RepoResult<AdminUserRecord> {
        let id = Uuid::new_v4();
        let res = sqlx::query(
            "INSERT INTO admin_users (id, username, password_hash, display_name, status, must_change_password, created_at, updated_at)
             VALUES ($1, $2, $3, $4, 'ACTIVE', $5, NOW(), NOW())
             RETURNING id, username, password_hash, display_name, status, must_change_password, created_at, updated_at, last_login_at",
        )
        .bind(id)
        .bind(username)
        .bind(password_hash)
        .bind(display_name)
        .bind(must_change_password)
        .fetch_one(&self.pool)
        .await;

        let row = match res {
            Ok(r) => r,
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                return Err(RepoError::Conflict(format!(
                    "管理员用户名已存在: {username}"
                )));
            }
            Err(e) => return Err(RepoError::from(e)),
        };
        Ok(row_to_admin_user(&row)?)
    }

    async fn find_admin_user_by_username(
        &self,
        username: &str,
    ) -> RepoResult<Option<AdminUserRecord>> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, display_name, status, must_change_password, created_at, updated_at, last_login_at
             FROM admin_users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_admin_user(&r))
            .transpose()
            .map_err(RepoError::from)
    }

    async fn find_admin_user_by_id(&self, id: Uuid) -> RepoResult<Option<AdminUserRecord>> {
        let row = sqlx::query(
            "SELECT id, username, password_hash, display_name, status, must_change_password, created_at, updated_at, last_login_at
             FROM admin_users WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_admin_user(&r))
            .transpose()
            .map_err(RepoError::from)
    }

    async fn update_admin_password(
        &self,
        user_id: Uuid,
        new_password_hash: &str,
        keep_session_hash: Option<&str>,
        audit: &AuditContext,
    ) -> RepoResult<()> {
        let mut tx = self.pool.begin().await?;
        let ver = Self::lock_config_state_for_audit(&mut tx).await?;

        let username: Option<String> = sqlx::query_scalar(
            "UPDATE admin_users
             SET password_hash = $2, must_change_password = FALSE, updated_at = NOW()
             WHERE id = $1
             RETURNING username",
        )
        .bind(user_id)
        .bind(new_password_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(username) = username else {
            return Err(RepoError::NotFound("管理员账号不存在".to_string()));
        };

        if let Some(keep) = keep_session_hash {
            sqlx::query("DELETE FROM admin_sessions WHERE user_id = $1 AND token_hash <> $2")
                .bind(user_id)
                .bind(keep)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("DELETE FROM admin_sessions WHERE user_id = $1")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }

        Self::append_audit_in_tx(
            &mut tx,
            audit,
            "ADMIN_PASSWORD_CHANGE",
            &username,
            None,
            Some(serde_json::json!({ "username": username })),
            ver,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_session(&self, session: AdminSessionRecord) -> RepoResult<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= NOW()")
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "INSERT INTO admin_sessions (token_hash, user_id, csrf_token, created_at, expires_at, last_seen_at, ip_address, user_agent)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&session.token_hash)
        .bind(session.user_id)
        .bind(&session.csrf_token)
        .bind(session.created_at)
        .bind(session.expires_at)
        .bind(session.last_seen_at)
        .bind(&session.ip_address)
        .bind(&session.user_agent)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE admin_users SET last_login_at = NOW() WHERE id = $1")
            .bind(session.user_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn get_session_with_user(
        &self,
        token_hash: &str,
    ) -> RepoResult<Option<(AdminSessionRecord, AdminUserRecord)>> {
        let row = sqlx::query(
            "SELECT s.token_hash, s.user_id, s.csrf_token, s.created_at AS s_created_at,
                    s.expires_at, s.last_seen_at, s.ip_address, s.user_agent,
                    u.id AS u_id, u.username, u.password_hash, u.display_name, u.status,
                    u.must_change_password, u.created_at AS u_created_at, u.updated_at AS u_updated_at, u.last_login_at
             FROM admin_sessions s
             INNER JOIN admin_users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.status = 'ACTIVE'",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        let sess = AdminSessionRecord {
            token_hash: r.try_get("token_hash")?,
            user_id: r.try_get("user_id")?,
            csrf_token: r.try_get("csrf_token")?,
            created_at: r.try_get("s_created_at")?,
            expires_at: r.try_get("expires_at")?,
            last_seen_at: r.try_get("last_seen_at")?,
            ip_address: r.try_get("ip_address")?,
            user_agent: r.try_get("user_agent")?,
        };
        let status_str: String = r.try_get("status")?;
        let user = AdminUserRecord {
            id: r.try_get("u_id")?,
            username: r.try_get("username")?,
            password_hash: r.try_get("password_hash")?,
            display_name: r.try_get("display_name")?,
            status: AdminUserStatus::from_db(&status_str)?,
            must_change_password: r.try_get("must_change_password")?,
            created_at: r.try_get("u_created_at")?,
            updated_at: r.try_get("u_updated_at")?,
            last_login_at: r.try_get("last_login_at")?,
        };
        Ok(Some((sess, user)))
    }

    async fn touch_session(&self, token_hash: &str) -> RepoResult<()> {
        sqlx::query("UPDATE admin_sessions SET last_seen_at = NOW() WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_session(&self, token_hash: &str) -> RepoResult<()> {
        sqlx::query("DELETE FROM admin_sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn opt_envelope(
    key_id: Option<String>,
    ephemeral_pub: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    ciphertext: Option<Vec<u8>>,
    fingerprint: &str,
) -> Option<EncryptedEnvelope> {
    Some(EncryptedEnvelope {
        recipient_key_id: key_id?,
        ephemeral_pub: ephemeral_pub?,
        nonce: nonce?,
        ciphertext: ciphertext?,
        fingerprint: fingerprint.to_string(),
    })
}

fn row_to_system_config(row: &PgRow) -> anyhow::Result<SystemConfigRow> {
    let sec_fp: String = row.try_get("weixin_secret_fingerprint")?;
    let tok_fp: String = row.try_get("weixin_token_fingerprint")?;
    let qr_expire: i64 = row.try_get("qr_expire_seconds")?;
    let qr_confirm: i64 = row.try_get("qr_confirm_min_seconds")?;
    let qr_keep: i64 = row.try_get("qr_completed_keep_seconds")?;

    Ok(SystemConfigRow {
        hostname: row.try_get("hostname")?,
        weixin_appid: row.try_get("weixin_appid")?,
        weixin_secret_envelope: opt_envelope(
            row.try_get("weixin_secret_key_id")?,
            row.try_get("weixin_secret_ephemeral_pub")?,
            row.try_get("weixin_secret_nonce")?,
            row.try_get("weixin_secret_ciphertext")?,
            &sec_fp,
        ),
        weixin_secret_fingerprint: sec_fp,
        weixin_token_envelope: opt_envelope(
            row.try_get("weixin_token_key_id")?,
            row.try_get("weixin_token_ephemeral_pub")?,
            row.try_get("weixin_token_nonce")?,
            row.try_get("weixin_token_ciphertext")?,
            &tok_fp,
        ),
        weixin_token_fingerprint: tok_fp,
        qr_expire_seconds: u64::try_from(qr_expire)
            .map_err(|_| anyhow!("negative qr_expire_seconds"))?,
        qr_confirm_min_seconds: u64::try_from(qr_confirm)
            .map_err(|_| anyhow!("negative qr_confirm_min_seconds"))?,
        qr_completed_keep_seconds: u64::try_from(qr_keep)
            .map_err(|_| anyhow!("negative qr_completed_keep_seconds"))?,
        qr_login_reply: row.try_get("qr_login_reply")?,
        row_version: row.try_get("row_version")?,
        updated_at: row.try_get("updated_at")?,
        updated_by: row.try_get("updated_by")?,
    })
}

fn row_to_client(row: &PgRow) -> anyhow::Result<ClientRecord> {
    let status_raw: String = row.try_get("status")?;
    Ok(ClientRecord {
        secret_id: row.try_get("secret_id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        status: ClientStatus::from_db(&status_raw)?,
        scopes: row.try_get("scopes")?,
        row_version: row.try_get("row_version")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        updated_by: row.try_get("updated_by")?,
    })
}

fn row_to_raw_secret(row: &PgRow) -> anyhow::Result<RawEncryptedSecret> {
    let status_raw: String = row.try_get("status")?;
    let fingerprint: String = row.try_get("fingerprint")?;
    Ok(RawEncryptedSecret {
        id: row.try_get("id")?,
        secret_id: row.try_get("secret_id")?,
        envelope: EncryptedEnvelope {
            recipient_key_id: row.try_get("recipient_key_id")?,
            ephemeral_pub: row.try_get("ephemeral_pub")?,
            nonce: row.try_get("nonce")?,
            ciphertext: row.try_get("ciphertext")?,
            fingerprint,
        },
        status: SecretStatus::from_db(&status_raw)?,
        not_after: row.try_get("not_after")?,
        created_at: row.try_get("created_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn row_to_audit_log(row: &PgRow) -> anyhow::Result<AuditLogRecord> {
    Ok(AuditLogRecord {
        seq: row.try_get("seq")?,
        ts: row.try_get("ts")?,
        actor: row.try_get("actor")?,
        actor_ip: row.try_get("actor_ip")?,
        action: row.try_get("action")?,
        target_secret_id: row.try_get("target_secret_id")?,
        reason: row.try_get("reason")?,
        before_json: row.try_get("before_json")?,
        after_json: row.try_get("after_json")?,
        config_version: row.try_get("config_version")?,
        prev_hash: row.try_get("prev_hash")?,
        hash: row.try_get("hash")?,
    })
}

fn row_to_admin_user(row: &PgRow) -> anyhow::Result<AdminUserRecord> {
    let status_raw: String = row.try_get("status")?;
    Ok(AdminUserRecord {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        password_hash: row.try_get("password_hash")?,
        display_name: row.try_get("display_name")?,
        status: AdminUserStatus::from_db(&status_raw)?,
        must_change_password: row.try_get("must_change_password")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        last_login_at: row.try_get("last_login_at")?,
    })
}
