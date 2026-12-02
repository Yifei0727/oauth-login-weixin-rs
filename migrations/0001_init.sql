-- PostgreSQL schema for oauth-login-weixin-rs (auth + admin separated architecture)
-- Executed on database initialization and idempotent via `weixin-admin migrate`.

CREATE TABLE IF NOT EXISTS system_config (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    hostname TEXT NOT NULL DEFAULT '',
    weixin_appid TEXT NOT NULL DEFAULT '',
    weixin_secret_key_id TEXT,
    weixin_secret_ephemeral_pub BYTEA,
    weixin_secret_nonce BYTEA,
    weixin_secret_ciphertext BYTEA,
    weixin_secret_fingerprint TEXT NOT NULL DEFAULT '',
    weixin_token_key_id TEXT,
    weixin_token_ephemeral_pub BYTEA,
    weixin_token_nonce BYTEA,
    weixin_token_ciphertext BYTEA,
    weixin_token_fingerprint TEXT NOT NULL DEFAULT '',
    qr_expire_seconds BIGINT NOT NULL DEFAULT 300 CHECK (qr_expire_seconds BETWEEN 60 AND 1800),
    qr_confirm_min_seconds BIGINT NOT NULL DEFAULT 120 CHECK (qr_confirm_min_seconds BETWEEN 30 AND 600),
    qr_completed_keep_seconds BIGINT NOT NULL DEFAULT 300 CHECK (qr_completed_keep_seconds BETWEEN 30 AND 1800),
    qr_login_reply TEXT NOT NULL DEFAULT '登录成功，请返回网页继续操作',
    row_version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT NOT NULL DEFAULT 'system'
);

INSERT INTO system_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS clients (
    secret_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'DELETED')),
    scopes TEXT NOT NULL DEFAULT 'qrcode,redirection,jsconfig',
    row_version BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS client_secrets (
    id UUID PRIMARY KEY,
    secret_id TEXT NOT NULL REFERENCES clients(secret_id) ON DELETE CASCADE,
    recipient_key_id TEXT NOT NULL,
    ephemeral_pub BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRING', 'REVOKED')),
    not_after TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_client_secrets_secret_id_status
    ON client_secrets (secret_id, status);

CREATE TABLE IF NOT EXISTS config_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO config_state (id, version) VALUES (1, 1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS auth_instances (
    instance_id TEXT PRIMARY KEY,
    loaded_version BIGINT NOT NULL DEFAULT 0,
    last_sync_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor TEXT NOT NULL,
    actor_ip TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target_secret_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    before_json JSONB,
    after_json JSONB,
    config_version BIGINT NOT NULL DEFAULT 0,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_target ON audit_log (target_secret_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log (ts DESC);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only; UPDATE and DELETE are prohibited';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_log_immutable ON audit_log;
CREATE TRIGGER trg_audit_log_immutable
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

CREATE TABLE IF NOT EXISTS admin_users (
    id UUID PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_user_id ON admin_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions (expires_at);
