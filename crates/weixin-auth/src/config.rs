use anyhow::{bail, Context, Result};
use client_core::envelope::KeyRing;
use client_core::models::{
    RuntimeClient, RuntimeSecret, RuntimeSnapshot, RuntimeSystemConfig, SecretStatus,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub spring: SpringConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub weixin: WeixinConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SpringConfig {
    #[serde(default)]
    pub redis: RedisConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedisConfig {
    #[serde(default = "default_redis_host")]
    pub host: String,
    #[serde(default = "default_redis_port")]
    pub port: u16,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_redis_timeout")]
    pub timeout: u64,
}

impl Default for RedisConfig {
    fn default() -> Self {
        Self {
            host: default_redis_host(),
            port: default_redis_port(),
            password: None,
            timeout: default_redis_timeout(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_server_address")]
    pub address: String,
    #[serde(default = "default_server_port")]
    pub port: u16,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            address: default_server_address(),
            port: default_server_port(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebConfig {
    #[serde(default)]
    pub security: WebSecurityConfig,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebSecurityConfig {
    #[serde(default)]
    pub hostname: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub secret_id: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct WeixinConfig {
    #[serde(default)]
    pub appid: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_qr_expire_seconds")]
    pub qr_expire_seconds: u64,
    #[serde(default = "default_qr_confirm_min_seconds")]
    pub qr_confirm_min_seconds: u64,
    #[serde(default = "default_qr_completed_keep_seconds")]
    pub qr_completed_keep_seconds: u64,
    #[serde(default = "default_qr_login_reply")]
    pub qr_login_reply: String,
}

impl Default for WeixinConfig {
    fn default() -> Self {
        Self {
            appid: String::new(),
            secret: String::new(),
            token: String::new(),
            qr_expire_seconds: default_qr_expire_seconds(),
            qr_confirm_min_seconds: default_qr_confirm_min_seconds(),
            qr_completed_keep_seconds: default_qr_completed_keep_seconds(),
            qr_login_reply: default_qr_login_reply(),
        }
    }
}

pub struct DbModeConfig {
    pub database_url: Zeroizing<String>,
    pub keyring: KeyRing,
    pub instance_id: String,
}

pub enum AuthSourceMode {
    StaticYaml,
    PostgresDb(DbModeConfig),
}

pub struct LoadedAuthConfig {
    pub base: AppConfig,
    pub mode: AuthSourceMode,
}

fn default_redis_host() -> String {
    "local-redis".to_string()
}

fn default_redis_port() -> u16 {
    6379
}

fn default_redis_timeout() -> u64 {
    3000
}

fn default_server_address() -> String {
    "0.0.0.0".to_string()
}

fn default_server_port() -> u16 {
    8080
}

fn default_qr_expire_seconds() -> u64 {
    300
}

fn default_qr_confirm_min_seconds() -> u64 {
    120
}

fn default_qr_completed_keep_seconds() -> u64 {
    300
}

fn default_qr_login_reply() -> String {
    "登录成功，请返回网页继续操作".to_string()
}

/// Read an environment variable, or the content of the file named by `<NAME>_FILE`
/// (Docker secrets convention). The direct variable takes precedence.
pub fn env_or_file(name: &str) -> Result<Option<String>> {
    if let Ok(v) = env::var(name) {
        if !v.trim().is_empty() {
            return Ok(Some(v));
        }
    }
    let file_var = format!("{name}_FILE");
    if let Ok(path) = env::var(&file_var) {
        if !path.trim().is_empty() {
            let content = fs::read_to_string(path.trim())
                .with_context(|| format!("failed to read {file_var}: {path}"))?;
            return Ok(Some(content.trim_end_matches(['\r', '\n']).to_string()));
        }
    }
    Ok(None)
}

impl AppConfig {
    pub fn load_with_mode() -> Result<LoadedAuthConfig> {
        let db_url = env_or_file("DATABASE_URL")?.filter(|s| !s.trim().is_empty());

        let config_path = env::var("APP_CONFIG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "application.yml".to_string());

        let mut cfg = if Path::new(&config_path).exists() {
            let raw = fs::read_to_string(&config_path)
                .with_context(|| format!("failed to read config file: {config_path}"))?;
            serde_norway::from_str(&raw)
                .with_context(|| format!("failed to parse YAML config: {config_path}"))?
        } else if db_url.is_some() {
            AppConfig {
                spring: SpringConfig::default(),
                server: ServerConfig::default(),
                web: WebConfig::default(),
                weixin: WeixinConfig::default(),
            }
        } else {
            bail!(
                "config file not found: {config_path} (set DATABASE_URL[_FILE] for DB mode or mount application.yml)"
            );
        };

        cfg.apply_env_overrides()?;

        if let Some(database_url) = db_url {
            let priv_raw = env_or_file("CLIENT_KEY_PRIVATE")?
                .filter(|s| !s.trim().is_empty())
                .context(
                    "DB mode requires CLIENT_KEY_PRIVATE or CLIENT_KEY_PRIVATE_FILE to decrypt secrets",
                )?;
            let keyring = KeyRing::parse(&priv_raw)?;
            let instance_id = env::var("AUTH_INSTANCE_ID")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| format!("auth-{}", std::process::id()));

            return Ok(LoadedAuthConfig {
                base: cfg,
                mode: AuthSourceMode::PostgresDb(DbModeConfig {
                    database_url: Zeroizing::new(database_url),
                    keyring,
                    instance_id,
                }),
            });
        }

        cfg.validate_static()?;
        Ok(LoadedAuthConfig {
            base: cfg,
            mode: AuthSourceMode::StaticYaml,
        })
    }

    pub fn to_runtime_snapshot(&self) -> RuntimeSnapshot {
        let mut clients = HashMap::new();
        for c in &self.web.clients {
            let name = c
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(c.secret_id.trim())
                .to_string();
            let description = c
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("该应用请求获取您的微信身份标识以完成登录")
                .to_string();
            clients.insert(
                c.secret_id.clone(),
                Arc::new(RuntimeClient {
                    secret_id: c.secret_id.clone(),
                    name,
                    description,
                    scopes: vec![
                        "qrcode".to_string(),
                        "redirection".to_string(),
                        "jsconfig".to_string(),
                    ],
                    secrets: vec![RuntimeSecret {
                        fingerprint: "yaml-static".to_string(),
                        secret_key: Zeroizing::new(c.secret_key.clone()),
                        status: SecretStatus::ACTIVE,
                        not_after: None,
                    }],
                }),
            );
        }

        RuntimeSnapshot {
            config_version: 1,
            system: RuntimeSystemConfig {
                hostname: self.web.security.hostname.clone(),
                weixin_appid: self.weixin.appid.clone(),
                weixin_secret: Zeroizing::new(self.weixin.secret.clone()),
                weixin_secret_fingerprint: "yaml-static".to_string(),
                weixin_token: Zeroizing::new(self.weixin.token.clone()),
                qr_expire_seconds: self.weixin.qr_expire_seconds,
                qr_confirm_min_seconds: self.weixin.qr_confirm_min_seconds,
                qr_completed_keep_seconds: self.weixin.qr_completed_keep_seconds,
                qr_login_reply: self.weixin.qr_login_reply.clone(),
            },
            clients,
        }
    }

    fn validate_static(&self) -> Result<()> {
        if self.web.security.hostname.trim().is_empty() {
            bail!("web.security.hostname must not be empty");
        }
        if self.weixin.appid.trim().is_empty() || self.weixin.secret.trim().is_empty() {
            bail!(
                "weixin.appid and weixin.secret must be provided (config or WEIXIN_APPID / WEIXIN_SECRET[_FILE])"
            );
        }
        for client in &self.web.clients {
            if client.secret_id.trim().is_empty() || client.secret_key.trim().is_empty() {
                bail!("every web.clients entry requires non-empty secretId and secretKey");
            }
        }
        Ok(())
    }

    fn apply_env_overrides(&mut self) -> Result<()> {
        if let Ok(v) = env::var("REDIS_HOST") {
            if !v.trim().is_empty() {
                self.spring.redis.host = v;
            }
        }
        if let Ok(v) = env::var("REDIS_PORT") {
            if !v.trim().is_empty() {
                self.spring.redis.port = v.parse().context("invalid REDIS_PORT")?;
            }
        }
        if let Some(v) = env_or_file("REDIS_PASSWORD")? {
            self.spring.redis.password = Some(v);
        }
        if let Ok(v) = env::var("REDIS_TIMEOUT_MS") {
            if !v.trim().is_empty() {
                self.spring.redis.timeout = v.parse().context("invalid REDIS_TIMEOUT_MS")?;
            }
        }
        if let Ok(v) = env::var("SERVER_ADDRESS") {
            if !v.trim().is_empty() {
                self.server.address = v;
            }
        }
        if let Ok(v) = env::var("SERVER_PORT") {
            if !v.trim().is_empty() {
                self.server.port = v.parse().context("invalid SERVER_PORT")?;
            }
        }
        if let Ok(v) = env::var("WEB_SECURITY_HOSTNAME") {
            if !v.trim().is_empty() {
                self.web.security.hostname = v;
            }
        }
        if let Ok(v) = env::var("WEIXIN_APPID") {
            if !v.trim().is_empty() {
                self.weixin.appid = v;
            }
        }
        if let Some(v) = env_or_file("WEIXIN_SECRET")? {
            if !v.trim().is_empty() {
                self.weixin.secret = v;
            }
        }
        if let Some(v) = env_or_file("WEIXIN_TOKEN")? {
            self.weixin.token = v;
        }
        if let Ok(v) = env::var("WEIXIN_QR_EXPIRE_SECONDS") {
            if !v.trim().is_empty() {
                self.weixin.qr_expire_seconds =
                    v.parse().context("invalid WEIXIN_QR_EXPIRE_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_CONFIRM_MIN_SECONDS") {
            if !v.trim().is_empty() {
                self.weixin.qr_confirm_min_seconds =
                    v.parse().context("invalid WEIXIN_QR_CONFIRM_MIN_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_COMPLETED_KEEP_SECONDS") {
            if !v.trim().is_empty() {
                self.weixin.qr_completed_keep_seconds = v
                    .parse()
                    .context("invalid WEIXIN_QR_COMPLETED_KEEP_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_LOGIN_REPLY") {
            self.weixin.qr_login_reply = v;
        }
        Ok(())
    }
}
