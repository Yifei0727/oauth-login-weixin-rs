use anyhow::{Context, Result};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub spring: SpringConfig,
    #[serde(default)]
    pub server: ServerConfig,
    pub web: WebConfig,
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

#[derive(Debug, Clone, Deserialize)]
pub struct WebConfig {
    pub security: WebSecurityConfig,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebSecurityConfig {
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
fn env_or_file(name: &str) -> Result<Option<String>> {
    if let Ok(v) = env::var(name) {
        return Ok(Some(v));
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
    pub fn load() -> Result<Self> {
        let config_path = env::var("APP_CONFIG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "application.yml".to_string());

        if !Path::new(&config_path).exists() {
            anyhow::bail!(
                "config file not found: {config_path} (copy application.example.yml and set APP_CONFIG)"
            );
        }

        let raw = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read config file: {config_path}"))?;
        let mut cfg: AppConfig = serde_norway::from_str(&raw)
            .with_context(|| format!("failed to parse YAML config: {config_path}"))?;

        cfg.apply_env_overrides()?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.web.security.hostname.trim().is_empty() {
            anyhow::bail!("web.security.hostname must not be empty");
        }
        if self.weixin.appid.trim().is_empty() || self.weixin.secret.trim().is_empty() {
            anyhow::bail!("weixin.appid and weixin.secret must be provided (config or WEIXIN_APPID / WEIXIN_SECRET[_FILE])");
        }
        for client in &self.web.clients {
            if client.secret_id.trim().is_empty() || client.secret_key.trim().is_empty() {
                anyhow::bail!("every web.clients entry requires non-empty secretId and secretKey");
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
            if !v.is_empty() {
                self.spring.redis.password = Some(v);
            }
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
                self.weixin.qr_expire_seconds = v.parse().context("invalid WEIXIN_QR_EXPIRE_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_CONFIRM_MIN_SECONDS") {
            if !v.trim().is_empty() {
                self.weixin.qr_confirm_min_seconds = v.parse().context("invalid WEIXIN_QR_CONFIRM_MIN_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_COMPLETED_KEEP_SECONDS") {
            if !v.trim().is_empty() {
                self.weixin.qr_completed_keep_seconds = v.parse().context("invalid WEIXIN_QR_COMPLETED_KEEP_SECONDS")?;
            }
        }
        if let Ok(v) = env::var("WEIXIN_QR_LOGIN_REPLY") {
            self.weixin.qr_login_reply = v;
        }
        Ok(())
    }
}
