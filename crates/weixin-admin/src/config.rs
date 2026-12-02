use anyhow::{bail, Context, Result};
use client_core::envelope::RecipientPublicKey;
use std::env;
use std::fs;
use zeroize::Zeroizing;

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

pub struct AdminServeConfig {
    pub address: String,
    pub port: u16,
    pub database_url: Zeroizing<String>,
    pub recipient_pub: RecipientPublicKey,
    pub bootstrap_username: Option<String>,
    pub bootstrap_password: Option<Zeroizing<String>>,
    pub session_ttl_secs: i64,
    pub cookie_secure: bool,
    pub online_window_secs: i64,
    pub auto_migrate: bool,
}

impl AdminServeConfig {
    pub fn load_from_env() -> Result<Self> {
        let address = env::var("ADMIN_ADDRESS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let port: u16 = env::var("ADMIN_PORT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.parse().context("invalid ADMIN_PORT"))
            .transpose()?
            .unwrap_or(9090);

        let database_url = Zeroizing::new(load_database_url()?);
        let recipient_pub = load_recipient_public_key()?;

        let bootstrap_username = env::var("ADMIN_BOOTSTRAP_USERNAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let bootstrap_password = env_or_file("ADMIN_BOOTSTRAP_PASSWORD")?
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);

        if bootstrap_username.is_some() != bootstrap_password.is_some() {
            bail!("ADMIN_BOOTSTRAP_USERNAME and ADMIN_BOOTSTRAP_PASSWORD[_FILE] must both be set or both be omitted");
        }

        let session_ttl_secs: i64 = env::var("ADMIN_SESSION_TTL_SECONDS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.parse().context("invalid ADMIN_SESSION_TTL_SECONDS"))
            .transpose()?
            .unwrap_or(28_800)
            .clamp(300, 604_800);

        let cookie_secure = env::var("ADMIN_COOKIE_SECURE")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let online_window_secs: i64 = env::var("ADMIN_ONLINE_WINDOW_SECONDS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.parse().context("invalid ADMIN_ONLINE_WINDOW_SECONDS"))
            .transpose()?
            .unwrap_or(60)
            .clamp(15, 600);

        let auto_migrate = env::var("ADMIN_AUTO_MIGRATE")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        Ok(Self {
            address,
            port,
            database_url,
            recipient_pub,
            bootstrap_username,
            bootstrap_password,
            session_ttl_secs,
            cookie_secure,
            online_window_secs,
            auto_migrate,
        })
    }
}

pub fn load_database_url() -> Result<String> {
    env_or_file("DATABASE_URL")?
        .filter(|s| !s.trim().is_empty())
        .context("DATABASE_URL or DATABASE_URL_FILE must be set")
}

pub fn load_recipient_public_key() -> Result<RecipientPublicKey> {
    let raw = env_or_file("CLIENT_KEY_PUBLIC")?
        .filter(|s| !s.trim().is_empty())
        .context("CLIENT_KEY_PUBLIC or CLIENT_KEY_PUBLIC_FILE must be set")?;
    RecipientPublicKey::parse(&raw)
}
