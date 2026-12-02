use crate::config::RedisConfig;
use crate::models::{
    OpenIdDto, QrLoginSession, QrLoginStateDto, QrLoginStatus, RedirectDto, WeixinAccessTokenDto,
    WeixinJsTicketDto,
};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

pub const ALREADY_SUCCESS_MARKER: &str = "__ALREADY_SUCCESS__";

const DOMAIN_JUMP_URL_PREFIX: &str = "DOMAIN_JUMP_URL::";
const DOMAIN_JUMP_URL_USER_PREFIX: &str = "DOMAIN_JUMP_URL_USER::";
const ACCESS_TOKEN_KEY: &str = "weiXinAccessToken::accessToken";
const JS_TICKET_KEY: &str = "weixinJsTicket::ticket";
const QR_LOGIN_STATE_PREFIX: &str = "QR_LOGIN_STATE:";

const MARK_SCANNED_SCRIPT: &str = r#"
local status = redis.call('HGET', KEYS[1], 'status')
if status == 'PENDING' then
  redis.call('HSET', KEYS[1], 'status', 'SCANNED', 'pendingOpenId', ARGV[1], 'confirmToken', ARGV[2])
  local ttl = redis.call('TTL', KEYS[1])
  local minTtl = tonumber(ARGV[3])
  if ttl >= 0 and ttl < minTtl then
    redis.call('EXPIRE', KEYS[1], minTtl)
  end
  return 1
elseif status == 'SCANNED' then
  local existingOpenId = redis.call('HGET', KEYS[1], 'pendingOpenId')
  if existingOpenId == ARGV[1] then
    redis.call('HSET', KEYS[1], 'confirmToken', ARGV[2])
    local ttl = redis.call('TTL', KEYS[1])
    local minTtl = tonumber(ARGV[3])
    if ttl >= 0 and ttl < minTtl then
      redis.call('EXPIRE', KEYS[1], minTtl)
    end
    return 1
  end
  return 3
elseif status == 'SUCCESS' then
  return 2
elseif status == 'CANCELLED' then
  return 4
else
  return 0
end
"#;

const CONFIRM_SCANNED_SCRIPT: &str = r#"
local status = redis.call('HGET', KEYS[1], 'status')
local storedToken = redis.call('HGET', KEYS[1], 'confirmToken')
if status == 'SCANNED' and storedToken == ARGV[1] then
  local openId = redis.call('HGET', KEYS[1], 'pendingOpenId')
  if not openId or openId == '' then
    return ''
  end
  redis.call('HSET', KEYS[1], 'status', 'SUCCESS', 'openId', openId)
  redis.call('HDEL', KEYS[1], 'pendingOpenId', 'confirmToken')
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
  return openId
elseif status == 'SUCCESS' then
  return '__ALREADY_SUCCESS__'
else
  return ''
end
"#;

const CANCEL_SCANNED_SCRIPT: &str = r#"
local status = redis.call('HGET', KEYS[1], 'status')
local storedToken = redis.call('HGET', KEYS[1], 'confirmToken')
if status == 'SCANNED' and storedToken == ARGV[1] then
  redis.call('HSET', KEYS[1], 'status', 'CANCELLED')
  redis.call('HDEL', KEYS[1], 'pendingOpenId', 'confirmToken')
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
  return 1
elseif status == 'CANCELLED' then
  return 2
else
  return 0
end
"#;

const COMPLETE_LOGIN_SCRIPT: &str = r#"
local status = redis.call('HGET', KEYS[1], 'status')
if status == 'PENDING' then
  redis.call('HSET', KEYS[1], 'status', 'SUCCESS', 'openId', ARGV[1])
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
  return 1
elseif status == 'SUCCESS' then
  return 2
else
  return 0
end
"#;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait StateStore: Send + Sync {
    fn put_target_url<'a>(
        &'a self,
        state: &'a str,
        dto: &'a RedirectDto,
    ) -> BoxFuture<'a, Result<()>>;
    fn get_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<RedirectDto>>>;
    fn remove_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<()>>;

    fn put_user_id<'a>(&'a self, state: &'a str, dto: &'a OpenIdDto) -> BoxFuture<'a, Result<()>>;
    fn get_user_id<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<OpenIdDto>>>;

    fn get_server_access_token(&self) -> BoxFuture<'_, Result<Option<WeixinAccessTokenDto>>>;
    fn put_server_access_token<'a>(
        &'a self,
        dto: &'a WeixinAccessTokenDto,
    ) -> BoxFuture<'a, Result<()>>;
    fn evict_server_access_token(&self) -> BoxFuture<'_, Result<()>>;

    fn get_js_ticket(&self) -> BoxFuture<'_, Result<Option<WeixinJsTicketDto>>>;
    fn put_js_ticket<'a>(&'a self, dto: &'a WeixinJsTicketDto) -> BoxFuture<'a, Result<()>>;
    fn evict_js_ticket(&self) -> BoxFuture<'_, Result<()>>;

    fn init_qr_pending<'a>(
        &'a self,
        request_id: &'a str,
        expire_seconds: u64,
        client_id: &'a str,
        app_name: &'a str,
        app_description: &'a str,
    ) -> BoxFuture<'a, Result<()>>;
    fn get_qr_session<'a>(&'a self, request_id: &'a str) -> BoxFuture<'a, Result<QrLoginSession>>;
    fn mark_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        confirm_token: &'a str,
        min_confirm_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>>;
    fn confirm_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<String>>;
    fn cancel_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>>;
    fn complete_qr_if_pending<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

impl RespValue {
    pub fn as_opt_string(&self) -> Result<Option<String>> {
        match self {
            RespValue::BulkString(Some(bytes)) => {
                Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
            }
            RespValue::BulkString(None) => Ok(None),
            RespValue::SimpleString(s) => Ok(Some(s.clone())),
            RespValue::Error(e) => bail!("redis error: {e}"),
            other => bail!("unexpected redis value: {other:?}"),
        }
    }

    pub fn as_i64(&self) -> Result<i64> {
        match self {
            RespValue::Integer(v) => Ok(*v),
            RespValue::Error(e) => bail!("redis error: {e}"),
            other => bail!("expected redis integer, got {other:?}"),
        }
    }

    pub fn as_hash_map(&self) -> Result<HashMap<String, String>> {
        match self {
            RespValue::Array(Some(items)) => {
                let mut map = HashMap::with_capacity(items.len() / 2);
                let mut iter = items.iter();
                while let (Some(k), Some(v)) = (iter.next(), iter.next()) {
                    if let (Some(ks), Some(vs)) = (k.as_opt_string()?, v.as_opt_string()?) {
                        map.insert(ks, vs);
                    }
                }
                Ok(map)
            }
            RespValue::Array(None) => Ok(HashMap::new()),
            RespValue::Error(e) => bail!("redis error: {e}"),
            other => bail!("expected redis array, got {other:?}"),
        }
    }
}

pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub async fn read_resp_value<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<RespValue> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("redis connection closed");
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        bail!("empty RESP line");
    }
    let (prefix, rest) = trimmed.split_at(1);
    match prefix {
        "+" => Ok(RespValue::SimpleString(rest.to_string())),
        "-" => Ok(RespValue::Error(rest.to_string())),
        ":" => Ok(RespValue::Integer(
            rest.parse::<i64>().context("invalid RESP integer")?,
        )),
        "$" => {
            let len = rest.parse::<isize>().context("invalid RESP bulk length")?;
            if len < 0 {
                return Ok(RespValue::BulkString(None));
            }
            let len = len as usize;
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).await?;
            buf.truncate(len);
            Ok(RespValue::BulkString(Some(buf)))
        }
        "*" => {
            let len = rest.parse::<isize>().context("invalid RESP array length")?;
            if len < 0 {
                return Ok(RespValue::Array(None));
            }
            let count = len as usize;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(Box::pin(read_resp_value(reader)).await?);
            }
            Ok(RespValue::Array(Some(items)))
        }
        other => bail!("unsupported RESP prefix: {other}"),
    }
}

pub struct RedisStateStore {
    config: RedisConfig,
    conn: Mutex<Option<BufReader<TcpStream>>>,
}

impl RedisStateStore {
    pub fn new(config: RedisConfig) -> Self {
        Self {
            config,
            conn: Mutex::new(None),
        }
    }

    async fn connect(&self) -> Result<BufReader<TcpStream>> {
        let io_timeout = Duration::from_millis(self.config.timeout.max(500));
        let addr = format!("{}:{}", self.config.host, self.config.port);
        let stream = timeout(io_timeout, TcpStream::connect(&addr))
            .await
            .context("redis connect timeout")?
            .with_context(|| format!("failed to connect to redis at {addr}"))?;
        stream.set_nodelay(true).ok();
        let mut reader = BufReader::new(stream);

        if let Some(pwd) = &self.config.password {
            if !pwd.is_empty() {
                let cmd = encode_resp_command(&[b"AUTH", pwd.as_bytes()]);
                timeout(io_timeout, reader.get_mut().write_all(&cmd))
                    .await
                    .context("redis AUTH write timeout")??;
                let resp = timeout(io_timeout, read_resp_value(&mut reader))
                    .await
                    .context("redis AUTH read timeout")??;
                if let RespValue::Error(e) = resp {
                    bail!("redis AUTH failed: {e}");
                }
            }
        }
        Ok(reader)
    }

    async fn exec(&self, args: &[&[u8]]) -> Result<RespValue> {
        let io_timeout = Duration::from_millis(self.config.timeout.max(500));
        let encoded = encode_resp_command(args);
        let mut guard = self.conn.lock().await;

        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            let reader = guard.as_mut().expect("connection present");
            let write_res = timeout(io_timeout, reader.get_mut().write_all(&encoded)).await;
            if let Ok(Ok(())) = write_res {
                let read_res = timeout(io_timeout, read_resp_value(reader)).await;
                if let Ok(Ok(val)) = read_res {
                    return Ok(val);
                }
            }
            *guard = None;
            if attempt == 1 {
                return Err(anyhow!("redis command failed after reconnect"));
            }
        }
        unreachable!()
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let val = self.exec(&[b"GET", key.as_bytes()]).await?;
        match val.as_opt_string()? {
            Some(json) => {
                let parsed = serde_json::from_str(&json)
                    .with_context(|| format!("failed to deserialize JSON from key {key}"))?;
                Ok(Some(parsed))
            }
            None => Ok(None),
        }
    }

    async fn set_json<T: serde::Serialize>(
        &self,
        key: &str,
        value: &T,
        ttl_secs: u64,
    ) -> Result<()> {
        let json = serde_json::to_string(value)?;
        let ttl = ttl_secs.to_string();
        let resp = self
            .exec(&[
                b"SET",
                key.as_bytes(),
                json.as_bytes(),
                b"EX",
                ttl.as_bytes(),
            ])
            .await?;
        if let RespValue::Error(e) = resp {
            bail!("redis SET failed: {e}");
        }
        Ok(())
    }

    async fn del_key(&self, key: &str) -> Result<()> {
        let resp = self.exec(&[b"DEL", key.as_bytes()]).await?;
        if let RespValue::Error(e) = resp {
            bail!("redis DEL failed: {e}");
        }
        Ok(())
    }
}

impl StateStore for RedisStateStore {
    fn put_target_url<'a>(
        &'a self,
        state: &'a str,
        dto: &'a RedirectDto,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let key = format!("{DOMAIN_JUMP_URL_PREFIX}{state}");
            self.set_json(&key, dto, 300).await
        })
    }

    fn get_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<RedirectDto>>> {
        Box::pin(async move {
            let key = format!("{DOMAIN_JUMP_URL_PREFIX}{state}");
            self.get_json(&key).await
        })
    }

    fn remove_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let key = format!("{DOMAIN_JUMP_URL_PREFIX}{state}");
            self.del_key(&key).await
        })
    }

    fn put_user_id<'a>(&'a self, state: &'a str, dto: &'a OpenIdDto) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let key = format!("{DOMAIN_JUMP_URL_USER_PREFIX}{state}");
            self.set_json(&key, dto, 86_400).await
        })
    }

    fn get_user_id<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<OpenIdDto>>> {
        Box::pin(async move {
            let key = format!("{DOMAIN_JUMP_URL_USER_PREFIX}{state}");
            self.get_json(&key).await
        })
    }

    fn get_server_access_token(&self) -> BoxFuture<'_, Result<Option<WeixinAccessTokenDto>>> {
        Box::pin(async move { self.get_json(ACCESS_TOKEN_KEY).await })
    }

    fn put_server_access_token<'a>(
        &'a self,
        dto: &'a WeixinAccessTokenDto,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.set_json(ACCESS_TOKEN_KEY, dto, 7200).await })
    }

    fn evict_server_access_token(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.del_key(ACCESS_TOKEN_KEY).await })
    }

    fn get_js_ticket(&self) -> BoxFuture<'_, Result<Option<WeixinJsTicketDto>>> {
        Box::pin(async move { self.get_json(JS_TICKET_KEY).await })
    }

    fn put_js_ticket<'a>(&'a self, dto: &'a WeixinJsTicketDto) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.set_json(JS_TICKET_KEY, dto, 7200).await })
    }

    fn evict_js_ticket(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move { self.del_key(JS_TICKET_KEY).await })
    }

    fn init_qr_pending<'a>(
        &'a self,
        request_id: &'a str,
        expire_seconds: u64,
        client_id: &'a str,
        app_name: &'a str,
        app_description: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let created_at = now_millis().to_string();
            let ttl = expire_seconds.to_string();
            let resp = self
                .exec(&[
                    b"HSET",
                    key.as_bytes(),
                    b"status",
                    b"PENDING",
                    b"clientId",
                    client_id.as_bytes(),
                    b"appName",
                    app_name.as_bytes(),
                    b"appDescription",
                    app_description.as_bytes(),
                    b"createdAt",
                    created_at.as_bytes(),
                ])
                .await?;
            if let RespValue::Error(e) = resp {
                bail!("redis HSET failed: {e}");
            }
            let exp_resp = self
                .exec(&[b"EXPIRE", key.as_bytes(), ttl.as_bytes()])
                .await?;
            if let RespValue::Error(e) = exp_resp {
                bail!("redis EXPIRE failed: {e}");
            }
            Ok(())
        })
    }

    fn get_qr_session<'a>(&'a self, request_id: &'a str) -> BoxFuture<'a, Result<QrLoginSession>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let entries = self
                .exec(&[b"HGETALL", key.as_bytes()])
                .await?
                .as_hash_map()?;
            if entries.is_empty() {
                return Ok(expired_session());
            }
            let Some(status) = entries
                .get("status")
                .and_then(|s| QrLoginStatus::from_str_opt(s))
            else {
                return Ok(expired_session());
            };
            Ok(QrLoginSession {
                status,
                open_id: if status == QrLoginStatus::SUCCESS {
                    entries.get("openId").cloned()
                } else {
                    None
                },
                client_id: entries.get("clientId").cloned().unwrap_or_default(),
                app_name: entries.get("appName").cloned().unwrap_or_default(),
                app_description: entries.get("appDescription").cloned().unwrap_or_default(),
            })
        })
    }

    fn mark_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        confirm_token: &'a str,
        min_confirm_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let min_ttl = min_confirm_seconds.to_string();
            let resp = self
                .exec(&[
                    b"EVAL",
                    MARK_SCANNED_SCRIPT.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    open_id.as_bytes(),
                    confirm_token.as_bytes(),
                    min_ttl.as_bytes(),
                ])
                .await?;
            resp.as_i64()
        })
    }

    fn confirm_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let keep = keep_seconds.to_string();
            let resp = self
                .exec(&[
                    b"EVAL",
                    CONFIRM_SCANNED_SCRIPT.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    confirm_token.as_bytes(),
                    keep.as_bytes(),
                ])
                .await?;
            Ok(resp.as_opt_string()?.unwrap_or_default())
        })
    }

    fn cancel_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let keep = keep_seconds.to_string();
            let resp = self
                .exec(&[
                    b"EVAL",
                    CANCEL_SCANNED_SCRIPT.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    confirm_token.as_bytes(),
                    keep.as_bytes(),
                ])
                .await?;
            resp.as_i64()
        })
    }

    fn complete_qr_if_pending<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let key = format!("{QR_LOGIN_STATE_PREFIX}{request_id}");
            let keep = keep_seconds.to_string();
            let resp = self
                .exec(&[
                    b"EVAL",
                    COMPLETE_LOGIN_SCRIPT.as_bytes(),
                    b"1",
                    key.as_bytes(),
                    open_id.as_bytes(),
                    keep.as_bytes(),
                ])
                .await?;
            resp.as_i64()
        })
    }
}

fn expired_session() -> QrLoginSession {
    QrLoginSession {
        status: QrLoginStatus::EXPIRED,
        open_id: None,
        client_id: String::new(),
        app_name: String::new(),
        app_description: String::new(),
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
pub struct InMemoryStateStore {
    inner: Mutex<InMemoryData>,
}

#[derive(Default)]
struct InMemoryData {
    target_urls: HashMap<String, RedirectDto>,
    user_ids: HashMap<String, OpenIdDto>,
    access_token: Option<WeixinAccessTokenDto>,
    js_ticket: Option<WeixinJsTicketDto>,
    qr_sessions: HashMap<String, MemoryQrRecord>,
}

struct MemoryQrRecord {
    status: QrLoginStatus,
    open_id: Option<String>,
    pending_open_id: Option<String>,
    confirm_token: Option<String>,
    client_id: String,
    app_name: String,
    app_description: String,
}

impl InMemoryStateStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for InMemoryStateStore {
    fn put_target_url<'a>(
        &'a self,
        state: &'a str,
        dto: &'a RedirectDto,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.target_urls.insert(state.to_string(), dto.clone());
            Ok(())
        })
    }

    fn get_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<RedirectDto>>> {
        Box::pin(async move {
            let guard = self.inner.lock().await;
            Ok(guard.target_urls.get(state).cloned())
        })
    }

    fn remove_target_url<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.target_urls.remove(state);
            Ok(())
        })
    }

    fn put_user_id<'a>(&'a self, state: &'a str, dto: &'a OpenIdDto) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.user_ids.insert(state.to_string(), dto.clone());
            Ok(())
        })
    }

    fn get_user_id<'a>(&'a self, state: &'a str) -> BoxFuture<'a, Result<Option<OpenIdDto>>> {
        Box::pin(async move {
            let guard = self.inner.lock().await;
            Ok(guard.user_ids.get(state).cloned())
        })
    }

    fn get_server_access_token(&self) -> BoxFuture<'_, Result<Option<WeixinAccessTokenDto>>> {
        Box::pin(async move {
            let guard = self.inner.lock().await;
            Ok(guard.access_token.clone())
        })
    }

    fn put_server_access_token<'a>(
        &'a self,
        dto: &'a WeixinAccessTokenDto,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.access_token = Some(dto.clone());
            Ok(())
        })
    }

    fn evict_server_access_token(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.access_token = None;
            Ok(())
        })
    }

    fn get_js_ticket(&self) -> BoxFuture<'_, Result<Option<WeixinJsTicketDto>>> {
        Box::pin(async move {
            let guard = self.inner.lock().await;
            Ok(guard.js_ticket.clone())
        })
    }

    fn put_js_ticket<'a>(&'a self, dto: &'a WeixinJsTicketDto) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.js_ticket = Some(dto.clone());
            Ok(())
        })
    }

    fn evict_js_ticket(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.js_ticket = None;
            Ok(())
        })
    }

    fn init_qr_pending<'a>(
        &'a self,
        request_id: &'a str,
        _expire_seconds: u64,
        client_id: &'a str,
        app_name: &'a str,
        app_description: &'a str,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            guard.qr_sessions.insert(
                request_id.to_string(),
                MemoryQrRecord {
                    status: QrLoginStatus::PENDING,
                    open_id: None,
                    pending_open_id: None,
                    confirm_token: None,
                    client_id: client_id.to_string(),
                    app_name: app_name.to_string(),
                    app_description: app_description.to_string(),
                },
            );
            Ok(())
        })
    }

    fn get_qr_session<'a>(&'a self, request_id: &'a str) -> BoxFuture<'a, Result<QrLoginSession>> {
        Box::pin(async move {
            let guard = self.inner.lock().await;
            let Some(rec) = guard.qr_sessions.get(request_id) else {
                return Ok(expired_session());
            };
            Ok(QrLoginSession {
                status: rec.status,
                open_id: if rec.status == QrLoginStatus::SUCCESS {
                    rec.open_id.clone()
                } else {
                    None
                },
                client_id: rec.client_id.clone(),
                app_name: rec.app_name.clone(),
                app_description: rec.app_description.clone(),
            })
        })
    }

    fn mark_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        confirm_token: &'a str,
        _min_confirm_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            let Some(rec) = guard.qr_sessions.get_mut(request_id) else {
                return Ok(0);
            };
            match rec.status {
                QrLoginStatus::PENDING => {
                    rec.status = QrLoginStatus::SCANNED;
                    rec.pending_open_id = Some(open_id.to_string());
                    rec.confirm_token = Some(confirm_token.to_string());
                    Ok(1)
                }
                QrLoginStatus::SCANNED => {
                    if rec.pending_open_id.as_deref() == Some(open_id) {
                        rec.confirm_token = Some(confirm_token.to_string());
                        Ok(1)
                    } else {
                        Ok(3)
                    }
                }
                QrLoginStatus::SUCCESS => Ok(2),
                QrLoginStatus::CANCELLED => Ok(4),
                QrLoginStatus::EXPIRED => Ok(0),
            }
        })
    }

    fn confirm_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        _keep_seconds: u64,
    ) -> BoxFuture<'a, Result<String>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            let Some(rec) = guard.qr_sessions.get_mut(request_id) else {
                return Ok(String::new());
            };
            if rec.status == QrLoginStatus::SCANNED
                && rec.confirm_token.as_deref() == Some(confirm_token)
            {
                let Some(open_id) = rec.pending_open_id.take() else {
                    return Ok(String::new());
                };
                rec.status = QrLoginStatus::SUCCESS;
                rec.open_id = Some(open_id.clone());
                rec.confirm_token = None;
                return Ok(open_id);
            }
            if rec.status == QrLoginStatus::SUCCESS {
                return Ok(ALREADY_SUCCESS_MARKER.to_string());
            }
            Ok(String::new())
        })
    }

    fn cancel_qr_scanned<'a>(
        &'a self,
        request_id: &'a str,
        confirm_token: &'a str,
        _keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            let Some(rec) = guard.qr_sessions.get_mut(request_id) else {
                return Ok(0);
            };
            if rec.status == QrLoginStatus::SCANNED
                && rec.confirm_token.as_deref() == Some(confirm_token)
            {
                rec.status = QrLoginStatus::CANCELLED;
                rec.pending_open_id = None;
                rec.confirm_token = None;
                return Ok(1);
            }
            if rec.status == QrLoginStatus::CANCELLED {
                return Ok(2);
            }
            Ok(0)
        })
    }

    fn complete_qr_if_pending<'a>(
        &'a self,
        request_id: &'a str,
        open_id: &'a str,
        _keep_seconds: u64,
    ) -> BoxFuture<'a, Result<i64>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().await;
            let Some(rec) = guard.qr_sessions.get_mut(request_id) else {
                return Ok(0);
            };
            match rec.status {
                QrLoginStatus::PENDING => {
                    rec.status = QrLoginStatus::SUCCESS;
                    rec.open_id = Some(open_id.to_string());
                    Ok(1)
                }
                QrLoginStatus::SUCCESS => Ok(2),
                _ => Ok(0),
            }
        })
    }
}

pub fn qr_session_to_public_state(session: &QrLoginSession) -> QrLoginStateDto {
    QrLoginStateDto {
        status: session.status,
        open_id: if session.status == QrLoginStatus::SUCCESS {
            session.open_id.clone()
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_encode_resp_command() {
        let encoded = encode_resp_command(&[b"SET", b"k1", b"v1", b"EX", b"300"]);
        assert_eq!(
            String::from_utf8(encoded).unwrap(),
            "*5\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n$2\r\nEX\r\n$3\r\n300\r\n"
        );
    }

    #[tokio::test]
    async fn test_read_resp_values() {
        let raw = b"+OK\r\n:42\r\n$5\r\nhello\r\n$-1\r\n*2\r\n$6\r\nstatus\r\n$7\r\nSCANNED\r\n";
        let mut reader = BufReader::new(Cursor::new(&raw[..]));

        assert_eq!(
            read_resp_value(&mut reader).await.unwrap(),
            RespValue::SimpleString("OK".to_string())
        );
        assert_eq!(
            read_resp_value(&mut reader).await.unwrap(),
            RespValue::Integer(42)
        );
        assert_eq!(
            read_resp_value(&mut reader).await.unwrap(),
            RespValue::BulkString(Some(b"hello".to_vec()))
        );
        assert_eq!(
            read_resp_value(&mut reader).await.unwrap(),
            RespValue::BulkString(None)
        );
        let arr = read_resp_value(&mut reader).await.unwrap();
        let map = arr.as_hash_map().unwrap();
        assert_eq!(map.get("status").map(String::as_str), Some("SCANNED"));
    }
}
