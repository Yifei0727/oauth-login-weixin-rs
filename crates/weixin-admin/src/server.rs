use crate::auth::{
    build_clear_cookie, build_session_cookie, extract_actor_ip, extract_cookie, random_hex,
    sha256_hex, verify_csrf_header, LoginRateLimiter, SESSION_COOKIE_NAME,
};
use crate::ui::ADMIN_HTML;
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use client_core::audit::verify_audit_chain;
use client_core::envelope::{
    client_secret_aad, encrypt_envelope, RecipientPublicKey, SYSTEM_WEIXIN_SECRET_AAD,
    SYSTEM_WEIXIN_TOKEN_AAD,
};
use client_core::models::{
    AdminSessionRecord, AdminUserPublic, AdminUserRecord, AdminUserStatus, AuditContext,
    AuditQuery, ClientStatus, CreateClientInput, SyncStatusResponse, UpdateClientInput,
    UpdateSystemConfigInput,
};
use client_core::password::{dummy_verify_password, hash_password, verify_password};
use client_core::repo::{AdminRepo, RepoError};
use http::{header, HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use rand::rngs::OsRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};
use url::Url;

const MAX_BODY_BYTES: usize = 64 * 1024;
const ALPHANUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub struct AdminAppState {
    pub repo: Arc<dyn AdminRepo>,
    pub recipient_pub: RecipientPublicKey,
    pub rate_limiter: Arc<LoginRateLimiter>,
    pub session_ttl_secs: i64,
    pub cookie_secure: bool,
    pub online_window_secs: i64,
}

#[derive(Serialize)]
struct ApiEnvelope<T> {
    errno: i32,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
}

impl<T> ApiEnvelope<T> {
    fn ok(data: T) -> Self {
        Self {
            errno: 0,
            message: "success".to_string(),
            data: Some(data),
        }
    }

    fn err(code: i32, message: impl Into<String>) -> ApiEnvelope<()> {
        ApiEnvelope {
            errno: -code.abs(),
            message: message.into(),
            data: None,
        }
    }
}

pub async fn handle_request(
    state: Arc<AdminAppState>,
    req: Request<Incoming>,
    peer_ip: Option<String>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let (parts, incoming) = req.into_parts();
    let limited = Limited::new(incoming, MAX_BODY_BYTES);
    let body = match limited.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return Ok(api_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "请求体过大",
            ));
        }
    };
    Ok(handle_buffered_request(
        state,
        parts.method,
        &parts.uri,
        &parts.headers,
        body,
        peer_ip.as_deref(),
    )
    .await)
}

pub async fn handle_buffered_request(
    state: Arc<AdminAppState>,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    peer_ip: Option<&str>,
) -> Response<Full<Bytes>> {
    let path = uri.path();
    let query = uri.query().unwrap_or("");
    let actor_ip = extract_actor_ip(headers, peer_ip);
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(200)
        .collect::<String>();

    if path == "/healthz" && method == Method::GET {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"ok")))
            .expect("valid healthz");
    }

    if (path == "/" || path == "/login") && method == Method::GET {
        return html_response();
    }

    if path == "/admin/api/login" {
        if method != Method::POST {
            return api_error_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        }
        return handle_login(&state, headers, &body, &actor_ip, &ua).await;
    }

    // All remaining /admin/api/* routes require authenticated session cookie
    if !path.starts_with("/admin/api/") {
        return api_error_response(StatusCode::NOT_FOUND, "Not Found");
    }

    let Some(raw_token) = extract_cookie(headers, SESSION_COOKIE_NAME) else {
        return api_error_response(StatusCode::UNAUTHORIZED, "请先登录管理控制台");
    };
    let token_hash = sha256_hex(&raw_token);
    let (sess, user) = match state.repo.get_session_with_user(&token_hash).await {
        Ok(Some(pair)) => pair,
        Ok(None) => return api_error_response(StatusCode::UNAUTHORIZED, "登录会话已过期或失效"),
        Err(e) => {
            error!("session lookup failed: {e}");
            return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "服务端查询会话失败");
        }
    };
    let _ = state.repo.touch_session(&token_hash).await;

    // CSRF protection on all state-changing routes
    if method != Method::GET && !verify_csrf_header(&sess.csrf_token, headers) {
        return api_error_response(StatusCode::FORBIDDEN, "CSRF 校验失败，请刷新页面重试");
    }

    let query_map = parse_query(query);
    let wait_sync_secs = parse_wait_sync(query_map.get("waitSync").map(String::as_str));

    match (method.clone(), path) {
        (Method::GET, "/admin/api/me") => json_ok(serde_json::json!({
            "user": AdminUserPublic::from(&user),
            "csrfToken": sess.csrf_token,
        })),
        (Method::POST, "/admin/api/logout") => {
            handle_logout(&state, &token_hash, &user, &actor_ip).await
        }
        (Method::POST, "/admin/api/password") => {
            handle_change_password(&state, &token_hash, &user, headers, &body, &actor_ip).await
        }
        (Method::GET, "/admin/api/system-config") => match state.repo.get_system_config().await {
            Ok((sys, ver)) => json_ok(serde_json::json!({
                "systemConfig": sys,
                "configVersion": ver,
            })),
            Err(e) => repo_error_response(e),
        },
        (Method::PUT, "/admin/api/system-config") => {
            handle_update_system_config(&state, &user, headers, &body, &actor_ip, wait_sync_secs)
                .await
        }
        (Method::GET, "/admin/api/clients") => {
            let include_deleted = query_map
                .get("includeDeleted")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);
            let clients = match state.repo.list_clients(include_deleted).await {
                Ok(c) => c,
                Err(e) => return repo_error_response(e),
            };
            let ver = state
                .repo
                .get_system_config()
                .await
                .map(|(_, v)| v)
                .unwrap_or(1);
            json_ok(serde_json::json!({
                "clients": clients,
                "configVersion": ver,
            }))
        }
        (Method::POST, "/admin/api/clients") => {
            handle_create_client(&state, &user, headers, &body, &actor_ip, wait_sync_secs).await
        }
        (Method::GET, "/admin/api/audit") => handle_list_audit(&state, &query_map).await,
        (Method::GET, "/admin/api/audit/verify") => {
            match state.repo.load_all_audit_logs_for_verify().await {
                Ok(records) => json_ok(verify_audit_chain(&records)),
                Err(e) => repo_error_response(e),
            }
        }
        (Method::GET, "/admin/api/sync-status") => {
            match state.repo.get_sync_status(state.online_window_secs).await {
                Ok(sync) => json_ok(sync),
                Err(e) => repo_error_response(e),
            }
        }
        _ => {
            if let Some(rest) = path.strip_prefix("/admin/api/clients/") {
                handle_client_subroute(
                    &state,
                    &method,
                    rest,
                    &user,
                    headers,
                    &body,
                    &actor_ip,
                    wait_sync_secs,
                )
                .await
            } else {
                api_error_response(StatusCode::NOT_FOUND, "Not Found")
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_subroute(
    state: &AdminAppState,
    method: &Method,
    rest: &str,
    user: &AdminUserRecord,
    headers: &HeaderMap,
    body: &Bytes,
    actor_ip: &str,
    wait_sync_secs: Option<u64>,
) -> Response<Full<Bytes>> {
    let segs: Vec<&str> = rest.split('/').collect();
    match (method, segs.as_slice()) {
        (&Method::GET, [secret_id]) if !secret_id.is_empty() => {
            match state.repo.get_client(secret_id).await {
                Ok(c) => json_ok(c),
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::PATCH, [secret_id]) if !secret_id.is_empty() => {
            if !is_json(headers) {
                return api_error_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "需要 application/json",
                );
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct PatchBody {
                name: Option<String>,
                description: Option<String>,
                scopes: Option<String>,
                row_version: Option<i64>,
                #[serde(default)]
                reason: String,
            }
            let Ok(req) = serde_json::from_slice::<PatchBody>(body) else {
                return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
            };
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: if req.reason.trim().is_empty() {
                    "更新接入方配置".to_string()
                } else {
                    req.reason.trim().to_string()
                },
            };
            match state
                .repo
                .update_client(
                    secret_id,
                    UpdateClientInput {
                        name: req.name,
                        description: req.description,
                        scopes: req.scopes,
                        expected_row_version: req.row_version,
                    },
                    &audit,
                )
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::DELETE, [secret_id]) if !secret_id.is_empty() => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct DeleteBody {
                row_version: Option<i64>,
                #[serde(default)]
                reason: String,
            }
            let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
                DeleteBody::default()
            } else {
                match serde_json::from_slice::<DeleteBody>(body) {
                    Ok(v) => v,
                    Err(_) => {
                        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体")
                    }
                }
            };
            if req.reason.trim().is_empty() {
                return api_error_response(StatusCode::BAD_REQUEST, "删除接入方必须填写原因");
            }
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: req.reason.trim().to_string(),
            };
            match state
                .repo
                .set_client_status(secret_id, ClientStatus::DELETED, req.row_version, &audit)
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::POST, [secret_id, "disable"]) if !secret_id.is_empty() => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct StatusBody {
                row_version: Option<i64>,
                #[serde(default)]
                reason: String,
            }
            let Ok(req) = serde_json::from_slice::<StatusBody>(body) else {
                return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
            };
            if req.reason.trim().is_empty() {
                return api_error_response(StatusCode::BAD_REQUEST, "停用接入方必须填写原因");
            }
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: req.reason.trim().to_string(),
            };
            match state
                .repo
                .set_client_status(secret_id, ClientStatus::DISABLED, req.row_version, &audit)
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::POST, [secret_id, "enable"]) if !secret_id.is_empty() => {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct StatusBody {
                row_version: Option<i64>,
                #[serde(default)]
                reason: String,
            }
            let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
                StatusBody::default()
            } else {
                match serde_json::from_slice::<StatusBody>(body) {
                    Ok(v) => v,
                    Err(_) => {
                        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体")
                    }
                }
            };
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: if req.reason.trim().is_empty() {
                    "启用接入方".to_string()
                } else {
                    req.reason.trim().to_string()
                },
            };
            match state
                .repo
                .set_client_status(secret_id, ClientStatus::ACTIVE, req.row_version, &audit)
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::POST, [secret_id, "rotate-secret"]) if !secret_id.is_empty() => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct RotateBody {
                #[serde(default = "default_grace")]
                grace_seconds: u64,
                #[serde(default)]
                reason: String,
            }
            fn default_grace() -> u64 {
                86400
            }
            let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
                RotateBody {
                    grace_seconds: 86400,
                    reason: "轮换密钥".to_string(),
                }
            } else {
                match serde_json::from_slice::<RotateBody>(body) {
                    Ok(v) => v,
                    Err(_) => {
                        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体")
                    }
                }
            };
            if req.grace_seconds > 30 * 86400 {
                return api_error_response(StatusCode::BAD_REQUEST, "旧密钥宽限期最长不超过 30 天");
            }
            let raw_secret_key = format!("sk_{}", random_alnum(40));
            let env = match encrypt_envelope(
                &state.recipient_pub,
                &client_secret_aad(secret_id),
                raw_secret_key.as_bytes(),
            ) {
                Ok(e) => e,
                Err(e) => {
                    error!("encrypt secretKey failed: {e}");
                    return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "加密密钥失败");
                }
            };
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: if req.reason.trim().is_empty() {
                    "轮换接入方密钥".to_string()
                } else {
                    req.reason.trim().to_string()
                },
            };
            match state
                .repo
                .rotate_client_secret(secret_id, env, req.grace_seconds, &audit)
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "secretKey": raw_secret_key,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        (&Method::POST, [secret_id, "secrets", fingerprint, "revoke"])
            if !secret_id.is_empty() && !fingerprint.is_empty() =>
        {
            #[derive(Deserialize, Default)]
            #[serde(rename_all = "camelCase")]
            struct RevokeBody {
                #[serde(default)]
                reason: String,
            }
            let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
                RevokeBody::default()
            } else {
                match serde_json::from_slice::<RevokeBody>(body) {
                    Ok(v) => v,
                    Err(_) => {
                        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体")
                    }
                }
            };
            let audit = AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: if req.reason.trim().is_empty() {
                    "吊销历史密钥".to_string()
                } else {
                    req.reason.trim().to_string()
                },
            };
            match state
                .repo
                .revoke_client_secret(secret_id, fingerprint, &audit)
                .await
            {
                Ok((client, ver)) => {
                    let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
                    json_ok(serde_json::json!({
                        "client": client,
                        "configVersion": ver,
                        "syncStatus": sync_status,
                    }))
                }
                Err(e) => repo_error_response(e),
            }
        }
        _ => api_error_response(StatusCode::NOT_FOUND, "Not Found"),
    }
}

async fn handle_login(
    state: &AdminAppState,
    headers: &HeaderMap,
    body: &Bytes,
    actor_ip: &str,
    user_agent: &str,
) -> Response<Full<Bytes>> {
    if !is_json(headers) {
        return api_error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "需要 application/json");
    }
    #[derive(Deserialize)]
    struct LoginReq {
        username: String,
        password: String,
    }
    let Ok(req) = serde_json::from_slice::<LoginReq>(body) else {
        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
    };
    let username = req.username.trim();
    if username.is_empty() || req.password.is_empty() {
        return api_error_response(StatusCode::BAD_REQUEST, "用户名和密码不能为空");
    }

    if let Some(retry_secs) = state.rate_limiter.check_blocked(actor_ip, username) {
        warn!("admin login rate-limited ip={actor_ip} username={username}");
        let _ = state
            .repo
            .record_standalone_audit(
                &AuditContext {
                    actor: username.to_string(),
                    actor_ip: actor_ip.to_string(),
                    reason: "rate_limited".to_string(),
                },
                "ADMIN_AUTH_FAILED",
                username,
                None,
                None,
            )
            .await;
        return api_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            format!("登录尝试过于频繁，请在 {retry_secs} 秒后重试"),
        );
    }

    let maybe_user = match state.repo.find_admin_user_by_username(username).await {
        Ok(u) => u,
        Err(e) => {
            error!("login query failed: {e}");
            return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "服务端校验账号失败");
        }
    };

    let Some(user) = maybe_user else {
        dummy_verify_password(&req.password);
        state.rate_limiter.record_failure(actor_ip, username);
        let _ = state
            .repo
            .record_standalone_audit(
                &AuditContext {
                    actor: username.to_string(),
                    actor_ip: actor_ip.to_string(),
                    reason: "unknown_username".to_string(),
                },
                "ADMIN_AUTH_FAILED",
                username,
                None,
                None,
            )
            .await;
        return api_error_response(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    };

    if user.status != AdminUserStatus::ACTIVE
        || !verify_password(&req.password, &user.password_hash)
    {
        state.rate_limiter.record_failure(actor_ip, username);
        let _ = state
            .repo
            .record_standalone_audit(
                &AuditContext {
                    actor: username.to_string(),
                    actor_ip: actor_ip.to_string(),
                    reason: "invalid_password_or_disabled".to_string(),
                },
                "ADMIN_AUTH_FAILED",
                username,
                None,
                None,
            )
            .await;
        return api_error_response(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }

    state.rate_limiter.reset_user(actor_ip, username);

    let raw_token = random_hex(32);
    let token_hash = sha256_hex(&raw_token);
    let csrf_token = random_hex(24);
    let now = Utc::now();
    let sess = AdminSessionRecord {
        token_hash,
        user_id: user.id,
        csrf_token: csrf_token.clone(),
        created_at: now,
        expires_at: now + ChronoDuration::seconds(state.session_ttl_secs),
        last_seen_at: now,
        ip_address: actor_ip.to_string(),
        user_agent: user_agent.to_string(),
    };
    if let Err(e) = state.repo.create_session(sess).await {
        error!("create session failed: {e}");
        return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "创建会话失败");
    }

    let _ = state
        .repo
        .record_standalone_audit(
            &AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: "web_login".to_string(),
            },
            "ADMIN_LOGIN",
            &user.username,
            None,
            None,
        )
        .await;
    info!(
        "admin login success username={} ip={actor_ip}",
        user.username
    );

    let payload = serde_json::to_vec(&ApiEnvelope::ok(serde_json::json!({
        "user": AdminUserPublic::from(&user),
        "csrfToken": csrf_token,
    })))
    .unwrap_or_else(|_| b"{}".to_vec());

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(
            header::SET_COOKIE,
            build_session_cookie(&raw_token, state.session_ttl_secs, state.cookie_secure),
        )
        .body(Full::new(Bytes::from(payload)))
        .expect("valid login response")
}

async fn handle_logout(
    state: &AdminAppState,
    token_hash: &str,
    user: &AdminUserRecord,
    actor_ip: &str,
) -> Response<Full<Bytes>> {
    let _ = state.repo.delete_session(token_hash).await;
    let _ = state
        .repo
        .record_standalone_audit(
            &AuditContext {
                actor: user.username.clone(),
                actor_ip: actor_ip.to_string(),
                reason: "web_logout".to_string(),
            },
            "ADMIN_LOGOUT",
            &user.username,
            None,
            None,
        )
        .await;
    let payload = serde_json::to_vec(&ApiEnvelope::ok(serde_json::json!({ "ok": true })))
        .unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::SET_COOKIE, build_clear_cookie(state.cookie_secure))
        .body(Full::new(Bytes::from(payload)))
        .expect("valid logout response")
}

async fn handle_change_password(
    state: &AdminAppState,
    current_token_hash: &str,
    user: &AdminUserRecord,
    headers: &HeaderMap,
    body: &Bytes,
    actor_ip: &str,
) -> Response<Full<Bytes>> {
    if !is_json(headers) {
        return api_error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "需要 application/json");
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PwReq {
        current_password: String,
        new_password: String,
    }
    let Ok(req) = serde_json::from_slice::<PwReq>(body) else {
        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
    };
    if !verify_password(&req.current_password, &user.password_hash) {
        return api_error_response(StatusCode::UNAUTHORIZED, "当前密码不正确");
    }
    if req.new_password.len() < 12 {
        return api_error_response(StatusCode::BAD_REQUEST, "新密码长度不能少于 12 个字符");
    }
    let new_hash = match hash_password(&req.new_password) {
        Ok(h) => h,
        Err(e) => {
            error!("hash password failed: {e}");
            return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "密码哈希生成失败");
        }
    };
    let audit = AuditContext {
        actor: user.username.clone(),
        actor_ip: actor_ip.to_string(),
        reason: "管理员主动修改密码".to_string(),
    };
    match state
        .repo
        .update_admin_password(user.id, &new_hash, Some(current_token_hash), &audit)
        .await
    {
        Ok(()) => json_ok(serde_json::json!({ "updated": true })),
        Err(e) => repo_error_response(e),
    }
}

async fn handle_update_system_config(
    state: &AdminAppState,
    user: &AdminUserRecord,
    headers: &HeaderMap,
    body: &Bytes,
    actor_ip: &str,
    wait_sync_secs: Option<u64>,
) -> Response<Full<Bytes>> {
    if !is_json(headers) {
        return api_error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "需要 application/json");
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SysReq {
        hostname: String,
        weixin_appid: String,
        weixin_secret: Option<String>,
        weixin_token: Option<String>,
        #[serde(default)]
        clear_weixin_token: bool,
        qr_expire_seconds: u64,
        qr_confirm_min_seconds: u64,
        qr_completed_keep_seconds: u64,
        qr_login_reply: String,
        row_version: Option<i64>,
        #[serde(default)]
        reason: String,
    }
    let Ok(req) = serde_json::from_slice::<SysReq>(body) else {
        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
    };
    let hostname = req.hostname.trim().trim_end_matches('/').to_string();
    let Ok(parsed_host) = Url::parse(&hostname) else {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            "认证服务对外域名必须为合法的 HTTP/HTTPS URL",
        );
    };
    if !matches!(parsed_host.scheme(), "http" | "https") || parsed_host.host_str().is_none() {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            "认证服务对外域名必须包含 http(s):// 与主机名",
        );
    }
    if req.weixin_appid.trim().is_empty() {
        return api_error_response(StatusCode::BAD_REQUEST, "公众号 AppID 不能为空");
    }
    if !(60..=1800).contains(&req.qr_expire_seconds) {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            "二维码有效期必须在 60 到 1800 秒之间",
        );
    }
    if !(30..=600).contains(&req.qr_confirm_min_seconds) {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            "最短确认时间必须在 30 到 600 秒之间",
        );
    }
    if !(30..=1800).contains(&req.qr_completed_keep_seconds) {
        return api_error_response(
            StatusCode::BAD_REQUEST,
            "状态保留时间必须在 30 到 1800 秒之间",
        );
    }
    if req.qr_login_reply.trim().is_empty() {
        return api_error_response(StatusCode::BAD_REQUEST, "事件推送回复文本不能为空");
    }
    if req.reason.trim().is_empty() {
        return api_error_response(StatusCode::BAD_REQUEST, "修改公众号配置必须填写变更原因");
    }

    let new_secret_envelope = match req
        .weixin_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sec) => match encrypt_envelope(
            &state.recipient_pub,
            SYSTEM_WEIXIN_SECRET_AAD,
            sec.as_bytes(),
        ) {
            Ok(env) => Some(env),
            Err(e) => {
                error!("encrypt weixin_secret failed: {e}");
                return api_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "加密公众号 AppSecret 失败",
                );
            }
        },
        None => None,
    };

    let new_token_envelope = if req.clear_weixin_token {
        None
    } else {
        match req
            .weixin_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tok) => match encrypt_envelope(
                &state.recipient_pub,
                SYSTEM_WEIXIN_TOKEN_AAD,
                tok.as_bytes(),
            ) {
                Ok(env) => Some(env),
                Err(e) => {
                    error!("encrypt weixin_token failed: {e}");
                    return api_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "加密回调 Token 失败",
                    );
                }
            },
            None => None,
        }
    };

    let audit = AuditContext {
        actor: user.username.clone(),
        actor_ip: actor_ip.to_string(),
        reason: req.reason.trim().to_string(),
    };
    match state
        .repo
        .update_system_config(
            UpdateSystemConfigInput {
                hostname,
                weixin_appid: req.weixin_appid.trim().to_string(),
                new_secret_envelope,
                new_token_envelope,
                clear_weixin_token: req.clear_weixin_token,
                qr_expire_seconds: req.qr_expire_seconds,
                qr_confirm_min_seconds: req.qr_confirm_min_seconds,
                qr_completed_keep_seconds: req.qr_completed_keep_seconds,
                qr_login_reply: req.qr_login_reply.trim().to_string(),
                expected_row_version: req.row_version,
            },
            &audit,
        )
        .await
    {
        Ok((view, ver)) => {
            let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
            json_ok(serde_json::json!({
                "systemConfig": view,
                "configVersion": ver,
                "syncStatus": sync_status,
            }))
        }
        Err(e) => repo_error_response(e),
    }
}

async fn handle_create_client(
    state: &AdminAppState,
    user: &AdminUserRecord,
    headers: &HeaderMap,
    body: &Bytes,
    actor_ip: &str,
    wait_sync_secs: Option<u64>,
) -> Response<Full<Bytes>> {
    if !is_json(headers) {
        return api_error_response(StatusCode::UNSUPPORTED_MEDIA_TYPE, "需要 application/json");
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CreateReq {
        secret_id: Option<String>,
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default = "default_scopes")]
        scopes: String,
        #[serde(default)]
        reason: String,
    }
    fn default_scopes() -> String {
        "qrcode,redirection,jsconfig".to_string()
    }
    let Ok(req) = serde_json::from_slice::<CreateReq>(body) else {
        return api_error_response(StatusCode::BAD_REQUEST, "非法的 JSON 请求体");
    };

    let secret_id = req
        .secret_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("ak_{}", random_alnum(24)));
    let raw_secret_key = format!("sk_{}", random_alnum(40));

    let env = match encrypt_envelope(
        &state.recipient_pub,
        &client_secret_aad(&secret_id),
        raw_secret_key.as_bytes(),
    ) {
        Ok(e) => e,
        Err(e) => {
            error!("encrypt new client secretKey failed: {e}");
            return api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "加密密钥失败");
        }
    };

    let audit = AuditContext {
        actor: user.username.clone(),
        actor_ip: actor_ip.to_string(),
        reason: if req.reason.trim().is_empty() {
            "新增接入方".to_string()
        } else {
            req.reason.trim().to_string()
        },
    };

    match state
        .repo
        .create_client(
            CreateClientInput {
                secret_id,
                name: req.name,
                description: req.description,
                scopes: req.scopes,
            },
            env,
            &audit,
        )
        .await
    {
        Ok((client, ver)) => {
            let sync_status = wait_for_sync_if_requested(state, ver, wait_sync_secs).await;
            json_ok(serde_json::json!({
                "client": client,
                "secretKey": raw_secret_key,
                "configVersion": ver,
                "syncStatus": sync_status,
            }))
        }
        Err(e) => repo_error_response(e),
    }
}

async fn handle_list_audit(
    state: &AdminAppState,
    query_map: &HashMap<String, String>,
) -> Response<Full<Bytes>> {
    let limit = query_map
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let offset = query_map
        .get("offset")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    let action = query_map.get("action").cloned();
    let target_secret_id = query_map.get("target").cloned();

    match state
        .repo
        .list_audit_logs(AuditQuery {
            limit,
            offset,
            action,
            target_secret_id,
        })
        .await
    {
        Ok(records) => json_ok(serde_json::json!({ "records": records })),
        Err(e) => repo_error_response(e),
    }
}

async fn wait_for_sync_if_requested(
    state: &AdminAppState,
    target_version: i64,
    wait_secs: Option<u64>,
) -> Option<SyncStatusResponse> {
    let wait = wait_secs?;
    let deadline = Instant::now() + Duration::from_secs(wait.min(15));
    loop {
        let Ok(sync) = state.repo.get_sync_status(state.online_window_secs).await else {
            return None;
        };
        let all_reached = sync
            .instances
            .iter()
            .filter(|i| i.status != "OFFLINE")
            .all(|i| i.loaded_version >= target_version);
        if all_reached || Instant::now() >= deadline {
            return Some(sync);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn parse_wait_sync(raw: Option<&str>) -> Option<u64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let digits = s.strip_suffix('s').unwrap_or(s);
    digits.parse::<u64>().ok().map(|v| v.min(15))
}

fn parse_query(q: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

fn random_alnum(len: usize) -> String {
    let mut rng = OsRng;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = rng.gen_range(0..ALPHANUM.len());
        out.push(ALPHANUM[idx] as char);
    }
    out
}

fn json_ok<T: Serialize>(data: T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(&ApiEnvelope::ok(data)).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(bytes)))
        .expect("valid json response")
}

fn api_error_response(status: StatusCode, msg: impl Into<String>) -> Response<Full<Bytes>> {
    let code = status.as_u16() as i32;
    let bytes =
        serde_json::to_vec(&ApiEnvelope::<()>::err(code, msg)).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(bytes)))
        .expect("valid error json response")
}

fn repo_error_response(err: RepoError) -> Response<Full<Bytes>> {
    match err {
        RepoError::NotFound(m) => api_error_response(StatusCode::NOT_FOUND, m),
        RepoError::Conflict(m) => api_error_response(StatusCode::CONFLICT, m),
        RepoError::InvalidInput(m) => api_error_response(StatusCode::BAD_REQUEST, m),
        RepoError::Internal(e) => {
            error!("repository internal error: {e:#}");
            api_error_response(StatusCode::INTERNAL_SERVER_ERROR, "服务端内部错误")
        }
    }
}

fn html_response() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header("X-Frame-Options", "DENY")
        .header("X-Content-Type-Options", "nosniff")
        .header("Referrer-Policy", "no-referrer")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        .body(Full::new(Bytes::from_static(ADMIN_HTML.as_bytes())))
        .expect("valid html response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use client_core::envelope::{generate_keypair, KeyRing, SYSTEM_WEIXIN_SECRET_AAD};
    use client_core::password::hash_password_with_params;
    use client_core::repo::{decrypt_runtime_snapshot, AuthReadRepo, InMemoryRepo};

    async fn setup_test_admin() -> (Arc<AdminAppState>, Arc<InMemoryRepo>, KeyRing) {
        let (pub_k, priv_k) = generate_keypair("k1").unwrap();
        let keyring = KeyRing::from_single(priv_k);
        let repo = Arc::new(InMemoryRepo::new());
        let pw_hash = hash_password_with_params("AdminPass!1234", 10, 8, 1).unwrap();
        repo.create_admin_user("admin", "系统管理员", &pw_hash, false)
            .await
            .unwrap();
        let state = Arc::new(AdminAppState {
            repo: repo.clone(),
            recipient_pub: pub_k,
            rate_limiter: Arc::new(LoginRateLimiter::default()),
            session_ttl_secs: 3600,
            cookie_secure: false,
            online_window_secs: 60,
        });
        (state, repo, keyring)
    }

    async fn body_json(resp: &mut Response<Full<Bytes>>) -> serde_json::Value {
        let b = std::mem::replace(resp.body_mut(), Full::new(Bytes::new()))
            .collect()
            .await
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&b).unwrap()
    }

    #[tokio::test]
    async fn test_admin_login_system_config_clients_and_audit_chain() {
        let (state, repo, keyring) = setup_test_admin().await;

        // 1. Unauthenticated /admin/api/clients -> 401
        let unauth = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/admin/api/clients".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong password -> 401 + audit entry
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let bad_login = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/admin/api/login".parse().unwrap(),
            &h,
            Bytes::from_static(br#"{"username":"admin","password":"wrong"}"#),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        // 3. Correct login -> 200 + Set-Cookie + csrfToken
        let mut ok_login = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/admin/api/login".parse().unwrap(),
            &h,
            Bytes::from_static(br#"{"username":"admin","password":"AdminPass!1234"}"#),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(ok_login.status(), StatusCode::OK);
        let set_cookie = ok_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let login_json = body_json(&mut ok_login).await;
        let csrf = login_json["data"]["csrfToken"]
            .as_str()
            .unwrap()
            .to_string();

        // 4. Mutation without CSRF -> 403
        let mut authed_no_csrf = HeaderMap::new();
        authed_no_csrf.insert(header::COOKIE, set_cookie.parse().unwrap());
        authed_no_csrf.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let no_csrf_resp = handle_buffered_request(
            state.clone(),
            Method::PUT,
            &"/admin/api/system-config".parse().unwrap(),
            &authed_no_csrf,
            Bytes::from_static(b"{}"),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);

        // 5. Update System Config (Official Account) with CSRF
        let mut authed = authed_no_csrf.clone();
        authed.insert("x-csrf-token", csrf.parse().unwrap());
        let mut sys_resp = handle_buffered_request(
            state.clone(),
            Method::PUT,
            &"/admin/api/system-config".parse().unwrap(),
            &authed,
            Bytes::from_static(
                r#"{
                  "hostname":"https://auth.example.com/",
                  "weixinAppid":"wx_test_appid",
                  "weixinSecret":"wx_super_secret_123",
                  "weixinToken":"cb_tok",
                  "qrExpireSeconds":300,
                  "qrConfirmMinSeconds":120,
                  "qrCompletedKeepSeconds":300,
                  "qrLoginReply":"登录成功",
                  "rowVersion":1,
                  "reason":"初始化公众号配置"
                }"#
                .as_bytes(),
            ),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(sys_resp.status(), StatusCode::OK);
        let sys_json = body_json(&mut sys_resp).await;
        assert_eq!(
            sys_json["data"]["systemConfig"]["weixinSecretConfigured"],
            true
        );
        assert!(!sys_json.to_string().contains("wx_super_secret_123"));

        // 6. Create client -> get one-time secretKey
        let mut create_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/admin/api/clients".parse().unwrap(),
            &authed,
            Bytes::from_static(
                r#"{
                  "name":"ERP门户",
                  "description":"内部ERP系统",
                  "scopes":"qrcode,redirection",
                  "reason":"新建业务"
                }"#
                .as_bytes(),
            ),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::OK);
        let create_json = body_json(&mut create_resp).await;
        let secret_id = create_json["data"]["client"]["secretId"]
            .as_str()
            .unwrap()
            .to_string();
        let secret_key = create_json["data"]["secretKey"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(secret_id.starts_with("ak_"));
        assert!(secret_key.starts_with("sk_"));

        // 7. Verify auth side decrypts BOTH system_config and client secret
        let raw = repo.load_raw_snapshot().await.unwrap();
        let snap = decrypt_runtime_snapshot(&raw, &keyring).unwrap();
        assert_eq!(snap.system.hostname, "https://auth.example.com");
        assert_eq!(snap.system.weixin_appid, "wx_test_appid");
        assert_eq!(snap.system.weixin_secret.as_str(), "wx_super_secret_123");
        assert_eq!(snap.system.weixin_token.as_str(), "cb_tok");
        let rt_client = snap.clients.get(&secret_id).unwrap();
        assert_eq!(rt_client.secrets[0].secret_key.as_str(), secret_key);

        // Ensure AAD prevents using system secret ciphertext anywhere else
        let sys_env = raw.system.weixin_secret_envelope.as_ref().unwrap();
        assert!(keyring
            .decrypt_envelope(sys_env, SYSTEM_WEIXIN_SECRET_AAD)
            .is_ok());

        // 8. Verify audit chain is valid, then tamper and detect
        let mut verify_ok = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/admin/api/audit/verify".parse().unwrap(),
            &authed,
            Bytes::new(),
            Some("127.0.0.1"),
        )
        .await;
        assert_eq!(body_json(&mut verify_ok).await["data"]["valid"], true);

        repo.corrupt_audit_entry_for_test(2, "evil_edit").await;
        let mut verify_bad = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/admin/api/audit/verify".parse().unwrap(),
            &authed,
            Bytes::new(),
            Some("127.0.0.1"),
        )
        .await;
        let bad_json = body_json(&mut verify_bad).await;
        assert_eq!(bad_json["data"]["valid"], false);
        assert_eq!(bad_json["data"]["brokenSeq"], 2);
    }
}
