use crate::crypto::{
    random_alphanumeric, sha1_hex, verify_bearer_token, verify_weixin_callback_signature,
};
use crate::domain::{append_state_query, compare_tld, validate_http_url};
use crate::models::{
    CommonDto, OpenIdDto, QrCodeRequestDto, QrCodeResponseDto, QrLoginSession, QrLoginStateDto,
    QrLoginStatus, RedirectDto, WeixinAccessTokenDto, WeixinJsConfig, WeixinJsTicketDto,
};
use crate::pages::{html_response, render_confirm_page, render_result_page};
use crate::redis_client::{
    now_secs, qr_session_to_public_state, StateStore, ALREADY_SUCCESS_MARKER,
};
use crate::weixin::{build_authorize_url, build_text_reply_xml, parse_xml_to_map, WeixinClient};
use arc_swap::ArcSwap;
use bytes::Bytes;
use client_core::models::{RuntimeClient, RuntimeSnapshot};
use http::{header, HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{error, info, warn};

pub const WECHAT_LOGIN_PATH: &str = "/weixin/login";
pub const WECHAT_LOGIN_CONFIRM_PATH: &str = "/weixin/login/confirm";
pub const WECHAT_CALLBACK_PATH: &str = "/weixin/callback";

const QR_PREFIX: &str = "QR";
const RD_PREFIX: &str = "RD";
const RANDOM_46: usize = 46;
const CONFIRM_TOKEN_LEN: usize = 32;
const MIN_EXPIRE_SECONDS: u64 = 60;
const MAX_EXPIRE_SECONDS: u64 = 1800;
const MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_APP_NAME: &str = "第三方应用";
const DEFAULT_APP_DESCRIPTION: &str = "该应用请求获取您的微信身份标识以完成登录";

pub struct AppState {
    pub snapshot: Arc<ArcSwap<RuntimeSnapshot>>,
    pub store: Arc<dyn StateStore>,
    pub weixin: Arc<dyn WeixinClient>,
}

pub async fn handle_request(
    state: Arc<AppState>,
    req: Request<Incoming>,
    peer_ip: Option<String>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let (parts, incoming) = req.into_parts();
    let limited = Limited::new(incoming, MAX_BODY_BYTES);
    let body_bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return Ok(plain_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large",
            ));
        }
    };
    Ok(handle_buffered_request_with_peer(
        state,
        parts.method,
        &parts.uri,
        &parts.headers,
        body_bytes,
        peer_ip.as_deref(),
    )
    .await)
}

pub async fn handle_buffered_request(
    state: Arc<AppState>,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
) -> Response<Full<Bytes>> {
    handle_buffered_request_with_peer(state, method, uri, headers, body, None).await
}

pub async fn handle_buffered_request_with_peer(
    state: Arc<AppState>,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    peer_ip: Option<&str>,
) -> Response<Full<Bytes>> {
    let raw_path = uri.path();
    let Some(path) = normalize_path(raw_path) else {
        return plain_response(StatusCode::FORBIDDEN, "Forbidden");
    };

    if path == "/healthz" {
        if method != Method::GET {
            return plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
        }
        return plain_response(StatusCode::OK, "ok");
    }

    let real_ip = extract_real_ip(headers, peer_ip);
    info!(
        "from real_ip {} method {} uri {}",
        real_ip,
        sanitize_log(method.as_str()),
        sanitize_log(path)
    );

    let snap = state.snapshot.load();

    match path {
        "/api/request/redirection"
        | "/api/request/openid"
        | "/api/request/jsconfig"
        | "/api/request/qrcode"
        | "/api/request/qrstatus" => {
            if method != Method::POST {
                return plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            }
            let auth_header = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let Some(client) = verify_bearer_token(&snap, auth_header) else {
                return plain_response(StatusCode::UNAUTHORIZED, "Unauthorized");
            };
            if !is_json_content_type(headers) {
                return plain_response(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Unsupported Media Type",
                );
            }

            let scope_ok = match path {
                "/api/request/redirection" => client.has_scope("redirection"),
                "/api/request/jsconfig" => client.has_scope("jsconfig"),
                "/api/request/qrcode" | "/api/request/qrstatus" => client.has_scope("qrcode"),
                "/api/request/openid" => {
                    client.has_scope("qrcode") || client.has_scope("redirection")
                }
                _ => false,
            };
            if !scope_ok {
                return plain_response(StatusCode::FORBIDDEN, "Forbidden");
            }

            match path {
                "/api/request/redirection" => handle_redirection(&state, &snap, &body).await,
                "/api/request/openid" => handle_openid(&state, &body).await,
                "/api/request/jsconfig" => handle_jsconfig(&state, &snap, &body).await,
                "/api/request/qrcode" => handle_qrcode(&state, &snap, &client, &body).await,
                "/api/request/qrstatus" => handle_qrstatus(&state, &client, &body).await,
                _ => plain_response(StatusCode::FORBIDDEN, "Forbidden"),
            }
        }
        WECHAT_LOGIN_PATH => {
            if method != Method::GET {
                return plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            }
            handle_weixin_login(&state, &snap, uri.query().unwrap_or("")).await
        }
        WECHAT_LOGIN_CONFIRM_PATH => {
            if method != Method::POST {
                return plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            }
            handle_weixin_confirm(&state, &snap, &body).await
        }
        WECHAT_CALLBACK_PATH => {
            if method != Method::GET && method != Method::POST {
                return plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            }
            handle_weixin_callback(&state, &snap, method, uri.query().unwrap_or(""), &body).await
        }
        _ => plain_response(StatusCode::FORBIDDEN, "Forbidden"),
    }
}

async fn handle_redirection(
    state: &AppState,
    snap: &RuntimeSnapshot,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    if !snap.system.is_configured() {
        return json_response(&CommonDto::<()>::fail(
            503,
            "服务端尚未完成公众号配置，请先在管理后台配置公众号信息",
        ));
    }

    let dto: RedirectDto = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return json_response(&CommonDto::<()>::fail(400, "非法的 JSON 请求体")),
    };

    let target_raw = dto.target_url.as_deref().unwrap_or("");
    let Ok(target_parsed) = validate_http_url(target_raw) else {
        return json_response(&CommonDto::<()>::fail(400, "非法的跳转地址"));
    };
    let Ok(host_parsed) = validate_http_url(&snap.system.hostname) else {
        return json_response(&CommonDto::<()>::fail(500, "服务端 hostname 配置非法"));
    };
    if !compare_tld(&host_parsed, &target_parsed) {
        return json_response(&CommonDto::<()>::fail(400, "非法的跳转地址"));
    }

    let request_id = format!("{RD_PREFIX}{}", random_alphanumeric(RANDOM_46));
    let redirect_uri = format!(
        "{}{WECHAT_LOGIN_PATH}",
        snap.system.hostname.trim_end_matches('/')
    );
    let authorize_url = build_authorize_url(&snap.system.weixin_appid, &redirect_uri, &request_id);

    if let Err(e) = state.store.put_target_url(&request_id, &dto).await {
        error!("存储跳转地址失败: {e}");
        return json_response(&CommonDto::<()>::fail(500, "存储跳转地址失败"));
    }
    match state.store.get_target_url(&request_id).await {
        Ok(Some(saved)) if saved.target_url.as_deref() == Some(target_raw) => {}
        _ => return json_response(&CommonDto::<()>::fail(500, "存储跳转地址失败")),
    }

    json_response(&CommonDto::carry(RedirectDto {
        request_id: Some(request_id),
        target_url: Some(authorize_url),
    }))
}

async fn handle_openid(state: &AppState, body: &Bytes) -> Response<Full<Bytes>> {
    let dto: RedirectDto = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return json_response(&CommonDto::<()>::fail(400, "非法的 JSON 请求体")),
    };
    let req_id = dto.request_id.as_deref().unwrap_or("").trim();
    if req_id.is_empty() {
        return json_response(&CommonDto::<()>::fail(400, "请求ID不能为空"));
    }
    match state.store.get_user_id(req_id).await {
        Ok(Some(open_id)) => json_response(&CommonDto::carry(open_id)),
        Ok(None) => json_response(&CommonDto::<()>::fail(404, "未找到对应的凭证")),
        Err(e) => {
            error!("获取用户凭证失败: {e}");
            json_response(&CommonDto::<()>::fail(404, "未找到对应的凭证"))
        }
    }
}

async fn handle_jsconfig(
    state: &AppState,
    snap: &RuntimeSnapshot,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    if !snap.system.is_configured() {
        return json_response(&CommonDto::<()>::fail(
            503,
            "服务端尚未完成公众号配置，请先在管理后台配置公众号信息",
        ));
    }

    let dto: RedirectDto = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return json_response(&CommonDto::<()>::fail(400, "非法的 JSON 请求体")),
    };
    let url = dto.target_url.as_deref().unwrap_or("").trim();
    if url.is_empty() {
        return json_response(&CommonDto::<()>::fail(400, "请求地址不能为空"));
    }
    let Ok(target_parsed) = validate_http_url(url) else {
        return json_response(&CommonDto::<()>::fail(400, "非法的请求地址"));
    };
    let Ok(host_parsed) = validate_http_url(&snap.system.hostname) else {
        return json_response(&CommonDto::<()>::fail(500, "服务端 hostname 配置非法"));
    };
    if !compare_tld(&host_parsed, &target_parsed) {
        return json_response(&CommonDto::<()>::fail(400, "域名不在白名单"));
    }

    let ticket_dto = match get_valid_js_ticket(state, snap).await {
        Ok(t) => t,
        Err(e) => {
            error!("获取 jsapi_ticket 失败: {e}");
            return json_response(&CommonDto::<()>::fail(500, "获取 jsapi_ticket 失败"));
        }
    };
    let ticket = ticket_dto.ticket.unwrap_or_default();
    let nonce_str = random_alphanumeric(16);
    let timestamp = now_secs().to_string();
    let to_sign =
        format!("jsapi_ticket={ticket}&noncestr={nonce_str}&timestamp={timestamp}&url={url}");
    let signature = sha1_hex(&to_sign);

    json_response(&CommonDto::carry(WeixinJsConfig {
        app_id: snap.system.weixin_appid.clone(),
        timestamp,
        nonce_str,
        signature,
        js_api_list: None,
    }))
}

async fn get_valid_server_access_token(
    state: &AppState,
    snap: &RuntimeSnapshot,
) -> anyhow::Result<WeixinAccessTokenDto> {
    if let Some(cached) = state.store.get_server_access_token().await? {
        let born_secs = cached._born / 1000;
        let expires_in = cached.expires_in.unwrap_or(0);
        if born_secs + expires_in > now_secs() + 3000 && cached.access_token.is_some() {
            return Ok(cached);
        }
        state.store.evict_server_access_token().await.ok();
    }
    let fresh = state
        .weixin
        .get_server_access_token(&snap.system.weixin_appid, &snap.system.weixin_secret)
        .await?;
    state.store.put_server_access_token(&fresh).await?;
    Ok(fresh)
}

async fn get_valid_js_ticket(
    state: &AppState,
    snap: &RuntimeSnapshot,
) -> anyhow::Result<WeixinJsTicketDto> {
    if let Some(cached) = state.store.get_js_ticket().await? {
        let born_secs = cached._born / 1000;
        let expires_in = cached.expires_in.unwrap_or(0);
        if born_secs + expires_in > now_secs() + 3000 && cached.ticket.is_some() {
            return Ok(cached);
        }
        state.store.evict_js_ticket().await.ok();
    }
    let token_dto = get_valid_server_access_token(state, snap).await?;
    let access_token = token_dto.access_token.unwrap_or_default();
    let fresh = state.weixin.get_js_ticket(&access_token).await?;
    state.store.put_js_ticket(&fresh).await?;
    Ok(fresh)
}

async fn handle_qrcode(
    state: &AppState,
    snap: &RuntimeSnapshot,
    client: &RuntimeClient,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    if !snap.system.is_configured() {
        return json_response(&CommonDto::<()>::fail(
            503,
            "服务端尚未完成公众号配置，请先在管理后台配置公众号信息",
        ));
    }

    let dto: QrCodeRequestDto = if body.iter().all(|b| b.is_ascii_whitespace()) {
        QrCodeRequestDto::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return json_response(&CommonDto::<()>::fail(400, "非法的 JSON 请求体")),
        }
    };

    let expire_seconds = dto.expire_seconds.unwrap_or(snap.system.qr_expire_seconds);
    if !(MIN_EXPIRE_SECONDS..=MAX_EXPIRE_SECONDS).contains(&expire_seconds) {
        return json_response(&CommonDto::<()>::fail(
            400,
            format!("expireSeconds 必须在 {MIN_EXPIRE_SECONDS} 到 {MAX_EXPIRE_SECONDS} 秒之间"),
        ));
    }

    let request_id = format!("{QR_PREFIX}{}", random_alphanumeric(RANDOM_46));
    let redirect_uri = format!(
        "{}{WECHAT_LOGIN_PATH}",
        snap.system.hostname.trim_end_matches('/')
    );
    let authorize_url = build_authorize_url(&snap.system.weixin_appid, &redirect_uri, &request_id);
    let app_name = resolve_app_name(client);
    let app_desc = resolve_app_description(client);

    if let Err(e) = state
        .store
        .init_qr_pending(
            &request_id,
            expire_seconds,
            &client.secret_id,
            app_name,
            app_desc,
        )
        .await
    {
        error!("初始化扫码会话失败: {e}");
        return json_response(&CommonDto::<()>::fail(500, "初始化扫码会话失败"));
    }

    json_response(&CommonDto::carry(QrCodeResponseDto {
        request_id,
        qr_url: authorize_url,
        qrcode_image_url: None,
        expire_seconds,
    }))
}

async fn handle_qrstatus(
    state: &AppState,
    client: &RuntimeClient,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    let dto: RedirectDto = if body.iter().all(|b| b.is_ascii_whitespace()) {
        RedirectDto {
            request_id: None,
            target_url: None,
        }
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(_) => return json_response(&CommonDto::<()>::fail(400, "非法的 JSON 请求体")),
        }
    };

    let request_id = dto.request_id.as_deref().unwrap_or("").trim();
    if request_id.is_empty() {
        return json_response(&CommonDto::<()>::fail(400, "请求ID不能为空"));
    }
    if !is_valid_qr_state(request_id) {
        return json_response(&CommonDto::carry(QrLoginStateDto {
            status: QrLoginStatus::EXPIRED,
            open_id: None,
        }));
    }

    let session = match state.store.get_qr_session(request_id).await {
        Ok(s) => s,
        Err(e) => {
            error!("查询扫码会话失败: {e}");
            return json_response(&CommonDto::<()>::fail(500, "查询扫码状态失败"));
        }
    };
    if session.status == QrLoginStatus::EXPIRED {
        return json_response(&CommonDto::carry(QrLoginStateDto {
            status: QrLoginStatus::EXPIRED,
            open_id: None,
        }));
    }
    if !session.client_id.is_empty() && session.client_id != client.secret_id {
        warn!(
            "跨应用查询扫码状态被拒绝 requestId={}, owner={}, caller={}",
            request_id, session.client_id, client.secret_id
        );
        return json_response(&CommonDto::carry(QrLoginStateDto {
            status: QrLoginStatus::EXPIRED,
            open_id: None,
        }));
    }

    json_response(&CommonDto::carry(qr_session_to_public_state(&session)))
}

async fn handle_weixin_login(
    state: &AppState,
    snap: &RuntimeSnapshot,
    query: &str,
) -> Response<Full<Bytes>> {
    if !snap.system.is_configured() {
        return html_response(
            StatusCode::SERVICE_UNAVAILABLE,
            render_result_page(
                false,
                "服务未就绪",
                "服务端尚未完成公众号配置，请联系管理员在管理后台完成配置。",
            ),
        );
    }

    let params = parse_query_params(query);
    let code = params.get("code").map(|s| s.trim()).unwrap_or("");
    let state_param = params.get("state").map(|s| s.trim()).unwrap_or("");

    if !is_valid_48_alnum(state_param) {
        return plain_response(StatusCode::BAD_REQUEST, "Bad Request");
    }

    if is_valid_qr_state(state_param) {
        return handle_qr_login_jump(state, snap, code, state_param).await;
    }

    if code.is_empty() {
        return plain_response(StatusCode::UNAUTHORIZED, "Unauthorized");
    }

    let target_dto = match state.store.get_target_url(state_param).await {
        Ok(Some(v)) if !v.target_url.as_deref().unwrap_or("").trim().is_empty() => v,
        _ => return plain_response(StatusCode::FORBIDDEN, "Forbidden"),
    };

    let target_url = target_dto.target_url.unwrap_or_default();
    let user_token = match state
        .weixin
        .get_user_access_token(&snap.system.weixin_appid, &snap.system.weixin_secret, code)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            error!("换取用户 access_token 失败 state={state_param}: {e}");
            let _ = state.store.remove_target_url(state_param).await;
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
        }
    };

    let Some(open_id) = user_token.openid.filter(|s| !s.trim().is_empty()) else {
        error!("微信返回 openid 为空 state={state_param}");
        let _ = state.store.remove_target_url(state_param).await;
        return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    };

    if let Err(e) = state
        .store
        .put_user_id(state_param, &OpenIdDto { open_id })
        .await
    {
        error!("缓存用户 openId 失败 state={state_param}: {e}");
        let _ = state.store.remove_target_url(state_param).await;
        return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error");
    }

    let _ = state.store.remove_target_url(state_param).await;
    match append_state_query(&target_url, state_param) {
        Ok(location) => redirect_response(&location),
        Err(_) => plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    }
}

async fn handle_qr_login_jump(
    state: &AppState,
    snap: &RuntimeSnapshot,
    code: &str,
    state_param: &str,
) -> Response<Full<Bytes>> {
    let session = match state.store.get_qr_session(state_param).await {
        Ok(s) => s,
        Err(e) => {
            error!("查询扫码会话失败 state={state_param}: {e}");
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_result_page(
                    false,
                    "登录异常",
                    "服务端处理微信登录回调失败，请稍后重试。",
                ),
            );
        }
    };

    match session.status {
        QrLoginStatus::EXPIRED => {
            return html_response(
                StatusCode::FORBIDDEN,
                render_result_page(
                    false,
                    "二维码已过期",
                    "当前登录二维码已过期或无效，请返回原页面刷新二维码后重新扫描。",
                ),
            );
        }
        QrLoginStatus::SUCCESS => {
            let app_name = non_empty_or(&session.app_name, DEFAULT_APP_NAME);
            return html_response(
                StatusCode::OK,
                render_result_page(
                    true,
                    "已授权登录",
                    &format!("您已授权登录「{app_name}」，请返回电脑或原网页继续操作。"),
                ),
            );
        }
        QrLoginStatus::CANCELLED => {
            return html_response(
                StatusCode::OK,
                render_result_page(
                    false,
                    "登录已取消",
                    "该登录请求已取消，如需登录请返回原页面刷新二维码。",
                ),
            );
        }
        QrLoginStatus::PENDING | QrLoginStatus::SCANNED => {}
    }

    if code.is_empty() {
        let redirect_uri = format!(
            "{}{WECHAT_LOGIN_PATH}",
            snap.system.hostname.trim_end_matches('/')
        );
        let auth_url = build_authorize_url(&snap.system.weixin_appid, &redirect_uri, state_param);
        return redirect_response(&auth_url);
    }

    let user_token = match state
        .weixin
        .get_user_access_token(&snap.system.weixin_appid, &snap.system.weixin_secret, code)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            error!("扫码登录换取用户 access_token 失败 state={state_param}: {e}");
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_result_page(
                    false,
                    "登录异常",
                    "服务端处理微信登录回调失败，请稍后重试。",
                ),
            );
        }
    };

    let Some(open_id) = user_token.openid.filter(|s| !s.trim().is_empty()) else {
        error!("扫码登录换取用户 openid 为空 state={state_param}");
        return html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            render_result_page(
                false,
                "授权失败",
                "未能获取微信用户身份标识，请稍后重新扫码。",
            ),
        );
    };

    let confirm_token = random_alphanumeric(CONFIRM_TOKEN_LEN);
    let mark_code = match state
        .store
        .mark_qr_scanned(
            state_param,
            &open_id,
            &confirm_token,
            snap.system.qr_confirm_min_seconds,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!("标记扫码待确认状态失败 state={state_param}: {e}");
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                render_result_page(
                    false,
                    "登录异常",
                    "服务端处理微信登录回调失败，请稍后重试。",
                ),
            );
        }
    };

    let latest = state
        .store
        .get_qr_session(state_param)
        .await
        .unwrap_or_else(|_| QrLoginSession {
            status: QrLoginStatus::EXPIRED,
            open_id: None,
            client_id: String::new(),
            app_name: String::new(),
            app_description: String::new(),
        });
    let app_name = non_empty_or(&latest.app_name, DEFAULT_APP_NAME);
    let app_desc = non_empty_or(&latest.app_description, DEFAULT_APP_DESCRIPTION);

    match mark_code {
        1 => {
            info!("微信扫码进入待授权确认状态 state={state_param}, appName={app_name}");
            let confirm_action = confirm_action_path(&snap.system.hostname);
            html_response(
                StatusCode::OK,
                render_confirm_page(
                    state_param,
                    &confirm_token,
                    app_name,
                    app_desc,
                    &confirm_action,
                ),
            )
        }
        2 => html_response(
            StatusCode::OK,
            render_result_page(
                true,
                "已授权登录",
                &format!("您已授权登录「{app_name}」，请返回电脑或原网页继续操作。"),
            ),
        ),
        3 => html_response(
            StatusCode::FORBIDDEN,
            render_result_page(
                false,
                "二维码已被扫描",
                "该二维码正由其他用户确认登录，请在原页面刷新二维码后重新扫描。",
            ),
        ),
        4 => html_response(
            StatusCode::OK,
            render_result_page(
                false,
                "登录已取消",
                "该登录请求已取消，如需登录请返回原页面刷新二维码。",
            ),
        ),
        _ => html_response(
            StatusCode::FORBIDDEN,
            render_result_page(
                false,
                "二维码已过期",
                "当前登录二维码已过期或无效，请返回原页面刷新二维码后重新扫描。",
            ),
        ),
    }
}

async fn handle_weixin_confirm(
    state: &AppState,
    snap: &RuntimeSnapshot,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    let params: HashMap<String, String> = url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let state_param = params.get("state").map(|s| s.trim()).unwrap_or("");
    let confirm_token = params.get("confirmToken").map(|s| s.trim()).unwrap_or("");
    let action = params.get("action").map(|s| s.trim()).unwrap_or("approve");

    if !is_valid_qr_state(state_param) || !is_valid_confirm_token(confirm_token) {
        return html_response(
            StatusCode::BAD_REQUEST,
            render_result_page(
                false,
                "无效请求",
                "授权确认参数无效，请返回原页面重新扫描二维码。",
            ),
        );
    }

    let session = state.store.get_qr_session(state_param).await.ok();
    let app_name = session
        .as_ref()
        .map(|s| non_empty_or(&s.app_name, DEFAULT_APP_NAME))
        .unwrap_or(DEFAULT_APP_NAME);

    if action.eq_ignore_ascii_case("cancel") {
        let cancel_keep = snap.system.qr_completed_keep_seconds.min(60);
        match state
            .store
            .cancel_qr_scanned(state_param, confirm_token, cancel_keep)
            .await
        {
            Ok(1 | 2) => {
                info!("微信扫码用户取消授权登录 state={state_param}, appName={app_name}");
                return html_response(
                    StatusCode::OK,
                    render_result_page(
                        false,
                        "已取消授权",
                        &format!("您已取消向「{app_name}」授权登录，可关闭当前页面。"),
                    ),
                );
            }
            _ => {
                return html_response(
                    StatusCode::FORBIDDEN,
                    render_result_page(
                        false,
                        "授权已失效",
                        "当前登录二维码已过期或已处理，请返回原页面刷新二维码后重试。",
                    ),
                );
            }
        }
    }

    match state
        .store
        .confirm_qr_scanned(
            state_param,
            confirm_token,
            snap.system.qr_completed_keep_seconds,
        )
        .await
    {
        Ok(res) if res == ALREADY_SUCCESS_MARKER => {
            info!("微信扫码确认授权幂等重放 state={state_param}");
            html_response(
                StatusCode::OK,
                render_result_page(
                    true,
                    "授权登录成功",
                    &format!("已授权登录「{app_name}」，请返回电脑或原网页继续操作。"),
                ),
            )
        }
        Ok(open_id) if !open_id.is_empty() => {
            let _ = state
                .store
                .put_user_id(
                    state_param,
                    &OpenIdDto {
                        open_id: open_id.clone(),
                    },
                )
                .await;
            info!("微信扫码用户已确认授权登录 state={state_param}, openId={open_id}, appName={app_name}");
            html_response(
                StatusCode::OK,
                render_result_page(
                    true,
                    "授权登录成功",
                    &format!("已授权登录「{app_name}」，请返回电脑或原网页继续操作。"),
                ),
            )
        }
        _ => html_response(
            StatusCode::FORBIDDEN,
            render_result_page(
                false,
                "授权已失效",
                "当前授权请求已过期或已取消，请返回原页面刷新二维码后重新扫描。",
            ),
        ),
    }
}

async fn handle_weixin_callback(
    state: &AppState,
    snap: &RuntimeSnapshot,
    method: Method,
    query: &str,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    let params = parse_query_params(query);
    let sig = params.get("signature").map(String::as_str);
    let ts = params.get("timestamp").map(String::as_str);
    let nonce = params.get("nonce").map(String::as_str);

    if !verify_weixin_callback_signature(&snap.system.weixin_token, sig, ts, nonce) {
        warn!("微信回调签名校验失败");
        return plain_response(StatusCode::FORBIDDEN, "Forbidden");
    }

    if method == Method::GET {
        let echostr = params.get("echostr").cloned().unwrap_or_default();
        return plain_response(StatusCode::OK, &echostr);
    }

    let xml_body = String::from_utf8_lossy(body);
    let message = match parse_xml_to_map(&xml_body) {
        Ok(m) => m,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Bad Request"),
    };
    if !message
        .get("MsgType")
        .map(|s| s.eq_ignore_ascii_case("event"))
        .unwrap_or(false)
    {
        return plain_response(StatusCode::OK, "success");
    }

    let event = message.get("Event").map(String::as_str).unwrap_or("");
    let event_key = message.get("EventKey").map(String::as_str).unwrap_or("");
    let from_user = message
        .get("FromUserName")
        .map(String::as_str)
        .unwrap_or("");
    let to_user = message.get("ToUserName").map(String::as_str).unwrap_or("");

    let scene_str = if event.eq_ignore_ascii_case("SCAN") {
        event_key
    } else if event.eq_ignore_ascii_case("subscribe") {
        event_key.strip_prefix("qrscene_").unwrap_or("")
    } else {
        ""
    };

    if !is_valid_qr_state(scene_str) || from_user.trim().is_empty() {
        return plain_response(StatusCode::OK, "success");
    }

    match state
        .store
        .complete_qr_if_pending(scene_str, from_user, snap.system.qr_completed_keep_seconds)
        .await
    {
        Ok(1) => {
            let _ = state
                .store
                .put_user_id(
                    scene_str,
                    &OpenIdDto {
                        open_id: from_user.to_string(),
                    },
                )
                .await;
            info!("公众号扫码登录完成 sceneStr={scene_str}, openId={from_user}");
        }
        Ok(2) => {
            info!("公众号扫码登录幂等重放 sceneStr={scene_str}");
        }
        _ => return plain_response(StatusCode::OK, "success"),
    }

    if !snap.system.qr_login_reply.trim().is_empty() && !to_user.trim().is_empty() {
        let reply_xml =
            build_text_reply_xml(from_user, to_user, now_secs(), &snap.system.qr_login_reply);
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(Full::new(Bytes::from(reply_xml)))
            .expect("valid XML response");
    }

    plain_response(StatusCode::OK, "success")
}

fn normalize_path(raw: &str) -> Option<&str> {
    if raw.trim().is_empty() || raw.contains("..") || raw.contains("//") || raw.contains('\\') {
        return None;
    }
    let clean = match raw.find(';') {
        Some(idx) => &raw[..idx],
        None => raw,
    };
    Some(clean)
}

const REAL_IP_HEADER: &str = "x-wx-auth-real-ip";

fn sanitize_log(val: &str) -> String {
    val.replace(['\r', '\n'], "_")
}

fn extract_real_ip(headers: &HeaderMap, peer_ip: Option<&str>) -> String {
    let mut vals = headers.get_all(REAL_IP_HEADER).iter();
    if let (Some(first), None) = (vals.next(), vals.next()) {
        if let Ok(raw) = first.to_str() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return sanitize_log(trimmed);
            }
        }
    }
    peer_ip
        .map(sanitize_log)
        .unwrap_or_else(|| "unknown".to_string())
}

fn confirm_action_path(hostname: &str) -> String {
    if let Ok(parsed) = url::Url::parse(hostname.trim()) {
        let base_path = parsed.path().trim_end_matches('/');
        if !base_path.is_empty() {
            return format!("{base_path}{WECHAT_LOGIN_CONFIRM_PATH}");
        }
    }
    WECHAT_LOGIN_CONFIRM_PATH.to_string()
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let media_type = ct.split(';').next().unwrap_or("").trim();
            media_type.eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false)
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn is_valid_48_alnum(s: &str) -> bool {
    s.len() == 48 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_valid_qr_state(s: &str) -> bool {
    s.len() == 48 && s.starts_with(QR_PREFIX) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_valid_confirm_token(s: &str) -> bool {
    s.len() == CONFIRM_TOKEN_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn resolve_app_name(client: &RuntimeClient) -> &str {
    let trimmed = client.name.trim();
    if !trimmed.is_empty() {
        return trimmed;
    }
    let id = client.secret_id.trim();
    if !id.is_empty() {
        return id;
    }
    DEFAULT_APP_NAME
}

fn resolve_app_description(client: &RuntimeClient) -> &str {
    let trimmed = client.description.trim();
    if trimmed.is_empty() {
        DEFAULT_APP_DESCRIPTION
    } else {
        trimmed
    }
}

fn non_empty_or<'a>(s: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

fn json_response<T: Serialize>(payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("valid JSON response")
}

fn plain_response(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(text.to_string())))
        .expect("valid text response")
}

fn redirect_response(location: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .body(Full::new(Bytes::new()))
        .expect("valid redirect response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AppConfig, ClientConfig, RedisConfig, ServerConfig, SpringConfig, WebConfig,
        WebSecurityConfig, WeixinConfig,
    };
    use crate::crypto::generate_bearer_sign;
    use crate::models::{WeixinJsTicketDto, WeixinUserAccessTokenDto};
    use crate::redis_client::{now_millis, BoxFuture, InMemoryStateStore};
    use crate::sync::SnapshotManager;
    use client_core::envelope::{
        client_secret_aad, encrypt_envelope, generate_keypair, KeyRing, SYSTEM_WEIXIN_SECRET_AAD,
    };
    use client_core::models::{
        AuditContext, ClientStatus, CreateClientInput, UpdateSystemConfigInput,
    };
    use client_core::repo::{AdminRepo, AuthReadRepo, InMemoryRepo};
    use std::sync::Mutex;

    struct StubWeixinClient {
        next_openid: Mutex<String>,
        seen_appids: Mutex<Vec<String>>,
    }

    impl WeixinClient for StubWeixinClient {
        fn get_user_access_token<'a>(
            &'a self,
            appid: &'a str,
            _secret: &'a str,
            _code: &'a str,
        ) -> BoxFuture<'a, anyhow::Result<WeixinUserAccessTokenDto>> {
            self.seen_appids.lock().unwrap().push(appid.to_string());
            let oid = self.next_openid.lock().unwrap().clone();
            Box::pin(async move {
                Ok(WeixinUserAccessTokenDto {
                    access_token: Some("uat".to_string()),
                    expires_in: Some(7200),
                    refresh_token: None,
                    openid: Some(oid),
                    scope: Some("snsapi_base".to_string()),
                    errcode: None,
                    errmsg: None,
                })
            })
        }

        fn get_server_access_token<'a>(
            &'a self,
            appid: &'a str,
            _secret: &'a str,
        ) -> BoxFuture<'a, anyhow::Result<WeixinAccessTokenDto>> {
            self.seen_appids.lock().unwrap().push(appid.to_string());
            Box::pin(async move {
                Ok(WeixinAccessTokenDto {
                    _born: now_millis(),
                    access_token: Some("sat".to_string()),
                    expires_in: Some(7200),
                    errcode: None,
                    errmsg: None,
                })
            })
        }

        fn get_js_ticket<'a>(
            &'a self,
            _access_token: &'a str,
        ) -> BoxFuture<'a, anyhow::Result<WeixinJsTicketDto>> {
            Box::pin(async move {
                Ok(WeixinJsTicketDto {
                    _born: now_millis(),
                    ticket: Some("jsticket_123".to_string()),
                    expires_in: Some(7200),
                    errcode: Some(0),
                    errmsg: Some("ok".to_string()),
                })
            })
        }
    }

    fn test_state() -> (Arc<AppState>, Arc<StubWeixinClient>) {
        let cfg = AppConfig {
            spring: SpringConfig {
                redis: RedisConfig::default(),
            },
            server: ServerConfig::default(),
            web: WebConfig {
                security: WebSecurityConfig {
                    hostname: "https://auth.example.com".to_string(),
                },
                clients: vec![
                    ClientConfig {
                        name: Some("示例业务系统<script>".to_string()),
                        description: Some("项目管理与交付 & 统一身份认证".to_string()),
                        secret_id: "ak_demo".to_string(),
                        secret_key: "sk_demo_secret".to_string(),
                    },
                    ClientConfig {
                        name: Some("其他业务系统".to_string()),
                        description: Some("隔离验证客户端".to_string()),
                        secret_id: "ak_other".to_string(),
                        secret_key: "sk_other_secret".to_string(),
                    },
                ],
            },
            weixin: WeixinConfig {
                appid: "wx0000000000000000".to_string(),
                secret: "wx_secret".to_string(),
                token: "mpToken123".to_string(),
                qr_expire_seconds: 300,
                qr_confirm_min_seconds: 120,
                qr_completed_keep_seconds: 300,
                qr_login_reply: "登录成功，请返回网页继续操作".to_string(),
            },
        };
        let wx = Arc::new(StubWeixinClient {
            next_openid: Mutex::new("oDemoUser001".to_string()),
            seen_appids: Mutex::new(Vec::new()),
        });
        let store = Arc::new(InMemoryStateStore::new());
        let snapshot = Arc::new(ArcSwap::from_pointee(cfg.to_runtime_snapshot()));
        let state = Arc::new(AppState {
            snapshot,
            store,
            weixin: wx.clone(),
        });
        (state, wx)
    }

    fn auth_headers(secret_id: &str, secret_key: &str) -> HeaderMap {
        let seed = "seed_24_chars_1234567890abcd";
        let sign = generate_bearer_sign(secret_key, seed);
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {secret_id}:{seed}:{sign}").parse().unwrap(),
        );
        h
    }

    async fn read_json(resp: Response<Full<Bytes>>) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn read_text(resp: Response<Full<Bytes>>) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn test_least_privilege_routing_and_auth() {
        let (state, _) = test_state();

        // /healthz -> 200
        let r = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/healthz".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);

        // Unknown path -> 403
        let r = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/unknown".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // Traversal -> 403
        let r = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/weixin/login/../api/request/openid".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);

        // GET on /api/request/qrcode -> 405
        let r = handle_buffered_request(
            state.clone(),
            Method::GET,
            &"/api/request/qrcode".parse().unwrap(),
            &auth_headers("ak_demo", "sk_demo_secret"),
            Bytes::new(),
        )
        .await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

        // POST /api/request/qrcode without auth -> 401
        let mut no_auth = HeaderMap::new();
        no_auth.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let r = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrcode".parse().unwrap(),
            &no_auth,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // POST /api/request/qrcode without JSON content-type -> 415
        let mut no_ct = auth_headers("ak_demo", "sk_demo_secret");
        no_ct.remove(header::CONTENT_TYPE);
        let r = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrcode".parse().unwrap(),
            &no_ct,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn test_end_to_end_qr_confirm_and_isolation() {
        let (state, wx) = test_state();
        let demo_headers = auth_headers("ak_demo", "sk_demo_secret");
        let other_headers = auth_headers("ak_other", "sk_other_secret");

        // 1. Create QR code
        let create_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrcode".parse().unwrap(),
            &demo_headers,
            Bytes::from_static(br#"{"expireSeconds":300}"#),
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::OK);
        let create_json = read_json(create_resp).await;
        assert_eq!(create_json["errno"], 0);
        let request_id = create_json["data"]["requestId"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(is_valid_qr_state(&request_id));
        assert!(create_json["data"]["qrUrl"]
            .as_str()
            .unwrap()
            .contains("open.weixin.qq.com/connect/oauth2/authorize"));

        // 2. Cross-app isolation check -> EXPIRED
        let iso_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrstatus".parse().unwrap(),
            &other_headers,
            Bytes::from(format!(r#"{{"requestId":"{request_id}"}}"#)),
        )
        .await;
        let iso_json = read_json(iso_resp).await;
        assert_eq!(iso_json["data"]["status"], "EXPIRED");

        // 3. Scan QR (GET /weixin/login?code=c1&state=requestId) -> renders confirm page, status SCANNED
        let scan_resp = handle_buffered_request(
            state.clone(),
            Method::GET,
            &format!("/weixin/login?code=c1&state={request_id}")
                .parse()
                .unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(scan_resp.status(), StatusCode::OK);
        let confirm_html = read_text(scan_resp).await;
        assert!(confirm_html.contains("示例业务系统&lt;script&gt;"));
        assert!(!confirm_html.contains("示例业务系统<script>"));
        assert!(confirm_html.contains("项目管理与交付 &amp; 统一身份认证"));
        assert!(confirm_html.contains("授权登录"));

        // Poll during SCANNED -> SCANNED without openId
        let scanned_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrstatus".parse().unwrap(),
            &demo_headers,
            Bytes::from(format!(r#"{{"requestId":"{request_id}"}}"#)),
        )
        .await;
        let scanned_json = read_json(scanned_resp).await;
        assert_eq!(scanned_json["data"]["status"], "SCANNED");
        assert!(scanned_json["data"]["openId"].is_null());

        // Another user tries scanning same QR -> 403
        *wx.next_openid.lock().unwrap() = "oOtherUser".to_string();
        let other_scan = handle_buffered_request(
            state.clone(),
            Method::GET,
            &format!("/weixin/login?code=c2&state={request_id}")
                .parse()
                .unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(other_scan.status(), StatusCode::FORBIDDEN);

        // Extract confirmToken from confirm HTML
        let token_marker = "name=\"confirmToken\" value=\"";
        let start = confirm_html.find(token_marker).unwrap() + token_marker.len();
        let confirm_token = &confirm_html[start..start + 32];

        // Wrong confirmToken -> 403
        let bad_confirm = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/weixin/login/confirm".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::from(format!(
                "state={request_id}&confirmToken=00000000000000000000000000000000&action=approve"
            )),
        )
        .await;
        assert_eq!(bad_confirm.status(), StatusCode::FORBIDDEN);

        // 4. Approve -> 200 & status SUCCESS + openId
        let ok_confirm = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/weixin/login/confirm".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::from(format!(
                "state={request_id}&confirmToken={confirm_token}&action=approve"
            )),
        )
        .await;
        assert_eq!(ok_confirm.status(), StatusCode::OK);
        assert!(read_text(ok_confirm).await.contains("授权登录成功"));

        let success_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/qrstatus".parse().unwrap(),
            &demo_headers,
            Bytes::from(format!(r#"{{"requestId":"{request_id}"}}"#)),
        )
        .await;
        let success_json = read_json(success_resp).await;
        assert_eq!(success_json["data"]["status"], "SUCCESS");
        assert_eq!(success_json["data"]["openId"], "oDemoUser001");

        // Compatible with /api/request/openid
        let openid_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/openid".parse().unwrap(),
            &demo_headers,
            Bytes::from(format!(r#"{{"requestId":"{request_id}"}}"#)),
        )
        .await;
        let openid_json = read_json(openid_resp).await;
        assert_eq!(openid_json["data"]["openId"], "oDemoUser001");
    }

    #[tokio::test]
    async fn test_qr_cancel_and_mode_a_redirection_and_jsconfig() {
        let (state, _) = test_state();
        let demo_headers = auth_headers("ak_demo", "sk_demo_secret");

        // Cancel flow
        let create_json = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/qrcode".parse().unwrap(),
                &demo_headers,
                Bytes::from_static(b"{}"),
            )
            .await,
        )
        .await;
        let req_id = create_json["data"]["requestId"]
            .as_str()
            .unwrap()
            .to_string();
        let confirm_html = read_text(
            handle_buffered_request(
                state.clone(),
                Method::GET,
                &format!("/weixin/login?code=c1&state={req_id}")
                    .parse()
                    .unwrap(),
                &HeaderMap::new(),
                Bytes::new(),
            )
            .await,
        )
        .await;
        let token_marker = "name=\"confirmToken\" value=\"";
        let start = confirm_html.find(token_marker).unwrap() + token_marker.len();
        let confirm_token = &confirm_html[start..start + 32];

        let cancel_resp = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/weixin/login/confirm".parse().unwrap(),
            &HeaderMap::new(),
            Bytes::from(format!(
                "state={req_id}&confirmToken={confirm_token}&action=cancel"
            )),
        )
        .await;
        assert_eq!(cancel_resp.status(), StatusCode::OK);
        assert!(read_text(cancel_resp).await.contains("已取消授权"));

        let status_json = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/qrstatus".parse().unwrap(),
                &demo_headers,
                Bytes::from(format!(r#"{{"requestId":"{req_id}"}}"#)),
            )
            .await,
        )
        .await;
        assert_eq!(status_json["data"]["status"], "CANCELLED");

        // Mode A redirection + TLD check
        let bad_redir = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/redirection".parse().unwrap(),
                &demo_headers,
                Bytes::from_static(br#"{"targetUrl":"https://evil.com/cb"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(bad_redir["errno"], -400);

        let good_redir = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/redirection".parse().unwrap(),
                &demo_headers,
                Bytes::from_static(br#"{"targetUrl":"https://app.example.com/cb?from=h5"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(good_redir["errno"], 0);
        let rd_id = good_redir["data"]["requestId"].as_str().unwrap();
        assert!(rd_id.starts_with(RD_PREFIX));

        let jump_resp = handle_buffered_request(
            state.clone(),
            Method::GET,
            &format!("/weixin/login?code=c_mode_a&state={rd_id}")
                .parse()
                .unwrap(),
            &HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(jump_resp.status(), StatusCode::FOUND);
        assert_eq!(
            jump_resp.headers().get(header::LOCATION).unwrap(),
            format!("https://app.example.com/cb?from=h5&state={rd_id}").as_str()
        );

        // JS config
        let js_json = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/jsconfig".parse().unwrap(),
                &demo_headers,
                Bytes::from_static(br#"{"targetUrl":"https://app.example.com/detail?id=1"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(js_json["errno"], 0);
        assert_eq!(js_json["data"]["appId"], "wx0000000000000000");
        assert!(!js_json["data"]["signature"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_dynamic_snapshot_reload_system_config_and_scopes() {
        let (pub_k, priv_k) = generate_keypair("k1").unwrap();
        let keyring = Arc::new(KeyRing::from_single(priv_k));
        let repo = Arc::new(InMemoryRepo::new());
        let store = Arc::new(InMemoryStateStore::new());
        let wx = Arc::new(StubWeixinClient {
            next_openid: Mutex::new("oDynUser".to_string()),
            seen_appids: Mutex::new(Vec::new()),
        });

        let mgr = SnapshotManager::initial_load(
            repo.clone() as Arc<dyn AuthReadRepo>,
            keyring,
            store.clone(),
            "auth-test-1".to_string(),
        )
        .await
        .unwrap();

        let state = Arc::new(AppState {
            snapshot: mgr.snapshot.clone(),
            store: store.clone(),
            weixin: wx.clone(),
        });

        let audit = AuditContext {
            actor: "admin".to_string(),
            actor_ip: "127.0.0.1".to_string(),
            reason: "dynamic test".to_string(),
        };

        // Create client limited to "qrcode" scope
        let env1 =
            encrypt_envelope(&pub_k, &client_secret_aad("ak_dyn1"), b"sk_dyn_key_1_value").unwrap();
        repo.create_client(
            CreateClientInput {
                secret_id: "ak_dyn1".to_string(),
                name: "动态应用".to_string(),
                description: "动态加载".to_string(),
                scopes: "qrcode".to_string(),
            },
            env1,
            &audit,
        )
        .await
        .unwrap();
        mgr.reload_snapshot().await.unwrap();

        // Initially system_config is unconfigured -> 503 errno -503
        let r = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/qrcode".parse().unwrap(),
                &auth_headers("ak_dyn1", "sk_dyn_key_1_value"),
                Bytes::from_static(b"{}"),
            )
            .await,
        )
        .await;
        assert_eq!(r["errno"], -503);

        // Configure system_config via admin repo & reload
        let wx_sec_env =
            encrypt_envelope(&pub_k, SYSTEM_WEIXIN_SECRET_AAD, b"wx_dyn_secret").unwrap();
        repo.update_system_config(
            UpdateSystemConfigInput {
                hostname: "https://dyn.example.com".to_string(),
                weixin_appid: "wx_dyn_appid_1".to_string(),
                new_secret_envelope: Some(wx_sec_env),
                new_token_envelope: None,
                clear_weixin_token: false,
                qr_expire_seconds: 300,
                qr_confirm_min_seconds: 120,
                qr_completed_keep_seconds: 300,
                qr_login_reply: "ok".to_string(),
                expected_row_version: Some(1),
            },
            &audit,
        )
        .await
        .unwrap();
        mgr.reload_snapshot().await.unwrap();

        // qrcode works now with dynamic appid
        let ok_qr = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/qrcode".parse().unwrap(),
                &auth_headers("ak_dyn1", "sk_dyn_key_1_value"),
                Bytes::from_static(b"{}"),
            )
            .await,
        )
        .await;
        assert_eq!(ok_qr["errno"], 0);
        assert!(ok_qr["data"]["qrUrl"]
            .as_str()
            .unwrap()
            .contains("wx_dyn_appid_1"));

        // Missing jsconfig scope -> 403 Forbidden
        let no_scope = handle_buffered_request(
            state.clone(),
            Method::POST,
            &"/api/request/jsconfig".parse().unwrap(),
            &auth_headers("ak_dyn1", "sk_dyn_key_1_value"),
            Bytes::from_static(br#"{"targetUrl":"https://app.example.com/a"}"#),
        )
        .await;
        assert_eq!(no_scope.status(), StatusCode::FORBIDDEN);

        // Disable client -> reload -> 401 Unauthorized
        repo.set_client_status("ak_dyn1", ClientStatus::DISABLED, None, &audit)
            .await
            .unwrap();
        mgr.reload_snapshot().await.unwrap();
        let disabled = handle_buffered_request(
            state,
            Method::POST,
            &"/api/request/qrcode".parse().unwrap(),
            &auth_headers("ak_dyn1", "sk_dyn_key_1_value"),
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_subpath_confirm_action_and_real_ip_extraction() {
        let (state, _) = test_state();
        let demo_headers = auth_headers("ak_demo", "sk_demo_secret");

        // Update hostname to include a reverse-proxy sub-path (/wx/gzh/auth)
        let mut next = (**state.snapshot.load()).clone();
        next.system.hostname = "https://auth.example.com/wx/gzh/auth".to_string();
        state.snapshot.store(Arc::new(next));

        let create_json = read_json(
            handle_buffered_request(
                state.clone(),
                Method::POST,
                &"/api/request/qrcode".parse().unwrap(),
                &demo_headers,
                Bytes::from_static(b"{}"),
            )
            .await,
        )
        .await;
        let qr_url = create_json["data"]["qrUrl"].as_str().unwrap();
        assert!(qr_url.contains("%2Fwx%2Fgzh%2Fauth%2Fweixin%2Flogin"));

        let req_id = create_json["data"]["requestId"].as_str().unwrap();
        let confirm_html = read_text(
            handle_buffered_request(
                state.clone(),
                Method::GET,
                &format!("/weixin/login?code=c_sub&state={req_id}")
                    .parse()
                    .unwrap(),
                &HeaderMap::new(),
                Bytes::new(),
            )
            .await,
        )
        .await;
        assert!(confirm_html.contains(r#"action="/wx/gzh/auth/weixin/login/confirm""#));

        // Verify x-wx-auth-real-ip precedence and anti-spoofing fallback
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "5.5.5.5".parse().unwrap());
        h.insert("x-forwarded-for", "6.6.6.6".parse().unwrap());
        assert_eq!(extract_real_ip(&h, Some("127.0.0.1")), "127.0.0.1");

        h.insert("x-wx-auth-real-ip", "203.0.113.10".parse().unwrap());
        assert_eq!(extract_real_ip(&h, Some("127.0.0.1")), "203.0.113.10");

        // Duplicate x-wx-auth-real-ip headers fall back to peer IP
        h.append("x-wx-auth-real-ip", "1.1.1.1".parse().unwrap());
        assert_eq!(extract_real_ip(&h, Some("127.0.0.1")), "127.0.0.1");
    }
}
