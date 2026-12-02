use bytes::Bytes;
use http::{header, Response, StatusCode};
use http_body_util::Full;

use crate::server::WECHAT_LOGIN_CONFIRM_PATH;

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_confirm_page(
    state: &str,
    confirm_token: &str,
    app_name: &str,
    app_description: &str,
) -> String {
    let safe_state = escape_html(state);
    let safe_token = escape_html(confirm_token);
    let safe_name = escape_html(if app_name.trim().is_empty() {
        "第三方应用"
    } else {
        app_name.trim()
    });
    let safe_desc = escape_html(if app_description.trim().is_empty() {
        "该应用请求获取您的微信身份标识以完成登录"
    } else {
        app_description.trim()
    });

    let shield_svg = r##"<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#07c160" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="m9 12 2 2 4-4"></path></svg>"##;
    let check_dot_svg = r##"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#07c160" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:2px;"><circle cx="12" cy="12" r="9"></circle><path d="m9 12 2 2 4-4"></path></svg>"##;
    let confirm_path = WECHAT_LOGIN_CONFIRM_PATH;

    format!(
        r##"<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no"><title>授权登录确认</title><style>*{{box-sizing:border-box;}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;background:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#0f172a;}}.card{{width:100%;max-width:380px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:28px 24px;box-shadow:0 8px 24px rgba(15,23,42,.06);}}.icon{{width:64px;height:64px;margin:0 auto 16px;border-radius:16px;background:#ecfdf3;display:flex;align-items:center;justify-content:center;}}.eyebrow{{margin:0 0 6px;font-size:12px;font-weight:600;color:#059669;text-align:center;letter-spacing:.04em;}}h1{{margin:0 0 10px;font-size:21px;font-weight:600;text-align:center;word-break:break-word;}}.desc-box{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 16px;margin:0 0 18px;}}.desc-label{{font-size:12px;color:#64748b;margin:0 0 4px;}}.desc-text{{font-size:14px;line-height:1.6;color:#334155;margin:0;word-break:break-word;}}.scope{{display:flex;align-items:flex-start;gap:8px;font-size:13px;line-height:1.5;color:#475569;margin:0 0 22px;padding:0 2px;}}form{{display:grid;gap:10px;margin:0;}}button{{width:100%;border-radius:10px;padding:12px 16px;font-size:15px;font-weight:600;cursor:pointer;transition:opacity .15s ease;}}button:focus-visible{{outline:3px solid #0b57d0;outline-offset:2px;}}.btn-primary{{border:none;background:#07c160;color:#fff;}}.btn-primary:active{{opacity:.88;}}.btn-secondary{{border:1px solid #cbd5e1;background:#fff;color:#475569;}}.btn-secondary:active{{background:#f8fafc;}}</style></head><body><main class="card"><div class="icon" aria-hidden="true">{shield_svg}</div><p class="eyebrow">微信扫码登录确认</p><h1>{safe_name}</h1><section class="desc-box" aria-label="应用介绍"><p class="desc-label">应用介绍</p><p class="desc-text">{safe_desc}</p></section><div class="scope">{check_dot_svg}<span>确认后，将授权该应用获取您的微信身份标识（OpenID）用于登录。</span></div><form id="confirm-form" action="{confirm_path}" method="POST"><input type="hidden" name="state" value="{safe_state}"><input type="hidden" name="confirmToken" value="{safe_token}"><button type="submit" name="action" value="approve" class="btn-primary">授权登录</button><button type="submit" name="action" value="cancel" class="btn-secondary">取消</button></form></main><script>(function(){{var form=document.getElementById('confirm-form');var submitted=false;if(form){{form.addEventListener('submit',function(e){{if(submitted){{e.preventDefault();return;}}submitted=true;}});}}}})();</script></body></html>"##
    )
}

pub fn render_result_page(success: bool, title: &str, message: &str) -> String {
    let safe_title = escape_html(title);
    let safe_message = escape_html(message);
    let icon_color = if success { "#07c160" } else { "#dc2626" };
    let bg_tint = if success { "#ecfdf3" } else { "#fef2f2" };
    let icon_svg = if success {
        r##"<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="#07c160" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><path d="m9 12 2 2 4-4"></path></svg>"##
    } else {
        r##"<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="#dc2626" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>"##
    };

    format!(
        r#"<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no"><title>{safe_title}</title><style>*{{box-sizing:border-box;}}body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px 16px;background:#f4f6f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC',sans-serif;color:#0f172a;}}.card{{width:100%;max-width:360px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:32px 24px;text-align:center;box-shadow:0 8px 24px rgba(15,23,42,.06);}}.icon{{width:64px;height:64px;margin:0 auto 16px;border-radius:50%;background:{bg_tint};display:flex;align-items:center;justify-content:center;}}h1{{margin:0 0 8px;font-size:20px;font-weight:600;}}p{{margin:0 0 24px;font-size:14px;line-height:1.6;color:#475569;word-break:break-word;}}button{{width:100%;border:none;border-radius:10px;padding:12px 16px;font-size:15px;font-weight:600;background:{icon_color};color:#fff;cursor:pointer;}}button:focus-visible{{outline:3px solid #0b57d0;outline-offset:2px;}}</style></head><body><main class="card"><div class="icon" aria-hidden="true">{icon_svg}</div><h1>{safe_title}</h1><p>{safe_message}</p><button id="close-btn" type="button">关闭页面</button></main><script>(function(){{var btn=document.getElementById('close-btn');if(btn){{btn.addEventListener('click',function(){{if(window.WeixinJSBridge){{window.WeixinJSBridge.call('closeWindow');}}else{{window.close();}}}});}}}})();</script></body></html>"#
    )
}

pub fn html_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header("X-Frame-Options", "DENY")
        .header("X-Content-Type-Options", "nosniff")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )
        .body(Full::new(Bytes::from(body)))
        .expect("valid HTML response")
}
