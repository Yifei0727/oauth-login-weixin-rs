use crate::models::{WeixinAccessTokenDto, WeixinJsTicketDto, WeixinUserAccessTokenDto};
use crate::redis_client::{now_millis, BoxFuture};
use anyhow::{bail, Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;

pub trait WeixinClient: Send + Sync {
    fn get_user_access_token<'a>(
        &'a self,
        appid: &'a str,
        secret: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<WeixinUserAccessTokenDto>>;

    fn get_server_access_token<'a>(
        &'a self,
        appid: &'a str,
        secret: &'a str,
    ) -> BoxFuture<'a, Result<WeixinAccessTokenDto>>;

    fn get_js_ticket<'a>(
        &'a self,
        access_token: &'a str,
    ) -> BoxFuture<'a, Result<WeixinJsTicketDto>>;
}

pub struct HttpWeixinClient {
    http: Client,
}

impl HttpWeixinClient {
    pub fn new() -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .context("failed to build reqwest client")?;
        Ok(Self { http })
    }
}

impl WeixinClient for HttpWeixinClient {
    fn get_user_access_token<'a>(
        &'a self,
        appid: &'a str,
        secret: &'a str,
        code: &'a str,
    ) -> BoxFuture<'a, Result<WeixinUserAccessTokenDto>> {
        Box::pin(async move {
            let url = format!(
                "https://api.weixin.qq.com/sns/oauth2/access_token?appid={}&secret={}&code={}&scope=snsapi_base&grant_type=authorization_code",
                urlencoding::encode(appid),
                urlencoding::encode(secret),
                urlencoding::encode(code),
            );
            let resp = self.http.get(&url).send().await?.error_for_status()?;
            let dto: WeixinUserAccessTokenDto = resp.json().await?;
            Ok(dto)
        })
    }

    fn get_server_access_token<'a>(
        &'a self,
        appid: &'a str,
        secret: &'a str,
    ) -> BoxFuture<'a, Result<WeixinAccessTokenDto>> {
        Box::pin(async move {
            let url = format!(
                "https://api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid={}&secret={}",
                urlencoding::encode(appid),
                urlencoding::encode(secret),
            );
            let resp = self.http.get(&url).send().await?.error_for_status()?;
            let mut dto: WeixinAccessTokenDto = resp.json().await?;
            dto._born = now_millis();
            if dto.access_token.as_deref().unwrap_or("").trim().is_empty() {
                bail!(
                    "weixin token error errcode={:?}, errmsg={:?}",
                    dto.errcode,
                    dto.errmsg
                );
            }
            Ok(dto)
        })
    }

    fn get_js_ticket<'a>(
        &'a self,
        access_token: &'a str,
    ) -> BoxFuture<'a, Result<WeixinJsTicketDto>> {
        Box::pin(async move {
            let url = format!(
                "https://api.weixin.qq.com/cgi-bin/ticket/getticket?access_token={}&type=jsapi",
                urlencoding::encode(access_token),
            );
            let resp = self.http.get(&url).send().await?.error_for_status()?;
            let mut dto: WeixinJsTicketDto = resp.json().await?;
            dto._born = now_millis();
            if dto.errcode.unwrap_or(-1) != 0 {
                bail!(
                    "weixin js ticket error errcode={:?}, errmsg={:?}",
                    dto.errcode,
                    dto.errmsg
                );
            }
            Ok(dto)
        })
    }
}

pub fn build_authorize_url(appid: &str, redirect_uri: &str, state: &str) -> String {
    format!(
        "https://open.weixin.qq.com/connect/oauth2/authorize?appid={}&redirect_uri={}&response_type=code&scope=snsapi_base&state={}#wechat_redirect",
        urlencoding::encode(appid),
        urlencoding::encode(redirect_uri),
        urlencoding::encode(state),
    )
}

pub fn parse_xml_to_map(xml: &str) -> Result<HashMap<String, String>> {
    if xml.trim().is_empty() {
        bail!("XML body must not be blank");
    }
    let mut reader = Reader::from_str(xml);
    let mut map = HashMap::new();
    let mut depth: usize = 0;
    let mut current_tag: Option<String> = None;
    let mut current_val = String::new();
    let mut has_root = false;

    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => bail!("DOCTYPE declarations are disallowed"),
            Ok(Event::Start(e)) => {
                depth += 1;
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if depth == 1 {
                    has_root = true;
                } else if depth == 2 {
                    current_tag = Some(name);
                    current_val.clear();
                }
            }
            Ok(Event::End(_)) => {
                if depth == 2 {
                    if let Some(tag) = current_tag.take() {
                        map.insert(tag, std::mem::take(&mut current_val));
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Text(e)) => {
                if depth == 2 && current_tag.is_some() {
                    let unescaped = e.xml_content().context("invalid XML text")?;
                    current_val.push_str(&unescaped);
                }
            }
            Ok(Event::CData(e)) => {
                if depth == 2 && current_tag.is_some() {
                    current_val.push_str(&String::from_utf8_lossy(e.as_ref()));
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("invalid XML: {e}"),
            _ => {}
        }
    }

    if !has_root {
        bail!("empty XML root element");
    }
    Ok(map)
}

pub fn build_text_reply_xml(
    to_user: &str,
    from_user: &str,
    create_time_secs: u64,
    content: &str,
) -> String {
    format!(
        "<xml><ToUserName>{}</ToUserName><FromUserName>{}</FromUserName><CreateTime>{}</CreateTime><MsgType>{}</MsgType><Content>{}</Content></xml>",
        wrap_cdata(to_user),
        wrap_cdata(from_user),
        create_time_secs,
        wrap_cdata("text"),
        wrap_cdata(content),
    )
}

fn wrap_cdata(val: &str) -> String {
    let safe = val.replace("]]>", "]]]]><![CDATA[>");
    format!("<![CDATA[{safe}]]>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_scan_xml() {
        let xml = r#"<xml>
            <ToUserName><![CDATA[gh_test]]></ToUserName>
            <FromUserName><![CDATA[oUserOpenId123]]></FromUserName>
            <CreateTime>1731744000</CreateTime>
            <MsgType><![CDATA[event]]></MsgType>
            <Event><![CDATA[SCAN]]></Event>
            <EventKey><![CDATA[QR1234567890123456789012345678901234567890123456]]></EventKey>
        </xml>"#;

        let map = parse_xml_to_map(xml).unwrap();
        assert_eq!(map.get("ToUserName").map(String::as_str), Some("gh_test"));
        assert_eq!(
            map.get("FromUserName").map(String::as_str),
            Some("oUserOpenId123")
        );
        assert_eq!(map.get("MsgType").map(String::as_str), Some("event"));
        assert_eq!(map.get("Event").map(String::as_str), Some("SCAN"));
    }

    #[test]
    fn test_reject_doctype_xxe() {
        let xxe = r#"<?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <xml><MsgType>&xxe;</MsgType></xml>"#;
        assert!(parse_xml_to_map(xxe).is_err());
    }

    #[test]
    fn test_build_text_reply_xml_escapes_cdata() {
        let xml = build_text_reply_xml("u1", "mp1", 1731744000, "ok]]>test");
        assert!(xml.contains("<ToUserName><![CDATA[u1]]></ToUserName>"));
        assert!(xml.contains("<Content><![CDATA[ok]]]]><![CDATA[>test]]></Content>"));
    }
}
