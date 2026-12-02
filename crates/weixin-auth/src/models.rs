use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommonDto<T> {
    pub errno: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> CommonDto<T> {
    pub fn carry(data: T) -> Self {
        Self {
            errno: 0,
            message: "success".to_string(),
            data: Some(data),
        }
    }

    pub fn fail(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno: -errno.abs(),
            message: message.into(),
            data: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RedirectDto {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OpenIdDto {
    pub open_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WeixinJsConfig {
    pub app_id: String,
    pub timestamp: String,
    pub nonce_str: String,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub js_api_list: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QrCodeRequestDto {
    pub expire_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QrCodeResponseDto {
    pub request_id: String,
    pub qr_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qrcode_image_url: Option<String>,
    pub expire_seconds: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum QrLoginStatus {
    PENDING,
    SCANNED,
    SUCCESS,
    CANCELLED,
    EXPIRED,
}

impl QrLoginStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            QrLoginStatus::PENDING => "PENDING",
            QrLoginStatus::SCANNED => "SCANNED",
            QrLoginStatus::SUCCESS => "SUCCESS",
            QrLoginStatus::CANCELLED => "CANCELLED",
            QrLoginStatus::EXPIRED => "EXPIRED",
        }
    }

    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "PENDING" => Some(QrLoginStatus::PENDING),
            "SCANNED" => Some(QrLoginStatus::SCANNED),
            "SUCCESS" => Some(QrLoginStatus::SUCCESS),
            "CANCELLED" => Some(QrLoginStatus::CANCELLED),
            "EXPIRED" => Some(QrLoginStatus::EXPIRED),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QrLoginStateDto {
    pub status: QrLoginStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrLoginSession {
    pub status: QrLoginStatus,
    pub open_id: Option<String>,
    pub client_id: String,
    pub app_name: String,
    pub app_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeixinAccessTokenDto {
    #[serde(default)]
    pub _born: u64,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub errcode: Option<i32>,
    #[serde(default)]
    pub errmsg: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeixinJsTicketDto {
    #[serde(default)]
    pub _born: u64,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub errcode: Option<i32>,
    #[serde(default)]
    pub errmsg: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeixinUserAccessTokenDto {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub openid: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub errcode: Option<i32>,
    #[serde(default)]
    pub errmsg: Option<String>,
}
