//! 统一错误契约（§8.1）：HTTP 状态码 + **裸 JSON 纯文本 message**，无信封。

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    /// 429/423 的 Retry-After 秒（§7.2/§7.4）。
    pub retry_after_secs: Option<u64>,
    /// 结构化响应体（§4.3 校验类 400 需回 `issues[]` 数组；Some 时替代
    /// `{"message": text}` 信封直出该 JSON——仍是「裸 JSON + message 键」契约的
    /// 超集：调用方保证体内含 `message` 键）。
    pub json_body: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            retry_after_secs: None,
            json_body: None,
        }
    }
    /// 结构化错误体（§4.3：400 + 逐字段 issues[]，面板表单逐字段反馈）。
    pub fn new_json(status: StatusCode, body: serde_json::Value) -> Self {
        Self {
            status,
            message: String::new(),
            retry_after_secs: None,
            json_body: Some(body),
        }
    }
    pub fn with_retry(status: StatusCode, message: impl Into<String>, secs: u64) -> Self {
        Self {
            status,
            message: message.into(),
            retry_after_secs: Some(secs),
            json_body: None,
        }
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    pub fn with_retry_code(status: StatusCode, message: impl Into<String>) -> Self {
        Self::new(status, message)
    }
    pub fn not_found() -> Self {
        // 原版 api.rs 的静态/路由未命中文案（§A3 `Not Found Resource`，逐字保留）
        Self::new(StatusCode::NOT_FOUND, "Not Found Resource")
    }
    pub fn internal(ctx: anyhow::Error) -> Self {
        // 细节进日志不进响应（§8.1 纯文本契约 + 不泄露内部信息）
        tracing::error!("internal error: {ctx:#}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let payload = self
            .json_body
            .unwrap_or_else(|| serde_json::json!({ "message": self.message }));
        let mut resp = axum::Json(payload).into_response();
        *resp.status_mut() = self.status;
        if let Some(secs) = self.retry_after_secs {
            if let Ok(v) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, v);
            }
        }
        resp
    }
}
