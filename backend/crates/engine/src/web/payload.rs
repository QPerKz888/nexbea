//! 请求体抽取器：`JsonBody<T>` = 裸 JSON、上限 256KB、解析失败 → 400
//! `{"message":"invalid request"}`（§8.1 错误=状态码+纯文本 message；避免 axum
//! JsonRejection 的默认文案漂移）。

use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;

use crate::web::error::ApiError;

pub const MAX_BODY_BYTES: usize = 256 * 1024;

pub struct JsonBody<T>(pub T);

impl<T, S> FromRequest<S> for JsonBody<T>
where
    T: serde::de::DeserializeOwned + Send + 'static,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        if !req
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/json"))
        {
            return Err(ApiError::with_retry_code(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "content-type must be application/json",
            ));
        }
        let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES)
            .await
            .map_err(|_| ApiError::bad("invalid request"))?;
        let v = serde_json::from_slice(&bytes).map_err(|_| ApiError::bad("invalid request"))?;
        Ok(JsonBody(v))
    }
}
