//! rust-embed 内嵌 SPA（§1.2 `web/embed.rs`；dev 期 debug-embed 直读磁盘免重编）。
//! 回退语义：SPA 为 hash 路由（原版一致，§0.3 实证），非 /api 的 GET 一律回 index.html
//! （静态资源按路径命中）；/api 前缀未命中 = `Not Found Resource`（原版文案）。

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

use crate::web::error::ApiError;
use crate::web::state::AppState;

#[derive(RustEmbed)]
#[folder = "../../../frontend/dist"]
pub struct Asset;

pub async fn spa_fallback(State(_st): State<AppState>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    if path.starts_with("/api") || path.starts_with("/v1") {
        // /v1 公开下发面 = platform 才注册路由；未注册即 404（§8.4 v1/v2=404）。
        return ApiError::not_found().into_response();
    }
    if *req.method() != Method::GET && *req.method() != Method::HEAD {
        return ApiError::not_found().into_response();
    }
    let key = path.trim_start_matches('/');
    let key = if key.is_empty() { "index.html" } else { key };
    match Asset::get(key) {
        Some(file) => {
            let ctype = mime_of(key);
            let mut resp = Response::new(Body::from(file.data.into_owned()));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_str(ctype).unwrap());
            resp
        }
        // SPA 为 hash 路由（§1.3：router/index.js hash 模式，原版实证）：index.html 的
        // 宿主文档只有 `/`；其余未命中一律 404——绝不把 /fee/verify、/api 外的任意路径
        // 吞成 200（T2 v1 负样本 `/fee/verify`⇒404 的成立前提）。
        None => ApiError::not_found().into_response(),
    }
}

fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}
