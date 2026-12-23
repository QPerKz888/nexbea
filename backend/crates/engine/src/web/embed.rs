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

/// 轨道专属 SPA 资产（安全审查①/规格 M3.5）：前端以 `--mode v1|v2|platform`
/// 三轨构建（`npm run build:v1|v2|platform` → `dist-v1|dist-v2|dist`），
/// 路由表/API 路径表按编译期常量 `__NEXBEA_TRACK__` 裁剪——**v1 二进制不再
/// 内嵌 fee/platform/auto/bridge 前端代码块**（chunk 名与 API 路径字面量在
/// 构建期即被剔除，`xtask audit-v1` 资产门对 dist 源树 grep 机械复核）。
/// rust-embed 的 compression 特性使 exe 字节门对压缩资产失明，因此该断言
/// 必须落在**未压缩的构建产物目录**上（embed 输入 == 内嵌内容，同源可证）。
#[cfg(feature = "platform")]
#[derive(RustEmbed)]
#[folder = "../../../frontend/dist"]
pub struct Asset;

#[cfg(all(feature = "v2", not(feature = "platform")))]
#[derive(RustEmbed)]
#[folder = "../../../frontend/dist-v2"]
pub struct Asset;

#[cfg(not(feature = "v2"))]
#[derive(RustEmbed)]
#[folder = "../../../frontend/dist-v1"]
pub struct Asset;

/// 本地 dev 覆盖（任务 M3「本地 dev 走环境变量覆盖」）：`NEXBEA_SPA_DIR` 指向
/// 前端构建目录（通常 `nexbea/frontend/dist`）时，SPA 资源**逐请求直读磁盘**——
/// release 构建的前端联调不需要重编 Rust（debug 构建由 rust-embed `debug-embed`
/// 特性天然直读，本覆盖让 release 轨道同样免重编）。未设置=内嵌资源。
fn spa_dir_override() -> Option<std::path::PathBuf> {
    let v = std::env::var_os("NEXBEA_SPA_DIR")?;
    let p = std::path::PathBuf::from(v);
    (!p.as_os_str().is_empty()).then_some(p)
}

/// 目录内安全解析：拒绝越界（`..`/绝对路径/盘符）——静态面只允许 dir 内文件。
fn resolve_in_dir(dir: &std::path::Path, key: &str) -> Option<std::path::PathBuf> {
    let mut out = dir.to_path_buf();
    for seg in key.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || std::path::Path::new(seg).is_absolute() || seg.contains(':') {
            return None;
        }
        out.push(seg);
    }
    out.is_file().then_some(out)
}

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
    // dev 覆盖优先（直读磁盘；读失败=404，绝不回退内嵌旧产物造成“改了什么看不到什么”）。
    if let Some(dir) = spa_dir_override() {
        return match resolve_in_dir(&dir, key).and_then(|f| std::fs::read(f).ok()) {
            Some(bytes) => {
                let mut resp = Response::new(Body::from(bytes));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_str(mime_of(key)).unwrap(),
                );
                resp
            }
            None => ApiError::not_found().into_response(),
        };
    }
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
