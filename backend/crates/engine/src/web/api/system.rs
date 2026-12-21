//! 系统面（§8.2）：`/api/ping`（公开心跳）、`/api/u/i`、`/api/version`、
//! `/api/local/version`——**不做任何远程检查**（红线：`/api/releases` 不实现）。

use axum::extract::State;
use axum::Json;
use serde_json::json;

use crate::web::state::AppState;

/// 公开心跳（免 JWT；登录页探活）。
pub async fn ping() -> Json<serde_json::Value> {
    Json(json!({ "message": "pong" }))
}

/// 实例 uuid（心跳身份，原版 `/api/u/i` 语义；每次启动新生成）。
pub async fn instance_uuid(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "uuid": st.instance_id.to_string() }))
}

/// 本地版本信息（无远程调用；build_feature 让「发行轨道」在面板可指认）。
pub async fn version() -> Json<serde_json::Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build_feature": crate::BUILD_FEATURE,
    }))
}
