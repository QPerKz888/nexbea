//! 系统面（§8.2）：`/api/ping`（公开心跳）、`/api/u/i`、`/api/version`、
//! `/api/local/version`——**不做任何远程检查**（红线：`/api/releases` 不实现）。

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::json;

use crate::web::error::{ApiError, ApiResult};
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

/// `GET /api/sys/info`（§7.5 防护动作可观测 + §7.5.1 上游侧结果同盘可观测；
/// T12 断言计数器递增；i_s 本地拦截数经 ports.*.share_local_rejected 对账）。
pub async fn sys_info(State(st): State<AppState>) -> Json<serde_json::Value> {
    let ports: serde_json::Map<String, serde_json::Value> = st
        .stats
        .0
        .port_ids()
        .into_iter()
        .map(|sid| {
            let diag = st.stats.0.port_diagnostics(&sid);
            (sid, diag)
        })
        .collect();
    let running: Vec<String> = st
        .proxy
        .as_ref()
        .map(|p| p.running_ids())
        .unwrap_or_default();
    Json(json!({
        "instance": st.instance_id.to_string(),
        "build_feature": crate::BUILD_FEATURE,
        "mode": "engine",
        "guards": st.stats.0.guards.snapshot(),
        "proxy_running": running,
        "ports": ports,
    }))
}

/// `GET /api/stat/port/{id}`（§8.2 `/stat/port/` 保名族；M2=实时源，
/// stats 表历史曲线由 scheduler 15min 行供 M3 图表读取）。
pub async fn stat_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let exists = st
        .db
        .send({
            let id = id.clone();
            move |conn| crate::db::query::servers::get_server(conn, &id).map(|r| r.is_some())
        })
        .await
        .map_err(ApiError::internal)?;
    if !exists {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "port not found"));
    }
    let workers = st.stats.0.workers_of(&id);
    let online = workers.iter().filter(|w| w.online).count();
    Ok(Json(json!({
        "stat": st.stats.0.snapshot(&id),
        "diagnostics": st.stats.0.port_diagnostics(&id),
        "workers_total": workers.len(),
        "workers_online": online,
    })))
}
