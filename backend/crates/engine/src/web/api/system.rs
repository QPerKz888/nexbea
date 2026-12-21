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

/// `GET /api/nexbea/info`（M3：面板发行轨道/能力旗标单点。前端「开发费披露区块」
/// 按 `dev_fee_active`（=v2 编译轨道）显隐，「平台运营」Tab 按 `platform_feature`
/// 注册/显隐——§8.3 分组 × feature 的 UI 投影；本路由全构建存在，v1 输出
/// `dev_fee_active=false/platform_feature=false`，不泄露任何配置内容）。
pub async fn nexbea_info(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "feature": crate::BUILD_FEATURE,
        "version": env!("CARGO_PKG_VERSION"),
        "instance": st.instance_id.to_string(),
        "mode": st.run_mode,
        "dev_fee_active": cfg!(feature = "v2"),
        "platform_feature": cfg!(feature = "platform"),
        "panel_tls_enabled": st.panel_tls_enabled,
    }))
}

/// `GET /api/web/tls`（§8.2 保名）。M3=状态只读：面板 TLS 监听器实装于 M4.8，
/// 本版本如实报告 `active=false`，不提供可持久化但无效的“开关”（禁止假成功）。
pub async fn web_tls_get(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "enabled": st.panel_tls_enabled,
        "active": false,
        "message": "panel TLS listener lands in M4.8; this build serves HTTP on the panel port",
    }))
}

/// `POST /api/web/tls/{flag}`（§8.2 保名；M4.8 前一律 400+如实原因，见 web_tls_get 注释）。
pub async fn web_tls_set(
    axum::extract::Path(flag): axum::extract::Path<String>,
) -> Result<axum::Json<serde_json::Value>, crate::web::error::ApiError> {
    if flag != "0" && flag != "1" {
        return Err(crate::web::error::ApiError::bad("flag must be 0 or 1"));
    }
    Err(crate::web::error::ApiError::bad(
        "web TLS listener not implemented before M4.8 (config not persisted)",
    ))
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
