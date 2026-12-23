//! `/api/nexbea/bridge/*` 面板面（§5.6/§8.3 bridge 组；仅 v2+ 注册——v1
//! Router 对象图不存在这些路径=T2 负样本；JWT+admin 由 require_auth 把关）。
//!
//! - `GET  /status`：隧道态/RTT、在途缓冲水位、per-端口连接数、拒绝/丢弃
//!   计数、当前 map（§5.6「桥运行状态必须面板可见」）；
//! - `PUT  /map`：端口↔币种映射整体替换（校验→bridge.toml 落盘→热重启
//!   监听）；审计 `config_refresh`（target=bridge_map，diff 前后 map）。
//!
//! bridge 模式以外（state.bridge=None）=404：engine/platform 构建虽含路由
//! （v2 蕴含），但运行态未装配 ⇒ 如实「不可用」，不伪装成功。

use axum::extract::State;
use axum::routing::{get, put};
use axum::Json;
use axum::Router;
use serde::Deserialize;
use serde_json::json;

use crate::bridge::BridgeMapEntry;
use crate::web::error::{ApiError, ApiResult};
use crate::web::state::AppState;

pub fn bridge_routes() -> Router<AppState> {
    Router::new()
        .route("/api/nexbea/bridge/status", get(status))
        .route("/api/nexbea/bridge/map", put(map_put))
}

async fn status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rt = st.bridge.as_ref().ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::NOT_FOUND,
            "bridge runtime not assembled",
        )
    })?;
    Ok(Json(rt.status_json()))
}

#[derive(Debug, Deserialize)]
struct MapBody {
    map: Vec<BridgeMapEntry>,
}

async fn map_put(
    State(st): State<AppState>,
    Json(b): Json<MapBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = st
        .bridge
        .as_ref()
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::NOT_FOUND,
                "bridge runtime not assembled",
            )
        })?
        .clone();
    let before: Vec<serde_json::Value> = rt
        .cfg
        .load_full()
        .map
        .iter()
        .map(|m| json!({"listen": m.listen, "coin": m.coin}))
        .collect();
    let addrs = rt
        .apply_map(b.map.clone())
        .await
        .map_err(|e| ApiError::bad(format!("{e:#}")))?;
    let after: Vec<serde_json::Value> = b
        .map
        .iter()
        .map(|m| json!({"listen": m.listen, "coin": m.coin}))
        .collect();
    let mut e = crate::audit::AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::ConfigRefresh,
        crate::audit::ResultKind::Success,
    );
    e.target_type = Some("bridge_map".into());
    e.target_id = Some("bridge.map".into());
    e.diff_before = Some(json!({"map": before}).to_string());
    e.diff_after = Some(
        json!({"map": after, "listening": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>()})
            .to_string(),
    );
    e.severity = crate::audit::Severity::High;
    st.audit.emit(e).await;
    Ok(Json(json!({
        "ok": true,
        "listening": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
    })))
}
