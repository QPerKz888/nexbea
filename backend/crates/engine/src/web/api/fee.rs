//! fee 面板 + 矿工自证端点（§8.3；仅 v2/platform 编译，§2.2）。
//!
//! 认证面：`/api/nexbea/fee/{disclosure,config,ledger,repay,repay/pause,repay/resume}`。
//! 公开面（**不在** `/api/nexbea` 前缀、免 JWT）：`GET /fee/verify`——
//! §8.3/D13-E2：只允许整串精确匹配、无列表/无模糊/无枚举面；未知目标一律
//! 同构 404（body 与格式错误一致，防探测存在性）；独立限流桶 6 req/min/IP；
//! 命中查询**只计数不记审计**（Logging_CS:188，T19-⑤）。

use axum::extract::{connect_info::ConnectInfo, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::json;

use crate::fee::disclosure::disclosure_payload;
use crate::web::error::{ApiError, ApiResult};
use crate::web::state::AppState;

/// `GET /api/nexbea/fee/disclosure`（§3.6 披露区块聚合）。
pub async fn disclosure(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let fee = st
        .fee
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "fee off"))?;
    Ok(Json(disclosure_payload(&fee).await))
}

/// `GET /api/nexbea/fee/config`（§8.3：status/version/etag/source/grace/raw）。
pub async fn fee_config(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let fee = st
        .fee
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "fee off"))?;
    let now = fee.now_ms();
    let coins: Vec<serde_json::Value> = fee
        .states
        .snapshot()
        .into_iter()
        .map(|s| {
            json!({
                "coin": s.coin, "status": s.state.as_str(), "source": s.source(),
                "fee_bps": s.fee_bps, "effective_bps": s.effective_dev_bps(),
                "wallet": s.wallet, "worker_suffix": s.worker_suffix, "pool": s.pool_match,
                "version": s.version, "etag": s.etag,
                "fetched_at_ms": s.fetched_at_ms, "grace_deadline_ms": s.grace_deadline_ms,
                "grace_remaining_ms": s.grace_deadline_ms.map(|d| (d - now).max(0)).unwrap_or(0),
                "last_error": s.last_error, "repay_allowed": s.repay_allowed,
            })
        })
        .collect();
    let pending = fee
        .db
        .send(|conn| crate::db::query::fee::repay_pending_sum(conn))
        .await
        .unwrap_or(0);
    Ok(Json(json!({
        "build_feature": crate::BUILD_FEATURE,
        "instance": fee.instance_hint,
        "manual_dev_pause": fee.manual_pause.paused(),
        "has_platform": fee.has_platform(),
        "coins": coins,
        "repay_pending_units": pending,
        "verify_hits": fee.verify_hits(),
        // 注 5 误归属观测（F5）：窗口吞下「> d_miner 的 set_difficulty 候选」
        // 计数——矿工份额可能被池批量拒的启发式误判面，操作者可见
        "diff_swallow_suspects": fee.diff_swallow_suspects(),
    })))
}

/// `GET /api/nexbea/fee/ledger?server_id&from&to&page&per_page`（引擎本地路由台账）。
pub async fn fee_ledger(
    State(st): State<AppState>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<serde_json::Value>> {
    let fee = st
        .fee
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "fee off"))?;
    let sid = q.get("server_id").cloned();
    let from = q.get("from").and_then(|v| v.parse::<i64>().ok());
    let to = q.get("to").and_then(|v| v.parse::<i64>().ok());
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let per = q
        .get("per_page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let (rows, total) = fee
        .db
        .send(move |conn| {
            crate::db::query::fee::ledger_query(conn, sid.as_deref(), from, to, page, per)
        })
        .await
        .map_err(ApiError::internal)?;
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "ts_ms": r.ts_ms, "source": r.source, "device_id": r.device_id,
                "coin": r.coin, "fee_wallet": r.fee_wallet, "fee_bps": r.fee_bps,
                "routed_shares": r.routed_shares, "accepted_shares": r.accepted_shares,
            })
        })
        .collect();
    Ok(Json(
        json!({"items": items, "page": page, "per_page": per, "total": total}),
    ))
}

/// `GET /api/nexbea/fee/repay`（补缴队列状态，§8.3）。
pub async fn repay_status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let fee = st
        .fee
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "fee off"))?;
    let pending = fee
        .db
        .send(|conn| crate::db::query::fee::repay_pending_sum(conn))
        .await
        .unwrap_or(0);
    Ok(Json(json!({
        "pending_units": pending,
        "manual_pause": fee.manual_pause.paused(),
        "approx_shares_at_10bps": pending / crate::fee::accumulator::BPS_BASE as i64,
    })))
}

/// `POST /api/nexbea/fee/repay/pause`|`/resume`（运维暂停/恢复开发费，§8.3）。
async fn set_pause(st: AppState, pause: bool) -> ApiResult<Json<serde_json::Value>> {
    let fee = st
        .fee
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "fee off"))?;
    fee.set_manual_pause(pause).await;
    Ok(Json(json!({"manual_dev_pause": fee.manual_pause.paused()})))
}
pub async fn repay_pause(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    set_pause(st, true).await
}
pub async fn repay_resume(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    set_pause(st, false).await
}

/// `GET /fee/verify?wallet=&worker=&port=`——矿工自证端点（§8.3，公开免 JWT）。
///
/// 命中面：精确整串匹配 (wallet,worker) 于该端口某 worker_key；返回近 24h
/// routed/accepted 计数 + 该端口生效 user_fee_bps + dev 状态。
/// 无生效费率行的端口 ⇒ 诚实空态（全零 + `triggered:false`，T19-⑥）；
/// 未知端口/缺参/格式错 ⇒ 同构 404（无枚举面）。
pub async fn verify(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let fee = match &st.fee {
        Some(f) => f.clone(),
        None => return ApiError::not_found().into_response(),
    };
    // 限流（独立桶 6/min/IP，§8.3；与登录桶互不影响，T19-④）
    let ip = peer.ip().to_string();
    if let Err(deny) = fee.verify_gate.check(&ip) {
        return ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            deny.retry_after_secs,
        )
        .into_response();
    }
    // 参数：三键齐 + port 数字；否则同构 404（格式错误=未知目标，防存在性探测）
    let (Some(wallet), Some(worker), Some(port_s)) =
        (q.get("wallet"), q.get("worker"), q.get("port"))
    else {
        return ApiError::not_found().into_response();
    };
    let Ok(port) = port_s.parse::<i64>() else {
        return ApiError::not_found().into_response();
    };
    // 端口不存在 ⇒ 同构 404（不区分「无此端口」与「无此设备」，杜绝枚举面）
    let known = fee
        .db
        .send(move |conn| {
            Ok::<bool, anyhow::Error>(
                conn.query_row(
                    "SELECT 1 FROM servers WHERE port = ?1",
                    rusqlite::params![port],
                    |_| Ok(()),
                )
                .is_ok(),
            )
        })
        .await
        .unwrap_or(false);
    if !known {
        // §5.5/D13-E2：auto 托管监听器的端口不在 servers 表——托管费 ShareRouter
        // 同样挂本自证端点（仅 platform 构建存在 auto 面；v2/v1 语义零变化）。
        #[cfg(feature = "platform")]
        if let Some(auto) = &st.auto {
            if let Some(v) = auto.verify_hosting(port, wallet, worker).await {
                fee.note_verify_hit();
                return axum::Json(v).into_response();
            }
        }
        return ApiError::not_found().into_response();
    }
    // 命中累加器（精确整串匹配；计数=§8.3 近 24h 窗口值，基线时效见
    // window_start_ms——安全审查 F3 修复：不再直出全生命周期累计）
    match fee.verify_hit(port, wallet, worker).await {
        Some(hit) => {
            fee.note_verify_hit(); // 只计数，不写审计（Logging_CS:188）
            let c = hit.counters;
            Json(json!({
                "wallet": wallet, "worker": worker, "port": port,
                "window_hours": 24, "window_start_ms": hit.window_start_ms,
                "triggered": true,
                "routed_user": c.routed_user, "routed_dev": c.routed_dev,
                "accepted_user": c.accepted_user, "accepted_dev": c.accepted_dev,
                "rejected": c.routed_rejected,
                "user_fee_bps_active": hit.user_fee_bps_active,
                "dev_state": hit.dev_state, "dev_effective_bps": hit.dev_effective_bps,
            }))
            .into_response()
        }
        // 端口合法但无该 (wallet,worker) 累加条目 / 无生效费率行 ⇒
        // 诚实空态（全零 + 未触发标记），保持 200 语义（T19-⑥）；
        // 未知 (wallet,worker) 也回此体——与「有端口无流量」同构，不泄露存在性。
        None => {
            fee.note_verify_hit();
            let has_fee = fee.port_has_active_fee(port).await;
            Json(json!({
                "wallet": wallet, "worker": worker, "port": port,
                "window_hours": 24, "triggered": has_fee,
                "not_triggered_reason": if has_fee {
                    serde_json::Value::Null
                } else {
                    json!("本端口未配置生效抽水费率（INV-1）")
                },
                "routed_user": 0, "routed_dev": 0,
                "accepted_user": 0, "accepted_dev": 0, "rejected": 0,
                "user_fee_bps_active": 0, "dev_state": "inactive", "dev_effective_bps": 0,
            }))
            .into_response()
        }
    }
}
