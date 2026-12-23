//! `/api/nexbea/auto/*` 面板面（§8.3 auto 组；仅 platform 注册=T2 负样本；
//! JWT+admin 由 `web/auth.rs::require_auth` 统一把关）。
//!
//! 写路径审计：`auto_listener_create/update/start/stop`（§5.1）；路由 CRUD
//! 走通用 `ConfigChange` 族之外的最小闭环——路由写=调度变更，审计复用
//! `auto_listener_update`（target=listener_id，reason 记 route 变更摘要）。
//!
//! 明示门（§5.5）：监听器**创建**必须携带 `disclosure_ack=true`（「已阅读并
//! 公开 §5.2.1 剥离语义」勾选），缺失/为假 ⇒ 422 不落库。

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use serde::Deserialize;
use serde_json::json;

use super::{mask_wallet, routes, AutoRuntime};
use crate::platform::validator;
use crate::web::error::{ApiError, ApiResult};
use crate::web::state::AppState;

pub fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/api/nexbea/auto/status", get(status))
        .route(
            "/api/nexbea/auto/listeners",
            get(listeners_list).post(listener_create),
        )
        .route(
            "/api/nexbea/auto/listeners/{id}",
            get(listener_get)
                .put(listener_update)
                .delete(listener_delete),
        )
        .route(
            "/api/nexbea/auto/listeners/{id}/start",
            post(listener_start),
        )
        .route("/api/nexbea/auto/listeners/{id}/stop", post(listener_stop))
        .route(
            "/api/nexbea/auto/routes",
            get(routes_list).post(route_create),
        )
        .route(
            "/api/nexbea/auto/routes/{id}",
            axum::routing::put(route_update).delete(route_delete),
        )
        .route("/api/nexbea/auto/routes/{id}/enable", post(route_enable))
        .route("/api/nexbea/auto/routes/{id}/disable", post(route_disable))
}

fn auto_of(st: &AppState) -> ApiResult<&std::sync::Arc<AutoRuntime>> {
    st.auto.as_ref().ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::NOT_FOUND,
            "auto runtime not assembled",
        )
    })
}

// —————————————————— 状态 ——————————————————

async fn status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(auto_of(&st)?.status_json().await))
}

// —————————————————— 监听器 ——————————————————

#[derive(Debug, Deserialize)]
struct ListenerBody {
    id: String,
    bind: String,
    #[serde(default = "default_transport")]
    transport: String,
    #[serde(default)]
    default_coin: Option<String>,
    #[serde(default = "default_fee_bps")]
    fee_bps: i64,
    #[serde(default)]
    fee_wallet: Option<String>,
    #[serde(default = "default_max_conn")]
    max_connections: i64,
    /// §5.5 强制勾选门（创建路径）。
    #[serde(default)]
    disclosure_ack: bool,
}

fn default_transport() -> String {
    "tcp".into()
}
fn default_fee_bps() -> i64 {
    30
}
fn default_max_conn() -> i64 {
    65535
}

fn norm_id(id: &str) -> ApiResult<String> {
    let id = id.trim().to_string();
    let ok = !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(id)
    } else {
        Err(ApiError::bad("listener id must be [a-z0-9_-]{1,32}"))
    }
}

fn norm_coin(s: &str) -> Option<String> {
    let c = s.trim().to_ascii_uppercase();
    (!c.is_empty() && c.len() <= 12 && c.chars().all(|ch| ch.is_ascii_alphanumeric())).then_some(c)
}

/// 托管费钱包校验：default_coin 在 fee_config 有条目 ⇒ 用该币种类别校验器；
/// 否则做**多形态探针**（EVM∨bech32(BTC/LTC)∨base58(LTC/RVN)∨other 目录，
/// 任一形态完整通过即接受）——宁拒不错：钱包写错=收益静默丢失（不可逆），
/// 拒保存可重试。
fn validate_hosting_wallet(st: &AppState, wallet: &str, coin: Option<&str>) -> ApiResult<()> {
    let wallet = wallet.trim();
    if wallet.is_empty() {
        return Err(ApiError::bad("fee_wallet required when fee_bps > 0"));
    }
    if let Some(p) = &st.platform {
        if let Some(sym) = coin {
            if let Some(entry) = p.current().coins.get(sym) {
                let mut out = Vec::new();
                validator::validate_wallet(sym, entry.category, wallet, "fee_wallet", &mut out);
                if let Some(issue) = out.into_iter().find(|i| i.error) {
                    return Err(ApiError::new_json(
                        axum::http::StatusCode::BAD_REQUEST,
                        json!({"message": issue.message, "issues": [issue]}),
                    ));
                }
                return Ok(());
            }
        }
    }
    if wallet_any_form_ok(wallet) {
        return Ok(());
    }
    Err(ApiError::new(
        axum::http::StatusCode::BAD_REQUEST,
        "fee_wallet 地址形态不被任何已知币种校验器接受（EVM/bech32/base58/other 全不过）",
    ))
}

/// 多形态探针（顺序尝试；任一类别零 error 级问题 ⇒ 通过）。
fn wallet_any_form_ok(wallet: &str) -> bool {
    use crate::platform::config_file::CoinCategory as C;
    for (coin, cat) in [
        ("ETH", C::Evm),
        ("BTC", C::Bech32),
        ("LTC", C::Bech32),
        ("LTC", C::Base58),
        ("RVN", C::Base58),
        ("XMR", C::Other),
    ] {
        let mut out = Vec::new();
        validator::validate_wallet(coin, cat, wallet, "fee_wallet", &mut out);
        if !out.iter().any(|i| i.error) {
            return true;
        }
    }
    false
}

fn check_listener_fields(b: &ListenerBody) -> ApiResult<()> {
    if b.bind.parse::<std::net::SocketAddr>().is_err() {
        return Err(ApiError::bad("bind must be IP:PORT (e.g. 0.0.0.0:21111)"));
    }
    if b.transport != "tcp" && b.transport != "wss" {
        return Err(ApiError::bad("transport must be tcp|wss"));
    }
    if b.fee_bps < 0 || b.fee_bps > 2000 {
        // 档位上界=MAX_TOTAL_BPS（§3.3 累加器设计域）
        return Err(ApiError::bad("fee_bps must be within 0..=2000"));
    }
    if b.max_connections < 1 || b.max_connections > 1_000_000 {
        return Err(ApiError::bad("max_connections must be within 1..=1000000"));
    }
    if let Some(dc) = &b.default_coin {
        if norm_coin(dc).is_none() {
            return Err(ApiError::bad("default_coin must be [A-Z0-9]{1,12}"));
        }
    }
    Ok(())
}

async fn listeners_list(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    let rows = rt.listeners().await.map_err(ApiError::internal)?;
    let out: Vec<_> = rows
        .into_iter()
        .map(|(d, state, last_error)| {
            json!({
                "id": d.id, "bind": d.bind, "transport": d.transport,
                "default_coin": d.default_coin, "fee_bps": d.fee_bps,
                "fee_wallet": mask_wallet(d.fee_wallet.as_deref()),
                "max_connections": d.max_connections,
                "desired_enabled": d.desired_enabled, "state": state,
                "last_error": last_error,
            })
        })
        .collect();
    Ok(Json(json!({ "listeners": out })))
}

async fn listener_get(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    let d = rt
        .listener_def(&id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(json!({
        "id": d.id, "bind": d.bind, "transport": d.transport,
        "default_coin": d.default_coin, "fee_bps": d.fee_bps,
        "fee_wallet": mask_wallet(d.fee_wallet.as_deref()),
        "max_connections": d.max_connections, "desired_enabled": d.desired_enabled,
    })))
}

async fn listener_create(
    State(st): State<AppState>,
    Json(b): Json<ListenerBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    // §5.5 明示门：未勾选披露确认 ⇒ 422（先于一切校验：勾选是合规前提）
    if !b.disclosure_ack {
        return Err(ApiError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "必须先勾选「已阅读并公开 §5.2.1 剥离语义」（hosting-onboarding）",
        ));
    }
    let id = norm_id(&b.id)?;
    check_listener_fields(&b)?;
    if b.fee_bps > 0 {
        validate_hosting_wallet(
            &st,
            b.fee_wallet.as_deref().unwrap_or(""),
            b.default_coin.as_deref().and_then(norm_coin).as_deref(),
        )?;
    }
    let def = super::ListenerDef {
        id: id.clone(),
        bind: b.bind.clone(),
        transport: b.transport.clone(),
        default_coin: b.default_coin.clone().and_then(|c| norm_coin(&c)),
        fee_bps: b.fee_bps,
        fee_wallet: b.fee_wallet.clone().map(|w| w.trim().to_string()),
        max_connections: b.max_connections,
        desired_enabled: false,
    };
    if rt.insert_listener(&def).await.map_err(ApiError::internal)? {
        return Err(ApiError::bad(format!("listener {id} already exists")));
    }
    let mut e = crate::audit::AuditEvent::new(
        rt.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::AutoListenerCreate,
        crate::audit::ResultKind::Success,
    );
    e.target_type = Some("auto_listener".into());
    e.target_id = Some(id.clone());
    e.diff_after = Some(
        json!({"bind": b.bind, "transport": b.transport, "default_coin": def.default_coin,
                "fee_bps": b.fee_bps, "fee_wallet": def.fee_wallet,
                "max_connections": b.max_connections})
        .to_string(),
    );
    e.severity = crate::audit::Severity::High;
    rt.deps.audit.emit(e).await;
    rt.refresh_coins().await;
    Ok(Json(json!({"ok": true, "id": id, "state": "stopped",
        "note": "create 后默认 stopped；显式 start 才收流（§5.1）"})))
}

async fn listener_update(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(b): Json<ListenerBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    let id = norm_id(&id)?;
    if !b.id.trim().is_empty() && b.id.trim() != id.as_str() {
        return Err(ApiError::bad("body id mismatch path id"));
    }
    check_listener_fields(&b)?;
    if b.fee_bps > 0 {
        validate_hosting_wallet(
            &st,
            b.fee_wallet.as_deref().unwrap_or(""),
            b.default_coin.as_deref().and_then(norm_coin).as_deref(),
        )?;
    }
    let def = super::ListenerDef {
        id: id.clone(),
        bind: b.bind.clone(),
        transport: b.transport.clone(),
        default_coin: b.default_coin.clone().and_then(|c| norm_coin(&c)),
        fee_bps: b.fee_bps,
        fee_wallet: b.fee_wallet.clone().map(|w| w.trim().to_string()),
        max_connections: b.max_connections,
        desired_enabled: false,
    };
    rt.upsert_listener(&def, true)
        .await
        .map_err(|_| ApiError::not_found())?;
    let running = rt.is_running(&id);
    let mut e = crate::audit::AuditEvent::new(
        rt.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::AutoListenerUpdate,
        crate::audit::ResultKind::Success,
    );
    e.target_type = Some("auto_listener".into());
    e.target_id = Some(id.clone());
    e.diff_after = Some(
        json!({"bind": b.bind, "transport": b.transport, "fee_bps": b.fee_bps,
                "fee_wallet": def.fee_wallet, "running": running})
        .to_string(),
    );
    e.severity = crate::audit::Severity::High;
    rt.deps.audit.emit(e).await;
    rt.refresh_coins().await;
    Ok(Json(json!({"ok": true, "restart_required": running,
        "note": if running {"运行中实例使用启动时定义快照；改 bind/费率需 stop+start 生效"} else {"未运行，下次 start 即新定义"}})))
}

async fn listener_delete(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    if !rt.delete_listener(&id).await.map_err(ApiError::internal)? {
        return Err(ApiError::not_found());
    }
    let mut e = crate::audit::AuditEvent::new(
        rt.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::AutoListenerStop,
        crate::audit::ResultKind::Success,
    );
    e.target_type = Some("auto_listener".into());
    e.target_id = Some(id.clone());
    e.reason = Some("listener deleted".into());
    e.severity = crate::audit::Severity::High;
    rt.deps.audit.emit(e).await;
    Ok(Json(json!({"ok": true})))
}

async fn listener_start(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    match rt.start(&id).await {
        Ok(addr) => {
            rt.set_desired(&id, true)
                .await
                .map_err(ApiError::internal)?;
            Ok(Json(
                json!({"ok": true, "addr": addr.to_string(), "state": "listening"}),
            ))
        }
        Err(e) => {
            // Failed{error} 面板可见（start 路由内已审计 auto_listener_start fail）
            Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                format!("start failed: {e}"),
            ))
        }
    }
}

async fn listener_stop(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    if rt
        .listener_def(&id)
        .await
        .map_err(ApiError::internal)?
        .is_none()
    {
        return Err(ApiError::not_found());
    }
    let was = rt.stop(&id).await;
    rt.set_desired(&id, false)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(
        json!({"ok": true, "was_running": was, "state": "draining"}),
    ))
}

// —————————————————— 调度路由 ——————————————————

#[derive(Debug, Deserialize)]
struct RouteBody {
    listener_id: String,
    coin: String,
    pool_address: String,
    #[serde(default)]
    pool_protocol: i64,
    #[serde(default)]
    pool_fee_bps: i64,
    #[serde(default = "default_priority")]
    priority: i64,
}

fn default_priority() -> i64 {
    100
}

#[derive(Debug, Deserialize)]
struct RouteUpdateBody {
    pool_address: String,
    #[serde(default)]
    pool_protocol: i64,
    #[serde(default)]
    pool_fee_bps: i64,
    #[serde(default = "default_priority")]
    priority: i64,
}

async fn routes_list(
    State(st): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let rt = auto_of(&st)?.clone();
    let lid = q.get("listener").cloned();
    let rows = rt
        .db()
        .send(move |conn| routes::list_all(conn, lid.as_deref()))
        .await
        .map_err(ApiError::internal)?;
    // 前端契约（AutoChannelsView）：裸数组 {listener,coin,pool,score}
    let out: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id, "listener": r.listener_id, "coin": r.coin,
                "pool": r.pool_address, "pool_protocol": r.pool_protocol,
                "pool_fee_bps": r.pool_fee_bps, "priority": r.priority,
                "enabled": r.enabled, "latency_ms": r.latency_ms,
                "accept_ewma": r.accept_ewma,
                "score": r.score.map(|s| (s * 10.0).round() / 10.0),
                "state": r.state,
            })
        })
        .collect();
    Ok(Json(out))
}

async fn route_create(
    State(st): State<AppState>,
    Json(b): Json<RouteBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    let lid = norm_id(&b.listener_id)?;
    if rt
        .listener_def(&lid)
        .await
        .map_err(ApiError::internal)?
        .is_none()
    {
        return Err(ApiError::bad("unknown listener_id"));
    }
    let coin = norm_coin(&b.coin).ok_or_else(|| ApiError::bad("coin must be [A-Z0-9]{1,12}"))?;
    if b.pool_protocol != 0 && b.pool_protocol != 1 {
        return Err(ApiError::bad("pool_protocol must be 0(tcp)|1(ssl)"));
    }
    if b.pool_fee_bps < 0 || b.pool_fee_bps > 2000 {
        return Err(ApiError::bad("pool_fee_bps must be within 0..=2000"));
    }
    let pool = validator::validate_pool(&b.pool_address).ok_or_else(|| {
        ApiError::new_json(
            axum::http::StatusCode::BAD_REQUEST,
            json!({"message": "pool_address invalid", "issues": [{"field":"pool_address","code":"pool_invalid","message":"expect host:port / stratum+tcp://host:port / stratum+ssl://host:port","error":true}]}),
        )
    })?;
    let w = rt.tuning.weights;
    let now = rt.now_ms();
    let lid2 = lid.clone();
    let pool2 = pool.clone();
    let res = rt
        .db()
        .send(move |conn| {
            routes::insert(
                conn,
                &lid2,
                &coin,
                &pool2,
                b.pool_protocol,
                b.pool_fee_bps,
                b.priority,
                &w,
                now,
            )
        })
        .await;
    let pool_resp = pool.clone();
    let id = match res {
        Ok(v) => v,
        Err(e) if e.to_string().contains("UNIQUE") => {
            return Err(ApiError::bad(
                "route already exists for (listener, coin, pool)",
            ))
        }
        Err(e) => return Err(ApiError::internal(e)),
    };
    rt.refresh_coins().await;
    Ok(Json(json!({"ok": true, "id": id, "pool": pool_resp})))
}

async fn route_update(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<RouteUpdateBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    if b.pool_protocol != 0 && b.pool_protocol != 1 {
        return Err(ApiError::bad("pool_protocol must be 0(tcp)|1(ssl)"));
    }
    let pool = validator::validate_pool(&b.pool_address)
        .ok_or_else(|| ApiError::bad("pool_address invalid"))?;
    let w = rt.tuning.weights;
    let now = rt.now_ms();
    let ok = rt
        .db()
        .send(move |conn| {
            routes::update(
                conn,
                id,
                &pool,
                b.pool_protocol,
                b.pool_fee_bps,
                b.priority,
                &w,
                now,
            )
        })
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(ApiError::not_found());
    }
    rt.refresh_coins().await;
    Ok(Json(json!({"ok": true})))
}

async fn route_delete(
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = auto_of(&st)?.clone();
    let ok = rt
        .db()
        .send(move |conn| routes::remove(conn, id))
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(ApiError::not_found());
    }
    rt.refresh_coins().await;
    Ok(Json(json!({"ok": true})))
}

async fn route_set_enabled(st: &AppState, id: i64, en: bool) -> ApiResult<serde_json::Value> {
    let rt = auto_of(st)?.clone();
    let now = rt.now_ms();
    let ok = rt
        .db()
        .send(move |conn| routes::set_enabled(conn, id, en, now))
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(ApiError::not_found());
    }
    Ok(json!({"ok": true, "enabled": en}))
}

async fn route_enable(
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(route_set_enabled(&st, id, true).await?))
}
async fn route_disable(
    State(st): State<AppState>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(route_set_enabled(&st, id, false).await?))
}
