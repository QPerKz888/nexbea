//! Router 装配（§1.5 中间件顺序；§2.2 `#[cfg]` 分支注册——v1 的 Router 对象图中
//! 不存在 `/v1/fee-config`、`/api/nexbea/platform/*`、`/api/nexbea/auto/*`、
//! `/fee/verify`、`/api/nexbea/fee/disclosure`）。

use axum::middleware;
use axum::routing::{delete, get, post};
use axum::Router;

use crate::web::api::{ports, security, system, wallets};
use crate::web::{auth, embed, state::AppState};

pub fn build(state: AppState) -> Router {
    // —— 公开面（免 JWT）——
    let public = auth::public_routes()
        .route("/api/version", get(system::version))
        .route("/api/local/version", get(system::version));

    // —— 认证面：JwtVerify(+RoleGate+空闲窗+续期) → handler（§7.3 验证链）——
    let authed = Router::new()
        // 端口（§8.2 保名）
        .route("/api/ports", get(ports::list_ports))
        .route(
            "/api/port/{id}",
            get(ports::get_port)
                .put(ports::update_port)
                .delete(ports::delete_port),
        )
        .route("/api/port/new", post(ports::create_port))
        .route("/api/ports/import", post(ports::import_config))
        .route("/api/port/{id}/start", post(ports::start_port))
        .route("/api/port/{id}/stop", post(ports::stop_port))
        // 设备/钱包观测（v1 只读；workers M2=代理实时源）
        .route("/api/port/{id}/workers", get(ports::list_port_workers))
        .route("/api/port/{id}/wallets", get(ports::list_port_wallets))
        // 统计（§8.2 保名族；M2 实时源）
        .route("/api/stat/port/{id}", get(system::stat_port))
        // 系统
        .route("/api/u/i", get(system::instance_uuid))
        .route("/api/sys/info", get(system::sys_info))
        // 发行轨道旗标（M3 前端披露区块/平台 Tab 显隐的单点数据源；全构建存在）
        .route("/api/nexbea/info", get(system::nexbea_info))
        // 面板 TLS（§8.2 保名；M4.8 前只读+如实 400，见 system.rs 注释）
        .route("/api/web/tls", get(system::web_tls_get))
        .route("/api/web/tls/{flag}", post(system::web_tls_set))
        // 安全面（§8.3 security 组，M3.3：审计/导出/痕迹/参数/封禁——全构建注册，
        // 事件类型集合按构建变化；fee_*/auto_* 前缀事件仅对应构建产生）
        .route(
            "/api/nexbea/security/params",
            get(security::security_params),
        )
        .route("/api/nexbea/security/audit", get(security::audit_query))
        .route(
            "/api/nexbea/security/audit/export.csv",
            get(security::audit_export_csv),
        )
        .route(
            "/api/nexbea/security/login-attempts",
            get(security::login_attempts),
        )
        .route(
            "/api/nexbea/security/bans",
            get(security::bans_list).post(security::bans_add),
        )
        .route(
            "/api/nexbea/security/bans/{id}",
            delete(security::bans_delete),
        )
        // 会话
        .route("/api/_/logout", post(auth::logout))
        .route("/api/_/changepassword", post(auth::changepassword))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    use tower_http::trace::TraceLayer;
    public
        .merge(authed)
        .merge(wallet_routes())
        .merge(fee_public_routes())
        .fallback(embed::spa_fallback)
        .with_state(state)
        // §1.5 中间件顺序最外段（请求面 tracing；interaction_id 在 auth/audit 内逐请求生成）
        .layer(TraceLayer::new_for_http())
}

// ————— 钱包写面（§2.2 行为门；编译期分支）—————
// v1：路径存在但 GET-only ⇒ POST /api/wallet/new、PUT/DELETE /api/wallet/{id}
//     由 axum 方法集缺失给出 **405**（T2 v1 负样本）；
// v2：注册真实写路由（D13-E1 确认句在 handler 内强制）。

#[cfg(not(feature = "v2"))]
fn wallet_routes() -> Router<AppState> {
    wallets::v1_route_stub()
}

#[cfg(feature = "v2")]
fn wallet_routes() -> Router<AppState> {
    Router::new()
        .route("/api/wallet/new", post(wallets::wallet_new))
        .route(
            "/api/wallet/{id}",
            get(wallets::v1_wallet_readonly)
                .put(wallets::wallet_update)
                .delete(wallets::wallet_delete),
        )
}

// ————— fee 公开自证 + 披露（§8.3：v1 路由不注册 ⇒ 404，T2 v1 负样本）—————

#[cfg(not(feature = "v2"))]
fn fee_public_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "v2")]
fn fee_public_routes() -> Router<AppState> {
    Router::new()
        .route("/fee/verify", get(fee_verify_stub))
        .route("/api/nexbea/fee/disclosure", get(fee_disclosure_stub))
}

/// `/fee/verify` M1 stub：路由形状 + 精确匹配语义面（§8.3：格式错误与未知目标
/// 同构 404、无列表/无模糊——计数器实装与限流在 M4.1/T19）。
#[cfg(feature = "v2")]
async fn fee_verify_stub(
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let missing = ["wallet", "worker", "port"]
        .iter()
        .any(|k| !q.contains_key(*k));
    if missing {
        return crate::web::error::ApiError::not_found().into_response();
    }
    axum::Json(serde_json::json!({
        "wallet": q["wallet"], "worker": q["worker"], "port": q["port"],
        "window_hours": 24,
        "routed_user": 0, "routed_dev": 0, "accepted_user": 0, "accepted_dev": 0, "rejected": 0,
        "user_fee_bps_active": null, "dev_state": "inactive"
    }))
    .into_response()
}

/// 披露区块聚合 M1 stub（v2；真实聚合在 fee::disclosure，M4.1）。
#[cfg(feature = "v2")]
async fn fee_disclosure_stub(
    axum::extract::State(st): axum::extract::State<AppState>,
) -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "build_feature": crate::BUILD_FEATURE,
        "dev_fee_bps": crate::fee::accumulator::DEV_FEE_BPS,
        "ports": [],
        "instance": st.instance_id.to_string(),
    }))
}
