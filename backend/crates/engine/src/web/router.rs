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
        // 面板/矿机 wss 证书 CRUD（§8.2 cert 族，M4.8；审计 cert_change）
        .route(
            "/api/nexbea/cert",
            get(system::cert_list).post(system::cert_upload),
        )
        .route("/api/nexbea/cert/{name}", delete(system::cert_delete))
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
        // 告警 webhook（§8.2 warning 族去向，M4.8）
        .route(
            "/api/nexbea/security/webhook",
            get(security::webhook_get).post(security::webhook_set),
        )
        // TOTP 生命周期（§8.3 security 组；全构建=§7.2 #9「全部」列）
        .route(
            "/api/nexbea/security/totp/status",
            get(security::totp_status),
        )
        .route(
            "/api/nexbea/security/totp/setup",
            post(security::totp_setup),
        )
        .route(
            "/api/nexbea/security/totp/enable",
            post(security::totp_enable),
        )
        .route(
            "/api/nexbea/security/totp/disable",
            post(security::totp_disable),
        )
        .route(
            "/api/nexbea/security/totp/recovery",
            get(security::totp_recovery),
        )
        // 锁定态（§8.3 lockout 组；§7.2/D17 双入口面板腿：查询只读，
        // clear/lock 须当前口令+审计——远程推进的锁定不再只剩本机 CLI）
        .route(
            "/api/nexbea/security/lockout/{username}",
            get(security::lockout_get),
        )
        .route(
            "/api/nexbea/security/lockout/clear",
            post(security::lockout_clear),
        )
        .route(
            "/api/nexbea/security/lockout/lock",
            post(security::lockout_lock),
        )
        // §8.2 保名兼容子集（安全审查④：原版 §C 路径逐条保名——日志族/
        // 币种字典/聚合观测/系统盘/cert 族/本地配置重载 + 删除的 ratio 通道
        // 410 指路；实现在 web/api/legacy.rs，全构建无 feature 门控）
        .merge(crate::web::api::legacy::compat_routes())
        // 会话
        .route("/api/_/logout", post(auth::logout))
        .route("/api/_/changepassword", post(auth::changepassword))
        // 钱包写面（§8.2/§2.2：写路径=JWT+admin；**必须在 require_auth 层内**——
        // 安全审查修复：此前合入 public 链 ⇒ v2 写路由绕过 JWT，任何可触面板
        // 端口者可新建/篡改/删除生效费率行）。v1 行为门（POST⇒405）不受影响：
        // 方法集缺失仍由 MethodRouter 裁决（T2 断言携带合法 token，405 面不变）。
        .merge(wallet_routes())
        // fee 认证面（v2+；v1 空路由=T2 负样本 404）+ 桥面（v2+）+ 平台运营面（platform）
        .merge(fee_authed_routes())
        .merge(bridge_authed_routes())
        .merge(platform_authed_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    use tower_http::trace::TraceLayer;
    public
        .merge(authed)
        .merge(fee_public_routes())
        .merge(platform_public_routes())
        .fallback(embed::spa_fallback)
        .with_state(state)
        // §1.5 中间件顺序最外段（请求面 tracing；interaction_id 在 auth/audit 内逐请求生成）
        .layer(TraceLayer::new_for_http())
}

// ————— 平台面（§4.4/§4.5；仅 platform 构建注册——v1/v2 的 Router 对象图中
// 不存在 `/v1/*`、`/api/nexbea/platform/*`、`/api/nexbea/auto/*`，T2 快照负样本）—————

#[cfg(not(feature = "platform"))]
fn platform_public_routes() -> Router<AppState> {
    Router::new()
}
#[cfg(not(feature = "platform"))]
fn platform_authed_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "platform")]
fn platform_public_routes() -> Router<AppState> {
    crate::platform::api::public_routes()
}
#[cfg(feature = "platform")]
fn platform_authed_routes() -> Router<AppState> {
    Router::new()
        .merge(crate::platform::api::admin_routes())
        // auto 通道面板面（§8.3 auto 组；同 authed 组=JWT+admin 同源）
        .merge(crate::auto::api::admin_routes())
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

/// 公开面（免 JWT）：`/fee/verify`——仅 v2+ 注册；v1 Router 对象图不存在此路径。
#[cfg(not(feature = "v2"))]
fn fee_public_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "v2")]
fn fee_public_routes() -> Router<AppState> {
    Router::new().route("/fee/verify", get(crate::web::api::fee::verify))
}

/// 认证面：`/api/nexbea/fee/*`（§8.3 fee 组；v1 不注册 ⇒ 404，T2 负样本）。
#[cfg(not(feature = "v2"))]
fn fee_authed_routes() -> Router<AppState> {
    Router::new()
}

/// 桥面（§5.6/§8.3 bridge 组；v1 不注册 ⇒ 404，T2 负样本）。
#[cfg(not(feature = "v2"))]
fn bridge_authed_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "v2")]
fn bridge_authed_routes() -> Router<AppState> {
    crate::web::api::bridge::bridge_routes()
}

#[cfg(feature = "v2")]
fn fee_authed_routes() -> Router<AppState> {
    use crate::web::api::fee;
    Router::new()
        .route("/api/nexbea/fee/disclosure", get(fee::disclosure))
        .route("/api/nexbea/fee/config", get(fee::fee_config))
        .route("/api/nexbea/fee/ledger", get(fee::fee_ledger))
        .route("/api/nexbea/fee/repay", get(fee::repay_status))
        .route("/api/nexbea/fee/repay/pause", post(fee::repay_pause))
        .route("/api/nexbea/fee/repay/resume", post(fee::repay_resume))
}
