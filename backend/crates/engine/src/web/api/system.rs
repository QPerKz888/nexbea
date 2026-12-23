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
    // mut 仅 platform 构建需要（下方 cfg(platform) 追加 v["auto"]）；
    // bridge 模式追加 v["bridge"] 快照（§5.6 面板可见性，v2+）。
    #[allow(unused_mut)]
    let mut v = json!({
        "instance": st.instance_id.to_string(),
        "build_feature": crate::BUILD_FEATURE,
        "mode": st.run_mode,
        "guards": st.stats.0.guards.snapshot(),
        "proxy_running": running,
        "ports": ports,
    });
    // §5.2 规则 5：coin_unresolved 等防护动作进 /sys/info 大盘（任务安全输入；
    // 仅 platform 构建存在 auto 面——v1/v2 输出零键增，T2 方言负样本不受扰）
    #[cfg(feature = "platform")]
    if let Some(auto) = &st.auto {
        v["auto"] = json!({ "counters": auto.counters.snapshot() });
    }
    // §5.6：bridge 模式大盘键增（仅 mode=bridge 时 bridge 运行态 Some ⇒
    // engine/platform 输出零键增=T2 方言负样本不受扰）。完整面见
    // /api/nexbea/bridge/status。
    #[cfg(feature = "v2")]
    if let Some(br) = &st.bridge {
        use std::sync::atomic::Ordering as O;
        v["bridge"] = json!({
            "lan_conns": br.live.load(O::Relaxed),
            "tunnel": br.tunnel.snapshot(),
            "inflight": br.inflight.snapshot(),
            "rejected_offline": br.rejected_offline.load(O::Relaxed),
            "rejected_max": br.rejected_max.load(O::Relaxed),
        });
    }
    Json(v)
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
pub async fn web_tls_get(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    // enabled 实时读 DB（面板刚改过开关、进程未重启也要如实回显新配置位）。
    let db = st.db.clone();
    let enabled = db
        .send(move |conn| crate::db::query::settings::web_tls_effective(conn, false))
        .await
        .unwrap_or(st.panel_tls_enabled);
    let has_cert = st
        .db
        .send(|conn| crate::db::query::servers::get_first_cert(conn))
        .await
        .ok()
        .flatten()
        .is_some();
    let message = if st.panel_tls_active {
        "panel is serving over TLS (rustls)"
    } else if enabled && !has_cert {
        "web TLS 已启用但 certs 表无可用证书 ⇒ 当前 HTTP（先 POST /api/nexbea/cert 上传）"
    } else if enabled && has_cert {
        "web TLS 配置已保存：重启面板后生效（本进程仍以 HTTP 服务）"
    } else {
        "web TLS 关闭：面板以 HTTP 服务"
    };
    Ok(Json(json!({
        "enabled": enabled,
        "active": st.panel_tls_active,
        "cert_present": has_cert,
        "message": message,
    })))
}

/// `POST /api/web/tls/{flag}`（§8.2 保名；M4.8）：持久化到 panel_settings
/// （V19；引擎从不回写 proxy.toml）+ 审计 `web_tls_change`。**监听器切换
/// 重启生效**（响应如实标注 restart_required）。
pub async fn web_tls_set(
    State(st): State<AppState>,
    axum::extract::Path(flag): axum::extract::Path<String>,
    axum::Extension(u): axum::Extension<crate::web::auth::AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    if flag != "0" && flag != "1" {
        return Err(crate::web::error::ApiError::bad("flag must be 0 or 1"));
    }
    let now = st.now_ms();
    let db = st.db.clone();
    let f = flag.clone();
    let want = flag == "1";
    db.send(move |conn| crate::db::query::settings::put(conn, "web_tls", &f, now))
        .await
        .map_err(crate::web::error::ApiError::internal)?;
    let mut e = crate::audit::AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::WebTlsChange,
        crate::audit::ResultKind::Success,
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("panel_tls".into());
    e.diff_after = Some(json!({"web_tls": want}).to_string());
    e.severity = crate::audit::Severity::Medium;
    st.audit.emit(e).await;
    Ok(Json(json!({
        "ok": true,
        "enabled": want,
        "restart_required": want != st.panel_tls_active,
    })))
}

// —————————————————————————————— 面板/矿机 wss 证书（§8.2 cert 族，M4.8）——————————————————————————————

#[derive(Debug, Default, serde::Deserialize)]
pub struct CertBody {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub pem: String,
    #[serde(default)]
    pub key: String,
}

/// `POST /api/nexbea/cert`：上传/替换证书（rustls 实解析验证后才入库=坏证书
/// 拒之门外；key/pem 内容**永不**进审计，只落名称+DER 指纹）。
pub async fn cert_upload(
    State(st): State<AppState>,
    axum::Extension(u): axum::Extension<crate::web::auth::AuthedUser>,
    body: crate::web::payload::JsonBody<CertBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let b = body.0;
    let name = b.name.trim().to_lowercase();
    if name.is_empty()
        || name.len() > 32
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(crate::web::error::ApiError::bad(
            "name 需 [a-z0-9._-]{1,32}",
        ));
    }
    if let Err(e) =
        crate::proxy::connection::miner_server_config(b.pem.as_bytes(), b.key.as_bytes())
    {
        return Err(crate::web::error::ApiError::bad(format!(
            "证书/私钥校验失败: {e}"
        )));
    }
    let fp = cert_fingerprint(&b.pem);
    let now = st.now_ms();
    let (n, pem, key) = (name.clone(), b.pem.clone(), b.key.clone());
    st.db
        .send(move |conn| crate::db::query::servers::upsert_cert(conn, &n, &pem, &key, now))
        .await
        .map_err(crate::web::error::ApiError::internal)?;
    let mut e = crate::audit::AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::CertChange,
        crate::audit::ResultKind::Success,
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("cert".into());
    e.target_id = Some(name.clone());
    e.diff_after = Some(json!({"action": "upsert", "fingerprint": fp}).to_string());
    e.severity = crate::audit::Severity::Medium;
    st.audit.emit(e).await;
    Ok(Json(json!({"ok": true, "name": name, "fingerprint": fp})))
}

/// `GET /api/nexbea/cert`：清单（名称/更新时间/指纹；pem/key 不出库面）。
pub async fn cert_list(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rows = st
        .db
        .send(|conn| crate::db::query::servers::list_certs(conn))
        .await
        .map_err(crate::web::error::ApiError::internal)?;
    Ok(Json(json!({"certs": rows})))
}

/// `DELETE /api/nexbea/cert/{name}`。
pub async fn cert_delete(
    State(st): State<AppState>,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::Extension(u): axum::Extension<crate::web::auth::AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let n = name.clone();
    let hit = st
        .db
        .send(move |conn| crate::db::query::servers::delete_cert(conn, &n))
        .await
        .map_err(crate::web::error::ApiError::internal)?;
    if !hit {
        return Err(crate::web::error::ApiError::not_found());
    }
    let mut e = crate::audit::AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::CertChange,
        crate::audit::ResultKind::Success,
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("cert".into());
    e.target_id = Some(name.clone());
    e.diff_after = Some(json!({"action": "delete"}).to_string());
    e.severity = crate::audit::Severity::Medium;
    st.audit.emit(e).await;
    Ok(Json(json!({"ok": true})))
}

/// 证书 DER 的 SHA-256 前 12 hex（展示用指纹；pem/key 内容零外泄）。
fn cert_fingerprint(pem: &str) -> String {
    use sha2::Digest as _;
    match rustls_pemfile::certs(&mut std::io::Cursor::new(pem)).next() {
        Some(Ok(der)) => {
            let d = sha2::Sha256::digest(der.as_ref());
            d.iter().take(6).map(|b| format!("{b:02x}")).collect()
        }
        _ => String::new(),
    }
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
