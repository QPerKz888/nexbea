//! 端口 CRUD/启停/import（§8.2 兼容路由 + §6.2-V5 运行期裁决 + §8.5 聚合方言）。

use axum::extract::{connect_info::ConnectInfo, Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::json;

use crate::audit::{AuditEvent, EventType, ResultKind};
use crate::config::legacy::{LegacyServer, PortSetting};
use crate::db::query::{servers as qservers, wallets as qwallets};
use crate::models::server::{PortAggregate, ServerPatch, ServerRow, PROTOCOL3_ERROR};
use crate::models::wallet::WalletWire;
use crate::web::error::{ApiError, ApiResult};
use crate::web::payload::JsonBody;
use crate::web::state::AppState;

/// `GET /api/ports` → `[{server, wallets, stat, setting}]`（§C:98 防腐层输入）。
pub async fn list_ports(State(st): State<AppState>) -> ApiResult<Json<Vec<PortAggregate>>> {
    let (servers, wallets_by_id) = st
        .db
        .send(move |conn| {
            let servers = qservers::list_servers(conn)?;
            let ids: Vec<String> = servers.iter().map(|s| s.id.clone()).collect();
            let wallets = qservers::list_wallets_for(conn, &ids)?;
            Ok((servers, wallets))
        })
        .await
        .map_err(ApiError::internal)?;

    let mut out = Vec::with_capacity(servers.len());
    for server in servers {
        let wallets = wallets_by_id
            .get(&server.id)
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(crate::models::wallet::WalletWire::from)
            .collect();
        let setting = setting_for(&st, server.port);
        out.push(PortAggregate {
            stat: st.stats.0.snapshot(&server.id),
            setting,
            server,
            wallets,
        });
    }
    Ok(Json(out))
}

fn setting_for(st: &AppState, port: i32) -> PortSetting {
    // PORT_SETTINGS 原样回显（D12 opaque 透传）；无条目时输出零值默认（面板兼容）。
    st.panel_settings
        .iter()
        .find(|s| s.port == port)
        .cloned()
        .unwrap_or(PortSetting {
            port,
            ..Default::default()
        })
}

pub async fn get_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<ServerRow>> {
    let row = st
        .db
        .send(move |conn| qservers::get_server(conn, &id))
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "port not found"))?;
    Ok(Json(row))
}

#[derive(serde::Deserialize, Default)]
pub struct NewPortReq {
    #[serde(default)]
    pub port: Option<i32>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub protocol: Option<i32>,
    #[serde(default)]
    pub limit_connections: Option<i32>,
    #[serde(default)]
    pub pool_address: Option<String>,
    #[serde(default)]
    pub pool_address2: Option<String>,
    #[serde(default)]
    pub connect_mode: Option<i32>,
    #[serde(default)]
    pub connect_mode2: Option<i32>,
    #[serde(default)]
    pub mode: Option<i32>,
    /// 原版 setting 方言键（et_mode=1=KENC 保存拒绝，§8.5）。
    #[serde(default)]
    pub et_mode: Option<i32>,
}

pub async fn create_port(
    State(st): State<AppState>,
    body: JsonBody<NewPortReq>,
) -> ApiResult<(StatusCode, Json<ServerRow>)> {
    let JsonBody(req) = body;
    let port = req.port.ok_or_else(|| ApiError::bad("port required"))?;
    if req.pool_address.as_deref().unwrap_or("").is_empty() {
        return Err(ApiError::bad("pool_address required"));
    }
    let protocol = req.protocol.unwrap_or(0);
    if protocol == 2 {
        return Err(ApiError::bad("rms removed"));
    }
    if req.et_mode == Some(1) {
        return Err(ApiError::bad("kenc removed"));
    }
    let mode = req.mode.unwrap_or(0);
    if mode == 2 {
        return Err(ApiError::bad("pool-unified-wallet mode removed"));
    }
    let id = uuid::Uuid::now_v7().to_string();
    let row = ServerRow {
        id: id.clone(),
        port,
        name: req.name,
        currency: req.currency,
        category: req.category,
        protocol,
        limit_connections: req.limit_connections.unwrap_or(20000),
        pool_address: req.pool_address,
        pool_address2: req.pool_address2,
        connect_mode: req.connect_mode.unwrap_or(0),
        connect_mode2: req.connect_mode2.unwrap_or(0),
        mode,
        status: 0,
        error: None,
        nc: 0,
        created_at: String::new(),
        updated_at: String::new(),
    };
    let inserted = st
        .db
        .send(move |conn| match qservers::insert_server(conn, &row) {
            Ok(()) => Ok(true),
            Err(e) if e.to_string().contains("UNIQUE") => Ok(false),
            Err(e) => Err(e),
        })
        .await
        .map_err(ApiError::internal)?;
    if !inserted {
        return Err(ApiError::new(StatusCode::CONFLICT, "port exists"));
    }
    let saved = st
        .db
        .send({
            let id = id.clone();
            move |conn| qservers::get_server(conn, &id)
        })
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::internal(anyhow::anyhow!("row vanished")))?;
    audit_simple(
        &st,
        EventType::PortCreate,
        ResultKind::Success,
        Some("server".into()),
        Some(id),
        json!({"after": saved.port}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(saved)))
}

pub async fn update_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
    body: JsonBody<ServerPatch>,
) -> ApiResult<Json<ServerRow>> {
    let JsonBody(patch) = body;
    if patch.protocol == Some(2) {
        return Err(ApiError::bad("rms removed"));
    }
    if patch.mode == Some(2) {
        return Err(ApiError::bad("pool-unified-wallet mode removed"));
    }
    let changed_identity = patch.port.is_some() || patch.protocol.is_some();
    let row_opt = st
        .db
        .send(move |conn: &mut rusqlite::Connection| {
            let cur = qservers::get_server(conn, &id)?.ok_or_else(|| anyhow::anyhow!("gone"))?;
            if changed_identity && cur.status != 0 {
                return Err(anyhow::anyhow!("RUNNING_GUARD"));
            }
            qservers::update_server(conn, &id, &patch)?;
            qservers::get_server(conn, &id)
        })
        .await
        .map_err(|e| {
            if e.to_string() == "RUNNING_GUARD" {
                // 改 port/protocol 需重启态（§8.2/§B5 status 热启停语义）
                ApiError::bad("stop the port before changing port/protocol")
            } else {
                ApiError::internal(e)
            }
        })?;
    let row = row_opt.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "port not found"))?;
    audit_simple(
        &st,
        EventType::PortUpdate,
        ResultKind::Success,
        Some("server".into()),
        Some(row.id.clone()),
        json!({"after": {"port": row.port, "protocol": row.protocol}}),
    )
    .await;
    Ok(Json(row))
}

pub async fn delete_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    if let Some(sup) = &st.proxy {
        sup.stop(&id).await;
    }
    let deleted = st
        .db
        .send({
            let id = id.clone();
            move |conn| qservers::delete_server(conn, &id)
        })
        .await
        .map_err(ApiError::internal)?;
    if !deleted {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "port not found"));
    }
    st.stats.0.remove(&id);
    audit_simple(
        &st,
        EventType::PortDelete,
        ResultKind::Success,
        Some("server".into()),
        Some(id),
        json!({}),
    )
    .await;
    Ok(Json(json!({ "message": "ok" })))
}

pub async fn start_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<ServerRow>> {
    let (row, started) = st
        .db
        .send(move |conn| {
            let cur = qservers::get_server(conn, &id)?.ok_or_else(|| anyhow::anyhow!("gone"))?;
            // §6.2-V5 运行期裁决：nginx 隧道监听（protocol=3）交付前不启动。
            if cur.is_nginx_tunnel() {
                return Ok((cur, false));
            }
            qservers::set_status(conn, &id, 2, None)?;
            let after = qservers::get_server(conn, &id)?.ok_or_else(|| anyhow::anyhow!("gone"))?;
            Ok((after, true))
        })
        .await
        .map_err(ApiError::internal)?;
    if !started {
        audit_simple(
            &st,
            EventType::PortUnsupportedProtocol,
            ResultKind::Denied,
            Some("server".into()),
            Some(row.id.clone()),
            json!({"protocol": 3, "error": PROTOCOL3_ERROR}),
        )
        .await;
        return Err(ApiError::bad(PROTOCOL3_ERROR));
    }
    // M2：热启动代理监听（§B5 status 热启停；bind 失败/缺证书 ⇒ error 列可见，
    // 不静默——面板与审计如实呈现，硬约束⑤同源原则）。
    if let Some(sup) = &st.proxy {
        let spec = match port_spec_for(
            &row,
            sup.cfg().reject_invalid_shares,
            sup.cfg().low_diff_check,
        ) {
            Ok(s) => s,
            Err(e) => {
                let st2 = st.clone();
                let id2 = row.id.clone();
                let msg = e.message.clone();
                let _ = st2
                    .db
                    .send(move |conn| qservers::set_status(conn, &id2, 0, Some(&msg)))
                    .await;
                return Err(e);
            }
        };
        if let Err(e) = sup.start(spec).await {
            let msg = format!("port start failed: {e}");
            let id2 = row.id.clone();
            let _ = st
                .db
                .send(move |conn| qservers::set_status(conn, &id2, 0, Some(&msg)))
                .await;
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "port start failed",
            ));
        }
    }
    audit_simple(
        &st,
        EventType::PortStart,
        ResultKind::Success,
        Some("server".into()),
        Some(row.id.clone()),
        json!({}),
    )
    .await;
    Ok(Json(row))
}

pub async fn stop_port(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<ServerRow>> {
    if let Some(sup) = &st.proxy {
        sup.stop(&id).await;
    }
    let ok = st
        .db
        .send({
            let id = id.clone();
            move |conn| qservers::set_status(conn, &id, 0, None)
        })
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "port not found"));
    }
    let row = st
        .db
        .send({
            let id = id.clone();
            move |conn| qservers::get_server(conn, &id)
        })
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "port not found"))?;
    audit_simple(
        &st,
        EventType::PortStop,
        ResultKind::Success,
        Some("server".into()),
        Some(id),
        json!({}),
    )
    .await;
    Ok(Json(row))
}

/// `GET /api/port/{id}/wallets`（v1 只读观测视图，§8.2/§2.2）。
pub async fn list_port_wallets(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<WalletWire>>> {
    let rows = st
        .db
        .send(move |conn| qservers::list_wallets_for(conn, std::slice::from_ref(&id)))
        .await
        .map_err(ApiError::internal)?;
    let wallets = rows.values().flatten().cloned().collect::<Vec<_>>();
    // 仅返回该端口的钱包（list_wallets_for 以 server_id 过滤，values 即该端口）
    Ok(Json(wallets.iter().map(WalletWire::from).collect()))
}

/// `GET /api/port/{id}/workers`（§8.5 workers 方言；M2 起为代理平面实时观测源，
/// 无会话=空数组。本地拦截数经 `fail`/`port_diagnostics` 双口径可指认）。
pub async fn list_port_workers(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Json<Vec<crate::models::stats::WorkerWire>> {
    Json(st.stats.0.workers_of(&id))
}

/// `POST /api/ports/import`（参数表 #14 每 IP 5/min；body = port-config.json
/// 或 wallet-config.json 数组，按首元素键分类，§8.2 同路径导入载体）。
pub async fn import_config(
    State(st): State<AppState>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    body: JsonBody<Vec<serde_json::Value>>,
) -> ApiResult<Json<serde_json::Value>> {
    let ip = peer.ip().to_string();
    if let Err(deny) = st.import_gate.check(&ip) {
        return Err(ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            deny.retry_after_secs,
        ));
    }
    let JsonBody(items) = body;
    let is_wallet = items
        .first()
        .is_some_and(|v| v.get("server_id").is_some() && v.get("port").is_none());

    if is_wallet {
        let wallets: Vec<crate::config::legacy::LegacyWallet> =
            serde_json::from_value(serde_json::Value::Array(items))
                .map_err(|e| ApiError::bad(format!("wallet config parse: {e}")))?;
        let plan = crate::config::legacy::plan_wallet_import(&wallets);
        let notes_count = plan
            .notes
            .iter()
            .filter(|(_, d)| d.starts_with("fee_row_disabled"))
            .count();
        let count = plan.rows.len();
        st.db
            .send(move |conn| {
                for w in &plan.rows {
                    qwallets::upsert_wallet(conn, w)?;
                }
                for (m, d) in &plan.notes {
                    qwallets::insert_migration_note(conn, m, d)?;
                }
                Ok(())
            })
            .await
            .map_err(ApiError::internal)?;
        audit_simple(
            &st,
            EventType::ConfigImport,
            ResultKind::Success,
            Some("wallet-config".into()),
            None,
            json!({"imported": count, "notes": notes_count}),
        )
        .await;
        Ok(Json(
            json!({ "imported_wallets": count, "disabled_fee_rows": notes_count }),
        ))
    } else {
        let servers: Vec<LegacyServer> = serde_json::from_value(serde_json::Value::Array(items))
            .map_err(|e| ApiError::bad(format!("port config parse: {e}")))?;
        let total = servers.len();
        let report = st
            .db
            .send(move |conn| qservers::upsert_servers(conn, &servers))
            .await
            .map_err(ApiError::internal)?;
        audit_simple(
            &st,
            EventType::ConfigImport,
            ResultKind::Success,
            Some("port-config".into()),
            None,
            json!({"imported": report.imported, "skipped": report.skipped_port_conflict}),
        )
        .await;
        Ok(Json(
            json!({ "imported_ports": report.imported, "skipped": total - report.imported }),
        ))
    }
}

async fn audit_simple(
    st: &AppState,
    event: EventType,
    result: ResultKind,
    target_type: Option<String>,
    target_id: Option<String>,
    diff: serde_json::Value,
) {
    let mut e = AuditEvent::new(st.now_ms(), uuid::Uuid::now_v7().to_string(), event, result);
    e.target_type = target_type;
    e.target_id = target_id;
    e.diff_after = Some(crate::audit::diff::redacted_json(&diff));
    st.audit.emit(e).await;
}

/// 装配层公共入口（app.rs 启动编排）：解析失败=None（调用方写 error 列）。
pub fn port_spec_for_public(
    row: &ServerRow,
    reject_invalid_shares: bool,
    low_diff_check: bool,
) -> Option<std::sync::Arc<crate::proxy::PortSpec>> {
    port_spec_for(row, reject_invalid_shares, low_diff_check).ok()
}

/// `servers` 行 → 代理平面启动输入（§7.5/蓝本 §2.2；connect_mode=1 ⇒ 池侧 TLS，
/// connect_mode2 同理=备用不同协议语义，docs §B4）。
pub(crate) fn port_spec_for(
    row: &ServerRow,
    reject_invalid_shares: bool,
    low_diff_check: bool,
) -> ApiResult<std::sync::Arc<crate::proxy::PortSpec>> {
    use crate::proxy::PortSpec;
    let primary = row.pool_address.clone().unwrap_or_default();
    if primary.trim().is_empty() {
        return Err(ApiError::bad("pool_address empty; port not startable"));
    }
    Ok(std::sync::Arc::new(PortSpec {
        server_id: std::sync::Arc::from(row.id.as_str()),
        port: row.port.max(0) as u16,
        protocol: row.protocol,
        limit_connections: row.limit_connections.max(1) as u32,
        pool_primary: primary,
        primary_tls: row.connect_mode == 1,
        pool_backup: row.pool_address2.clone().filter(|s| !s.trim().is_empty()),
        backup_tls: row.connect_mode2 == 1,
        reject_invalid_shares,
        low_diff_check,
    }))
}
