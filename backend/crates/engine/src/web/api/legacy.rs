//! §8.2 原版 §C 兼容子集的**保名缺口补全**（安全审查④；「门控=全部」族）。
//!
//! 原则：每条路由要么给出**真实数据源**（stats 实时表 / DB / 日志环 /
//! sysinfo / 本机文件），要么如实标注不支持（501 + 指路 message），**绝不
//! 返回假成功**。已按 §8.2「明确不实现」删除的隐蔽 ratio 通道 → 410 +
//! 指路 message（评审复测原为 405/404 无指引）。
//!
//! 与既有 handler 的关系：cert 族 GET/POST 直接复用 `system::cert_*`（同一
//! certs 表、同一 `cert_change` 审计）；其余为本文件新增薄适配层。全部挂
//! 已认证面（JWT+admin，§8.1-2），全构建注册（无 feature 门控）。

use std::sync::OnceLock;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{AuditEvent, EventType, ResultKind};
use crate::db::query::{servers as qservers, settings as qsettings};
use crate::web::api::system;
use crate::web::auth::AuthedUser;
use crate::web::error::{ApiError, ApiResult};
use crate::web::logs;
use crate::web::state::AppState;

/// 装配（router.rs `authed` 组 merge；§8.2 表逐条）。
pub fn compat_routes() -> Router<AppState> {
    Router::new()
        // —— 日志族（docs §A5 TermCon 伪终端数据源；实体=进程日志环 web/logs.rs）
        .route("/api/running/log", get(running_log))
        .route("/api/error/log", get(error_log))
        .route("/api/request/log", get(request_log))
        .route("/api/worker/{id}/error/log", get(worker_error_log))
        // —— 币种字典（路由守卫全局依赖 §A2）
        .route("/api/currency/config", get(currency_config))
        // —— web 监听重启（§8.2 保名；进程内 rebind 不支持 ⇒ 如实 501）
        .route("/api/web/port/restart", post(web_port_restart))
        // —— 钱包聚合观测（v1 只读面同构，§8.2「地址空行过滤」由 WalletWire 原样）
        .route("/api/g/wallet/list", get(g_wallet_list))
        .route("/api/g/wallets/{collect}", get(g_wallets_collect))
        .route("/api/port/{id}/wallet/collect", post(port_wallet_collect))
        // —— 设备表/统计（全端口聚合 + worker/currency 维）
        .route("/api/g/workers", get(g_workers))
        .route("/api/stat/worker/{id}", get(stat_worker))
        .route("/api/stat/currency/{currency}", get(stat_currency))
        // —— 大盘/系统族（§8.2「sysinfo 增加防护计数器字段」）
        .route("/api/device/stats", get(device_stats))
        .route("/api/sysinfo", get(sysinfo_ext))
        .route("/api/sys/base/info", get(sys_base_info))
        .route("/api/sys/stat", get(sys_stat))
        .route("/api/sys/starttime", get(sys_starttime))
        // —— cert 族（复用 system::cert_*：同表同审计；reset=清空自定义证书）
        .route(
            "/api/cert",
            get(system::cert_list).post(system::cert_upload),
        )
        .route("/api/cert/upload", post(system::cert_upload))
        .route("/api/cert/reset", post(cert_reset))
        // —— 本地配置重载（只重读本机文件，无任何远端语义，§8.2）
        .route("/api/config/refresh", post(config_refresh))
        // —— §8.2「明确不实现」：隐蔽 ratio 通道 → 410 Gone + 指路 message
        .route("/api/port/{id}/worker/ratio", any(ratio_gone))
        .route("/api/port/{id}/wallet/ratio", any(ratio_gone))
        .route(
            "/api/wallet/{wallet_id}/worker/{sid}/ratio",
            any(ratio_gone),
        )
}

fn limit_param(map: &std::collections::HashMap<String, String>, def: usize) -> usize {
    map.get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(def)
        .clamp(1, 5000)
}

// ——————————————————————————————— 日志族 ———————————————————————————————

/// `GET /api/running/log?limit`（运行日志尾部；数组 of 行，与原版 §C 同形）。
pub async fn running_log(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> Json<Vec<String>> {
    Json(st.logs.tail(limit_param(&map, 300), |_| true))
}

/// `GET /api/error/log?limit`（ERROR/WARN 尾部）。
pub async fn error_log(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> Json<Vec<String>> {
    Json(st.logs.tail(limit_param(&map, 300), logs::is_error_record))
}

/// `GET /api/request/log?limit`（HTTP 请求面尾部=tower_http TraceLayer 事件）。
pub async fn request_log(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> Json<Vec<String>> {
    Json(
        st.logs
            .tail(limit_param(&map, 300), logs::is_request_record),
    )
}

/// `GET /api/worker/{id}/error/log`（份额失败原因可指认面：引擎侧无逐条拒绝
/// 原因表 ⇒ 给「提及该设备的 WARN/ERROR 行」+ 口径如实 message，不编造）。
pub async fn worker_error_log(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Path(id): Path<String>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> Json<serde_json::Value> {
    // WorkerWire.id 方言="{server_id}:{worker_key}"；过滤词取整 id 与 key 两段
    // （stratum 日志行常以钱包名/设备名出现）。
    let key = id.split(':').next_back().unwrap_or(&id).to_string();
    let idc = id.clone();
    let lines = st.logs.tail(limit_param(&map, 200), |r| {
        logs::is_error_record(r) && (r.line.contains(&idc) || r.line.contains(&key))
    });
    Json(json!({
        "worker": id,
        "lines": lines,
        "message": "口径=进程日志中提及该设备的 WARN/ERROR 行；份额拒绝计数见 GET /api/port/{id}/workers 的 fail/rr 列（引擎不持久化逐条原因文本）",
    }))
}

// ——————————————————————————————— 币种字典 ———————————————————————————————

/// `GET /api/currency/config`（§A2 守卫依赖；生效币种=本实例 servers 表
/// 实际出现的 currency 聚合，零外部币种目录依赖=零出站）。
pub async fn currency_config(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rows = st
        .db
        .send(|conn| qservers::list_servers(conn))
        .await
        .map_err(ApiError::internal)?;
    let mut map = serde_json::Map::new();
    for r in rows {
        let cur = r.currency.unwrap_or_default().trim().to_string();
        if cur.is_empty() {
            continue;
        }
        let e = map
            .entry(cur.clone())
            .or_insert_with(|| json!({"name": cur, "ports": 0u32}));
        if let Some(n) = e.get("ports").and_then(|v| v.as_u64()) {
            e["ports"] = json!(n + 1);
        }
    }
    Ok(Json(serde_json::Value::Object(map)))
}

// ——————————————————————————————— web 监听重启 ———————————————————————————————

/// `POST /api/web/port/restart`（§8.2 保名）。本引擎面板监听器在进程启动时
/// 绑定、无 in-process rebind 面（改端口/TLS=重启进程，与 web_tls 的
/// restart_required 语义同族）⇒ 如实 501，不假 200。
pub async fn web_port_restart(
    State(_st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "message": "面板监听进程内重启未实装：面板端口/ TLS 变更以重启 nexbea 进程生效（本端点不改变任何状态）"
        })),
    )
        .into_response()
}

// ——————————————————————————————— 钱包聚合 ———————————————————————————————

async fn all_wallets(st: &AppState) -> ApiResult<Vec<crate::models::wallet::WalletWire>> {
    let rows = st
        .db
        .send(|conn| qservers::list_servers(conn))
        .await
        .map_err(ApiError::internal)?;
    let ids: Vec<String> = rows.into_iter().map(|s| s.id).collect();
    let map = st
        .db
        .send(move |conn| qservers::list_wallets_for(conn, &ids))
        .await
        .map_err(ApiError::internal)?;
    let mut out = Vec::new();
    for (_, ws) in map {
        out.extend(ws.iter().map(crate::models::wallet::WalletWire::from));
    }
    out.sort_by(|a, b| a.server_id.cmp(&b.server_id).then(a.id.cmp(&b.id)));
    Ok(out)
}

/// `GET /api/g/wallet/list`（全端口钱包列表；§8.2 v1 只读观测同构）。
pub async fn g_wallet_list(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> ApiResult<Json<Vec<crate::models::wallet::WalletWire>>> {
    Ok(Json(all_wallets(&st).await?))
}

/// 每端口「钱包聚合」开关（panel_settings KV 持久化：`wallet_collect:{server_id}`）。
fn collect_key(server_id: &str) -> String {
    format!("wallet_collect:{server_id}")
}

/// `GET /api/g/wallets/{collect}`：全端口钱包聚合列表。`collect=1` ⇒ 只含
/// 开关已开的端口；`collect=0`/其他 ⇒ 全部端口（开关位逐行标注 `collect`，
/// 前端可分列——原版聚合语义的兼容投影，DB 无独立聚合表）。
pub async fn g_wallets_collect(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Path(collect): Path<String>,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let wallet_filter = collect == "1";
    let mut flags: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    for sid in st.stats.0.port_ids() {
        let raw = st
            .db
            .send({
                let k = collect_key(&sid);
                move |conn| qsettings::get(conn, &k)
            })
            .await
            .map_err(ApiError::internal)?;
        flags.insert(sid, raw.as_deref() == Some("1"));
    }
    let rows = st
        .db
        .send(|conn| qservers::list_servers(conn))
        .await
        .map_err(ApiError::internal)?;
    // 端口无实时统计条目时开关位仍可能已设置（未运行端口）⇒ 先快照缺口的 id
    // 再逐个补查（避免 filter 闭包持有 flags 不可变借用时 insert）。
    let pending: Vec<String> = rows
        .iter()
        .filter(|r| !flags.contains_key(&r.id))
        .map(|r| r.id.clone())
        .collect();
    for pid in pending {
        let raw = st
            .db
            .send({
                let k = collect_key(&pid);
                move |conn| qsettings::get(conn, &k)
            })
            .await
            .map_err(ApiError::internal)?;
        flags.insert(pid, raw.as_deref() == Some("1"));
    }
    let mut out = Vec::new();
    for w in all_wallets(&st).await? {
        let on = *flags.get(&w.server_id).unwrap_or(&false);
        if wallet_filter && !on {
            continue;
        }
        let mut v = serde_json::to_value(&w).map_err(|e| ApiError::internal(anyhow::anyhow!(e)))?;
        v["collect"] = json!(on);
        out.push(v);
    }
    Ok(Json(out))
}

#[derive(Debug, Default, Deserialize)]
pub struct WalletCollectBody {
    /// 0/1 显式设置；省略=翻转当前位。
    #[serde(default)]
    pub enable: Option<i32>,
}

/// `POST /api/port/{id}/wallet/collect`（§8.2 钱包聚合开关；开关位=本机
/// panel_settings，只影响本端点的聚合投影面；审计 config_refresh）。
pub async fn port_wallet_collect(
    State(st): State<AppState>,
    axum::Extension(u): axum::Extension<AuthedUser>,
    Path(id): Path<String>,
    body: Result<Json<WalletCollectBody>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<serde_json::Value>> {
    let exists = st
        .db
        .send({
            let id = id.clone();
            move |conn| qservers::get_server(conn, &id).map(|r| r.is_some())
        })
        .await
        .map_err(ApiError::internal)?;
    if !exists {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "port not found"));
    }
    let want = match body.map(|Json(b)| b.enable).unwrap_or(None) {
        Some(v) => v == 1,
        None => {
            let k = collect_key(&id);
            let raw = st
                .db
                .send(move |conn| qsettings::get(conn, &k))
                .await
                .map_err(ApiError::internal)?;
            raw.as_deref() != Some("1")
        }
    };
    let now = st.now_ms();
    let k = collect_key(&id);
    let val = if want { "1" } else { "0" }.to_string();
    let k2 = k.clone();
    let v2 = val.clone();
    st.db
        .send(move |conn| qsettings::put(conn, &k2, &v2, now))
        .await
        .map_err(ApiError::internal)?;
    let mut e = AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        EventType::ConfigRefresh,
        ResultKind::Success,
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("wallet_collect".into());
    e.target_id = Some(id.clone());
    e.diff_after = Some(json!({"enable": want}).to_string());
    st.audit.emit(e).await;
    Ok(Json(
        json!({ "ok": true, "port_id": id, "wallet_collect": want }),
    ))
}

// ——————————————————————————————— 设备/统计聚合 ———————————————————————————————

/// `GET /api/g/workers`（全端口设备表；行方言=§8.5 list_port_workers 同源）。
pub async fn g_workers(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<Vec<crate::models::stats::WorkerWire>> {
    let mut out = Vec::new();
    for sid in st.stats.0.port_ids() {
        out.extend(st.stats.0.workers_of(&sid));
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Json(out)
}

/// `GET /api/stat/worker/{id}`（单设备实时计数；id 方言="{server_id}:{key}"）。
pub async fn stat_worker(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let wire = match id.split_once(':') {
        Some((sid, key)) => {
            let sid = sid.to_string();
            let w = st
                .stats
                .0
                .worker_lookup(&sid, key)
                .map(|w| w.to_wire(st.now_ms()))
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "worker not found"))?;
            (sid, w)
        }
        // 裸 key 兜底：在全部端口里找唯一命中（面板复制列可能不带前缀）
        None => {
            let mut hit = None;
            'outer: for s in st.stats.0.port_ids() {
                for w in st.stats.0.workers_of(&s) {
                    if w.wallet == id || w.wn.to_string() == id {
                        hit = Some((s, w));
                        break 'outer;
                    }
                }
            }
            hit.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "worker not found"))?
        }
    };
    let (sid, worker) = wire;
    Ok(Json(json!({
        "worker": worker,
        "port_stat": st.stats.0.snapshot(&sid),
    })))
}

/// `GET /api/stat/currency/{currency}`（币种维聚合：该币种全部端口的实时
/// PortStat 求和 + 分端口明细；无匹配端口=全零聚合而非 404，图表可继续渲染）。
pub async fn stat_currency(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Path(currency): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rows = st
        .db
        .send(|conn| qservers::list_servers(conn))
        .await
        .map_err(ApiError::internal)?;
    let mut sum_online = 0i32;
    let mut sum_offline = 0i32;
    let mut sum_conn = 0i32;
    let mut sum_thh = 0f64;
    let mut ports = Vec::new();
    for r in rows.into_iter().filter(|r| {
        r.currency
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(&currency))
    }) {
        let snap = st.stats.0.snapshot(&r.id);
        sum_online += snap.online;
        sum_offline += snap.offline;
        sum_conn += snap.conn;
        sum_thh += snap.thh;
        ports.push(json!({
            "server_id": r.id,
            "port": r.port,
            "stat": snap,
            "diagnostics": st.stats.0.port_diagnostics(&r.id),
        }));
    }
    Ok(Json(json!({
        "currency": currency,
        "stat": {
            "online": sum_online,
            "offline": sum_offline,
            "conn": sum_conn,
            "thh": sum_thh,
        },
        "ports": ports,
    })))
}

// ——————————————————————————————— 大盘/系统 ———————————————————————————————

/// `GET /api/device/stats`（设备大盘计数；实时源同 /api/g/workers）。
pub async fn device_stats(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<serde_json::Value> {
    let (online, offline, avg_delay_secs) = st.stats.0.totals();
    let mut conns = 0i32;
    let mut devices = 0usize;
    for sid in st.stats.0.port_ids() {
        conns += st.stats.0.snapshot(&sid).conn;
        devices += st.stats.0.workers_of(&sid).len();
    }
    Json(json!({
        "online": online,
        "offline": offline,
        "devices": devices,
        "conns": conns,
        "avg_delay_secs": avg_delay_secs,
        "ports": st.stats.0.port_ids().len(),
    }))
}

/// `GET /api/sysinfo`（§8.2「sysinfo 增加防护计数器字段」；进程+系统资源）。
pub async fn sysinfo_ext(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<serde_json::Value> {
    use sysinfo::{ProcessesToUpdate, System};
    // 与 stats/scheduler.rs 同采样方言：OnceLock System + 双 refresh 才出
    // CPU 值——首访进程 CPU 报 0 是 sysinfo 采样窗语义，如实。
    static SYS: OnceLock<std::sync::Mutex<System>> = OnceLock::new();
    let mut sys = SYS
        .get_or_init(|| {
            let mut s = System::new_all();
            s.refresh_processes(ProcessesToUpdate::All, true);
            std::sync::Mutex::new(s)
        })
        .lock()
        .unwrap();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let pid = sysinfo::Pid::from_u32(std::process::id());
    let (mut proc_cpu, mut proc_mem_mb) = (0.0f64, 0.0f64);
    if let Some(p) = sys.process(pid) {
        proc_cpu = p.cpu_usage() as f64;
        proc_mem_mb = p.memory() as f64 / (1024.0 * 1024.0);
    }
    let (online, offline, _) = st.stats.0.totals();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build_feature": crate::BUILD_FEATURE,
        "mode": st.run_mode,
        "instance": st.instance_id.to_string(),
        "process": {
            "cpu_percent": proc_cpu,
            "mem_mb": proc_mem_mb,
            "note": "cpu=本进程采样（首访 0=sysinfo 采样窗语义）"
        },
        "system": {
            "total_mem_mb": sys.total_memory() as f64 / (1024.0 * 1024.0),
            "used_mem_mb": sys.used_memory() as f64 / (1024.0 * 1024.0),
            "cpu_count": sys.physical_core_count().unwrap_or(0),
            "uptime_secs": System::uptime(),
            "boot_time": System::boot_time(),
        },
        "guards": st.stats.0.guards.snapshot(),
        "devices": { "online": online, "offline": offline },
    }))
}

/// `GET /api/sys/base/info`（基础盘：版本/轨道/模式/实例/数据目录）。
pub async fn sys_base_info(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<serde_json::Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build_feature": crate::BUILD_FEATURE,
        "mode": st.run_mode,
        "instance": st.instance_id.to_string(),
        "data_dir": st.data_dir.display().to_string(),
        "panel_tls_enabled": st.panel_tls_enabled,
        "panel_tls_active": st.panel_tls_active,
    }))
}

/// `GET /api/sys/stat`（防护计数 + 端口运行态精简盘）。
pub async fn sys_stat(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<serde_json::Value> {
    let running: Vec<String> = st
        .proxy
        .as_ref()
        .map(|p| p.running_ids())
        .unwrap_or_default();
    let (online, offline, avg) = st.stats.0.totals();
    Json(json!({
        "guards": st.stats.0.guards.snapshot(),
        "proxy_running": running,
        "online": online,
        "offline": offline,
        "avg_delay_secs": avg,
        "logs_buffered": st.logs.len(),
    }))
}

fn started_at_ms() -> i64 {
    static START: OnceLock<i64> = OnceLock::new();
    *START.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// `GET /api/sys/starttime`（进程启动时刻与运行时长）。
pub async fn sys_starttime(
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> Json<serde_json::Value> {
    let start = started_at_ms();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Json(json!({
        "start_time_ms": start,
        "uptime_secs": ((now - start) / 1000).max(0),
    }))
}

// ——————————————————————————————— cert 族 / 配置重载 ———————————————————————————————

/// `POST /api/cert/reset`（§8.2 cert 族：清空自定义证书回到「无证书=HTTP/
/// 内置策略」态；审计 cert_change action=reset，pem/key 内容零外泄）。
pub async fn cert_reset(
    State(st): State<AppState>,
    axum::Extension(u): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let deleted = st
        .db
        .send(|conn| {
            let names: Vec<String> = qservers::list_certs(conn)?
                .into_iter()
                .filter_map(|v| v.get("name").and_then(|n| n.as_str()).map(String::from))
                .collect();
            let mut n = 0usize;
            for name in &names {
                if qservers::delete_cert(conn, name)? {
                    n += 1;
                }
            }
            Ok(n)
        })
        .await
        .map_err(ApiError::internal)?;
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::CertChange,
        ResultKind::Success,
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("cert".into());
    e.diff_after = Some(json!({"action": "reset", "deleted": deleted}).to_string());
    e.severity = crate::audit::Severity::Medium;
    st.audit.emit(e).await;
    Ok(Json(json!({ "ok": true, "deleted": deleted })))
}

/// `POST /api/config/refresh`（§8.2：本地配置重载，**只重读本机文件、无任何
/// 远端语义**）。生效边界如实：本端点仅**重读并校验** proxy.toml/rust-config
/// （语法/结构问题当场暴露），不热改监听面（结构变更=重启进程）；DB 端口/
/// 钱包的入库通道是 POST /api/ports/import（§8.2）而非本端点。审计
/// config_refresh（low=只读重校验，零状态变更）。
pub async fn config_refresh(
    State(st): State<AppState>,
    axum::Extension(u): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let dir = st.data_dir.clone();
    let report = tokio::task::spawn_blocking(move || -> std::io::Result<serde_json::Value> {
        let mut out = json!({});
        let p = dir.join("proxy.toml");
        match std::fs::read_to_string(&p) {
            Ok(text) => match toml::from_str::<crate::config::proxy_toml::ProxyToml>(&text) {
                Ok(_) => out["proxy_toml"] = json!({"path": p.display().to_string(), "ok": true, "bytes": text.len()}),
                Err(e) => {
                    out["proxy_toml"] = json!({"path": p.display().to_string(), "ok": false, "error": e.to_string()})
                }
            },
            Err(e) => out["proxy_toml"] = json!({"path": p.display().to_string(), "ok": false, "error": e.to_string()}),
        }
        let rc = dir.join("rust-config");
        if rc.is_file() {
            match std::fs::read_to_string(&rc) {
                Ok(text) => {
                    let parsed = crate::config::legacy::parse_rust_config(&text);
                    out["rust_config"] = json!({
                        "path": rc.display().to_string(),
                        "ok": true,
                        "dropped_remote_keys": parsed.dropped_remote_keys(),
                    });
                }
                Err(e) => out["rust_config"] = json!({"path": rc.display().to_string(), "ok": false, "error": e.to_string()}),
            }
        }
        Ok(out)
    })
    .await
    .map_err(|e| ApiError::internal(anyhow::anyhow!(e)))?
    .map_err(|e| ApiError::internal(anyhow::anyhow!(e)))?;
    let ok = report
        .as_object()
        .map(|m| {
            m.values()
                .all(|v| v.get("ok").and_then(|b| b.as_bool()).unwrap_or(true))
        })
        .unwrap_or(false);
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::ConfigRefresh,
        if ok {
            ResultKind::Success
        } else {
            ResultKind::Fail
        },
    );
    e.actor_id = Some(u.uid.clone());
    e.actor_name = Some(u.username.clone());
    e.target_type = Some("local_files".into());
    e.reason = Some("config_refresh(reload-local-only)".into());
    st.audit.emit(e).await;
    if !ok {
        return Err(ApiError::bad(format!(
            "本机配置存在解析错误（详见 report）：{report}"
        )));
    }
    Ok(Json(json!({
        "ok": true,
        "scope": "仅重读并校验本机 proxy.toml/rust-config（零远端语义、零 DB 写入）；监听结构变更需重启进程",
        "report": report,
    })))
}

// ——————————————————————————————— ratio 410 ———————————————————————————————

/// §8.2「明确不实现」三形态 ratio 路径：410 Gone + 指路 message（全轨道；
/// message 只提兼容契约豁免词 fee_bps，不带 v1 禁字面量——audit-v1 字节门
/// 与 xtask asset gate 自洽）。
pub async fn ratio_gone(
    axum::Extension(_u): axum::Extension<AuthedUser>,
    uri: axum::http::Uri,
) -> Response {
    tracing::debug!("410 for removed ratio channel: {}", uri.path());
    (
        StatusCode::GONE,
        Json(json!({
            "message": format!(
                "gone: {} 已随隐蔽费率通道删除（§8.2）。费率改为 wallets.fee_bps 显式 CRUD：v2+ 用 POST /api/wallet/new / PUT /api/wallet/{{id}}（confirm_text 手打确认句，D13-E1）；v1 为只读观测（GET /api/port/{{id}}/wallets）",
                uri.path()
            )
        })),
    )
        .into_response()
}
