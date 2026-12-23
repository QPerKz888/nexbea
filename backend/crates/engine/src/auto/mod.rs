//! 自动通道（§5；整目录 `#[cfg(feature="platform")]` = 服务端角色）。
//!
//! - [`listener 生命周期`](AutoRuntime::start)：`Stopped ─start→ Binding ─bind
//!   ok→ Listening ─stop→ Draining(拒新连，存量宽限)→ Stopped`；bind
//!   EADDRINUSE/权限失败 ⇒ `Failed{error}`（面板可见、可重试；审计
//!   `auto_listener_start` fail）。支持同时开启 N 个（每监听器独立 gate/
//!   PortRuntime/会话集）。
//! - [`infer`](super::auto::infer)：币种判定唯一优先级表（D18）。
//! - [`routes`](super::auto::routes)：打分调度 + cooldown + 探测。
//! - [`wss`](super::auto::wss)：stratum-over-WebSocket（§5.4）。
//! - [`session`](super::auto::session)：auto 会话状态机（§7.5 语义 + §5.2
//!   判定插入点 + §5.3 托管费）。
//!
//! **监听器定义的真源（施工决策，登记阶段报告）**：`proxy.toml
//! [[auto_listener]]` = 声明源，启动播种进 `auto_listeners`（V18）；面板
//! CRUD 之后以 DB 行为运行时真源——引擎**从不**静默回写操作者 proxy.toml
//! （与 `[platform] signing_key` 临时密钥同源决策）。配置文件声明的监听器
//! 播种 `desired_enabled=1`（重启自动恢复），面板新建默认 stopped（显式
//! start，防「建了就在收过路矿工」的意外上线）。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::config::proxy_toml::{AutoListenerSection, AutoTuningSection};
use crate::db::DbHandle;
use crate::proxy::connection::{connect_pool, miner_server_config, pool_client_config};
use crate::proxy::server::PortGate;
use crate::proxy::{PortSpec, ProxyDeps};
use crate::security::Clock;

#[cfg(feature = "platform")]
pub mod api;
pub mod infer;
pub mod routes;
pub mod session;
pub mod wss;

/// 托管费 fee 账号的工人后缀（fee_config `worker_suffix` 缺省同值 `.nb`；
/// 监听器不带独立后缀=档位语义「30 bps 托管」单点定义）。
pub const HOSTING_WORKER_SUFFIX: &str = ".nb";
/// cooldown 惩罚（§5.3=300s；routes::COOLDOWN_MS 的内存镜像，仅用于面板提示）。
pub const COOLDOWN_SECS: u64 = 300;

/// `[auto]` 段归一后的运行参数（缺省=规格 §1.4 示例值）。
#[derive(Debug, Clone)]
pub struct AutoTuning {
    pub probe_secs: u64,
    pub failover_consecutive_errors: u32,
    pub no_notify_secs: u64,
    pub sticky_secs: i64,
    pub weights: routes::ScoreWeights,
    /// §5.4 keepalive（真实时钟；测试注入小值）。
    pub ws_ping_ms: u64,
    pub ws_pong_ms: u64,
    /// §5.1 Draining 宽限（真实时钟）。
    pub drain_grace_ms: u64,
}

impl Default for AutoTuning {
    fn default() -> Self {
        Self {
            probe_secs: 60,
            failover_consecutive_errors: 3,
            no_notify_secs: 60,
            sticky_secs: 300,
            weights: routes::ScoreWeights::default(),
            ws_ping_ms: 30_000,
            ws_pong_ms: 60_000,
            drain_grace_ms: 60_000,
        }
    }
}

impl AutoTuning {
    pub fn from_cfg(sec: Option<&AutoTuningSection>) -> Self {
        let mut t = Self::default();
        if let Some(s) = sec {
            t.probe_secs = s.probe_interval_secs.unwrap_or(t.probe_secs).max(1);
            t.failover_consecutive_errors = s
                .failover_consecutive_errors
                .unwrap_or(t.failover_consecutive_errors)
                .max(1);
            t.no_notify_secs = s.failover_no_notify_secs.unwrap_or(t.no_notify_secs).max(1);
            t.sticky_secs = s.sticky_secs.unwrap_or(t.sticky_secs as u64) as i64;
            if let Some(w) = &s.score_weights {
                t.weights = routes::ScoreWeights {
                    latency_ms: w.latency_ms,
                    pool_fee_bps: w.pool_fee_bps,
                    accept_fail_pct: w.accept_fail_pct,
                };
            }
        }
        t
    }
}

/// auto 防护/观测计数（§5.2 规则 2/5 + §5.4 丢弃 + §5.3 切换；全部进
/// `/auto/status` 与 `/sys/info` 大盘=任务安全输入「防护动作可见性」）。
#[derive(Debug, Default)]
pub struct AutoCounters {
    pub coin_unresolved: AtomicU64,
    pub coin_hint_conflict: AtomicU64,
    pub coin_suffix_stripped: AtomicU64,
    pub failovers: AtomicU64,
    pub active_sessions: AtomicI64,
    pub ws_dropped_notify: Arc<AtomicUsize>,
    pub ws_dropped_other: Arc<AtomicUsize>,
}

impl AutoCounters {
    pub fn snapshot(&self) -> serde_json::Value {
        json!({
            "coin_unresolved": self.coin_unresolved.load(Ordering::Relaxed),
            "coin_hint_conflict": self.coin_hint_conflict.load(Ordering::Relaxed),
            "coin_suffix_stripped": self.coin_suffix_stripped.load(Ordering::Relaxed),
            "failovers": self.failovers.load(Ordering::Relaxed),
            "active_sessions": self.active_sessions.load(Ordering::Relaxed),
            "ws_dropped_notify": self.ws_dropped_notify.load(Ordering::Relaxed),
            "ws_dropped_other": self.ws_dropped_other.load(Ordering::Relaxed),
        })
    }
}

/// 监听器定义（DB `auto_listeners` 行；§5.1 每监听器要素齐平）。
#[derive(Debug, Clone)]
pub struct ListenerDef {
    pub id: String,
    pub bind: String,
    /// "tcp" | "wss"
    pub transport: String,
    pub default_coin: Option<String>,
    pub fee_bps: i64,
    pub fee_wallet: Option<String>,
    pub max_connections: i64,
    pub desired_enabled: bool,
}

/// 运行中监听器（内存态=面板实时真相；DB state 列=重启可读快照）。
struct Running {
    stop_tx: watch::Sender<bool>,
    drain_tx: watch::Sender<bool>,
    addr: SocketAddr,
    gate: Arc<PortGate>,
    sessions: Arc<AtomicI64>,
    draining: bool,
}

/// auto 通道运行态（AppState.auto；platform 且已装配时 Some）。
pub struct AutoRuntime {
    pub deps: Arc<ProxyDeps>,
    pub clock: Arc<dyn Clock>,
    pub tuning: AutoTuning,
    /// 币种表 = fee_config.coins ∪ auto_channel_routes.coin（§5.2，ArcSwap
    /// 热生效；会话热路径只做一次 load）。
    pub coin_table: ArcSwap<HashSet<String>>,
    pub counters: Arc<AutoCounters>,
    /// platform 运行态（fee_config 源 + 台账同一 db；None=独立测试装配）。
    pub platform: Option<Arc<crate::platform::PlatformRuntime>>,
    running: Mutex<HashMap<String, Running>>,
    sticky: Mutex<HashMap<(String, String), (i64, i64)>>,
    /// wss keepalive 真实时钟参数（§5.4 默认 30s/60s；测试注入小值）。
    pub ws_ping: Duration,
    pub ws_pong_timeout: Duration,
    /// Draining 宽限（§5.1=60s；测试注入小值）。
    pub drain_grace: Duration,
}

impl AutoRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        deps: Arc<ProxyDeps>,
        clock: Arc<dyn Clock>,
        tuning: AutoTuning,
        platform: Option<Arc<crate::platform::PlatformRuntime>>,
    ) -> Arc<Self> {
        let ws_ping = Duration::from_millis(tuning.ws_ping_ms.max(1));
        let ws_pong_timeout = Duration::from_millis(tuning.ws_pong_ms);
        let drain_grace = Duration::from_millis(tuning.drain_grace_ms.max(1));
        Arc::new(Self {
            deps,
            clock,
            tuning,
            coin_table: ArcSwap::from_pointee(HashSet::new()),
            counters: Arc::new(AutoCounters::default()),
            platform,
            running: Mutex::new(HashMap::new()),
            sticky: Mutex::new(HashMap::new()),
            ws_ping,
            ws_pong_timeout,
            drain_grace,
        })
    }

    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// 生产/测试装配：播种 proxy.toml 声明 ⇒ 币种表 ⇒ 探测循环 ⇒ 拉起
    /// desired_enabled 行（bind 失败=Failed 可见，不拖垮启动）。
    pub async fn bootstrap(
        self: &Arc<Self>,
        sections: &[AutoListenerSection],
    ) -> anyhow::Result<()> {
        let now = self.now_ms();
        type SeedRow = (
            String,
            String,
            String,
            Option<String>,
            i32,
            Option<String>,
            i32,
        );
        let seeded: Vec<SeedRow> = sections
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    s.bind.clone(),
                    s.transport.clone(),
                    s.default_coin.clone(),
                    s.fee_bps,
                    s.fee_wallet.clone(),
                    s.max_connections,
                )
            })
            .collect();
        self.db()
            .send(move |conn| {
                for (sid, bind, transport, dcoin, fbps, fwallet, maxc) in &seeded {
                    conn.execute(
                        "INSERT OR IGNORE INTO auto_listeners(id, bind, transport, default_coin, fee_bps, fee_wallet, max_connections, desired_enabled, state, updated_at_ms)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,1,'stopped',?8)",
                        params![sid, bind, transport, dcoin, fbps, fwallet, maxc, now],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.refresh_coins().await;
        // 探测循环（60s；真实 tokio 定时器，probe_secs 可注入小值供测试驱动）
        let rt = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(rt.tuning.probe_secs.max(1)));
            loop {
                iv.tick().await;
                rt.probe_tick().await;
            }
        });
        // 拉起 desired 行
        for (l, _state, _err) in self.listeners().await.unwrap_or_default() {
            if l.desired_enabled {
                match self.start(&l.id).await {
                    Ok(_) => {}
                    Err(e) => tracing::warn!("auto listener {} start failed at boot: {e}", l.id),
                }
            }
        }
        Ok(())
    }

    pub fn db(&self) -> &DbHandle {
        &self.deps.db
    }

    // —————————————————— 币种表（§5.2 动态并集） ——————————————————

    pub fn coin_table_snapshot(self: &Arc<Self>) -> Arc<HashSet<String>> {
        self.coin_table.load_full()
    }

    pub async fn refresh_coins(self: &Arc<Self>) {
        let mut set: HashSet<String> = HashSet::new();
        if let Some(p) = &self.platform {
            for k in p.current().coins.keys() {
                set.insert(k.to_ascii_uppercase());
            }
        }
        if let Ok(v) = self.db().send(routes::distinct_coins).await {
            for c in v {
                set.insert(c.to_ascii_uppercase());
            }
        }
        self.coin_table.store(Arc::new(set));
    }

    // —————————————————— 监听器定义 CRUD（面板；审计在 api.rs） ——————————————————

    fn map_listener_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ListenerDef> {
        Ok(ListenerDef {
            id: r.get("id")?,
            bind: r.get("bind")?,
            transport: r.get("transport")?,
            default_coin: r.get("default_coin")?,
            fee_bps: r.get("fee_bps")?,
            fee_wallet: r.get("fee_wallet")?,
            max_connections: r.get("max_connections")?,
            desired_enabled: r.get::<_, i64>("desired_enabled")? == 1,
        })
    }

    pub async fn listeners(&self) -> anyhow::Result<Vec<(ListenerDef, String, Option<String>)>> {
        let rows = self
            .db()
            .send(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, bind, transport, default_coin, fee_bps, fee_wallet, max_connections, desired_enabled, state, last_error
                     FROM auto_listeners ORDER BY id",
                )?;
                let mut out: Vec<(ListenerDef, String, Option<String>)> = Vec::new();
                for row in stmt.query_map([], |r| {
                    Ok((
                        Self::map_listener_row(r)?,
                        r.get::<_, String>("state")?,
                        r.get::<_, Option<String>>("last_error")?,
                    ))
                })? {
                    out.push(row?);
                }
                Ok(out)
            })
            .await?;
        Ok(rows)
    }

    pub async fn listener_def(&self, id: &str) -> anyhow::Result<Option<ListenerDef>> {
        let id = id.to_string();
        let rows = self
            .db()
            .send(move |conn| {
                let r = conn
                    .query_row(
                        "SELECT id, bind, transport, default_coin, fee_bps, fee_wallet, max_connections, desired_enabled
                         FROM auto_listeners WHERE id=?1",
                        params![id],
                        Self::map_listener_row,
                    )
                    .optional()?;
                Ok(r)
            })
            .await?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_listener(
        &self,
        d: &ListenerDef,
        exists_then: bool, // true=仅更新
    ) -> anyhow::Result<()> {
        let now = self.now_ms();
        let (id, bind, transport, dc, fb, fw, mc) = (
            d.id.clone(),
            d.bind.clone(),
            d.transport.clone(),
            d.default_coin.clone(),
            d.fee_bps,
            d.fee_wallet.clone(),
            d.max_connections,
        );
        self.db()
            .send(move |conn| {
                let n = conn.execute(
                    "UPDATE auto_listeners SET bind=?2, transport=?3, default_coin=?4, fee_bps=?5, fee_wallet=?6, max_connections=?7, updated_at_ms=?8 WHERE id=?1",
                    params![id, bind, transport, dc, fb, fw, mc, now],
                )?;
                if !exists_then && n == 0 {
                    return Err(rusqlite::Error::QueryReturnedNoRows.into());
                }
                Ok(())
            })
            .await
    }

    pub async fn insert_listener(&self, d: &ListenerDef) -> anyhow::Result<bool> {
        let now = self.now_ms();
        let dup = self
            .db()
            .send({
                let d = d.clone();
                move |conn| {
                    let n = conn.execute(
                        "INSERT OR IGNORE INTO auto_listeners(id, bind, transport, default_coin, fee_bps, fee_wallet, max_connections, desired_enabled, state, updated_at_ms)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,0,'stopped',?8)",
                        params![d.id, d.bind, d.transport, d.default_coin, d.fee_bps, d.fee_wallet, d.max_connections, now],
                    )?;
                    Ok(n == 0)
                }
            })
            .await?;
        Ok(dup)
    }

    pub async fn delete_listener(self: &Arc<Self>, id: &str) -> anyhow::Result<bool> {
        // 运行中 ⇒ 先停（drain 语义一致）
        if self.is_running(id) {
            self.stop(id).await;
        }
        let id = id.to_string();
        let n = self
            .db()
            .send(move |conn| {
                Ok(conn.execute("DELETE FROM auto_listeners WHERE id=?1", params![id])?)
            })
            .await?;
        Ok(n > 0)
    }

    pub async fn set_desired(&self, id: &str, enabled: bool) -> anyhow::Result<()> {
        let id = id.to_string();
        let now = self.now_ms();
        self.db()
            .send(move |conn| {
                conn.execute(
                    "UPDATE auto_listeners SET desired_enabled=?2, updated_at_ms=?3 WHERE id=?1",
                    params![id, enabled as i64, now],
                )?;
                Ok(())
            })
            .await
    }

    async fn persist_runtime_state(&self, id: &str, state: &str, err: Option<&str>) {
        let id = id.to_string();
        let st = state.to_string();
        let e = err.map(|s| s.to_string());
        let now = self.now_ms();
        let _ = self
            .db()
            .send(move |conn| {
                conn.execute(
                    "UPDATE auto_listeners SET state=?2, last_error=?3, updated_at_ms=?4 WHERE id=?1",
                    params![id, st, e, now],
                )?;
                Ok(())
            })
            .await;
    }

    // —————————————————— 生命周期（§5.1 状态机） ——————————————————

    pub fn is_running(&self, id: &str) -> bool {
        self.running.lock().unwrap().contains_key(id)
    }

    async fn audit_listener(
        &self,
        ev: EventType,
        id: &str,
        ok: bool,
        reason: Option<String>,
        diff: Option<serde_json::Value>,
    ) {
        let mut e = AuditEvent::new(
            self.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            ev,
            if ok {
                ResultKind::Success
            } else {
                ResultKind::Fail
            },
        );
        e.target_type = Some("auto_listener".into());
        e.target_id = Some(id.to_string());
        e.reason = reason;
        if let Some(d) = diff {
            e.diff_after = Some(d.to_string());
        }
        e.severity = Severity::High;
        self.deps.audit.emit(e).await;
    }

    /// Stopped → Binding → Listening；失败 ⇒ Failed{error}（面板可见、可重试）。
    pub async fn start(self: &Arc<Self>, id: &str) -> Result<SocketAddr, String> {
        // 已在运行 ⇒ 幂等返回；排空中 ⇒ 等旧 accept 任务释放端口（上限
        // = drain_grace + 2s），超时如实报错（可重试），绝不双绑同端口。
        let deadline = std::time::Instant::now() + self.drain_grace + Duration::from_secs(2);
        loop {
            let st = self
                .running
                .lock()
                .unwrap()
                .get(id)
                .map(|r| (r.addr, r.draining));
            match st {
                Some((addr, false)) => return Ok(addr),
                Some((_, true)) => {
                    if std::time::Instant::now() >= deadline {
                        return Err("listener is still draining".into());
                    }
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                None => break,
            }
        }
        let Some(def) = self.listener_def(id).await.map_err(|e| e.to_string())? else {
            return Err(format!("unknown listener {id}"));
        };
        self.persist_runtime_state(id, "binding", None).await;
        let sock = match self.bind_socket(&def).await {
            Ok(v) => v,
            Err(e) => {
                self.persist_runtime_state(id, "failed", Some(&e)).await;
                self.audit_listener(
                    EventType::AutoListenerStart,
                    id,
                    false,
                    Some(e.clone()),
                    None,
                )
                .await;
                return Err(e);
            }
        };
        let (listener, tls_acceptor, addr) = sock;

        let spec = Arc::new(PortSpec {
            server_id: Arc::from(format!("auto:{id}").as_str()),
            port: addr.port(),
            protocol: 0,
            limit_connections: def.max_connections.max(1) as u32,
            pool_primary: String::new(),
            primary_tls: false,
            pool_backup: None,
            backup_tls: false,
            reject_invalid_shares: false,
            low_diff_check: false,
        });
        let gate = PortGate::new(&spec, &self.deps.cfg);
        let port_rt = self
            .deps
            .stats
            .0
            .ensure_port(&spec.server_id, self.now_ms());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (drain_tx, drain_rx) = watch::channel(false);
        let sessions = Arc::new(AtomicI64::new(0));
        {
            let mut g = self.running.lock().unwrap();
            if g.contains_key(id) {
                return Err("listener started concurrently".into());
            }
            g.insert(
                id.to_string(),
                Running {
                    stop_tx,
                    drain_tx,
                    addr,
                    gate: gate.clone(),
                    sessions: sessions.clone(),
                    draining: false,
                },
            );
        }
        let rt = self.clone();
        let def = Arc::new(def);
        let id_owned = id.to_string();
        tokio::spawn(async move {
            accept_loop(
                rt.clone(),
                def,
                spec,
                port_rt,
                gate,
                listener,
                tls_acceptor,
                drain_rx,
                stop_rx,
                id_owned.clone(),
                sessions,
            )
            .await;
            rt.running.lock().unwrap().remove(id_owned.as_str());
        });
        self.persist_runtime_state(id, "listening", None).await;
        self.audit_listener(
            EventType::AutoListenerStart,
            id,
            true,
            Some(format!("bound {addr}")),
            None,
        )
        .await;
        Ok(addr)
    }

    /// Draining：拒新连（停止 accept）+ 存量会话宽限后收尾（§5.1）。
    pub async fn stop(self: &Arc<Self>, id: &str) -> bool {
        let grace = self.drain_grace;
        let Some((drain_tx, stop_tx)) = self.running.lock().unwrap().get_mut(id).map(|r| {
            r.draining = true;
            (r.drain_tx.clone(), r.stop_tx.clone())
        }) else {
            return false;
        };
        let _ = drain_tx.send(true);
        let id_s = id.to_string();
        let rt = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            let _ = stop_tx.send(true);
            rt.persist_runtime_state(&id_s, "stopped", None).await;
        });
        self.audit_listener(
            EventType::AutoListenerStop,
            id,
            true,
            Some("draining".into()),
            None,
        )
        .await;
        true
    }

    pub async fn stop_all(self: &Arc<Self>) {
        let ids: Vec<String> = self.running.lock().unwrap().keys().cloned().collect();
        for id in ids {
            self.stop(&id).await;
        }
    }

    /// bind（tcp=明文；wss=certs 表证书 TLS）；Err=面向面板的失败文案。
    async fn bind_socket(
        &self,
        def: &ListenerDef,
    ) -> Result<(tokio::net::TcpListener, Option<TlsAcceptor>, SocketAddr), String> {
        let addr: SocketAddr = def
            .bind
            .parse()
            .map_err(|_| format!("bind address invalid: {:?}", def.bind))?;
        let lsock = tokio::net::TcpSocket::new_v4().map_err(|e| format!("socket: {e}"))?;
        // SO_REUSEADDR 仅在 Linux/macOS 打开：那里它不影响 LISTEN 独占性
        // （双绑同口仍 EADDRINUSE=§5.1 Failed 语义），只豁免 TIME_WAIT 重启；
        // Windows 的 SO_REUSEADDR 语义=允许抢占他人在听端口 ⇒ 静默分流两个
        // 监听器=违背「bind 冲突必须 Failed 面板可见」，故 Windows 关闭、
        // 接受 stop→start 的快速重启需等 TIME_WAIT 的可重试失败（Failed+重试）。
        if !cfg!(windows) {
            let _ = lsock.set_reuseaddr(true);
        }
        lsock
            .bind(addr)
            .map_err(|e| format!("bind {}: {e}", def.bind))?;
        let listener = lsock.listen(4096).map_err(|e| e.to_string())?;
        let local = listener.local_addr().map_err(|e| e.to_string())?;
        if def.transport == "wss" {
            let pair = self
                .db()
                .send(|conn| crate::db::query::servers::get_first_cert(conn))
                .await
                .map_err(|e| e.to_string())?;
            let Some((pem, key)) = pair else {
                return Err(
                    "tls certificate missing: import cert via panel before starting wss listener"
                        .into(),
                );
            };
            let cfg = miner_server_config(pem.as_bytes(), key.as_bytes())
                .map_err(|e| format!("tls config: {e}"))?;
            Ok((listener, Some(TlsAcceptor::from(cfg)), local))
        } else {
            Ok((listener, None, local))
        }
    }

    // —————————————————— 调度表桥（session 侧） ——————————————————

    /// 选池：enabled + 币种匹配 + cooldown 过窗 ⇒ score 升序；sticky 命中置顶。
    pub async fn select_routes(
        &self,
        lid: &str,
        coin: &str,
        worker: &str,
    ) -> Vec<routes::RouteRow> {
        let lid_s = lid.to_string();
        let mut rows = self
            .db()
            .send(move |conn| routes::list_all(conn, Some(&lid_s)))
            .await
            .unwrap_or_default();
        let now = self.now_ms();
        rows.retain(|r| r.enabled && r.coin.eq_ignore_ascii_case(coin) && r.cooldown_expired(now));
        let w = &self.tuning.weights;
        rows.sort_by(|a, b| {
            a.scored(w)
                .partial_cmp(&b.scored(w))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.priority.cmp(&b.priority))
                .then(a.id.cmp(&b.id))
        });
        // sticky 窗内命中 ⇒ 置顶（§1.4 sticky_secs；避免抖动重排）
        let sticky_id = {
            let g = self.sticky.lock().unwrap();
            g.get(&(lid.to_string(), worker.to_string()))
                .filter(|(_, ts)| *ts + self.tuning.sticky_secs * 1000 >= now)
                .map(|(rid, _)| *rid)
        };
        if let Some(rid) = sticky_id {
            if let Some(pos) = rows.iter().position(|r| r.id == rid) {
                if pos > 0 {
                    let r = rows.remove(pos);
                    rows.insert(0, r);
                }
            }
        }
        rows
    }

    pub fn sticky_note(&self, lid: &str, worker: &str, route_id: i64) {
        let mut g = self.sticky.lock().unwrap();
        if g.len() > 100_000 {
            let now = self.now_ms();
            let cut = self.tuning.sticky_secs * 1000;
            g.retain(|_, (_, ts)| *ts + cut >= now);
        }
        g.insert(
            (lid.to_string(), worker.to_string()),
            (route_id, self.now_ms()),
        );
    }

    pub fn note_latency(&self, route_id: i64, rtt_ms: i64) {
        let db = self.db().clone();
        let now = self.now_ms();
        let w = self.tuning.weights;
        tokio::spawn(async move {
            let _ = db
                .send(move |conn| routes::feedback_latency(conn, route_id, rtt_ms, now, &w))
                .await;
        });
    }

    pub fn note_active(&self, route_id: i64) {
        let db = self.db().clone();
        let now = self.now_ms();
        tokio::spawn(async move {
            let _ = db
                .send(move |conn| routes::mark_active(conn, route_id, now))
                .await;
        });
    }

    /// 判死 ⇒ cooldown 必须**先落库再重选**（§5.3「原 active 置 cooldown ⇒
    /// 次优 candidate 置 active」的因果序）：fire-and-forget 会让紧随的
    /// select_routes 与写库竞争、把刚判死的池再选回来（T11 测试抓出）。
    pub async fn note_cooldown(&self, route_id: i64) {
        let db = self.db().clone();
        let now = self.now_ms();
        let _ = db
            .send(move |conn| routes::mark_cooldown(conn, route_id, now))
            .await;
    }

    pub fn note_accept_feedback(&self, route_id: i64, accepted: u64, total: u64) {
        let db = self.db().clone();
        let w = self.tuning.weights;
        tokio::spawn(async move {
            let _ = db
                .send(move |conn| routes::feedback_accept(conn, route_id, accepted, total, &w))
                .await;
        });
    }

    /// 托管费台账（auto_local 直记，§4.5 source 口径；面板/`/ledger` 联查）。
    /// `routed_accepted` = (被路由条数, 其中被池接受条数)。
    pub fn note_ledger_auto(
        &self,
        def: &ListenerDef,
        coin: &str,
        worker: &str,
        pool_addr: &str,
        ts_to: i64,
        routed_accepted: (u64, u64),
    ) {
        let (routed, accepted) = routed_accepted;
        let db = self.db().clone();
        let device = format!("auto:{}:{}", def.id, worker);
        let wallet = def.fee_wallet.clone().unwrap_or_default();
        let fee_bps = def.fee_bps as i32;
        let coin = coin.to_string();
        let pool = pool_addr.to_string();
        let worker_wallet = worker.split(['.', '/']).next().map(|s| s.to_string());
        tokio::spawn(async move {
            let _ = db
                .send(move |conn: &mut Connection| {
                    crate::platform::ledger::insert_auto_local(
                        conn,
                        ts_to,
                        &device,
                        worker_wallet.as_deref(),
                        &coin,
                        &pool,
                        &wallet,
                        fee_bps,
                        None,
                        routed as i64,
                        accepted as i64,
                    )
                })
                .await;
        });
    }

    // —————————————————— 探测（§5.3 60s 任务） ——————————————————

    async fn probe_tick(self: &Arc<Self>) {
        let now = self.now_ms();
        let db = self.db().clone();
        let _ = db
            .send(move |conn| routes::expire_cooldowns(conn, now))
            .await;
        self.refresh_coins().await;
        let rows = match self.db().send(|conn| routes::list_all(conn, None)).await {
            Ok(v) => v,
            Err(_) => return,
        };
        let w = self.tuning.weights;
        for r in rows.iter().filter(|r| r.enabled) {
            // TCP/SSL 建连 RTT（§5.3 探测口径；connect_pool 内含 TLS 握手，
            // 外层计时=完整可达 RTT；成功即关，不占池配额）
            let t0 = std::time::Instant::now();
            match connect_pool(&r.pool_address, r.tls(), &self.deps.tls_client).await {
                Ok(mut c) => {
                    let rtt = t0.elapsed().as_millis() as i64;
                    let _ = c.shutdown().await;
                    let db = self.db().clone();
                    let id = r.id;
                    let now = self.now_ms();
                    let _ = db
                        .send(move |conn| routes::feedback_latency(conn, id, rtt, now, &w))
                        .await;
                }
                Err(e) => {
                    tracing::debug!("auto probe {} unreachable: {e}", r.pool_address);
                }
            }
        }
    }

    /// §5.5/D13-E2：`/fee/verify` 的托管费分支。按**监听器 bind 端口**命中 ⇒
    /// 与端口面**同一匹配语义**（安全审查 F4 修复）：矿工用**自己的**
    /// `(wallet, worker)` 查询——store 键=`auto:{id}` × worker_key（authorize
    /// 转发串，§3.3 注 6 工人粒度不变），`split_username` 剥出 (钱包段, 工人段)
    /// 与查询整串精确比对。此前误以「监听器 fee 钱包==查询钱包 + worker 段=
    /// 转发全串」判命中 ⇒ 矿工实际无法自证，托管通道自证面失效。
    /// 任何不匹配返回 None（调用方回落同构 404=存在性零泄露）；
    /// 计数=§8.3 近 24h 窗口值（与端口面同源 helper）。
    pub async fn verify_hosting(
        &self,
        port: i64,
        wallet: &str,
        worker: &str,
    ) -> Option<serde_json::Value> {
        let listeners = self.listeners().await.ok()?;
        for (d, _state, _err) in listeners {
            let bind_port = d.bind.rsplit(':').next()?.parse::<i64>().ok()?;
            if bind_port != port {
                continue;
            }
            let Some(access) = &self.deps.fee else {
                return None;
            };
            let sid = format!("auto:{}", d.id);
            for ((s, wk), entry) in access.store.snapshot() {
                if s != sid {
                    continue;
                }
                let (obs_wallet, obs_worker) = crate::proxy::util::split_username(&wk);
                if obs_wallet != wallet || obs_worker != worker {
                    continue; // 精确整串匹配（同端口面方言；无枚举面）
                }
                let (coin, _user_wallet) = entry.lock().unwrap().identity();
                let now = access.now_ms();
                let (c, window_start_ms) =
                    access.window_24h_for(&s, &wk, entry.lock().unwrap().counters(), now);
                return Some(json!({
                    "wallet": wallet, "worker": worker, "port": port,
                    "window_hours": 24, "window_start_ms": window_start_ms,
                    "triggered": d.fee_bps > 0,
                    "channel": "auto_hosting",
                    "listener": d.id,
                    "coin": coin.as_ref(),
                    "fee_wallet_masked": mask_wallet(d.fee_wallet.as_deref()),
                    "routed_user": c.routed_user, "routed_dev": 0,
                    "accepted_user": c.accepted_user, "accepted_dev": 0,
                    "rejected": c.routed_rejected,
                    "user_fee_bps_active": d.fee_bps,
                    "dev_state": "not_applicable", "dev_effective_bps": 0,
                }));
            }
        }
        None
    }

    // —————————————————— 面板状态 ——————————————————

    pub async fn status_json(&self) -> serde_json::Value {
        let rows = self.listeners().await.unwrap_or_default();
        let listeners: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|(d, db_state, last_error)| {
                let run = self.running.lock().unwrap().get(&d.id).map(|r| {
                    json!({
                        "runtime": if r.draining { "draining" } else { "listening" },
                        "addr": r.addr.to_string(),
                        "live_conns": r.gate.live_conns(),
                        "sessions": r.sessions.load(Ordering::Relaxed),
                    })
                });
                json!({
                    "id": d.id,
                    "bind": d.bind,
                    "transport": d.transport,
                    "default_coin": d.default_coin,
                    "fee_bps": d.fee_bps,
                    "fee_wallet": mask_wallet(d.fee_wallet.as_deref()),
                    "max_connections": d.max_connections,
                    "desired_enabled": d.desired_enabled,
                    "state": run.as_ref().and_then(|v| v["runtime"].as_str()).unwrap_or(db_state.as_str()),
                    "last_error": last_error,
                    "runtime": run,
                })
            })
            .collect();
        json!({
            "listeners": listeners,
            "counters": self.counters.snapshot(),
            "coin_table": self.coin_table.load().iter().cloned().collect::<Vec<_>>(),
            "tuning": {
                "probe_interval_secs": self.tuning.probe_secs,
                "failover_consecutive_errors": self.tuning.failover_consecutive_errors,
                "failover_no_notify_secs": self.tuning.no_notify_secs,
                "sticky_secs": self.tuning.sticky_secs,
                "score_weights": self.tuning.weights,
                "cooldown_secs": COOLDOWN_SECS,
            },
        })
    }
}

/// 钱包打码（面板/状态输出恒打码；审计保留全值=§5.5 明示对象是钱包本体）。
pub fn mask_wallet(w: Option<&str>) -> Option<String> {
    let w = w?;
    if w.is_empty() {
        return Some("(empty)".into());
    }
    let chars: Vec<char> = w.chars().collect();
    if chars.len() <= 10 {
        let head: String = chars[..1].iter().collect();
        return Some(format!("{head}…"));
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    Some(format!("{head}…{tail}"))
}

// —————————————————— accept 循环（§7.5 闸门链与端口面同源） ——————————————————

struct ListenerEnv {
    rt: Arc<AutoRuntime>,
    def: Arc<ListenerDef>,
    spec: Arc<PortSpec>,
    port_rt: Arc<crate::stats::store::PortRuntime>,
    gate: Arc<PortGate>,
    tls_acceptor: Option<TlsAcceptor>,
    sessions: Arc<AtomicI64>,
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    rt: Arc<AutoRuntime>,
    def: Arc<ListenerDef>,
    spec: Arc<PortSpec>,
    port_rt: Arc<crate::stats::store::PortRuntime>,
    gate: Arc<PortGate>,
    listener: tokio::net::TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    mut drain_rx: watch::Receiver<bool>,
    stop_rx: watch::Receiver<bool>,
    id: String,
    sessions: Arc<AtomicI64>,
) {
    let env = Arc::new(ListenerEnv {
        rt,
        def,
        spec,
        port_rt,
        gate,
        tls_acceptor,
        sessions,
    });
    tracing::info!(
        "auto listener {id} (transport={}) listening on {}",
        env.def.transport,
        listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    loop {
        let accepted = tokio::select! {
            biased;
            c = drain_rx.changed() => {
                // 排空/停机走「resolved 后判定」（server.rs 同注：select 守卫
                // 在构造时定格，无连接时 drain 翻转会被永久错过）。
                if c.is_ok() && *drain_rx.borrow() {
                    tracing::info!("auto listener {id} draining (拒新连)");
                    break;
                }
                continue;
            }
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("auto accept error: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let env2 = env.clone();
        let stop2 = stop_rx.clone();
        tokio::spawn(async move {
            handle_auto_conn(env2, stop2, stream, peer.ip()).await;
        });
    }
    env.rt.deps.stats.0.remove(&format!("auto:{id}"));
}

async fn handle_auto_conn(
    env: Arc<ListenerEnv>,
    stop: watch::Receiver<bool>,
    stream: tokio::net::TcpStream,
    ip: IpAddr,
) {
    let deps = &env.rt.deps;
    let now = env.rt.now_ms();
    // ① bans（§7.5-15；端口维=监听器端口）
    let db = deps.db.clone();
    let port_i = env.spec.port as i32;
    let ip_s = ip.to_string();
    let hit = db
        .send(move |conn| crate::db::query::bans::active_ban_for(conn, &ip_s, port_i, now))
        .await
        .ok()
        .flatten();
    if let Some((ban_id, _reason)) = hit {
        let db2 = deps.db.clone();
        tokio::spawn(async move {
            let _ = db2
                .send(move |conn| crate::db::query::bans::bump_hits(conn, ban_id))
                .await;
        });
        drop(stream);
        return;
    }
    // ② accept 令牌桶
    if !env.gate.try_accept(ip) {
        deps.stats
            .guards()
            .accept_throttled
            .fetch_add(1, Ordering::Relaxed);
        drop(stream);
        return;
    }
    // ③ 并发双闸
    let slot = match env.gate.try_reserve(ip) {
        Ok(s) => s,
        Err(crate::proxy::server::GateDeny::Concurrency) => {
            deps.stats
                .guards()
                .conn_gate_denied
                .fetch_add(1, Ordering::Relaxed);
            drop(stream);
            return;
        }
        Err(crate::proxy::server::GateDeny::Throttled) => {
            deps.stats
                .guards()
                .accept_throttled
                .fetch_add(1, Ordering::Relaxed);
            drop(stream);
            return;
        }
    };
    // ④ 传输升格：tcp=直连；wss=TLS + WebSocket 握手（整体时限=握手闸）
    let down = match wrap_down(&env, stream, ip).await {
        Some(v) => v,
        None => {
            deps.stats
                .guards()
                .handshake_dropped
                .fetch_add(1, Ordering::Relaxed);
            drop(slot);
            return;
        }
    };
    let (down, query_coin) = down;
    let session = session::AutoSession::new(
        env.rt.clone(),
        env.def.clone(),
        env.spec.clone(),
        env.port_rt.clone(),
        env.gate.clone(),
        ip,
        down,
        query_coin,
    );
    env.sessions.fetch_add(1, Ordering::Relaxed);
    session.run(stop).await;
    env.sessions.fetch_sub(1, Ordering::Relaxed);
    drop(slot);
}

async fn wrap_down(
    env: &Arc<ListenerEnv>,
    stream: tokio::net::TcpStream,
    ip: IpAddr,
) -> Option<(session::Down, Option<String>)> {
    match &env.tls_acceptor {
        None => Some((
            session::Down::Tcp(crate::proxy::connection::Conn::new_tcp(stream)),
            None,
        )),
        Some(acc) => {
            let budget = Duration::from_secs(env.rt.deps.cfg.handshake_timeout_secs.max(1));
            let tls = tokio::time::timeout(budget, acc.accept(stream))
                .await
                .ok()?
                .ok()?;
            let hint = wss::CoinHint::default();
            let ws = tokio::time::timeout(
                budget,
                tokio_tungstenite::accept_hdr_async(tls, wss::HintCallback(hint.clone())),
            )
            .await
            .ok()?
            .ok()?;
            let ka = wss::WsKeepalive::new(env.rt.ws_ping, env.rt.ws_pong_timeout);
            let hooks = wss::WsDropHooks {
                dropped_notify: env.rt.counters.ws_dropped_notify.clone(),
                dropped_other: env.rt.counters.ws_dropped_other.clone(),
            };
            let _ = ip;
            Some((session::Down::Ws(wss::bind(ws, ka, hooks)), hint.take()))
        }
    }
}

/// 面板装配辅助（测试/启动共用）：独立 tls client。
pub fn auto_tls_client() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    pool_client_config(None)
}

pub use session::{AutoSession, Down};
