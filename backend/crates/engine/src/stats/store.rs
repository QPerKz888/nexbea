//! `StatsStore`（§1.5 三句柄之一）：端口/设备实时态短键宿主（docs §B3 store.rs
//! 的 Nexbea 等价——**只存观测值，不含任何路由/抽水语义**）。
//!
//! 短键方言（§8.5，v1 构建语义）：
//! - `thh` = 矿工声明算力（由**被接受**份额难度速率推算）；
//! - `s_thh` = 会话实际接受速率（v1 纯透传 ⇒ 与 thh 同值，分列保留字段面）；
//! - `f_h`  = 抽取算力：**v1 恒 0**（无路由代码——硬约束②的字段面体现）；
//!   v2 由 `nexbea::fee`（M4）经本句柄写入；
//! - `phh`  = 上游接受回执推算的池端速率（v1 与 thh 同源）；
//! - `wn`   = 设备登录时间戳 ms；`ua` = 矿机标识（subscribe 首参观测）；
//! - `nc`   = 活跃连接数（内存实时值；DB `servers.nc` 列由 scheduler 15min 持久化）。
//!
//! 无效份额计数（蓝本 §6.3「统计面板明示丢弃数，不允许静默」）：
//! `fail` = 矿工可见拒收总数（池端拒收 + 本地拦截），`local_rejected` 单列，
//! 二者都从 `GET /api/port/{id}/workers` 与 `/api/sys/info` 可对账。

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::models::stats::{PortStat, WorkerWire};

/// 速率估计窗口（§C「实时」= 秒级内存源；30s 采样落库见 scheduler）。
const RATE_WINDOW_MS: i64 = 60_000;
/// 每端口 worker 行数上限（超出按 last_seen 逐出最旧离线行——内存有界）。
const MAX_WORKERS_PER_PORT: usize = 10_000;

/// 份额难度滑动窗口 → hash 速率（hash/s = Σdifficulty / 有效秒）。
#[derive(Default)]
pub(crate) struct RateEstimator {
    events: VecDeque<(i64, f64)>,
}

impl RateEstimator {
    pub(crate) fn push(&mut self, now_ms: i64, difficulty: f64) {
        self.events.push_back((now_ms, difficulty));
        while let Some(&(ts, _)) = self.events.front() {
            if now_ms - ts > RATE_WINDOW_MS {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }

    fn rate(&self, now_ms: i64) -> f64 {
        if self.events.is_empty() {
            return 0.0;
        }
        let first = self.events.front().map(|(t, _)| *t).unwrap_or(now_ms);
        // clamp 安全：RATE_WINDOW_MS ≥ 1（常量 60_000）
        let span_ms = (now_ms - first).clamp(1, RATE_WINDOW_MS) as f64;
        self.events.iter().map(|(_, d)| *d).sum::<f64>() / (span_ms / 1000.0)
    }
}

/// 防护/上游动作计数器（§7.5「防护动作可观测」+ §7.5.1「上游侧结果同盘可观测」；
/// `GET /api/sys/info` 输出，T12 断言递增）。
#[derive(Debug, Default)]
pub struct GuardCounters {
    pub handshake_dropped: AtomicU64,
    pub handshake_flood_ban: AtomicU64,
    pub softban: AtomicU64,
    pub conn_gate_denied: AtomicU64,
    pub accept_throttled: AtomicU64,
    pub authorize_invalid: AtomicU64,
    /// 上游建连失败（主+备都试完仍失败计 1 次；每次尝试失败也累加——
    /// 面板按「池端连接风控」口径核对 §7.5.1）。
    pub up_connect_fail: AtomicU64,
    pub up_rejected: AtomicU64,
    pub up_closed: AtomicU64,
}

impl GuardCounters {
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "handshake_dropped": self.handshake_dropped.load(Ordering::Relaxed),
            "handshake_flood_ban": self.handshake_flood_ban.load(Ordering::Relaxed),
            "softban": self.softban.load(Ordering::Relaxed),
            "conn_gate_denied": self.conn_gate_denied.load(Ordering::Relaxed),
            "accept_throttled": self.accept_throttled.load(Ordering::Relaxed),
            "authorize_invalid": self.authorize_invalid.load(Ordering::Relaxed),
            "up_connect_fail": self.up_connect_fail.load(Ordering::Relaxed),
            "up_rejected": self.up_rejected.load(Ordering::Relaxed),
            "up_closed": self.up_closed.load(Ordering::Relaxed),
        })
    }
}

/// 端口运行时（每启动端口一份）。
#[derive(Default)]
pub struct PortRuntime {
    /// nc：活跃下游会话（闸后）。
    pub conn: AtomicU32,
    pub online: AtomicU32,
    pub offline: AtomicI64,
    /// 平均份额往返延迟 ms（EWMA，定点 ×1000 存储避免锁）。
    pub delay_milli: AtomicI64,
    /// 被接受份额速率（thh/s_thh/phh v1 同源；窗口滑动）。
    accepted: RwLock<RateEstimator>,
    pub started_ms: AtomicI64,
    /// v2 路由速率写入位（v1 恒 0——f_h 字段面唯一非零路径在 `fee::`，M4）。
    /// `pub(crate)`：类型 `RateEstimator` 是本模块私有，字段不外泄。
    pub(crate) routed_rate: RwLock<RateEstimator>,
}

impl PortRuntime {
    pub fn on_session_open(&self) {
        self.conn.fetch_add(1, Ordering::Relaxed);
    }
    pub fn on_session_close(&self, was_online: bool) {
        self.conn.fetch_sub(1, Ordering::Relaxed);
        if was_online {
            self.online.fetch_sub(1, Ordering::Relaxed);
            self.offline.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn on_authorized(&self) {
        self.online.fetch_add(1, Ordering::Relaxed);
    }
    /// 接受份额 → 速率估计 + 延迟 EWMA（0.2 α）。
    pub fn on_share_accepted(&self, now_ms: i64, difficulty: f64, delay_ms: i64) {
        self.accepted.write().unwrap().push(now_ms, difficulty);
        let prev = self.delay_milli.load(Ordering::Relaxed);
        let next = if prev == 0 {
            delay_ms * 1000
        } else {
            (prev as f64 * 0.8 + (delay_ms * 1000) as f64 * 0.2) as i64
        };
        self.delay_milli.store(next, Ordering::Relaxed);
    }
    pub fn conn(&self) -> i32 {
        self.conn.load(Ordering::Relaxed) as i32
    }

    /// v2 路由份额速率（f_h 抽取算力的速率源；worker 在 route_next 出账时调用）。
    /// v1 编译单元无调用方，且 `snapshot` 的 f_h 分支恒 0（结构保证，§8.5）。
    pub fn on_share_routed(&self, now_ms: i64, difficulty: f64) {
        self.routed_rate.write().unwrap().push(now_ms, difficulty);
    }

    pub fn snapshot(&self, now_ms: i64) -> PortStat {
        let acc = self.accepted.read().unwrap();
        let thh = acc.rate(now_ms);
        let routed = self.routed_rate.read().unwrap();
        PortStat {
            online: self.online.load(Ordering::Relaxed) as i32,
            offline: self.offline.load(Ordering::Relaxed) as i32,
            delay: (self.delay_milli.load(Ordering::Relaxed) / 1000) as i32,
            thh,
            s_thh: thh,
            // v1：`fee` 目录不在编译单元，f_h 恒 0 是**结构保证**而非常量。
            f_h: if cfg!(feature = "v1") {
                0.0
            } else {
                routed.rate(now_ms)
            },
            phh: thh,
            conn: self.conn(),
        }
    }
}

/// 设备（worker_key=全 authorize username，§3.3/§8.5 行级粒度）运行时。
pub struct WorkerRuntime {
    pub server_id: String,
    pub worker_key: String,
    pub wallet: String,
    pub device: String,
    pub ua: RwLock<String>,
    /// wn：首次登录时间戳 ms。
    pub wn: AtomicI64,
    pub last_seen: AtomicI64,
    pub succ: AtomicI64,
    /// fail：矿工可见拒收总数（池拒 + 本地拦截）——i_s 的面板口径。
    pub fail: AtomicI64,
    /// 本地拦截数（开关开启时；单列以便与池端拒收区分审计）。
    pub local_rejected: AtomicI64,
    /// 路由计数（v2；user/dev 两列分列，§8.5 `nexbea_routed_user/dev`；
    /// `routed_accepted`=被池接受对账位，注 3 routed+1/accepted+0；v1 恒 0）。
    pub routed_user: AtomicI64,
    pub routed_dev: AtomicI64,
    pub routed_accepted: AtomicI64,
    /// 该设备当前生效费率（§8.5 `nexbea_user_fee_bps`/`nexbea_dev_fee_bps`；
    /// 行级可见=硬约束⑤；v1 恒 0）。
    pub user_fee_bps: AtomicI64,
    pub dev_fee_bps: AtomicI64,
    pub delay_milli: AtomicI64,
    pub dc: AtomicI64,
    pub online: AtomicBool,
    accepted: RwLock<RateEstimator>,
}

impl WorkerRuntime {
    fn new(server_id: &str, worker_key: &str, now_ms: i64) -> Arc<Self> {
        let (wallet, device) = crate::proxy::util::split_username(worker_key);
        Arc::new(Self {
            server_id: server_id.to_string(),
            worker_key: worker_key.to_string(),
            wallet,
            device,
            ua: RwLock::new(String::new()),
            wn: AtomicI64::new(now_ms),
            last_seen: AtomicI64::new(now_ms),
            succ: AtomicI64::new(0),
            fail: AtomicI64::new(0),
            local_rejected: AtomicI64::new(0),
            routed_user: AtomicI64::new(0),
            routed_dev: AtomicI64::new(0),
            routed_accepted: AtomicI64::new(0),
            user_fee_bps: AtomicI64::new(0),
            dev_fee_bps: AtomicI64::new(0),
            delay_milli: AtomicI64::new(0),
            dc: AtomicI64::new(0),
            online: AtomicBool::new(true),
            accepted: RwLock::new(RateEstimator::default()),
        })
    }

    pub fn on_share_accepted(&self, now_ms: i64, difficulty: f64, delay_ms: i64) {
        self.succ.fetch_add(1, Ordering::Relaxed);
        self.last_seen.store(now_ms, Ordering::Relaxed);
        self.accepted.write().unwrap().push(now_ms, difficulty);
        let prev = self.delay_milli.load(Ordering::Relaxed);
        let next = if prev == 0 {
            delay_ms * 1000
        } else {
            (prev as f64 * 0.8 + (delay_ms * 1000) as f64 * 0.2) as i64
        };
        self.delay_milli.store(next, Ordering::Relaxed);
    }

    pub fn on_share_rejected(&self, now_ms: i64, local: bool) {
        self.fail.fetch_add(1, Ordering::Relaxed);
        if local {
            self.local_rejected.fetch_add(1, Ordering::Relaxed);
        }
        self.last_seen.store(now_ms, Ordering::Relaxed);
    }

    /// v2 路由出账计数（worker 在 route_next 返回 UserFee/DevFee 时调用；
    /// §8.5 `nexbea_routed_user/dev`。v1 编译单元无调用方=恒 0）。
    pub fn on_share_routed(&self, dev: bool) {
        if dev {
            self.routed_dev.fetch_add(1, Ordering::Relaxed);
        } else {
            self.routed_user.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// 被路由份额被池接受（注 2 对账位；永不进费基）。
    pub fn on_routed_accepted(&self) {
        self.routed_accepted.fetch_add(1, Ordering::Relaxed);
    }
    /// 该设备当前生效费率行级展示（§8.5 `nexbea_*_fee_bps`；硬约束⑤行级可见）。
    pub fn set_fee_bps(&self, user_bps: i64, dev_bps: i64) {
        self.user_fee_bps.store(user_bps, Ordering::Relaxed);
        self.dev_fee_bps.store(dev_bps, Ordering::Relaxed);
    }

    pub fn to_wire(&self, now_ms: i64) -> WorkerWire {
        let acc = self.accepted.read().unwrap();
        let thh = acc.rate(now_ms);
        let total = self.succ.load(Ordering::Relaxed) + self.fail.load(Ordering::Relaxed);
        let r = if total > 0 {
            self.fail.load(Ordering::Relaxed) as f64 * 100.0 / total as f64
        } else {
            0.0
        };
        let online = self.online.load(Ordering::Relaxed);
        WorkerWire {
            id: format!("{}:{}", self.server_id, self.worker_key),
            sid: self.server_id.clone(),
            server_id: self.server_id.clone(),
            wallet: self.wallet.clone(),
            ua: self.ua.read().unwrap().clone(),
            wn: self.wn.load(Ordering::Relaxed),
            delay: self.delay_milli.load(Ordering::Relaxed) as f64 / 1000.0,
            dly: self.delay_milli.load(Ordering::Relaxed) as f64 / 1000.0,
            r,
            succ: self.succ.load(Ordering::Relaxed),
            fail: self.fail.load(Ordering::Relaxed),
            // 无效算力（§A5「无效算力 f」）：拒绝份额难度速率≈ fail 窗口速率占比；
            // M2 口径=拒绝计数×当前速率均值，保持 f64 字段面稳定（对账项 D12 同族）。
            f: self.fail.load(Ordering::Relaxed) as f64 * thh.max(0.0) / (total.max(1) as f64),
            thh,
            s_thh: thh,
            phh: thh,
            s_phh: thh,
            rr: 0,
            ct: false,
            dc: self.dc.load(Ordering::Relaxed),
            pl: 0,
            ca: 0,
            status: if online { 2 } else { 0 },
            online,
            offline: !online,
            // v1：这些原子恒 0（§2.3 兼容契约豁免的观测字段面——`fee/` 不在
            // 编译单元，无任何写入路径；v2 由 proxy worker 经 fee:: 写入）。
            nexbea_user_fee_bps: self.user_fee_bps.load(Ordering::Relaxed) as i32,
            nexbea_dev_fee_bps: self.dev_fee_bps.load(Ordering::Relaxed) as i32,
            nexbea_routed_user: self.routed_user.load(Ordering::Relaxed),
            nexbea_routed_dev: self.routed_dev.load(Ordering::Relaxed),
            nexbea_routed_accepted: self.routed_accepted.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
pub struct StatsStore {
    ports: RwLock<HashMap<String, Arc<PortRuntime>>>,
    workers: RwLock<HashMap<String, HashMap<String, Arc<WorkerRuntime>>>>,
    pub guards: Arc<GuardCounters>,
}

impl StatsStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 端口运行时（装配层启动时创建）。
    pub fn ensure_port(&self, server_id: &str, now_ms: i64) -> Arc<PortRuntime> {
        let mut ports = self.ports.write().unwrap();
        let rt = ports.entry(server_id.to_string()).or_insert_with(|| {
            let p = PortRuntime::default();
            p.started_ms.store(now_ms, Ordering::Relaxed);
            Arc::new(p)
        });
        rt.clone()
    }

    pub fn port(&self, server_id: &str) -> Option<Arc<PortRuntime>> {
        self.ports.read().unwrap().get(server_id).cloned()
    }

    pub fn snapshot(&self, server_id: &str) -> PortStat {
        let now = crate::app::now_ms();
        self.port(server_id)
            .map(|p| p.snapshot(now))
            .unwrap_or_default()
    }

    /// 兼容 M1 面（scheduler 全量覆写展示行的钩子；M2 起生产路径不再整体 set）。
    pub fn set(&self, server_id: &str, _stat: PortStat) {
        // 保留 API；运行时快照由 PortRuntime 派生，不再接受外部整体覆盖。
        let _ = server_id;
    }

    pub fn remove(&self, server_id: &str) {
        self.ports.write().unwrap().remove(server_id);
        self.workers.write().unwrap().remove(server_id);
    }

    /// authorize 通过（无论池端结果先登记观测——原版语义「记录钱包」在
    /// authorize 时点；被拒设备的观测残留无害且利于排障）。
    pub fn worker_on_authorize(
        &self,
        server_id: &str,
        worker_key: &str,
        ua: Option<&str>,
        now_ms: i64,
    ) -> Arc<WorkerRuntime> {
        let mut all = self.workers.write().unwrap();
        let per_port = all.entry(server_id.to_string()).or_default();
        if let Some(existing) = per_port.get(worker_key) {
            existing.online.store(true, Ordering::Relaxed);
            existing.wn.store(now_ms, Ordering::Relaxed);
            existing.last_seen.store(now_ms, Ordering::Relaxed);
            if let Some(ua) = ua {
                *existing.ua.write().unwrap() = ua.to_string();
            }
            return existing.clone();
        }
        if per_port.len() >= MAX_WORKERS_PER_PORT {
            // 内存有界：逐出最旧离线行（在线行永不逐出——闸已限并发，正常不触发）。
            let victim = per_port
                .iter()
                .filter(|(_, w)| !w.online.load(Ordering::Relaxed))
                .min_by_key(|(_, w)| w.last_seen.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                per_port.remove(&k);
            }
        }
        let w = WorkerRuntime::new(server_id, worker_key, now_ms);
        if let Some(ua) = ua {
            *w.ua.write().unwrap() = ua.to_string();
        }
        per_port.insert(worker_key.to_string(), w.clone());
        w
    }

    pub fn worker_lookup(&self, server_id: &str, worker_key: &str) -> Option<Arc<WorkerRuntime>> {
        self.workers
            .read()
            .unwrap()
            .get(server_id)?
            .get(worker_key)
            .cloned()
    }

    /// `GET /api/port/{id}/workers` 数据源（§8.5 workers 方言）。
    pub fn workers_of(&self, server_id: &str) -> Vec<WorkerWire> {
        let now = crate::app::now_ms();
        let all = self.workers.read().unwrap();
        all.get(server_id)
            .map(|m| m.values().map(|w| w.to_wire(now)).collect())
            .unwrap_or_default()
    }

    /// 端口聚合诊断（本地拦截数等审计可见面，进 `/api/sys/info`）。
    pub fn port_diagnostics(&self, server_id: &str) -> serde_json::Value {
        let all = self.workers.read().unwrap();
        let mut local_rejected = 0u64;
        let mut fail = 0u64;
        let mut succ = 0u64;
        if let Some(m) = all.get(server_id) {
            for w in m.values() {
                local_rejected += w.local_rejected.load(Ordering::Relaxed) as u64;
                fail += w.fail.load(Ordering::Relaxed) as u64;
                succ += w.succ.load(Ordering::Relaxed) as u64;
            }
        }
        serde_json::json!({
            "share_accepted": succ,
            "share_rejected": fail,
            "share_local_rejected": local_rejected,
        })
    }

    /// scheduler 遍历面。
    pub fn port_ids(&self) -> Vec<String> {
        self.ports.read().unwrap().keys().cloned().collect()
    }

    pub fn guards(&self) -> &Arc<GuardCounters> {
        &self.guards
    }

    /// 全实例聚合（scheduler 15min 全局 stats 行 + currency 聚合）。
    pub fn totals(&self) -> (i32, i32, i64) {
        let ports = self.ports.read().unwrap();
        let mut online = 0i32;
        let mut offline = 0i32;
        let mut delay_sum = 0i64;
        for p in ports.values() {
            online += p.online.load(Ordering::Relaxed) as i32;
            offline += p.offline.load(Ordering::Relaxed) as i32;
            delay_sum += p.delay_milli.load(Ordering::Relaxed) / 1000;
        }
        let n = ports.len().max(1) as i64;
        (online, offline, delay_sum / n)
    }
}

/// `StatsHandle(Arc<stats::Store>)`（§1.5）。
#[derive(Clone)]
pub struct StatsHandle(pub Arc<StatsStore>);

impl StatsHandle {
    pub fn guards(&self) -> Arc<GuardCounters> {
        self.0.guards.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_runtime_counters_and_snapshot_dialect() {
        let store = StatsStore::new();
        let rt = store.ensure_port("srv1", 1000);
        rt.on_session_open();
        rt.on_authorized();
        store.worker_on_authorize("srv1", "0xA.b1", Some("miner/1.0"), 1000);
        rt.on_share_accepted(2000, 16.0, 40);
        let snap = rt.snapshot(2000);
        assert_eq!(snap.conn, 1);
        assert_eq!(snap.online, 1);
        assert!(snap.thh > 0.0, "接受份额必须体现在 thh");
        assert_eq!(snap.f_h, 0.0, "v1 f_h 恒 0（§8.5）");
        rt.on_session_close(true);
        assert_eq!(rt.conn(), 0);
        assert_eq!(rt.offline.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn worker_fail_counts_local_and_pool_separately() {
        let store = StatsStore::new();
        store.ensure_port("s", 0);
        let w = store.worker_on_authorize("s", "wallet.rig", None, 0);
        w.on_share_accepted(10, 8.0, 12);
        w.on_share_rejected(20, true); // 本地拦截
        w.on_share_rejected(30, false); // 池端拒收
        let wire = store.workers_of("s").remove(0);
        assert_eq!(wire.succ, 1);
        assert_eq!(wire.fail, 2, "i_s 面板口径=池拒+本地拦截合计");
        let diag = store.port_diagnostics("s");
        assert_eq!(diag["share_local_rejected"], 1, "本地拦截单列可对账");
        assert_eq!(diag["share_rejected"], 2);
    }

    #[test]
    fn worker_relogin_updates_wn_keeps_counters() {
        let store = StatsStore::new();
        let w1 = store.worker_on_authorize("s", "w.k", Some("ua1"), 100);
        w1.on_share_accepted(150, 4.0, 5);
        drop(w1);
        let w2 = store.worker_on_authorize("s", "w.k", Some("ua2"), 999);
        assert_eq!(w2.succ.load(Ordering::Relaxed), 1, "重登不吞历史");
        assert_eq!(w2.wn.load(Ordering::Relaxed), 999, "wn=最近登录");
        assert_eq!(*w2.ua.read().unwrap(), "ua2");
    }
}
