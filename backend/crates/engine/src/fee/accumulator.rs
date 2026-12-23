//! 确定性份额路由器（§3.3；全工程算术唯一出处）。
//!
//! 口径钉死（终审修订）：
//! - **记账基数 A = `on_share_accepted` 调用数**（路由判定=Miner 且被池接受的
//!   份额，含暂停冻结调用）；被路由份额的 `result:true` **永不**进本模块
//!   （§3.2/注 2——二次计费排除）。
//! - 暂停冻结 + 硬上界（D22）：`channel_paused ⇒ 零累加`，欠费不追补；
//!   `acc_user ≤ 11999`、`acc_dev ≤ 19999`（V17 CHECK 与此对齐）。
//! - 全程整数 bps 算术，无浮点、无随机（D3；`rr` 字段恒 0）。
//!
//! T5 不变量（对每累加器 x ∈ {user, dev}，`bps_x` = 生效费率）：
//! ① 上界 `routed_x ≤ ⌊bps_x·A/10000⌋` 任意交错恒成立（实收≤披露）；
//! ② 下界（滞后≤1）`routed_x ≥ ⌊bps_x·A/10000⌋ − 1` 承诺于串行事件流；
//! ③ 守恒 `bps_x·A + 补缴注入 = routed_x·10000 + acc_x + unbanked{paused|capped}`。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// 记账单位：bps·share（满 10000 = 路由 1 条份额）。
pub const BPS_BASE: u64 = 10_000;
/// 平台开发费基准档（§3.1 dev_fee=10 bps=0.1%；实际生效值只来自 fee-config，
/// 本常量仅作披露默认/文档口径——INV-2：本地无旁路可手改开发费）。
pub const DEV_FEE_BPS: i32 = 10;
/// INV-3 上限：user+dev ≤ 2000 bps。
pub const MAX_TOTAL_BPS: i32 = 2000;
/// V17 CHECK 值域（D22：封顶保证 flush 行恒满足约束）。
pub const ACC_USER_MAX: u64 = 11_999;
pub const ACC_DEV_MAX: u64 = 19_999;

/// 下一条提交的份额去向。DevFee 含补缴出账（§3.5 欠账经 `accrete_debt`
/// 并入 acc_dev 后与常规开发费同路出账，每次仍 ≤1 条/份额——无洪峰）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Miner,
    UserFee,
    DevFee,
}

/// `set_rates` 运行期钳制结果（INV-3：只允许下调，方向利于矿工）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateUpdate {
    pub user_bps: u16,
    pub dev_bps: u16,
    /// 请求值与生效值不一致 ⇒ 调用方审计 `fee_rate_clamped`（high，diff 含
    /// 请求值/生效值，§3.2）。
    pub clamped: bool,
    pub requested_dev_bps: u16,
}

/// 路由/对账计数（§3.6 披露与 §8.3 `/fee/verify` 的同源计数器）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouterCounters {
    /// A = `on_share_accepted` 调用数（含冻结；被路由份额已按 §3.2 排除）。
    pub acc_events: u64,
    pub routed_user: u64,
    pub routed_dev: u64,
    pub accepted_user: u64,
    pub accepted_dev: u64,
    /// 被路由份额被池拒（注 3：账损在该矿工；不回滚、不补投）。
    pub routed_rejected: u64,
    /// 冻结少收（暂停期接受的份额 ×(user+dev)）。
    pub unbanked_paused: u64,
    /// 封顶截断少收（利于矿工方向）。
    pub unbanked_capped: u64,
    /// 补缴注入累计单位（守恒式③的加项）。
    pub debt_injected: u64,
}

impl RouterCounters {
    /// 逐字段饱和差（§8.3 近 24h 窗口=当前累计 − 基线快照；单写者时序保证
    /// 差非负，饱和仅防御）。
    pub fn saturating_sub(&self, base: &Self) -> Self {
        Self {
            acc_events: self.acc_events.saturating_sub(base.acc_events),
            routed_user: self.routed_user.saturating_sub(base.routed_user),
            routed_dev: self.routed_dev.saturating_sub(base.routed_dev),
            accepted_user: self.accepted_user.saturating_sub(base.accepted_user),
            accepted_dev: self.accepted_dev.saturating_sub(base.accepted_dev),
            routed_rejected: self.routed_rejected.saturating_sub(base.routed_rejected),
            unbanked_paused: self.unbanked_paused.saturating_sub(base.unbanked_paused),
            unbanked_capped: self.unbanked_capped.saturating_sub(base.unbanked_capped),
            debt_injected: self.debt_injected.saturating_sub(base.debt_injected),
        }
    }
}

/// 每 `(server_id, worker_key)` 一个实例，宿主 [`FeeAccumStore`]（§3.3 注 6：
/// 断线不清除、重启从 `fee_accum` 装载）。
#[derive(Debug)]
pub struct ShareRouter {
    user_bps: u16,
    dev_bps: u16,
    acc_user: u64,
    acc_dev: u64,
    dirty: bool,
    counters: RouterCounters,
    /// 装配身份（账本/pending/repay 载体）：币种 + 操作者 fee 钱包（INV-1 生效行）。
    /// 池地址不落条目（台账行由装配层按 servers 现值查询填充）。
    coin: Arc<str>,
    user_wallet: Arc<str>,
}

// 全进程 ShareRouter 构造计数（INV-1 短路自证：fee=0 ⇒ 恒 0；T4/T6/T10 断言源，
// 规格 §10-T4 点名 SHARE_ROUTER_CTOR_COUNT）。
static SHARE_ROUTER_CTOR_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn ctor_count() -> u64 {
    SHARE_ROUTER_CTOR_COUNT.load(Ordering::Relaxed)
}

impl ShareRouter {
    /// 构造即计数——装配层只在 INV-1 生效行存在时调用（无生效行 ⇒ 永不构造）。
    pub fn new(user_bps: u16, dev_bps: u16) -> Self {
        SHARE_ROUTER_CTOR_COUNT.fetch_add(1, Ordering::Relaxed);
        let mut s = Self {
            user_bps: 0,
            dev_bps: 0,
            acc_user: 0,
            acc_dev: 0,
            dirty: false,
            counters: RouterCounters::default(),
            coin: Arc::from(""),
            user_wallet: Arc::from(""),
        };
        s.clamp_rates(user_bps, dev_bps);
        s
    }

    /// 从 `fee_accum` 装载（同样计入 ctor 计数——条目确被构造，与内存路径同口径）。
    pub fn with_acc(user_bps: u16, dev_bps: u16, acc_user: u64, acc_dev: u64) -> Self {
        let mut s = Self::new(user_bps, dev_bps);
        s.acc_user = acc_user.min(ACC_USER_MAX);
        s.acc_dev = acc_dev.min(ACC_DEV_MAX);
        s
    }

    fn clamp_rates(&mut self, user_bps: u16, dev_bps: u16) -> RateUpdate {
        // INV-3 运行期钳制：effective_dev = min(dev, 2000 − user)（只降不升）。
        let user = user_bps.min(MAX_TOTAL_BPS as u16);
        let allowed = (MAX_TOTAL_BPS as u16).saturating_sub(user);
        let dev = dev_bps.min(allowed);
        self.user_bps = user;
        self.dev_bps = dev;
        self.dirty = true;
        RateUpdate {
            user_bps: user,
            dev_bps: dev,
            clamped: dev < dev_bps,
            requested_dev_bps: dev_bps,
        }
    }

    /// fee-config 热更新入口（§3.2 INV-3 运行期二次钳制；返回生效值供审计/披露）。
    pub fn set_rates(&mut self, user_bps: u16, dev_bps: u16) -> RateUpdate {
        self.clamp_rates(user_bps, dev_bps)
    }

    /// 池确认一条**路由判定为 Miner** 的矿工份额被接受（§3.3 伪码；被路由份额
    /// 的 ack 不调用本函数——注 2 记账排除，[`ShareRouter::mark_routed_accepted`]
    /// 才是其去处）。`channel_paused` 由会话任务从自己的 ChannelState 传入
    /// （同键两会话各传各的，互不串扰，§7.5.1 连接粒度）。
    pub fn on_share_accepted(&mut self, channel_paused: bool) {
        self.counters.acc_events += 1;
        if channel_paused {
            // 冻结：暂停期接受的份额不再入 acc，欠费不追补（注 5「宁少收」极限）。
            self.counters.unbanked_paused += self.user_bps as u64 + self.dev_bps as u64;
            return;
        }
        self.credit(self.user_bps as u64, self.dev_bps as u64);
    }

    fn credit(&mut self, user_units: u64, dev_units: u64) {
        let new = self.acc_user + user_units;
        self.acc_user = new.min(ACC_USER_MAX);
        if new > ACC_USER_MAX {
            self.counters.unbanked_capped += new - ACC_USER_MAX;
        }
        let new = self.acc_dev + dev_units;
        self.acc_dev = new.min(ACC_DEV_MAX);
        if new > ACC_DEV_MAX {
            self.counters.unbanked_capped += new - ACC_DEV_MAX;
        }
        if user_units > 0 || dev_units > 0 {
            self.dirty = true;
        }
    }

    /// 矿工提交新份额、即将转发时调用；每次调用至多路由 1 条（天然限速）。
    /// 用户费优先出账，再开发费（§3.3 伪码）。
    pub fn route_next(&mut self, channel_paused: bool) -> Route {
        if channel_paused {
            return Route::Miner; // 注 5：零路由，份额走矿工原路
        }
        if self.acc_user >= BPS_BASE {
            self.acc_user -= BPS_BASE;
            self.counters.routed_user += 1;
            self.dirty = true;
            return Route::UserFee;
        }
        if self.acc_dev >= BPS_BASE {
            self.acc_dev -= BPS_BASE;
            self.counters.routed_dev += 1;
            self.dirty = true;
            return Route::DevFee;
        }
        Route::Miner
    }

    /// 路由决策已做但**本地校验/通道原因未能以 fee 身份提交** ⇒ 归还已扣的
    /// 10000 单位（值域内回补；超出上界的残值计入 capped 少收，方向利于矿工）。
    pub fn refund(&mut self, route: Route) {
        match route {
            Route::Miner => {}
            Route::UserFee => {
                self.counters.routed_user = self.counters.routed_user.saturating_sub(1);
                let new = self.acc_user + BPS_BASE;
                self.acc_user = new.min(ACC_USER_MAX);
                if new > ACC_USER_MAX {
                    self.counters.unbanked_capped += new - ACC_USER_MAX;
                }
                self.dirty = true;
            }
            Route::DevFee => {
                self.counters.routed_dev = self.counters.routed_dev.saturating_sub(1);
                let new = self.acc_dev + BPS_BASE;
                self.acc_dev = new.min(ACC_DEV_MAX);
                if new > ACC_DEV_MAX {
                    self.counters.unbanked_capped += new - ACC_DEV_MAX;
                }
                self.dirty = true;
            }
        }
    }

    /// 被路由份额的池端 ack（注 2：只进 routed→accepted 对账计数，**永不**入账 acc）。
    pub fn mark_routed_accepted(&mut self, route: Route, accepted: bool) {
        match route {
            Route::UserFee => {
                if accepted {
                    self.counters.accepted_user += 1;
                } else {
                    self.counters.routed_rejected += 1;
                }
            }
            Route::DevFee => {
                if accepted {
                    self.counters.accepted_dev += 1;
                } else {
                    self.counters.routed_rejected += 1;
                }
            }
            Route::Miner => {}
        }
    }

    /// 补缴分批注入（§3.5）：调用方保证
    /// `take = min(队列剩余, 10000, 19999 − acc_dev)`；本函数只累加并置界。
    pub fn accrete_debt(&mut self, bps_units: u64) {
        let new = self.acc_dev + bps_units;
        self.acc_dev = new.min(ACC_DEV_MAX);
        if new > ACC_DEV_MAX {
            self.counters.unbanked_capped += new - ACC_DEV_MAX;
        }
        self.counters.debt_injected += bps_units;
        self.dirty = true;
    }

    pub fn rates(&self) -> (u16, u16) {
        (self.user_bps, self.dev_bps)
    }
    pub fn accs(&self) -> (u64, u64) {
        (self.acc_user, self.acc_dev)
    }
    /// 装配身份读取（coin + 操作者 fee 钱包；账本/repay/verify 载体）。
    pub fn identity(&self) -> (Arc<str>, Arc<str>) {
        (self.coin.clone(), self.user_wallet.clone())
    }
    /// 装配身份刷新（每次会话借用/配置热更由 acquire 统一调用）。
    pub fn set_identity(&mut self, coin: Arc<str>, user_wallet: Arc<str>) {
        self.coin = coin;
        self.user_wallet = user_wallet;
    }
    pub fn counters(&self) -> RouterCounters {
        self.counters
    }
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }
    /// 优雅停机 flush 前的强制置脏（重启装载不丢最后增量以外的状态）。
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }
}

/// 进程级累加器宿主（§3.3 注 6）：断线不清除；dirty 由 scheduler 30s flush
/// 进 `fee_accum`；启动装载。键 = (server_id, worker_key)，worker_key =
/// authorize 解析出的**完整 username 观测串**（工人粒度，终审修订口径）。
/// 条目映射：(server_id, worker_key) → 共享路由（注 6）。
type EntryMap = HashMap<(String, String), Arc<Mutex<ShareRouter>>>;

/// 快照条目（scheduler flush / 面板联查用）。
pub type AccumEntry = ((String, String), Arc<Mutex<ShareRouter>>);

/// [`FeeAccumStore::acquire`] 借用时的装配身份/费率（§3.3：
/// INV-1 生效行为装配前提；每次借用随权威源刷新，INV-3 钳制在 attach）。
pub struct AcquireId<'a> {
    pub coin: &'a str,
    pub user_wallet: &'a str,
    pub user_bps: u16,
    pub dev_bps: u16,
}

#[derive(Default)]
pub struct FeeAccumStore {
    entries: RwLock<EntryMap>,
}

impl FeeAccumStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 会话 Authorized 时借用条目（无则构造——调用前提是 INV-1 生效行存在）。
    /// `loaded` 提供 V17 装载值（仅条目首建时采用）；`coin`/`user_wallet` 为
    /// 装配身份（账本/pending/repay 载体），每次借用都刷新。
    pub fn acquire(
        self: &Arc<Self>,
        server_id: &str,
        worker_key: &str,
        id: AcquireId<'_>,
        loaded: Option<(u64, u64)>,
    ) -> Arc<Mutex<ShareRouter>> {
        let key = (server_id.to_string(), worker_key.to_string());
        if let Some(e) = self.entries.read().unwrap().get(&key) {
            // 同键复用条目：费率/身份跟随本次会话的权威源刷新（含 INV-3 钳制）。
            let mut r = e.lock().unwrap();
            r.set_identity(id.coin.into(), id.user_wallet.into());
            r.set_rates(id.user_bps, id.dev_bps);
            return e.clone();
        }
        let mut w = self.entries.write().unwrap();
        if let Some(e) = w.get(&key) {
            // 双检：并发 authorize 不重复构造
            let mut r = e.lock().unwrap();
            r.set_identity(id.coin.into(), id.user_wallet.into());
            r.set_rates(id.user_bps, id.dev_bps);
            return e.clone();
        }
        let mut router = match loaded {
            Some((a_u, a_d)) => ShareRouter::with_acc(id.user_bps, id.dev_bps, a_u, a_d),
            None => ShareRouter::new(id.user_bps, id.dev_bps),
        };
        router.set_identity(id.coin.into(), id.user_wallet.into());
        let e = Arc::new(Mutex::new(router));
        w.insert(key, e.clone());
        e
    }

    pub fn get(&self, server_id: &str, worker_key: &str) -> Option<Arc<Mutex<ShareRouter>>> {
        self.entries
            .read()
            .unwrap()
            .get(&(server_id.to_string(), worker_key.to_string()))
            .cloned()
    }

    pub fn entries_of_server(&self, server_id: &str) -> Vec<Arc<Mutex<ShareRouter>>> {
        self.entries
            .read()
            .unwrap()
            .iter()
            .filter(|((s, _), _)| s == server_id)
            .map(|(_, e)| e.clone())
            .collect()
    }

    /// 补缴注入目标：该端口任一现存条目（工人粒度轮转在 repay tick 层做；
    /// 端口无活条目 ⇒ None=欠账保留到下次会话建立）。
    pub fn pick_for_repay(&self, server_id: &str) -> Option<Arc<Mutex<ShareRouter>>> {
        self.entries_of_server(server_id).into_iter().next()
    }

    pub fn snapshot(&self) -> Vec<AccumEntry> {
        self.entries
            .read()
            .unwrap()
            .iter()
            .map(|(k, e)| (k.clone(), e.clone()))
            .collect()
    }

    /// 30s flush：dirty 条目收集为待写行（值域 CHECK 违例=代码缺陷，写库失败
    /// 冒泡由调用方 error 日志处理，不静默吞——§6.2-V17）。
    pub fn collect_dirty(&self) -> Vec<(String, String, i64, i64)> {
        let mut out = Vec::new();
        for ((sid, wk), e) in self.snapshot() {
            let mut r = e.lock().unwrap();
            if r.take_dirty() {
                let (a_u, a_d) = r.accs();
                out.push((sid.clone(), wk.clone(), a_u as i64, a_d as i64));
            }
        }
        out
    }
}

// —————————————————————————— 单元测试（T5 纯逻辑层 + T18 determinism） ——————————————————————————

#[cfg(test)]
mod tests {
    use super::*;

    /// §3.3 伪码逐行对照：user=1500/dev=10 串行流的路由序列确定性。
    #[test]
    fn deterministic_sequence_replay() {
        let drive = |n: usize| -> Vec<Route> {
            let mut r = ShareRouter::new(1500, 10);
            let mut out = Vec::new();
            for _ in 0..n {
                let route = r.route_next(false);
                if route == Route::Miner {
                    r.on_share_accepted(false);
                }
                out.push(route);
            }
            out
        };
        assert_eq!(
            drive(3000),
            drive(3000),
            "同输入序列重放 ⇒ 路由序列逐位相等"
        );
    }

    #[test]
    fn boundary_0p1pct_dev_fee() {
        // 0.1% 边界：dev=10 bps ⇒ 恰 1000 条记账份额出 1 条（滞后 ≤1）。
        let mut r = ShareRouter::new(0, 10);
        for _ in 0..999 {
            assert_eq!(r.route_next(false), Route::Miner);
            r.on_share_accepted(false);
        }
        assert_eq!(r.route_next(false), Route::Miner); // acc=9990 未及 10000
        r.on_share_accepted(false); // 第 1000 条记账 ⇒ acc=10000
        assert_eq!(r.route_next(false), Route::DevFee);
        let c = r.counters();
        assert_eq!(c.acc_events, 1000);
        assert_eq!(r.accs(), (0, 0), "满 10000 即出账清零");
    }

    #[test]
    fn conservation_identity_serial_flow() {
        // 不变量③（无冻结/封顶/补缴段）：bps·A == routed·10000 + acc
        let mut r = ShareRouter::new(1500, 10);
        for _ in 0..10_000 {
            let route = r.route_next(false);
            if route == Route::Miner {
                r.on_share_accepted(false);
            }
            let c = r.counters();
            let (au, ad) = r.accs();
            assert_eq!(1500 * c.acc_events, c.routed_user * 10_000 + au);
            assert_eq!(10 * c.acc_events, c.routed_dev * 10_000 + ad);
        }
        let c = r.counters();
        // 上界① + 串行流下界②
        assert!(c.routed_user <= 1500 * c.acc_events / 10_000);
        assert!(c.routed_user + 1 >= 1500 * c.acc_events / 10_000);
    }

    #[test]
    fn pause_freezes_accounting_and_routing() {
        let mut r = ShareRouter::new(1500, 10);
        r.on_share_accepted(false);
        r.on_share_accepted(false);
        let before = (r.accs(), r.counters().unbanked_paused);
        for _ in 0..50 {
            assert_eq!(r.route_next(true), Route::Miner, "暂停期恒 Miner（零路由）");
            r.on_share_accepted(true);
        }
        let (accs, unbanked) = before;
        assert_eq!(r.accs(), accs, "暂停窗口 acc 与暂停前逐位相等（冻结）");
        assert_eq!(
            r.counters().unbanked_paused,
            unbanked + 50 * (1500 + 10),
            "fee_acc_unbanked{{paused}} 增量 == M×(user+dev)"
        );
    }

    #[test]
    fn cap_bounds_hold_under_any_interleave() {
        let mut r = ShareRouter::new(2000, 0);
        // 顶到上界：连续记账不越 11999（V17 CHECK 前提）
        for _ in 0..50 {
            r.on_share_accepted(false);
            let (au, ad) = r.accs();
            assert!(au <= ACC_USER_MAX && ad <= ACC_DEV_MAX);
        }
        let (au, _) = r.accs();
        assert_eq!(au, ACC_USER_MAX);
        assert!(r.counters().unbanked_capped > 0, "截断部分计入少收计数");
    }

    #[test]
    fn inv3_runtime_clamp_only_down() {
        let mut r = ShareRouter::new(100, 10);
        let u = r.set_rates(1999, 10);
        assert_eq!((u.user_bps, u.dev_bps), (1999, 1), "1999+10>2000 ⇒ 钳到 1");
        assert!(u.clamped);
        assert_eq!(u.requested_dev_bps, 10);
        // 运行期任何路径不得上调上限
        let u = r.set_rates(1990, 20);
        assert_eq!((u.user_bps, u.dev_bps), (1990, 10));
        // user 自身 >2000 也被钳（保存期闸在 API 层，这里是运行期兜底）
        let u = r.set_rates(2500, 10);
        assert_eq!((u.user_bps, u.dev_bps), (2000, 0));
    }

    #[test]
    fn routed_share_never_enters_base() {
        // §3.2 记账基数排除：routed 的 ack 只走 mark_routed_accepted，A 不增长。
        // user=2000（INV-3 上限）⇒ 5 条 accepted 攒满 10000 出 1 条。
        let mut r = ShareRouter::new(2000, 0);
        for _ in 0..5 {
            r.on_share_accepted(false); // A=5, acc=10000
        }
        assert_eq!(r.route_next(false), Route::UserFee);
        r.mark_routed_accepted(Route::UserFee, true);
        r.mark_routed_accepted(Route::UserFee, false);
        let c = r.counters();
        assert_eq!(c.acc_events, 5, "被路由 ack 绝不进记账基数");
        assert_eq!((c.accepted_user, c.routed_rejected), (1, 1));
        assert_eq!(c.routed_user, 1);
    }

    #[test]
    fn store_shares_entry_across_sessions() {
        // 跨会话连续性（注 6）：同键重连命中同条目，acc/counters 不重置。
        // dev=0 隔离 user 维度的路由计数。
        let store = FeeAccumStore::new();
        let e1 = store.acquire(
            "s",
            "w.k",
            AcquireId {
                coin: "ETC",
                user_wallet: "0xfeew",
                user_bps: 1500,
                dev_bps: 0,
            },
            Some((0, 0)),
        );
        for _ in 0..4000 {
            e1.lock().unwrap().route_next(false);
            e1.lock().unwrap().on_share_accepted(false);
        }
        let accs_before = e1.lock().unwrap().accs();
        let routed_before = e1.lock().unwrap().counters().routed_user;
        drop(e1); // 会话销毁（条目本体留在 store）
        let e2 = store.acquire(
            "s",
            "w.k",
            AcquireId {
                coin: "ETC",
                user_wallet: "0xfeew",
                user_bps: 1500,
                dev_bps: 0,
            },
            None,
        ); // 重连命中同键（loaded 忽略）
        assert_eq!(
            e2.lock().unwrap().accs(),
            accs_before,
            "跨会话继续累加，不清零（注 6）"
        );
        let c = e2.lock().unwrap().counters();
        assert_eq!((c.routed_user, c.acc_events), (routed_before, 4000));
    }

    #[test]
    fn restore_from_accum_row_routes_at_theory_rate() {
        // T5 跨会话连续性：6000 单位装载 → 继续喂 4 条 accepted 满万 ⇒ 恰路由 1 条。
        let store = FeeAccumStore::new();
        let b = store.acquire(
            "s",
            "w",
            AcquireId {
                coin: "ETC",
                user_wallet: "0xfeew",
                user_bps: 1000,
                dev_bps: 0,
            },
            Some((6000, 0)),
        );
        for _ in 0..4 {
            b.lock().unwrap().on_share_accepted(false); // 6000 + 1000·4 = 10000
        }
        assert_eq!(b.lock().unwrap().accs().0, 10_000);
        assert_eq!(
            b.lock().unwrap().route_next(false),
            Route::UserFee,
            "攒满 10000 ⇒ 恰出 1 条（断线不归零的直接收益）"
        );
    }
}
