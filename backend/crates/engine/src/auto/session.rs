//! auto 会话数据面（§5.3；复用 §7.5 worker 状态机语义，**在 Authorized 前插入
//! 币种判定**）。
//!
//! 与端口会话（`proxy::worker::Session`）的结构差异（都是 §5.3 的直接后果）：
//! - **上游建连推迟到 authorize 之后**：池按币种从调度表选出，subscribe/authorize
//!   由代理以高段位 id「重放式」首发（§5.3「代理侧 subscribe/authorize」），
//!   矿工原 id 的回执用池端 ack 改写补发——与 worker 主备切换的 ack 改写同一
//!   机制，「每条请求恰好一条回执」守恒不变量保持（T11 断言）；
//! - N 池候选（score 升序 + sticky 窗 + cooldown 排除），非端口面的主备两位；
//! - 托管服务费 `ShareRouter`（键=`auto:{listener_id}` × worker_key，dev 恒 0，
//!   §5.3「不叠加开发费」）：路由决策/换身份/回执映射/难度域注 5 **逐条对齐**
//!   worker 的 fee 路径（同 [`crate::fee::channel::ChannelState`]、同守恒式、
//!   同诚实回执语义）。
//! - §5.2.1 剥离是唯一声明式字节改写；除此之外透传（不改难度、回执如实、
//!   无效份额本地拦截保持默认关——§5.3 蓝本 §6 唯一差异条款）。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::Value;
use tokio::sync::watch;

use super::infer::{self, Inference};
use super::routes::RouteRow;
use super::{AutoRuntime, ListenerDef};
use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::proxy::connection::{connect_pool, Conn, LineResult};
use crate::proxy::frame::{broadcast_error, error_reply, Id, Msg};
use crate::proxy::server::note_handshake_flood;
use crate::proxy::util;
use crate::proxy::worker::{
    build_request, rewrite_id, rewrite_submit_identity, SessionState, FAILOVER_BUDGET,
};
use crate::stats::store::{PortRuntime, WorkerRuntime};

/// 首次上游建连总预算（§5.3「探测超时 10s」=对该会话全部可用池的整体等待；
/// 单池内部建连超时=connection::POOL_CONNECT_TIMEOUT）。
const INIT_CONNECT_BUDGET: Duration = Duration::from_secs(10);
/// 握手重放两枚 ack 的等待上限（超时=池不应答 ⇒ 按死池切）。
const ACK_WAIT_TIMEOUT: Duration = Duration::from_millis(6000);
/// 币种判定前矿机抢先送帧的缓冲上限（超出=忙回执，不静默）。
const PRE_AUTH_QUEUE_MAX: usize = 64;
/// 重放/切换窗口对矿工帧的缓冲上限（worker 同值）。
const REPLAY_QUEUE_MAX: usize = 64;
const INFLIGHT_MAX: usize = 2048;
const UP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const DOWN_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// 无 notify 看门狗复查粒度。
const IDLE_CHECK: Duration = Duration::from_millis(500);

/// 下游传输（§5.4「行抽象归一」：状态机对 tcp/wss 无感知）。
///
/// 两变体在会话内只 move/原地读写、从不按值克隆；Box 小变体
/// 只会给每帧热路径加堆间接——刻意不平摊尺寸。
#[allow(clippy::large_enum_variant)]
pub enum Down {
    Tcp(Conn),
    Ws(crate::auto::wss::WsConn),
}

impl Down {
    pub async fn read_line(&mut self) -> LineResult {
        match self {
            Down::Tcp(c) => c.read_line().await,
            Down::Ws(w) => w.read_line().await,
        }
    }
    pub async fn write_frame(&mut self, frame: &[u8]) -> std::io::Result<()> {
        match self {
            Down::Tcp(c) => c.write_frame(frame).await,
            Down::Ws(w) => w.write_frame(frame).await,
        }
    }
    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            Down::Tcp(c) => c.shutdown().await,
            Down::Ws(w) => w.shutdown().await,
        }
    }
}

/// 托管费会话通道（§3.3 注 2/注 5 的 user-档子集：dev=0 ⇒ 无 dev 账号；
/// 托管费不挂开发费的补缴队列——欠账追补语义只属于平台对 v2 客户端）。
struct AutoFee {
    ctx: crate::fee::AttachedFee,
    chan: crate::fee::channel::ChannelState,
    /// fee authorize 已写出待 ack（注 5 归属窗开点）。
    pending_auth: Option<Id>,
    routed: HashMap<Id, (crate::fee::accumulator::Route, Id)>,
}

/// 一个 auto 矿机会话。
pub struct AutoSession {
    rt: Arc<AutoRuntime>,
    def: Arc<ListenerDef>,
    spec: Arc<crate::proxy::PortSpec>,
    port_rt: Arc<PortRuntime>,
    gate: Arc<crate::proxy::server::PortGate>,
    peer: IpAddr,
    /// wss 握手 `?coin=` 提示（规则 2）。
    query_coin: Option<String>,

    down: Down,
    up: Option<Conn>,
    #[allow(dead_code)]
    state: SessionState,

    // 矿工侧握手原文（重放/转发用；params 原值保留=不改写承诺）
    sub_params: Option<Value>,
    auth_params: Option<Value>,
    miner_sub_id: Option<Id>,
    miner_auth_id: Option<Id>,
    awaiting_sub_ack: bool,
    awaiting_auth_ack: bool,
    ua: Option<String>,
    /// §5.2.1 剥离后的转发串（=worker_key，全工程唯一键语义 §3.1）。
    forward_user: String,
    coin: String,

    cur_route: Option<RouteRow>,
    /// 最近一次成功建连的池地址（台账行归属；切换即更新）。
    last_pool: Option<String>,
    tried_this_round: Vec<i64>,

    session_diff: Option<f64>,
    authorized: bool,
    replaying: bool,
    replay_started: Instant,
    replay_queue: VecDeque<Bytes>,
    /// 币种判定完成前矿机上行的其他帧（建池后按序补发）。
    pre_auth_queue: VecDeque<Bytes>,
    proxy_pending: HashMap<Id, ReplayKind>,
    forward_pending: HashMap<Id, u64>,
    next_proxy_id: u64,

    worker: Option<Arc<WorkerRuntime>>,
    was_online: bool,
    saw_upstream_frame: bool,

    fee: Option<AutoFee>,

    // 观测/账本累积
    routed_n: u64,
    routed_accepted: u64,
    miner_accepted: u64,
    miner_total: u64,
    last_pool_activity: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayKind {
    Subscribe,
    Authorize,
}

impl AutoSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rt: Arc<AutoRuntime>,
        def: Arc<ListenerDef>,
        spec: Arc<crate::proxy::PortSpec>,
        port_rt: Arc<PortRuntime>,
        gate: Arc<crate::proxy::server::PortGate>,
        peer: IpAddr,
        down: Down,
        query_coin: Option<String>,
    ) -> Self {
        Self {
            rt,
            def,
            spec,
            port_rt,
            gate,
            peer,
            query_coin,
            down,
            up: None,
            state: SessionState::Init,
            sub_params: None,
            auth_params: None,
            miner_sub_id: None,
            miner_auth_id: None,
            awaiting_sub_ack: false,
            awaiting_auth_ack: false,
            ua: None,
            forward_user: String::new(),
            coin: String::new(),
            cur_route: None,
            last_pool: None,
            tried_this_round: Vec::new(),
            session_diff: None,
            authorized: false,
            replaying: false,
            replay_started: Instant::now(),
            replay_queue: VecDeque::new(),
            pre_auth_queue: VecDeque::new(),
            proxy_pending: HashMap::new(),
            forward_pending: HashMap::new(),
            // 高段位代理 id（与矿工 id 空间隔离；§7.5.1 同方言）
            next_proxy_id: 2_000_000_000,
            worker: None,
            was_online: false,
            saw_upstream_frame: false,
            fee: None,
            routed_n: 0,
            routed_accepted: 0,
            miner_accepted: 0,
            miner_total: 0,
            last_pool_activity: Instant::now(),
        }
    }

    fn now_ms(&self) -> i64 {
        crate::app::now_ms()
    }
    fn store_id(&self) -> String {
        format!("auto:{}", self.def.id)
    }

    // —————————————————— 主循环 ——————————————————

    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        self.rt
            .counters
            .active_sessions
            .fetch_add(1, Ordering::Relaxed);
        self.port_rt.on_session_open();
        let ok = tokio::select! {
            biased;
            c = stop.changed() => {
                // 同 worker：stop 用 resolved 后判定；非停机翻转 ⇒ 顺序
                // 完成握手（select 不重入，避免守卫定格漏停机信号）。
                let _ = c;
                if *stop.borrow() {
                    false
                } else {
                    self.phase_coin().await.is_ok()
                }
            }
            r = self.phase_coin() => r.is_ok(),
        };
        if ok {
            self.phase_work(&mut stop).await;
        }
        self.state = SessionState::Closing;
        self.finish().await;
        self.rt
            .counters
            .active_sessions
            .fetch_sub(1, Ordering::Relaxed);
    }

    /// Init→Handshake→（币种判定）→建池→代理侧首发 sub/auth→Authorized。
    async fn phase_coin(&mut self) -> Result<(), ()> {
        let timeout = Duration::from_secs(self.rt.deps.cfg.handshake_timeout_secs.max(1));
        // ① 首帧必须 subscribe（§7.5 同闸；此时**不建上游**——池要等币种定）
        let first = tokio::time::timeout(timeout, self.down.read_line())
            .await
            .map_err(|_| {
                self.drop_handshake();
            })?
            .map_err(|_| {
                self.drop_handshake();
            })?
            .ok_or_else(|| self.drop_handshake())?;
        let msg = Msg::parse(first).map_err(|_| self.drop_handshake())?;
        if msg.check_handshake_first_line().is_err() {
            self.drop_handshake();
            return Err(());
        }
        if !self.gate.try_subscribe(self.peer) {
            note_handshake_flood(&self.rt.deps, &self.spec, self.peer);
            return Err(());
        }
        self.state = SessionState::Handshake;
        self.ua = msg.subscribe_agent().map(|s| s.to_string());
        self.sub_params = msg.json.get("params").cloned();
        self.miner_sub_id = msg.id();

        // ② 等 authorize（其间杂帧入 pre_auth_queue，判定后按序补发）
        let auth_msg = loop {
            let line = tokio::time::timeout(timeout, self.down.read_line())
                .await
                .map_err(|_| {
                    self.drop_handshake();
                })?
                .map_err(|_| {
                    self.drop_handshake();
                })?
                .ok_or_else(|| self.drop_handshake())?;
            let m = match Msg::parse(line.clone()) {
                Ok(m) => m,
                Err(_) => {
                    self.drop_handshake();
                    return Err(());
                }
            };
            if m.method() == Some("mining.authorize") {
                break m;
            }
            if self.pre_auth_queue.len() >= PRE_AUTH_QUEUE_MAX {
                if let Some(id) = m.id() {
                    let busy = error_reply(Some(id), 20, "awaiting authorize", "busy");
                    let _ = self.write_down(&busy).await;
                }
                continue;
            }
            self.pre_auth_queue.push_back(line);
        };
        let username = auth_msg.authorize_username().unwrap_or("").to_string();
        if !util::username_structure_ok(&username) {
            self.on_authorize_invalid().await;
            return Err(());
        }
        self.miner_auth_id = auth_msg.id();
        self.auth_params = auth_msg.json.get("params").cloned();

        // ③ 币种判定（§5.2 唯一优先级表；T9 逐条钉死 mock 池实收 username）
        let table = self.rt.coin_table_snapshot();
        let inf: Inference = infer::resolve(
            &username,
            self.query_coin.as_deref(),
            self.def.default_coin.as_deref(),
            self.sub_params.as_ref(),
            &table,
        );
        if inf.hint_conflict {
            self.rt
                .counters
                .coin_hint_conflict
                .fetch_add(1, Ordering::Relaxed);
        }
        if inf.stripped {
            self.rt
                .counters
                .coin_suffix_stripped
                .fetch_add(1, Ordering::Relaxed);
        }
        let Some(coin) = inf.coin else {
            // 规则 5：标准回执 `{"error":"unidentified coin","rejected":true}`
            // + 断开 + `coin_unresolved` 计数（进 /sys/info 防护大盘）
            self.rt
                .counters
                .coin_unresolved
                .fetch_add(1, Ordering::Relaxed);
            self.rt
                .deps
                .stats
                .guards()
                .handshake_dropped
                .fetch_add(1, Ordering::Relaxed);
            let frame = infer::unidentified_coin_reply(self.miner_auth_id.as_ref());
            let _ = self.write_down(&frame).await;
            return Err(());
        };
        self.coin = coin.clone();
        self.forward_user = inf.forwarded_username.clone();

        // ④ 调度表选池（§5.3：score 升序 + sticky 窗 + cooldown 排除）
        let candidates = self
            .rt
            .select_routes(&self.def.id, &coin, &self.forward_user)
            .await;
        if candidates.is_empty() {
            let id = self.miner_auth_id.take();
            let frame = error_reply(
                id,
                24,
                &format!("no available pool route for coin {coin}"),
                "auto scheduler",
            );
            let _ = self.write_down(&frame).await;
            return Err(());
        }

        // ⑤ 建池 + 代理侧首发 subscribe/authorize + ack 改写补发
        let mut candidates = candidates;
        loop {
            let conn = self
                .connect_candidates(&candidates, INIT_CONNECT_BUDGET)
                .await;
            let Some(conn) = conn else {
                self.audit_failover(None, false).await;
                self.close_all_dead().await;
                return Err(());
            };
            self.up = Some(conn);
            self.saw_upstream_frame = false;
            self.last_pool_activity = Instant::now();
            if !self.send_handshake_replay().await {
                self.mark_cur_dead().await;
                // 首发写失败=死池；下一轮（候选内剔除已试，预算内）
                if !self.reselect(&mut candidates).await {
                    self.audit_failover(None, false).await;
                    self.close_all_dead().await;
                    return Err(());
                }
                continue;
            }
            // 等两枚 ack（静默/断链 ⇒ 按死池重试）。两 ack 处理完=Done；
            // authorize 拒=Rejected；ack 前矿机的池推送照常透传（Wait 继续）。
            let ack_deadline = Instant::now() + ACK_WAIT_TIMEOUT;
            let mut outcome = Hs::Wait;
            while (self.awaiting_sub_ack || self.awaiting_auth_ack) && matches!(outcome, Hs::Wait) {
                if Instant::now() >= ack_deadline {
                    outcome = Hs::Dead;
                    break;
                }
                let r = tokio::select! {
                    r = read_up(&mut self.up) => r,
                    d = self.down.read_line() => {
                        // ack 等待期矿工新帧：入队待补发（不吞）
                        match d {
                            Ok(Some(l)) => {
                                if self.pre_auth_queue.len() < PRE_AUTH_QUEUE_MAX {
                                    self.pre_auth_queue.push_back(l);
                                }
                            }
                            Ok(None) | Err(_) => return Err(()),
                        }
                        continue;
                    }
                };
                outcome = match r {
                    Ok(Some(line)) => {
                        self.saw_upstream_frame = true;
                        self.on_up_handshake_line(&line).await?
                    }
                    Ok(None) | Err(_) => Hs::Dead,
                };
            }
            if matches!(outcome, Hs::Wait) {
                outcome = Hs::Done;
            }
            match outcome {
                Hs::Done => return Ok(()),
                Hs::Rejected => return Err(()), // authorize 拒=如实回执已发
                Hs::Wait | Hs::Dead => {
                    self.mark_cur_dead().await;
                    if !self.reselect(&mut candidates).await {
                        self.audit_failover(None, false).await;
                        self.close_all_dead().await;
                        return Err(());
                    }
                }
            }
        }
    }

    /// 建池后首发 subscribe+authorize（高段位代理 id；矿工原 id 的 ack 待
    /// 池端回执改写补发）。返回 false=写失败。
    async fn send_handshake_replay(&mut self) -> bool {
        let sid = self.alloc_proxy_id();
        self.proxy_pending
            .insert(Id::Num(sid), ReplayKind::Subscribe);
        self.awaiting_sub_ack = true;
        let params = self.sub_params.clone().unwrap_or(Value::Array(vec![]));
        if !self
            .write_up(build_request(sid, "mining.subscribe", params))
            .await
        {
            self.proxy_pending.clear();
            self.awaiting_sub_ack = false;
            return false;
        }
        let aid = self.alloc_proxy_id();
        self.proxy_pending
            .insert(Id::Num(aid), ReplayKind::Authorize);
        self.awaiting_auth_ack = true;
        let auth_params = self.build_forward_auth_params();
        if !self
            .write_up(build_request(aid, "mining.authorize", auth_params))
            .await
        {
            self.proxy_pending.clear();
            self.awaiting_sub_ack = false;
            self.awaiting_auth_ack = false;
            return false;
        }
        true
    }

    /// 死池后重取候选（cooldown 生效中 ⇒ 集外池自然被排除）。
    async fn reselect(&mut self, candidates: &mut Vec<RouteRow>) -> bool {
        let fresh = self
            .rt
            .select_routes(&self.def.id, &self.coin, &self.forward_user)
            .await;
        if fresh.is_empty() {
            return false;
        }
        *candidates = fresh;
        self.tried_this_round.clear();
        true
    }

    fn drop_handshake(&self) {
        self.rt
            .deps
            .stats
            .guards()
            .handshake_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// authorize 参数（转发用）：params[0]=forward_user，其余字节位保留
    /// （password 等原值；§5.2.1「其余字节一字不动」在 JSON 语义层的实现，
    /// 序列化方言与 worker 重放一致）。
    fn build_forward_auth_params(&self) -> Value {
        let mut params = self.auth_params.clone().unwrap_or_else(|| {
            Value::Array(vec![
                Value::String(self.forward_user.clone()),
                Value::String("x".into()),
            ])
        });
        if let Some(arr) = params.as_array_mut() {
            while arr.is_empty() {
                arr.push(Value::String("x".into()));
            }
            arr[0] = Value::String(self.forward_user.clone());
        }
        params
    }

    fn alloc_proxy_id(&mut self) -> u64 {
        self.next_proxy_id += 1;
        self.next_proxy_id
    }

    // —————————————————— 建池 ——————————————————

    async fn connect_candidates(
        &mut self,
        candidates: &[RouteRow],
        budget: Duration,
    ) -> Option<Conn> {
        // 无候选 ⇒ 立即失败（全灭语义）；绝不在空列表上烧完整预算
        if candidates.is_empty() {
            return None;
        }
        let started = Instant::now();
        loop {
            for c in candidates {
                if self.tried_this_round.contains(&c.id) {
                    continue;
                }
                self.tried_this_round.push(c.id);
                let t0 = Instant::now();
                match connect_pool(&c.pool_address, c.tls(), &self.rt.deps.tls_client).await {
                    Ok(conn) => {
                        let rtt = t0.elapsed().as_millis() as i64;
                        let rt = self.rt.clone();
                        rt.note_latency(c.id, rtt);
                        rt.note_active(c.id);
                        self.cur_route = Some(c.clone());
                        self.last_pool = Some(c.pool_address.clone());
                        self.rt.sticky_note(&self.def.id, &self.forward_user, c.id);
                        return Some(conn);
                    }
                    Err(e) => {
                        self.rt
                            .deps
                            .stats
                            .guards()
                            .up_connect_fail
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            "Pool address {} connect error, try next (auto[{}]): {e}",
                            c.pool_address,
                            self.def.id
                        );
                    }
                }
            }
            if started.elapsed() >= budget {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    /// 握手期上行行处理。Ok(Done)=两 ack 完成；Rejected=authorize 拒（回执已
    /// 如实转发）；Wait=继续等；Err=IO 错误由调用方处理。
    async fn on_up_handshake_line(&mut self, line: &Bytes) -> Result<Hs, ()> {
        let msg = match Msg::parse(line.clone()) {
            Ok(m) => m,
            Err(_) => return Ok(Hs::Wait),
        };
        if msg.is_response() {
            if let Some(id) = msg.id() {
                match self.proxy_pending.remove(&id) {
                    Some(ReplayKind::Subscribe) => {
                        self.awaiting_sub_ack = false;
                        // 矿工在等 subscribe ack ⇒ 池 ack 改写为矿工原 id 补发
                        if let Some(sid) = self.miner_sub_id.clone() {
                            let frame = rewrite_id(&msg, &sid);
                            self.write_down(&frame).await;
                        }
                        return Ok(Hs::Wait);
                    }
                    Some(ReplayKind::Authorize) => {
                        self.awaiting_auth_ack = false;
                        match msg.response_accepted() {
                            Some(true) => {
                                self.authorized = true;
                                self.was_online = true;
                                self.port_rt.on_authorized();
                                self.state = SessionState::Working;
                                self.register_worker();
                                self.fee_attach().await;
                                if let Some(aid) = self.miner_auth_id.clone() {
                                    let frame = rewrite_id(&msg, &aid);
                                    self.write_down(&frame).await;
                                }
                                return Ok(if self.awaiting_sub_ack {
                                    Hs::Wait
                                } else {
                                    Hs::Done
                                });
                            }
                            _ => {
                                // 池拒该钱包：矿工原 id 如实回执后断开
                                // （不重试轰炸、不改派——端口面同方言）
                                if let Some(aid) = self.miner_auth_id.clone() {
                                    let frame = rewrite_id(&msg, &aid);
                                    self.write_down(&frame).await;
                                }
                                return Ok(Hs::Rejected);
                            }
                        }
                    }
                    None => {
                        // 不认识的 ack：透传（罕见方言：部分池对早期帧先 ack）
                        let _ = self.write_down(line).await;
                        return Ok(Hs::Wait);
                    }
                }
            }
        }
        // ack 前的池推送（set_diff/notify）：照常转发矿工（透传面）
        self.last_pool_activity = Instant::now();
        if let Some(d) = msg.set_difficulty() {
            self.session_diff = Some(d);
        }
        let _ = self.write_down(line).await;
        Ok(Hs::Wait)
    }

    fn register_worker(&mut self) {
        let sid = self.store_id();
        let w = self.rt.deps.stats.0.worker_on_authorize(
            &sid,
            &self.forward_user,
            self.ua.as_deref(),
            self.now_ms(),
        );
        self.worker = Some(w);
    }

    // —————————————————— 托管费通道（§5.3/注 2/注 3/注 5） ——————————————————

    async fn fee_attach(&mut self) {
        if self.fee.is_some() {
            return;
        }
        if self.def.fee_bps <= 0 {
            return; // 0=纯转发不收费（§5.1）⇒ ShareRouter 永不构造
        }
        let Some(access) = self.rt.deps.fee.clone() else {
            return;
        };
        let Some(wallet) = self.def.fee_wallet.clone().filter(|w| !w.trim().is_empty()) else {
            return;
        };
        let ctx = access
            .attach_hosting(
                &self.def.id,
                &self.forward_user,
                &self.coin,
                &wallet,
                self.def.fee_bps as u16,
                super::HOSTING_WORKER_SUFFIX,
            )
            .await;
        if let Some(w) = &self.worker {
            // §8.5 行级费率可见（硬约束⑤）：托管费=「服务费」档，dev 列恒 0
            w.set_fee_bps(ctx.user_bps as i64, 0);
        }
        let mut fee = AutoFee {
            ctx,
            chan: crate::fee::channel::ChannelState::default(),
            pending_auth: None,
            routed: HashMap::new(),
        };
        self.fee_send_authorize(&mut fee).await;
        self.fee = Some(fee);
    }

    fn miner_password(&self) -> String {
        self.auth_params
            .as_ref()
            .and_then(|p| p.as_array())
            .and_then(|a| a.get(1))
            .and_then(|v| v.as_str())
            .unwrap_or("x")
            .to_string()
    }

    async fn fee_send_authorize(&mut self, fee: &mut AutoFee) {
        fee.pending_auth = None;
        fee.chan.fee_authorized = false;
        fee.chan.awaiting_fee_diff = false;
        let uid = self.alloc_proxy_id();
        let frame = crate::fee::channel::build_fee_authorize(
            uid,
            &fee.ctx.user_fee_username,
            &self.miner_password(),
        );
        if self.write_up(frame).await {
            fee.pending_auth = Some(Id::Num(uid));
        }
    }

    async fn fee_pause_transition(&mut self, fee: &mut AutoFee) {
        let Some(ev) = fee.chan.transition_event() else {
            return;
        };
        let Some(access) = self.rt.deps.fee.clone() else {
            return;
        };
        let (entered, reason) = match ev {
            crate::fee::channel::PauseTransition::Entered { reason } => (true, reason),
            crate::fee::channel::PauseTransition::Exited => (false, "resumed"),
        };
        access
            .note_channel_pause(
                &self.store_id(),
                &fee.ctx.user_fee_username,
                fee.ctx.user_bps,
                0,
                entered,
                reason,
            )
            .await;
    }

    /// §3.3 路由决策 + 注 2 换身份不改 job + 回执映射（user 档单通道）。
    async fn fee_try_route(&mut self, msg: &Msg, miner_id: Id) -> bool {
        use crate::fee::accumulator::Route;
        let mut fee = match self.fee.take() {
            Some(f) => f,
            None => return false,
        };
        if !(fee.chan.fee_authorized && !fee.chan.routing_paused()) {
            self.fee = Some(fee); // 通道未就绪/暂停 ⇒ Miner（宁少收，注 5）
            return false;
        }
        let route = fee.ctx.entry.lock().unwrap().route_next(false);
        if route == Route::Miner {
            self.fee = Some(fee);
            return false;
        }
        let rid = self.alloc_proxy_id();
        let frame = rewrite_submit_identity(msg, &fee.ctx.user_fee_username, rid);
        fee.routed.insert(Id::Num(rid), (route, miner_id.clone()));
        if let Some(w) = &self.worker {
            w.on_share_routed(false);
        }
        let diff = self.session_diff.unwrap_or(1.0);
        self.port_rt.on_share_routed(self.now_ms(), diff);
        self.routed_n += 1;
        let mut send_failed = false;
        if self.replaying || self.up.is_none() {
            if self.replay_queue.len() >= REPLAY_QUEUE_MAX {
                fee.routed.remove(&Id::Num(rid));
                crate::fee::FeeAccess::refund_route(&fee.ctx.entry, route);
                let busy = error_reply(Some(miner_id), 20, "upstream reconnecting", "busy");
                self.write_down(&busy).await;
                self.fee = Some(fee);
                return true;
            }
            self.replay_queue.push_back(frame);
        } else if !self.write_up(frame).await {
            send_failed = true;
        }
        if send_failed {
            fee.routed.remove(&Id::Num(rid));
            fee.ctx
                .entry
                .lock()
                .unwrap()
                .mark_routed_accepted(route, false);
            let lost = error_reply(
                Some(miner_id),
                21,
                "upstream connection lost",
                "fee submit not sent",
            );
            self.write_down(&lost).await;
        }
        self.fee = Some(fee);
        true
    }

    async fn fee_on_routed_response(&mut self, id: &Id, msg: &Msg) -> Option<bool> {
        let mut fee = self.fee.take()?;
        let Some((route, miner_id)) = fee.routed.remove(id) else {
            self.fee = Some(fee);
            return None;
        };
        let accepted = msg.response_accepted() == Some(true);
        crate::fee::FeeAccess::on_routed_ack(&fee.ctx.entry, route, accepted);
        if accepted {
            self.routed_accepted += 1;
            if let Some(w) = &self.worker {
                w.on_routed_accepted();
            }
        }
        // 注 2/注 3：池回执原样、仅 id 映射回矿工原 id；被拒不回滚 acc、
        // 不补投第二次 submit。
        let frame = rewrite_id(msg, &miner_id);
        let cont = self.write_down(&frame).await;
        self.fee = Some(fee);
        Some(cont)
    }

    async fn fee_on_auth_ack(&mut self, id: &Id, accepted: bool) {
        let mut fee = match self.fee.take() {
            Some(f) => f,
            None => return,
        };
        if fee.pending_auth.as_ref() != Some(id) {
            self.fee = Some(fee);
            return;
        }
        fee.pending_auth = None;
        fee.chan.on_fee_auth_ack(accepted);
        self.fee_pause_transition(&mut fee).await;
        self.fee = Some(fee);
    }

    /// 注 5 归属嗅探（窗口内 diff/extranonce 归 fee 域吞帧）。
    /// F5：raise 形状被吞帧 ⇒ 观测上报（与端口面 worker 同方言）。
    async fn fee_sniff_pool_frame(&mut self, msg: &Msg) -> bool {
        let Some(mut fee) = self.fee.take() else {
            return false;
        };
        let in_window = fee.chan.awaiting_fee_diff;
        let mut swallowed = false;
        let mut miner_diff: Option<f64> = None;
        let mut swallowed_d: Option<f64> = None;
        if let Some(d) = msg.set_difficulty() {
            match fee.chan.on_set_difficulty(d, in_window) {
                Some(dm) => miner_diff = Some(dm),
                None => {
                    swallowed = true;
                    swallowed_d = Some(d);
                }
            }
        } else if msg.method() == Some("mining.set_extranonce") {
            swallowed = !fee.chan.on_set_extranonce(in_window);
        } else if msg.method() == Some("mining.notify") {
            fee.chan.on_notify();
        } else {
            self.fee = Some(fee);
            return false;
        }
        if fee.chan.swallowed_raise {
            fee.chan.swallowed_raise = false;
            if let (Some(access), Some(d)) = (self.rt.deps.fee.clone(), swallowed_d) {
                access.note_diff_swallow_suspect(
                    &format!("auto:{}", self.def.id),
                    &fee.ctx.user_fee_username,
                    d,
                );
            }
        }
        self.fee_pause_transition(&mut fee).await;
        self.fee = Some(fee);
        if let Some(dm) = miner_diff {
            self.session_diff = Some(dm);
        }
        swallowed
    }

    async fn fee_flush_lost(&mut self) {
        let Some(mut fee) = self.fee.take() else {
            return;
        };
        let drained: Vec<(Id, crate::fee::accumulator::Route)> = fee
            .routed
            .values()
            .map(|(route, miner_id)| (miner_id.clone(), *route))
            .collect();
        fee.routed.clear();
        for (miner_id, route) in drained {
            fee.ctx
                .entry
                .lock()
                .unwrap()
                .mark_routed_accepted(route, false);
            let frame = error_reply(
                Some(miner_id),
                21,
                "upstream connection lost",
                "no response before switch",
            );
            let _ = self.write_down(&frame).await;
        }
        fee.chan.reset_for_new_connection();
        fee.pending_auth = None;
        self.fee = Some(fee);
    }

    // —————————————————— 稳态循环 ——————————————————

    async fn phase_work(&mut self, stop: &mut watch::Receiver<bool>) {
        // 判定前积压的矿工帧按序补发：走**同一下行管线**（on_down_line）——
        // forward_pending 登记/托管费路由/在途上限一个都不能少
        // （早期直发 dispatch_up 会吞掉首条 submit 的记账与路由，守恒式假象）。
        while let Some(line) = self.pre_auth_queue.pop_front() {
            if !self.on_down_line(Ok(Some(line))).await {
                return;
            }
        }
        let mut idle = tokio::time::interval(IDLE_CHECK);
        loop {
            let ev = {
                let up_opt = self.up.as_mut();
                tokio::select! {
                    biased;
                    c = stop.changed() => {
                        if c.is_ok() && *stop.borrow() {
                            Ev::Stop
                        } else {
                            Ev::Nop
                        }
                    }
                    r = read_opt(up_opt) => Ev::Up(r),
                    r = self.down.read_line() => Ev::Down(r),
                    _ = idle.tick() => Ev::Idle,
                }
            };
            let mut cont = match ev {
                Ev::Stop => false,
                Ev::Nop => true,
                Ev::Down(r) => self.on_down_line(r).await,
                Ev::Up(r) => self.on_up_line(r).await,
                Ev::Idle => {
                    // §5.3：连续 failover_no_notify_secs 无 notify ⇒ 判死切换
                    if self.authorized
                        && self.up.is_some()
                        && !self.replaying
                        && self.last_pool_activity.elapsed()
                            >= Duration::from_secs(self.rt.tuning.no_notify_secs.max(1))
                    {
                        tracing::warn!(
                            "auto[{}]: pool {} silent {}s without notify → switch",
                            self.def.id,
                            self.last_pool.as_deref().unwrap_or("?"),
                            self.rt.tuning.no_notify_secs
                        );
                        self.mark_cur_dead().await;
                        self.failover_or_close().await
                    } else {
                        true
                    }
                }
            };
            if cont {
                cont = self.pump_queue().await;
            }
            if !cont {
                break;
            }
        }
    }

    // —————————————————— 下游 → 上游 ——————————————————

    async fn on_down_line(&mut self, r: LineResult) -> bool {
        let line = match r {
            Ok(Some(l)) => l,
            Ok(None) => return false,
            Err(e) => {
                tracing::debug!(peer=%self.peer, "auto downstream line error: {e}");
                return false;
            }
        };
        let msg = match Msg::parse(line.clone()) {
            Ok(m) => m,
            Err(_) => return false,
        };
        match msg.method() {
            Some("mining.subscribe") => {
                if !self.gate.try_subscribe(self.peer) {
                    note_handshake_flood(&self.rt.deps, &self.spec, self.peer);
                    return false;
                }
                self.sub_params = msg.json.get("params").cloned();
                if let Some(a) = msg.subscribe_agent() {
                    self.ua = Some(a.to_string());
                }
                self.dispatch_up(line).await
            }
            Some("mining.authorize") => {
                // 稳态重 authorize：透传（币种判定发生在接入点，语义单点；
                // 不做第二次剥离——矿工字节仅在规则 1 首判时改写一次）
                self.dispatch_up(line).await
            }
            Some("mining.submit") => {
                let Some(id) = msg.id() else { return true };
                if self.forward_user.is_empty() {
                    let frame =
                        error_reply(Some(id), 20, "submit before authorize", "unauthorized");
                    let _ = self.write_down(&frame).await;
                    return true;
                }
                // §5.3：无效份额本地拦截开关保持默认关（auto 无该配置面）⇒
                // 有效性交池裁决，回执如实
                if self.fee.is_some() && self.fee_try_route(&msg, id.clone()).await {
                    return true;
                }
                if self.forward_pending.len() >= INFLIGHT_MAX {
                    let frame = error_reply(Some(id), 20, "too many pending shares", "busy");
                    let _ = self.write_down(&frame).await;
                    return true;
                }
                self.forward_pending.insert(id, self.now_ms() as u64);
                self.dispatch_up(line).await
            }
            _ => self.dispatch_up(line).await,
        }
    }

    async fn dispatch_up(&mut self, line: Bytes) -> bool {
        if self.replaying || self.up.is_none() {
            if self.replay_queue.len() >= REPLAY_QUEUE_MAX {
                if let Ok(m) = Msg::parse(line.clone()) {
                    if let Some(id) = m.id() {
                        self.forward_pending.remove(&id);
                        let frame = error_reply(Some(id), 20, "upstream reconnecting", "busy");
                        let _ = self.write_down(&frame).await;
                    }
                }
            } else {
                self.replay_queue.push_back(line);
            }
            true
        } else if self.write_up(line.clone()).await {
            true
        } else {
            self.mark_cur_dead().await;
            self.failover_or_close().await
        }
    }

    // —————————————————— 上游 → 下游 ——————————————————

    async fn on_up_line(&mut self, r: LineResult) -> bool {
        let line = match r {
            Ok(Some(l)) => {
                self.saw_upstream_frame = true;
                self.last_pool_activity = Instant::now();
                l
            }
            Ok(None) | Err(_) => {
                if self.saw_upstream_frame {
                    self.rt
                        .deps
                        .stats
                        .guards()
                        .up_closed
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.rt
                        .deps
                        .stats
                        .guards()
                        .up_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.mark_cur_dead().await;
                return self.failover_or_close().await;
            }
        };
        let msg = match Msg::parse(line.clone()) {
            Ok(m) => m,
            Err(_) => return self.write_down(&line).await,
        };
        if msg.is_response() {
            if let Some(id) = msg.id() {
                if self.fee.is_some() {
                    if let Some(cont) = self.fee_on_routed_response(&id, &msg).await {
                        return cont;
                    }
                    let is_fee_auth = self
                        .fee
                        .as_ref()
                        .map(|f| f.pending_auth.as_ref() == Some(&id))
                        .unwrap_or(false);
                    if is_fee_auth {
                        self.fee_on_auth_ack(&id, msg.response_accepted() == Some(true))
                            .await;
                        return true;
                    }
                }
                if let Some(kind) = self.proxy_pending.remove(&id) {
                    return self.on_replay_ack(kind).await;
                }
                if let Some(ts) = self.forward_pending.remove(&id) {
                    self.account_submit(ts, &msg).await;
                }
            }
            return self.write_down(&line).await;
        }
        // 方法帧：注 5 归属 sniff（fee 域帧吞下，永不转发矿工）→ 透传
        if self.fee.is_some() && self.fee_sniff_pool_frame(&msg).await {
            return true;
        }
        if self.fee.is_none() {
            if let Some(d) = msg.set_difficulty() {
                self.session_diff = Some(d);
            }
        }
        self.write_down(&line).await
    }

    async fn account_submit(&mut self, ts: u64, msg: &Msg) {
        let now = self.now_ms();
        let delay = (now - ts as i64).max(0);
        let accepted = msg.response_accepted() == Some(true);
        if accepted {
            let diff = self.session_diff.unwrap_or(1.0);
            self.port_rt.on_share_accepted(now, diff, delay);
            if let Some(w) = &self.worker {
                w.on_share_accepted(now, diff, delay);
            }
            self.miner_accepted += 1;
            // 记账基数 A++（§3.3 冻结/上界同源；托管费不挂补缴=D22 域外）
            if let (Some(access), Some(fee)) = (&self.rt.deps.fee, self.fee.as_ref()) {
                let paused = fee.chan.routing_paused();
                let entry = fee.ctx.entry.clone();
                access.on_miner_share_accepted(&entry, paused);
            }
        } else if let Some(w) = &self.worker {
            w.on_share_rejected(now, false);
        }
        self.miner_total += 1;
    }

    /// 运行期重放 ack：吞（矿工首发 ack 已送达）；authorize 成功 ⇒ 新连接上
    /// 重新 authorize fee 账号（§7.5.1 复位语义）。
    async fn on_replay_ack(&mut self, kind: ReplayKind) -> bool {
        if kind == ReplayKind::Authorize {
            self.proxy_pending
                .retain(|_, k| *k != ReplayKind::Authorize);
            if let Some(mut fee) = self.fee.take() {
                fee.chan.reset_for_new_connection();
                self.fee_send_authorize(&mut fee).await;
                self.fee = Some(fee);
            }
        }
        true
    }

    // —————————————————— 切换 ——————————————————

    /// 当前池记死：cooldown 惩罚**同步落库**后才返回（§5.3 因果序，见
    /// [`AutoRuntime::note_cooldown`]）。
    async fn mark_cur_dead(&mut self) {
        if let Some(r) = self.cur_route.take() {
            self.rt.note_cooldown(r.id).await;
        }
        self.saw_upstream_frame = false;
    }

    /// 返回 false=全灭（`all pools unavailable` 标准帧已发；调用方断会话）。
    async fn failover_or_close(&mut self) -> bool {
        self.flush_pending_submits_lost().await;
        self.fee_flush_lost().await;
        self.up = None;
        self.state = SessionState::UpLost;
        self.authorized = false;
        self.session_diff = None;
        self.forward_pending.clear();
        self.proxy_pending.clear();
        self.replaying = false;
        // 守恒红线（安全审查②，与 proxy/worker.rs 同方言）：重放队列中仍在的
        // submit 帧——原始 id 版已登记 forward_pending、路由帧（内部 id）已入
        // fee.routed——上方 flush_pending_submits_lost/fee_flush_lost 已逐条发出
        // 唯一一次诚实丢失回执并清映射。二次故障切换若再重发 = 矿工先收 lost
        // 回执后又见同一 submit 的池响应，且 routed 已计 routed_rejected 而池
        // 可能实际入账（披露对账两列失真）。丢弃 submit 帧；auto 重放不向矿工
        // 改写补发 sub/auth 回执（原 ack 已在握手期送达），这些透传帧保留重发。
        let dropped_before = self.replay_queue.len();
        self.replay_queue.retain(
            |f| !matches!(Msg::parse(f.clone()), Ok(m) if m.method() == Some("mining.submit")),
        );
        if dropped_before != self.replay_queue.len() {
            tracing::debug!(
                "auto[{}]: dropped {} settled (already loss-acked) frames from replay queue",
                self.def.id,
                dropped_before - self.replay_queue.len()
            );
        }
        if let Some(w) = &self.worker {
            w.dc.fetch_add(1, Ordering::Relaxed);
        }
        let old = self.last_pool.clone();
        let mut candidates = self
            .rt
            .select_routes(&self.def.id, &self.coin, &self.forward_user)
            .await;
        self.tried_this_round.clear();
        let deadline = Instant::now() + FAILOVER_BUDGET;
        loop {
            if let Some(conn) = self.connect_candidates(&candidates, FAILOVER_BUDGET).await {
                self.up = Some(conn);
                self.saw_upstream_frame = false;
                self.last_pool_activity = Instant::now();
                self.replaying = true;
                self.replay_started = Instant::now();
                if self.send_handshake_replay_quiet().await {
                    self.rt.counters.failovers.fetch_add(1, Ordering::Relaxed);
                    self.audit_failover(old.as_deref(), true).await;
                    return true;
                }
                self.up = None;
            }
            if Instant::now() >= deadline || !self.reselect(&mut candidates).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.audit_failover(old.as_deref(), false).await;
        self.close_all_dead().await;
        false
    }

    /// 运行期重放首发（ack 吞掉不回矿工：原 ack 已在握手期送达）。
    async fn send_handshake_replay_quiet(&mut self) -> bool {
        let sid = self.alloc_proxy_id();
        self.proxy_pending
            .insert(Id::Num(sid), ReplayKind::Subscribe);
        let params = self.sub_params.clone().unwrap_or(Value::Array(vec![]));
        if !self
            .write_up(build_request(sid, "mining.subscribe", params))
            .await
        {
            return false;
        }
        let aid = self.alloc_proxy_id();
        self.proxy_pending
            .insert(Id::Num(aid), ReplayKind::Authorize);
        let auth_params = self.build_forward_auth_params();
        // authorize ack 到达前 replaying=true（新帧入 replay_queue）；ack 处理
        // 在 on_replay_ack。此处不设 awaiting 旗标=ack 不补发。
        self.write_up(build_request(aid, "mining.authorize", auth_params))
            .await
    }

    async fn close_all_dead(&mut self) {
        // §5.3 全灭：标准错误帧 + 断开（不缓冲假 job）
        let frame = broadcast_error("all pools unavailable");
        let _ = self.write_down(&frame).await;
        self.state = SessionState::Closing;
    }

    async fn audit_failover(&self, old_pool: Option<&str>, switched: bool) {
        let mut e = AuditEvent::new(
            self.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::AutoFailover,
            if switched {
                ResultKind::Success
            } else {
                ResultKind::Fail
            },
        );
        e.target_type = Some("auto_listener".into());
        e.target_id = Some(self.def.id.clone());
        e.reason = Some(format!(
            "coin={} from={} to={} switched={}",
            self.coin,
            old_pool.unwrap_or("(initial)"),
            self.cur_route
                .as_ref()
                .map(|r| r.pool_address.as_str())
                .unwrap_or("(none)"),
            switched
        ));
        e.severity = Severity::High;
        self.rt.deps.audit.emit(e).await;
    }

    async fn flush_pending_submits_lost(&mut self) {
        let lost: Vec<Id> = self.forward_pending.keys().cloned().collect();
        self.forward_pending.clear();
        for id in lost {
            let frame = error_reply(
                Some(id),
                21,
                "upstream connection lost",
                "no response before switch",
            );
            let _ = self.write_down(&frame).await;
            if let Some(w) = &self.worker {
                w.on_share_rejected(self.now_ms(), true);
            }
        }
    }

    async fn on_authorize_invalid(&mut self) {
        self.rt
            .deps
            .stats
            .guards()
            .authorize_invalid
            .fetch_add(1, Ordering::Relaxed);
        if let Some(id) = self.miner_auth_id.take() {
            let frame = error_reply(Some(id), 24, "authorize denied", "invalid username");
            let _ = self.write_down(&frame).await;
        }
        // §7.5/#20「非法 authorize 20/10min ⇒ 软封 15min」同闸（端口维=监听器
        // 端口；检测窗与封禁时长解耦=安全审查修复）
        let ip = self.peer.to_string();
        let port = self.spec.port as i32;
        let now = self.now_ms();
        let window_ms = self.rt.deps.cfg.softban_window_ms;
        let ban_ms = self.rt.deps.cfg.authorize_invalid_ban_ms;
        let db = self.rt.deps.db.clone();
        let audit = self.rt.deps.audit.clone();
        let iid = uuid::Uuid::now_v7().to_string();
        let guards = self.rt.deps.stats.guards().clone();
        tokio::spawn(async move {
            let hit = db
                .send(move |conn: &mut rusqlite::Connection| {
                    crate::db::query::bans::note_authorize_invalid(
                        conn, &ip, port, now, window_ms, ban_ms, 20i64,
                    )
                })
                .await
                .unwrap_or(false);
            if hit {
                guards.softban.fetch_add(1, Ordering::Relaxed);
                let mut e =
                    AuditEvent::new(now, iid, EventType::AuthorizeInvalidBan, ResultKind::Denied);
                e.reason = Some(format!(
                    "auto: authorize_invalid x20/{}min -> softban {}min",
                    window_ms / 60_000,
                    ban_ms / 60_000
                ));
                e.severity = Severity::Medium;
                audit.emit(e).await;
            }
        });
    }

    // —————————————————— IO 底座（worker 同方言） ——————————————————

    async fn write_up(&mut self, frame: Bytes) -> bool {
        let Some(up) = self.up.as_mut() else {
            return false;
        };
        let ok = matches!(
            tokio::time::timeout(UP_WRITE_TIMEOUT, up.write_frame(&frame)).await,
            Ok(Ok(()))
        );
        if !ok {
            if self.saw_upstream_frame {
                self.rt
                    .deps
                    .stats
                    .guards()
                    .up_closed
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.rt
                    .deps
                    .stats
                    .guards()
                    .up_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        ok
    }

    async fn write_down(&mut self, frame: &[u8]) -> bool {
        matches!(
            tokio::time::timeout(DOWN_WRITE_TIMEOUT, self.down.write_frame(frame)).await,
            Ok(Ok(()))
        )
    }

    async fn pump_queue(&mut self) -> bool {
        if self.replaying {
            // 重放完成判据：两枚代理 ack 均已回收
            if self.proxy_pending.is_empty() {
                self.replaying = false;
            } else if Instant::now().duration_since(self.replay_started) > FAILOVER_BUDGET {
                tracing::warn!("auto: pool silent during replay, re-switching");
                self.mark_cur_dead().await;
                return self.failover_or_close().await;
            } else {
                return true;
            }
        }
        while self.up.is_some() {
            let Some(frame) = self.replay_queue.pop_front() else {
                break;
            };
            if !self.write_up(frame).await {
                self.mark_cur_dead().await;
                return self.failover_or_close().await;
            }
        }
        true
    }

    async fn finish(&mut self) {
        self.state = SessionState::Closing;
        // 在途 routed/submit 的诚实回执（结果未知≠静默；会话终结最后机会）
        self.flush_pending_submits_lost().await;
        self.fee_flush_lost().await;
        if let Some(up) = self.up.as_mut() {
            let _ = up.shutdown().await;
        }
        let _ = self.down.shutdown().await;
        if let Some(w) = &self.worker {
            w.online.store(false, Ordering::Relaxed);
        }
        self.port_rt.on_session_close(self.was_online);
        // accept_ewma 反馈（§5.3 会话份额接受率；无样本不更新）
        if let Some(addr) = self.last_pool.take() {
            if let Some(r) = self.cur_route.take() {
                self.rt
                    .note_accept_feedback(r.id, self.miner_accepted, self.miner_total);
            }
            // 托管费台账（auto_local 直记，§4.5 两源口径；本会话窗口一条）
            if self.routed_n > 0 {
                self.rt.note_ledger_auto(
                    &self.def,
                    &self.coin,
                    &self.forward_user,
                    &addr,
                    self.now_ms(),
                    (self.routed_n, self.routed_accepted),
                );
            }
        }
    }
}

enum Hs {
    Wait,
    Done,
    Rejected,
    Dead,
}

enum Ev {
    Down(LineResult),
    Up(LineResult),
    Idle,
    Stop,
    /// watch 的非停机变更（防御分支）：本轮空转，重新挂载 stop 观察。
    Nop,
}

async fn read_up(up: &mut Option<Conn>) -> LineResult {
    match up.as_mut() {
        Some(c) => c.read_line().await,
        None => std::future::pending::<LineResult>().await,
    }
}

async fn read_opt(c: Option<&mut Conn>) -> LineResult {
    match c {
        Some(c) => c.read_line().await,
        None => std::future::pending::<LineResult>().await,
    }
}
