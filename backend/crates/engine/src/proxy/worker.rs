//! 会话状态机（§7.5 全工程唯一定义点）：
//! `Init → Handshake → Authorized → Working → UpLost → Closing`。
//!
//! 角色两面：对矿工扮演矿池（转发池端 notify/set_difficulty，原样中继不改
//! 难度——蓝本 §6 红线：难度篡改不做）；对上游扮演矿工。**每下游会话 ⇔ 每
//! 专属上游连接（1:1，§7.5.1/D21）**：握手闸通过前不建上游（§7.5-17）；会话
//! 关闭 ⇒ 上游即关；主备切换发生在**本会话自己的连接上**（docs §B4
//! `Pool address connect error, try Connect Pool address2`：建连探测 + 运行期
//! IO 错误即切 + `connect_mode2` 允许备用不同协议，原位重建 + 重放
//! subscribe/authorize）。
//!
//! v1 数据面承诺=**纯透传 + 观测**（蓝本 §2.2）：转发帧字节级原样（`Msg::raw`），
//! 唯一允许的本地生成帧=闸拒绝/本地拒收/上游丢失的**标准回执**——每条 miner
//! 请求在会话生命周期内**恰好一条回执**（守恒不变量，测试 T3/T15 钉死）；
//! 无任何静默吞帧路径。无效份额本地拦截默认关（蓝本 §5.3），开启时以标准
//! reject 回执对矿工可见并计数（i_s）。
//!
//! 重放回执的唯一改写例外：主备切换后代理以高段位 id 重放 subscribe/authorize；
//! 若矿工对**原请求**的回执尚未送达（切换发生在 ack 之前），代理把池端 ack 的
//! `id` 字段替换为矿工原 id 后转发（其余字段保持池端原值）——保证「每条请求
//! 恰好一条回执」不变量在切换下仍成立，这是本地合成帧而非透传改写。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::Value;
use tokio::sync::watch;

use super::connection::{connect_pool, Conn, LineResult};
use super::frame::{broadcast_error, error_reply, Id, Msg};
use super::util;
use super::{PortSpec, ProxyDeps};
use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::stats::store::{PortRuntime, WorkerRuntime};

/// 主备切换总预算（蓝本 §8 M2：断主池 3s 内切备池；留裕量给重放+首帧）。
pub const FAILOVER_BUDGET: Duration = Duration::from_millis(2200);
/// 上游单帧写超时（对端僵死时按 IO 错误走切换）。
const UP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const DOWN_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// UpLost→重放窗口内对矿工帧的缓冲上限（超出按忙回执，不静默吞）。
const REPLAY_QUEUE_MAX: usize = 64;
/// 在途 submit 上限（防内存放大；超出即刻忙回执）。
const INFLIGHT_MAX: usize = 2048;

/// §7.5 状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Init,
    Handshake,
    Authorized,
    Working,
    UpLost,
    Closing,
}

#[derive(Debug, Clone)]
struct PoolEnd {
    addr: String,
    tls: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Subscribe,
    Authorize,
    Submit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayKind {
    Subscribe,
    Authorize,
}

/// 一个矿机会话。
pub struct Session {
    deps: Arc<ProxyDeps>,
    spec: Arc<PortSpec>,
    port_rt: Arc<PortRuntime>,
    peer: IpAddr,
    down: Conn,
    up: Option<Conn>,
    #[allow(dead_code)]
    state: SessionState,

    pools: [Option<PoolEnd>; 2],
    active_pool: usize,

    /// 矿工侧握手原文（重放用；params 原值保留=不改写承诺）。
    sub_params: Option<Value>,
    auth_params: Option<Value>,
    miner_sub_id: Option<Id>,
    miner_auth_id: Option<Id>,
    /// 矿工仍在等待其 ack（重放 ack 到达时改写 id 补发）。
    awaiting_sub_ack: bool,
    awaiting_auth_ack: bool,
    username: Option<String>,
    ua: Option<String>,

    /// 池端最近推送难度（本地低难度判定 + 份额速率记账；切换即复位=注 5 域语义）。
    session_diff: Option<f64>,
    authorized: bool,
    /// 重放进行中：期间矿工新帧进队列；池端静默超预算 ⇒ 再次切换。
    replaying: bool,
    replay_started: Instant,
    replay_queue: VecDeque<Bytes>,
    proxy_pending: HashMap<Id, ReplayKind>,
    forward_pending: HashMap<Id, (PendingKind, u64)>,
    next_proxy_id: u64,

    worker: Option<Arc<WorkerRuntime>>,
    was_online: bool,
    /// 端口闸（subscribe 洪泛窗共享；§7.5 subscribe≤3/min/IP/端口）。
    gate: Arc<super::server::PortGate>,
    /// 当前上游连接是否收到过至少一帧：无帧即断=池拒接（up_rejected），
    /// 有帧后断=运行期断开（up_closed）——§7.5.1 池侧风控两口径分离。
    saw_upstream_frame: bool,
}

impl Session {
    pub fn new(
        deps: Arc<ProxyDeps>,
        spec: Arc<PortSpec>,
        port_rt: Arc<PortRuntime>,
        peer: IpAddr,
        down: Conn,
        gate: Arc<super::server::PortGate>,
    ) -> Self {
        let pools = [
            Some(PoolEnd {
                addr: spec.pool_primary.clone(),
                tls: spec.primary_tls,
            }),
            spec.pool_backup.as_ref().map(|a| PoolEnd {
                addr: a.clone(),
                tls: spec.backup_tls,
            }),
        ];
        Self {
            deps,
            spec,
            port_rt,
            peer,
            down,
            up: None,
            state: SessionState::Init,
            pools,
            active_pool: 0,
            sub_params: None,
            auth_params: None,
            miner_sub_id: None,
            miner_auth_id: None,
            awaiting_sub_ack: false,
            awaiting_auth_ack: false,
            username: None,
            ua: None,
            session_diff: None,
            authorized: false,
            replaying: false,
            replay_started: Instant::now(),
            replay_queue: VecDeque::new(),
            proxy_pending: HashMap::new(),
            forward_pending: HashMap::new(),
            // 高段位代理 id（与矿工 id 空间隔离；§7.5.1 重放专用）。
            next_proxy_id: 2_000_000_000,
            worker: None,
            was_online: false,
            gate,
            saw_upstream_frame: false,
        }
    }

    fn guards(&self) -> Arc<crate::stats::store::GuardCounters> {
        self.deps.stats.guards()
    }
    fn now_ms(&self) -> i64 {
        crate::app::now_ms()
    }

    // —————————————————— 主循环 ——————————————————

    pub async fn run(mut self, mut stop: watch::Receiver<bool>) {
        self.port_rt.on_session_open();
        match self.phase_init(&mut stop).await {
            Ok(()) => {}
            Err(_) => {
                self.finish().await;
                return;
            }
        }
        loop {
            let ev = {
                let up_opt = self.up.as_mut();
                tokio::select! {
                    biased;
                    _ = stop.changed(), if *stop.borrow() => Ev::Stop,
                    r = read_opt(up_opt) => Ev::Up(r),
                    r = self.down.read_line() => Ev::Down(r),
                }
            };
            let mut cont = match ev {
                Ev::Stop => false,
                Ev::Down(r) => self.on_down_line(r).await,
                Ev::Up(r) => self.on_up_line(r).await,
            };
            if cont {
                cont = self.pump_queue().await;
            }
            if !cont {
                break;
            }
        }
        self.state = SessionState::Closing;
        self.finish().await;
    }

    /// Init 相位：首行超时（§7.5 默认 10s）+ subscribe 优先序 + 首次上游建连
    /// （**闸通过前不建上游**，§7.5-17）。
    async fn phase_init(&mut self, stop: &mut watch::Receiver<bool>) -> Result<(), ()> {
        let timeout = Duration::from_secs(self.deps.cfg.handshake_timeout_secs.max(1));
        let first = tokio::select! {
            biased;
            _ = stop.changed(), if *stop.borrow() => return Err(()),
            r = tokio::time::timeout(timeout, self.down.read_line()) => {
                match r {
                    Ok(Ok(Some(line))) => line,
                    Ok(Ok(None)) => return Err(()),
                    Ok(Err(_)) => {
                        self.guards().handshake_dropped.fetch_add(1, Ordering::Relaxed);
                        return Err(());
                    }
                    Err(_) => {
                        // 首行超时（M2.1 验收用例：默认 10s，测试注入短超时）
                        self.guards().handshake_dropped.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(peer=%self.peer, "handshake timeout {}s", timeout.as_secs());
                        return Err(());
                    }
                }
            }
        };
        let msg = match Msg::parse(first) {
            Ok(m) => m,
            Err(_) => {
                self.guards()
                    .handshake_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return Err(());
            }
        };
        if msg.check_handshake_first_line().is_err() {
            self.guards()
                .handshake_dropped
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(peer=%self.peer, "handshake gate: first line must be mining.subscribe with id");
            return Err(());
        }
        // 握手洪泛闸（§7.5：subscribe≤3/min/IP/端口；越限 ⇒ flood_ban 计数+封禁行）
        if !self.gate.try_subscribe(self.peer) {
            super::server::note_handshake_flood(&self.deps, &self.spec, self.peer);
            tracing::debug!(peer=%self.peer, "subscribe flood gate");
            return Err(());
        }
        self.state = SessionState::Handshake;
        // 上游建连（primary → backup 探测；docs §B4「Pool address connect error,
        // try Connect Pool address2」）
        if !self.ensure_up_initial().await {
            let frame = error_reply(msg.id(), -1, "all pools unavailable", "connect error");
            let _ = self.write_down(&frame).await;
            return Err(());
        }
        self.ua = msg.subscribe_agent().map(|s| s.to_string());
        self.sub_params = msg.json.get("params").cloned();
        self.miner_sub_id = msg.id();
        self.awaiting_sub_ack = true;
        if let Some(id) = msg.id() {
            self.forward_pending.insert(id, (PendingKind::Subscribe, 0));
        }
        if !self.write_up(msg.raw.clone()).await && !self.failover().await {
            return Err(());
        }
        Ok(())
    }

    // —————————————————— 下游 → 上游 ——————————————————

    async fn on_down_line(&mut self, r: LineResult) -> bool {
        let line = match r {
            Ok(Some(l)) => l,
            Ok(None) => return false, // 矿工正常断开
            Err(e) => {
                tracing::debug!(peer=%self.peer, "downstream line error: {e}");
                if matches!(self.state, SessionState::Handshake) {
                    self.guards()
                        .handshake_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
                return false;
            }
        };
        let msg = match Msg::parse(line.clone()) {
            Ok(m) => m,
            Err(_) => return false, // 会话中途非 JSON：断连（透传面不解释垃圾帧）
        };
        match msg.method() {
            Some("mining.subscribe") => {
                // 会话中途重订阅同样吃洪泛闸（同一 IP 窗；越限断会话+计数）
                if !self.gate.try_subscribe(self.peer) {
                    super::server::note_handshake_flood(&self.deps, &self.spec, self.peer);
                    return false;
                }
                self.sub_params = msg.json.get("params").cloned();
                if let Some(a) = msg.subscribe_agent() {
                    self.ua = Some(a.to_string());
                }
                self.miner_sub_id = msg.id();
                self.awaiting_sub_ack = true;
                if let Some(id) = msg.id() {
                    self.forward_pending.insert(id, (PendingKind::Subscribe, 0));
                }
                self.dispatch_up(line).await
            }
            Some("mining.authorize") => {
                let username = msg.authorize_username().unwrap_or("").to_string();
                if !util::username_structure_ok(&username) {
                    self.on_authorize_invalid().await;
                    return false;
                }
                self.miner_auth_id = msg.id();
                self.auth_params = msg.json.get("params").cloned();
                self.username = Some(username);
                self.awaiting_auth_ack = true;
                if let Some(id) = msg.id() {
                    self.forward_pending.insert(id, (PendingKind::Authorize, 0));
                }
                self.dispatch_up(line).await
            }
            Some("mining.submit") => {
                let Some(id) = msg.id() else { return true };
                // 未 authorize 的 submit：本地标准拒绝（无静默；也防未鉴权流量打池）
                if self.username.is_none() {
                    let frame =
                        error_reply(Some(id), 20, "submit before authorize", "unauthorized");
                    let _ = self.write_down(&frame).await;
                    return true;
                }
                // 本地无效份额拦截（开关默认关；开启 ⇒ 标准回执 + 计数，蓝本 §6.3）
                if self.spec.reject_invalid_shares {
                    if let Some(params) = msg.submit_params() {
                        if let Some(reason) = util::check_submit_invalid(
                            &params,
                            self.session_diff,
                            self.spec.low_diff_check,
                        ) {
                            self.local_reject_share(&id, reason).await;
                            return true;
                        }
                    }
                }
                if self.forward_pending.len() >= INFLIGHT_MAX {
                    let frame = error_reply(Some(id), 20, "too many pending shares", "busy");
                    let _ = self.write_down(&frame).await;
                    return true;
                }
                self.forward_pending
                    .insert(id, (PendingKind::Submit, now_ts()));
                self.dispatch_up(line).await
            }
            _ => {
                // 其余方法/矿工回执：纯透传（v1 不改写任何字段）。
                self.dispatch_up(line).await
            }
        }
    }

    /// 上游可用且非重放 ⇒ 直写；否则入队（不吞：队列满即刻忙回执）。
    async fn dispatch_up(&mut self, line: Bytes) -> bool {
        if self.replaying || self.up.is_none() {
            if self.replay_queue.len() >= REPLAY_QUEUE_MAX {
                // 溢出=不缓冲：带 id 帧即刻一条忙回执（可重试点），并撤下 pending
                // ——该请求已获最终回执，后续 failover 不得再对它回执第二次。
                if let Ok(m) = Msg::parse(line.clone()) {
                    if let Some(id) = m.id() {
                        self.forward_pending.remove(&id);
                        let frame = error_reply(Some(id), 20, "upstream reconnecting", "busy");
                        let _ = self.write_down(&frame).await;
                    }
                } else {
                    tracing::warn!("replay queue overflow: dropping non-JSON/无 id 帧");
                }
            } else {
                self.replay_queue.push_back(line);
            }
            true
        } else {
            self.write_up_failover(line).await
        }
    }

    async fn write_up_failover(&mut self, line: Bytes) -> bool {
        if self.write_up(line.clone()).await {
            return true;
        }
        // 上游写失败 = IO 错误 ⇒ 主备切换（docs §B4）
        if !self.failover().await {
            return false; // 全灭：failover 内已发标准错误帧
        }
        self.replay_queue.push_back(line);
        true
    }

    async fn local_reject_share(&mut self, id: &Id, reason: &'static str) {
        let frame = error_reply(Some(id.clone()), 20, "invalid share", reason);
        self.write_down(&frame).await;
        let now = self.now_ms();
        if self.worker.is_none() {
            if let Some(u) = &self.username {
                let sid = self.spec.server_id.clone();
                self.worker = Some(self.deps.stats.0.worker_on_authorize(
                    &sid,
                    u,
                    self.ua.as_deref(),
                    now,
                ));
            }
        }
        if let Some(w) = &self.worker {
            w.on_share_rejected(now, true);
        }
        tracing::debug!(peer=%self.peer, %reason, "local share reject (i_s)");
    }

    async fn on_authorize_invalid(&mut self) {
        self.guards()
            .authorize_invalid
            .fetch_add(1, Ordering::Relaxed);
        if let Some(id) = self.miner_auth_id.take() {
            let frame = error_reply(Some(id), 24, "authorize denied", "invalid username");
            let _ = self.write_down(&frame).await;
        }
        // §7.5「非法 20/10min ⇒ 软封」：IP 维度违规窗在端口状态（server.rs），
        // 到阈值落 bans 行 + 审计 + softban 计数（此处仅记录单次违规，跨会话聚合）。
        let ip = self.peer.to_string();
        let port = self.spec.port as i32;
        let now = self.now_ms();
        let window_ms = self.deps.cfg.softban_secs;
        let threshold_per_window = 20i64;
        let db = self.deps.db.clone();
        let audit = self.deps.audit.clone();
        let iid = uuid::Uuid::now_v7().to_string();
        let guards = self.guards().clone();
        tokio::spawn(async move {
            let res = db
                .send(move |conn: &mut rusqlite::Connection| {
                    crate::db::query::bans::note_authorize_invalid(
                        conn,
                        &ip,
                        port,
                        now,
                        window_ms,
                        threshold_per_window,
                    )
                })
                .await
                .unwrap_or(false);
            if res {
                guards.softban.fetch_add(1, Ordering::Relaxed);
                let mut e =
                    AuditEvent::new(now, iid, EventType::AuthorizeInvalidBan, ResultKind::Denied);
                e.reason = Some("authorize_invalid x20/10min -> softban 10min".into());
                e.severity = Severity::Medium;
                audit.emit(e);
            }
        });
    }

    // —————————————————— 上游 → 下游 ——————————————————

    async fn on_up_line(&mut self, r: LineResult) -> bool {
        let line = match r {
            Ok(Some(l)) => {
                self.saw_upstream_frame = true;
                l
            }
            // 池端断开 = IO 错误语义 ⇒ 切备池（docs §B4「运行中 IO 错误即切」）。
            // 从未收到任何帧即断 ⇒ 池拒接本连接（per-IP/per-user 上限等），
            // 与「建立后正常断开」分计数（§7.5.1 操作者核对口径）。
            Ok(None) | Err(_) => {
                if self.saw_upstream_frame {
                    self.guards().up_closed.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.guards().up_rejected.fetch_add(1, Ordering::Relaxed);
                }
                return self.failover().await;
            }
        };
        let msg = match Msg::parse(line.clone()) {
            Ok(m) => m,
            // 池端垃圾帧：原样转发（透传面不解释），不中断会话
            Err(_) => return self.write_down(&line).await,
        };
        if msg.is_response() {
            if let Some(id) = msg.id() {
                if let Some(kind) = self.proxy_pending.remove(&id) {
                    return self.on_replay_ack(kind, &msg, &line).await;
                }
            }
        }
        // 方法帧：观测性 sniff（不改写、不改难度）
        if let Some(d) = msg.set_difficulty() {
            self.session_diff = Some(d);
        }
        // 回执记账（submit 的 succ/fail/delay/thh；authorize 的 Working 迁移）
        if msg.is_response() {
            if let Some(id) = msg.id() {
                if let Some((kind, ts)) = self.forward_pending.remove(&id) {
                    self.account_response(kind, ts, &msg).await;
                }
            }
        }
        self.write_down(&line).await
    }

    async fn account_response(&mut self, kind: PendingKind, ts: u64, msg: &Msg) {
        match kind {
            PendingKind::Subscribe => {
                self.awaiting_sub_ack = false;
            }
            PendingKind::Authorize => {
                self.awaiting_auth_ack = false;
                if msg.response_accepted() == Some(true) {
                    self.authorized = true;
                    if !self.was_online {
                        self.was_online = true;
                        self.port_rt.on_authorized();
                    }
                    self.state = SessionState::Working;
                    self.register_worker();
                }
            }
            PendingKind::Submit => {
                let now = self.now_ms();
                let delay = (now - ts as i64).max(0);
                match msg.response_accepted() {
                    Some(true) => {
                        let diff = self.session_diff.unwrap_or(1.0);
                        self.port_rt.on_share_accepted(now, diff, delay);
                        if let Some(w) = &self.worker {
                            w.on_share_accepted(now, diff, delay);
                        }
                    }
                    _ => {
                        // 池端拒收（含开关关闭时透传的无效份额）：fail++（i_s 口径）
                        if let Some(w) = &self.worker {
                            w.on_share_rejected(now, false);
                        }
                    }
                }
            }
        }
    }

    fn register_worker(&mut self) {
        if let Some(u) = &self.username {
            let sid = self.spec.server_id.clone();
            let w =
                self.deps
                    .stats
                    .0
                    .worker_on_authorize(&sid, u, self.ua.as_deref(), self.now_ms());
            self.worker = Some(w);
        }
    }

    async fn on_replay_ack(&mut self, kind: ReplayKind, msg: &Msg, raw: &Bytes) -> bool {
        match kind {
            ReplayKind::Subscribe => {
                let auth_pending_replay = self
                    .proxy_pending
                    .values()
                    .any(|k| *k == ReplayKind::Authorize);
                if self.awaiting_sub_ack {
                    // 矿工还没收到原始 subscribe 的 ack ⇒ 以矿工 id 补发（见模块头）
                    if let Some(sid) = self.miner_sub_id.clone() {
                        self.awaiting_sub_ack = false;
                        self.forward_pending.remove(&sid);
                        let frame = rewrite_id(msg, &sid);
                        let ok = self.write_down(&frame).await;
                        if !auth_pending_replay {
                            self.replaying = false; // 无 authorize 重放等在途 ⇒ 透传恢复
                        }
                        return ok;
                    }
                }
                if !auth_pending_replay {
                    self.replaying = false;
                }
            }
            ReplayKind::Authorize => {
                self.forward_pending
                    .retain(|_, (k, _)| *k != PendingKind::Authorize);
                if msg.response_accepted() == Some(true) {
                    self.authorized = true;
                    if !self.was_online {
                        self.was_online = true;
                        self.port_rt.on_authorized();
                    }
                    self.state = SessionState::Working;
                    self.register_worker();
                    if self.awaiting_auth_ack {
                        if let Some(aid) = self.miner_auth_id.clone() {
                            self.awaiting_auth_ack = false;
                            self.replaying = false;
                            let frame = rewrite_id(msg, &aid);
                            return self.write_down(&frame).await;
                        }
                    }
                    self.replaying = false;
                } else {
                    // 备池拒绝主池已接受的钱包：以矿工原始 id 如实回执后断开
                    self.replaying = false;
                    let id = self.miner_auth_id.take();
                    self.awaiting_auth_ack = false;
                    let code = msg
                        .json
                        .get("error")
                        .and_then(|e| {
                            e.as_array()
                                .and_then(|a| a.first())
                                .and_then(|v| v.as_i64())
                        })
                        .unwrap_or(24);
                    let detail = msg
                        .json
                        .get("error")
                        .map(|e| e.to_string())
                        .unwrap_or_default();
                    let frame = error_reply(id, code, "authorize rejected after failover", &detail);
                    let _ = self.write_down(&frame).await;
                    self.state = SessionState::Closing;
                    return false;
                }
            }
        }
        let _ = raw;
        true
    }

    // —————————————————— 上游连接生命周期 ——————————————————

    /// 候选顺序：失败位的下一位起轮转（§B4 主↔备；N 池扩展=auto 通道 M4.4）。
    fn pool_candidates(&self, failed: usize) -> Vec<usize> {
        let valid: Vec<usize> = (0..self.pools.len())
            .filter(|i| self.pools[*i].is_some())
            .collect();
        if valid.is_empty() {
            return Vec::new();
        }
        let pos = valid.iter().position(|i| *i == failed).unwrap_or(0);
        (1..=valid.len())
            .map(|k| valid[(pos + k) % valid.len()])
            .collect()
    }

    async fn connect_pool_at(&mut self, idx: usize) -> Option<Conn> {
        let p = self.pools[idx].as_ref()?;
        match connect_pool(&p.addr, p.tls, &self.deps.tls_client).await {
            Ok(c) => Some(c),
            Err(e) => {
                self.guards()
                    .up_connect_fail
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!("Pool address {} connect error, try next: {e}", p.addr);
                None
            }
        }
    }

    /// 首次建连（Init 相位）：primary 失败即试 backup（§B4 建连探测）。
    async fn ensure_up_initial(&mut self) -> bool {
        for idx in 0..self.pools.len() {
            if self.pools[idx].is_none() {
                continue;
            }
            if let Some(c) = self.connect_pool_at(idx).await {
                self.up = Some(c);
                self.active_pool = idx;
                return true;
            }
        }
        false
    }

    /// 运行期 IO 错误 ⇒ UpLost：原位重建 + 重放 subscribe/authorize（§7.5.1）。
    /// 返回 false=全灭（已发标准错误帧 `all pools unavailable`，调用方断会话）。
    async fn failover(&mut self) -> bool {
        // 在途 submit 的诚实回执（结果未知 ≠ 静默；回执 reason 明示、计 fail）
        self.flush_pending_submits_lost().await;
        self.up = None;
        self.state = SessionState::UpLost;
        self.authorized = false;
        self.saw_upstream_frame = false;
        // 注 5 难度域复位：新池难度独立推送，旧值不得污染本地低难度判定
        self.session_diff = None;
        self.forward_pending.clear();
        self.proxy_pending.clear();
        if let Some(w) = &self.worker {
            w.dc.fetch_add(1, Ordering::Relaxed);
        }
        let deadline = Instant::now() + FAILOVER_BUDGET;
        let start_bad = self.active_pool;
        loop {
            for idx in self.pool_candidates(start_bad) {
                if let Some(c) = self.connect_pool_at(idx).await {
                    self.up = Some(c);
                    self.active_pool = idx;
                    self.saw_upstream_frame = false;
                    if self.begin_replay().await {
                        return true;
                    }
                    // 建连成功但立即写失败：继续下一候选（预算内）
                    self.up = None;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        // 全灭：§5.3 语义——标准错误帧 + 断开（不缓冲假 job）
        let frame = broadcast_error("all pools unavailable");
        let _ = self.write_down(&frame).await;
        self.state = SessionState::Closing;
        false
    }

    /// 重放（§7.5.1）：subscribe + authorize 按原 params 重发（代理高段位 id）。
    /// 返回 false=连接立即不可用。
    async fn begin_replay(&mut self) -> bool {
        self.replaying = true;
        self.replay_started = Instant::now();
        if self.sub_params.is_some() {
            let id = self.alloc_proxy_id();
            self.proxy_pending
                .insert(Id::Num(id), ReplayKind::Subscribe);
            let params = self.sub_params.clone().unwrap_or(Value::Array(vec![]));
            let frame = build_request(id, "mining.subscribe", params);
            if !self.write_up(frame).await {
                return false;
            }
        }
        if let Some(params) = self.auth_params.clone() {
            let id = self.alloc_proxy_id();
            self.proxy_pending
                .insert(Id::Num(id), ReplayKind::Authorize);
            let frame = build_request(id, "mining.authorize", params);
            if !self.write_up(frame).await {
                return false;
            }
        } else {
            // 会话尚未 authorize（早期断池）：无授权重放，直接恢复透传
            self.replaying = self.sub_params.is_some();
        }
        if self.sub_params.is_none() && self.auth_params.is_none() {
            self.replaying = false;
        }
        true
    }

    fn alloc_proxy_id(&mut self) -> u64 {
        self.next_proxy_id += 1;
        self.next_proxy_id
    }

    async fn flush_pending_submits_lost(&mut self) {
        let lost: Vec<Id> = self
            .forward_pending
            .iter()
            .filter(|(_, (k, _))| *k == PendingKind::Submit)
            .map(|(id, _)| id.clone())
            .collect();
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

    // —————————————————— IO 底座 ——————————————————

    async fn write_up(&mut self, frame: Bytes) -> bool {
        let Some(up) = self.up.as_mut() else {
            return false;
        };
        let ok = match tokio::time::timeout(UP_WRITE_TIMEOUT, up.write_frame(&frame)).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                tracing::debug!("up write error: {e}");
                false
            }
            Err(_) => {
                tracing::debug!("up write timeout");
                false
            }
        };
        if !ok {
            // 写路径探测到的死链与读路径 EOF 同口径计数（一条连接恰好计一次：
            // 计数后由调用方 failover 置 up=None，读分支不会再对旧链计数）。
            if self.saw_upstream_frame {
                self.guards().up_closed.fetch_add(1, Ordering::Relaxed);
            } else {
                self.guards().up_rejected.fetch_add(1, Ordering::Relaxed);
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

    async fn finish(&mut self) {
        // 会话关闭 ⇒ 上游连接即关（§7.5.1）
        self.state = SessionState::Closing;
        if let Some(up) = self.up.as_mut() {
            let _ = up.shutdown().await;
        }
        let _ = self.down.shutdown().await;
        if let Some(w) = &self.worker {
            w.online.store(false, Ordering::Relaxed);
        }
        self.port_rt.on_session_close(self.was_online);
    }

    /// 重放结束后按序 flush 缓冲帧；池端对重放静默超预算 ⇒ 再切。
    async fn pump_queue(&mut self) -> bool {
        if self.replaying {
            if Instant::now().duration_since(self.replay_started) > FAILOVER_BUDGET {
                tracing::warn!("pool silent during replay, re-switching");
                self.guards().up_closed.fetch_add(1, Ordering::Relaxed);
                return self.failover().await;
            }
            return true;
        }
        while self.up.is_some() {
            let Some(frame) = self.replay_queue.pop_front() else {
                break;
            };
            if !self.write_up(frame).await {
                return self.failover().await;
            }
        }
        true
    }
}

enum Ev {
    Down(LineResult),
    Up(LineResult),
    Stop,
}

async fn read_opt(c: Option<&mut Conn>) -> LineResult {
    match c {
        Some(c) => c.read_line().await,
        None => std::future::pending::<LineResult>().await,
    }
}

fn build_request(id: u64, method: &str, params: Value) -> Bytes {
    let body = serde_json::json!({"id": id, "method": method, "params": params});
    let mut v = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    v.push(b'\n');
    Bytes::from(v)
}

/// 本地合成帧：保留池端 ack 的全部字段，仅 `id` 替换为矿工原 id（模块头有
/// 唯一改写例外的语义说明）。
fn rewrite_id(msg: &Msg, miner_id: &Id) -> Vec<u8> {
    let mut v = msg.json.clone();
    v["id"] = match miner_id {
        Id::Num(n) => Value::from(*n),
        Id::Str(s) => Value::String(s.clone()),
    };
    let mut out = serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec());
    out.push(b'\n');
    out
}

fn now_ts() -> u64 {
    crate::app::now_ms() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_request_roundtrip() {
        let params = serde_json::json!(["w.d", "secret"]);
        let f = build_request(7, "mining.authorize", params.clone());
        let v: Value = serde_json::from_slice(&f).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["method"], "mining.authorize");
        assert_eq!(v["params"], params);
        assert!(f.ends_with(b"\n"));
    }

    #[test]
    fn rewrite_id_keeps_other_fields() {
        let m = Msg::parse(Bytes::from_static(
            b"{\"id\":2000000001,\"result\":[\"x\"],\"error\":null}\n",
        ))
        .unwrap();
        let f = rewrite_id(&m, &Id::Num(1));
        let v: Value = serde_json::from_slice(&f).unwrap();
        assert_eq!(v["id"], 1);
        assert_eq!(v["result"][0], "x");
        assert!(v["error"].is_null());
    }

    #[test]
    fn broadcast_all_pools_unavailable_frame() {
        let f = broadcast_error("all pools unavailable");
        let v: Value = serde_json::from_slice(&f).unwrap();
        assert_eq!(v["error"], "all pools unavailable");
        assert!(v["id"].is_null());
    }
}
