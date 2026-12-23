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
/// 首次上游建连「瞬态忙」重试预算（超时/ENOBUFS/EADDRNOTAVAIL：对端调度慢或
/// 本机 TCP 资源紧张，值得在矿机握手窗口（默认 10s）内等待恢复；首连被杀 ⇒
/// 矿机已整段写入的 submit 零回执=T3 守恒红线）。
const INIT_UP_CONNECT_BUDGET: Duration = Duration::from_secs(6);
/// 首次上游建连「瞬时被拒」重试预算：backlog 溢出 RST 与死端口不可区分，取
/// 「显著小于 all-pools-dead 的 5s 错误帧窗」，死池仍快速终态、活池扛过风暴。
const INIT_UP_REFUSED_BUDGET: Duration = Duration::from_millis(1500);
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

/// v2 会话级 fee 通道（§3.3 注 2/注 5；整块 cfg 门控——v1 编译单元零引用
/// `nexbea::fee::`，与 §2.3 符号/字节门自洽）。
#[cfg(feature = "v2")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeeAcct {
    User,
    Dev,
}

/// 每会话一份（= 每专属上游连接一份，§7.5.1）：累加条目借用 + 难度域 +
/// 路由回执映射。断线不清除条目本体（宿主在 FeeAccumStore，注 6）。
#[cfg(feature = "v2")]
struct SessionFee {
    ctx: crate::fee::AttachedFee,
    chan: crate::fee::channel::ChannelState,
    /// fee authorize 已写出待 ack（=注 5 归属窗口）。
    pending_auth: Vec<(Id, FeeAcct)>,
    /// dev 账号被池拒 ⇒ 本会话开发费停用（宁少收，不重试轰炸）。
    dev_disabled: bool,
    /// 路由 submit 的上游 id → (去向, 矿工原 id)（注 2：id 改写 + 回执映射）。
    routed: HashMap<Id, (crate::fee::accumulator::Route, Id)>,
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

    /// v2 fee 路由通道（None=本端口无生效费率行/未启用；§3.2 INV-1 短路 ⇒
    /// ShareRouter 从未构造，platform_purity T10 的判据）。v1 无此字段。
    #[cfg(feature = "v2")]
    fee: Option<SessionFee>,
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
            #[cfg(feature = "v2")]
            fee: None,
        }
    }

    fn guards(&self) -> Arc<crate::stats::store::GuardCounters> {
        self.deps.stats.guards()
    }
    fn now_ms(&self) -> i64 {
        crate::app::now_ms()
    }

    // —————————————————— v2 fee 路由（§3.3；全块 cfg 门控） ——————————————————

    /// 矿工 authorize 被池接受后挂载 fee 通道（INV-1 生效行判据在
    /// [`crate::fee::FeeAccess::attach`]：无生效行 ⇒ None ⇒ **不构造**
    /// ShareRouter；T4/T6/T10 ctor==0 自证）。
    #[cfg(feature = "v2")]
    async fn fee_attach(&mut self) {
        if self.fee.is_some() {
            return;
        }
        let Some(access) = self.deps.fee.clone() else {
            return;
        };
        let Some(worker_key) = self.username.clone() else {
            return;
        };
        let sid: &str = &self.spec.server_id;
        let Some(ctx) = access.attach(sid, &worker_key).await else {
            return; // INV-1 短路：零改派、零 authorize、零 ledger
        };
        if let Some(w) = &self.worker {
            // §8.5 行级费率可见（硬约束⑤）
            w.set_fee_bps(ctx.user_bps as i64, ctx.dev_bps as i64);
        }
        let mut sf = SessionFee {
            ctx,
            chan: crate::fee::channel::ChannelState::default(),
            pending_auth: Vec::new(),
            dev_disabled: false,
            routed: HashMap::new(),
        };
        self.fee_send_fee_authorizes(&mut sf).await;
        self.fee = Some(sf);
    }

    /// 矿工 authorize params[1]（密码占位透传；缺省 "x"）。
    #[cfg(feature = "v2")]
    fn miner_auth_password(&self) -> String {
        self.auth_params
            .as_ref()
            .and_then(|p| p.as_array())
            .and_then(|a| a.get(1))
            .and_then(|v| v.as_str())
            .unwrap_or("x")
            .to_string()
    }

    /// 在同一条专属上游连接上 authorize fee 账号（注 2：钱包名=addr+suffix；
    /// 同池多账号授权=stratum 标准行为）。dev 档>0 时追加第二个账号。
    /// 密码沿用矿工 authorize 的 password 参数（同池同类账号）。
    #[cfg(feature = "v2")]
    async fn fee_send_fee_authorizes(&mut self, sf: &mut SessionFee) {
        sf.chan.fee_authorized = false;
        sf.chan.awaiting_fee_diff = false;
        sf.pending_auth.clear();
        let password = self.miner_auth_password();
        let uid = self.alloc_proxy_id();
        sf.pending_auth.push((Id::Num(uid), FeeAcct::User));
        let frame =
            crate::fee::channel::build_fee_authorize(uid, &sf.ctx.user_fee_username, &password);
        if !self.write_up(frame).await {
            sf.pending_auth.clear();
            return;
        }
        if sf.ctx.dev_bps > 0 && !sf.dev_disabled {
            if let Some(dev_user) = sf.ctx.dev_fee_username.clone() {
                let did = self.alloc_proxy_id();
                sf.pending_auth.push((Id::Num(did), FeeAcct::Dev));
                let frame = crate::fee::channel::build_fee_authorize(did, &dev_user, &password);
                let _ = self.write_up(frame).await; // 失败不致命：User 域已建立
            }
        }
    }

    /// fee authorize ack（注 5：ack 到达=归属窗口关闭点之一）。
    #[cfg(feature = "v2")]
    async fn fee_on_auth_ack(&mut self, id: &Id, accepted: bool) {
        let mut sf = match self.fee.take() {
            Some(sf) => sf,
            None => return,
        };
        let acct = sf
            .pending_auth
            .iter()
            .position(|(i, _)| i == id)
            .map(|k| sf.pending_auth.remove(k).1);
        let Some(acct) = acct else {
            self.fee = Some(sf);
            return;
        };
        match acct {
            FeeAcct::User => {
                sf.chan.on_fee_auth_ack(accepted);
                if !accepted {
                    // 池拒 fee 账号 ⇒ 本会话零路由（矿工路径零影响，INV-4）。
                    tracing::debug!(
                        worker = %sf.ctx.user_fee_username,
                        "fee authorize rejected by pool; routing disabled for this session"
                    );
                }
            }
            FeeAcct::Dev => {
                if !accepted {
                    sf.dev_disabled = true;
                    // 开发费停用=少收方向；恢复=下次会话（宁少收不重试，注 5 同族）。
                    sf.ctx.entry.lock().unwrap().set_rates(sf.ctx.user_bps, 0);
                }
            }
        }
        if let Some(w) = &self.worker {
            let (u, d) = sf.ctx.entry.lock().unwrap().rates();
            w.set_fee_bps(u as i64, d as i64);
        }
        self.fee_pause_transition(&mut sf).await;
        self.fee = Some(sf);
    }

    /// 暂停态转移 ⇒ `fee_channel_diff_mismatch` 审计（进入/退出各一条，注 5）
    /// + 黄条数据源（披露区块读 counters）。
    #[cfg(feature = "v2")]
    async fn fee_pause_transition(&mut self, sf: &mut SessionFee) {
        let Some(ev) = sf.chan.transition_event() else {
            return;
        };
        let Some(access) = self.deps.fee.clone() else {
            return;
        };
        let (entered, reason) = match ev {
            crate::fee::channel::PauseTransition::Entered { reason } => (true, reason),
            crate::fee::channel::PauseTransition::Exited => (false, "resumed"),
        };
        access
            .note_channel_pause(
                &self.spec.server_id,
                &sf.ctx.user_fee_username,
                sf.ctx.user_bps,
                sf.ctx.dev_bps,
                entered,
                reason,
            )
            .await;
    }

    /// 提交路由决策（§3.3 route_next + 注 2 换身份不改 job + 注 5 d_fee 本地校验）。
    /// 返回 true=该 submit 已按 fee 身份处理（路由成功/忙回执/丢失回执），
    /// false=走矿工原路径（含 refund 后回落）。
    #[cfg(feature = "v2")]
    async fn fee_try_route(&mut self, msg: &Msg, miner_id: Id) -> bool {
        use crate::fee::accumulator::Route;
        let mut sf = match self.fee.take() {
            Some(sf) => sf,
            None => return false,
        };
        // 通道未就绪（authorize 未 ack / 被拒 / 池暂停）⇒ Miner（宁少收，注 5）
        if !(sf.chan.fee_authorized && !sf.chan.routing_paused()) {
            self.fee = Some(sf);
            return false;
        }
        let route = sf.ctx.entry.lock().unwrap().route_next(false);
        if route == Route::Miner {
            self.fee = Some(sf);
            return false;
        }
        // 选取 fee 身份（UserFee=操作者钱包；DevFee=平台钱包——same_as_user
        // 同连接同池，§3.2 跨池约束）
        let username: String = match route {
            Route::UserFee => sf.ctx.user_fee_username.clone(),
            Route::DevFee => match (&sf.ctx.dev_fee_username, sf.dev_disabled) {
                (Some(u), false) => u.clone(),
                _ => {
                    crate::fee::FeeAccess::refund_route(&sf.ctx.entry, route);
                    self.fee = Some(sf);
                    return false;
                }
            },
            Route::Miner => unreachable!(),
        };
        // 注 5：被路由份额的本地校验用 d_fee（校验对象=它以 fee 身份提交的份额）
        if self.spec.reject_invalid_shares {
            if let Some(params) = msg.submit_params() {
                let d_fee = sf.chan.d_fee.or(self.session_diff);
                let low = self.spec.low_diff_check;
                if let Some(reason) = util::check_submit_invalid(&params, d_fee, low) {
                    // 不可提交 ⇒ 归还额度、份额走矿工原路（由池裁决，回执如实）
                    crate::fee::FeeAccess::refund_route(&sf.ctx.entry, route);
                    tracing::debug!(
                        "routed share invalid under d_fee ({reason}); fell to miner path"
                    );
                    self.fee = Some(sf);
                    return false;
                }
            }
        }
        // 改写提交身份：params[0]=fee 账号 + 全新上游 id（矿工原 id ↔ 上游新 id
        // 映射=routed 表；注 2「代理改写 JSON-RPC id 后发出」）
        let rid = self.alloc_proxy_id();
        let frame = rewrite_submit_identity(msg, &username, rid);
        sf.routed.insert(Id::Num(rid), (route, miner_id.clone()));
        // 行级计数（§8.5 nexbea_routed_user/dev；f_h 速率）
        if let Some(w) = &self.worker {
            w.on_share_routed(route == Route::DevFee);
        }
        let diff = self.session_diff.unwrap_or(1.0);
        self.port_rt.on_share_routed(self.now_ms(), diff);
        // 发送：重放期入队（帧自包含=新 id+fee 身份，重放安全）；队列满=忙回执
        // （对矿工原 id！）+撤销映射+归还额度；写失败=一条诚实丢失回执，不重投。
        let mut send_failed = false;
        if self.replaying || self.up.is_none() {
            if self.replay_queue.len() >= REPLAY_QUEUE_MAX {
                sf.routed.remove(&Id::Num(rid));
                crate::fee::FeeAccess::refund_route(&sf.ctx.entry, route);
                let busy = error_reply(Some(miner_id), 20, "upstream reconnecting", "busy");
                self.write_down(&busy).await;
                self.fee = Some(sf);
                return true;
            }
            self.replay_queue.push_back(frame);
        } else if !self.write_up(frame).await {
            send_failed = true;
        }
        if send_failed {
            // write_up 已按连接粒度计数；该条从未抵达池 ⇒ 结果未知≠静默：
            // 对矿工原 id 发一条诚实丢失回执（注 3 同族；无第二次提交）。
            sf.routed.remove(&Id::Num(rid));
            sf.ctx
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
        self.fee = Some(sf);
        true
    }

    /// 池对 routed submit 的应答 → 改写回矿工原 id 逐条如实转发（注 2/注 3）。
    /// 返回 Some(bool)=已处理（true=继续会话，false=断会话）。
    #[cfg(feature = "v2")]
    async fn fee_on_routed_response(&mut self, id: &Id, msg: &Msg) -> Option<bool> {
        let mut sf = self.fee.take()?;
        let Some((route, miner_id)) = sf.routed.remove(id) else {
            // 非 routed 应答（矿工原 submit / subscribe / fee authorize）：
            // 归还借用，交回主路径处理。
            self.fee = Some(sf);
            return None;
        };
        let accepted = msg.response_accepted() == Some(true);
        crate::fee::FeeAccess::on_routed_ack(&sf.ctx.entry, route, accepted);
        if accepted {
            if let Some(w) = &self.worker {
                w.on_routed_accepted();
            }
        }
        // 回执同构转发：池应答原样、仅 id 映射回矿工原 id（既不额外沉默也不
        // 额外美化；池的 result:false+error 原文透传——红线⑤/E3）。
        // 记账语义（注 3）：被拒份额**不回滚 acc、不向矿工账户补投第二次
        // submit**；账损在该矿工（费率抽取的固有成本，披露区块两列可对账）。
        let frame = rewrite_id(msg, &miner_id);
        let cont = self.write_down(&frame).await;
        self.fee = Some(sf);
        Some(cont)
    }

    /// 池帧归属嗅探（注 5 唯一实现点）：窗口内 set_difficulty/set_extranonce
    /// 归 fee 域并吞帧；返回 true=吞帧（不转发矿工、结束本帧处理）。
    /// F5：被吞帧若为 raise 形状（d>d_miner=唯一坑矿工方向）⇒ 观测上报
    /// （计数+high 审计；归属规则与吞帧行为本身不变——红线⑤/T16 时序钉）。
    #[cfg(feature = "v2")]
    async fn fee_sniff_pool_frame(&mut self, msg: &Msg) -> bool {
        let Some(mut sf) = self.fee.take() else {
            return false;
        };
        // 归属窗=fee ack 后开、首个 diff/extranonce/notify 关（channel.rs 唯一规则）
        let in_window = sf.chan.awaiting_fee_diff;
        let mut swallowed = false;
        let mut miner_diff: Option<f64> = None;
        let mut swallowed_d: Option<f64> = None;
        if let Some(d) = msg.set_difficulty() {
            match sf.chan.on_set_difficulty(d, in_window) {
                Some(dm) => miner_diff = Some(dm),
                None => {
                    swallowed = true;
                    swallowed_d = Some(d);
                }
            }
        } else if msg.method() == Some("mining.set_extranonce") {
            swallowed = !sf.chan.on_set_extranonce(in_window);
        } else if msg.method() == Some("mining.notify") {
            // job 以（新）extranonce1 重建 ⇒ extranonce 暂停解除（注 5）
            sf.chan.on_notify();
        } else {
            self.fee = Some(sf);
            return false;
        }
        if sf.chan.swallowed_raise {
            sf.chan.swallowed_raise = false;
            if let (Some(access), Some(d)) = (self.deps.fee.clone(), swallowed_d) {
                access.note_diff_swallow_suspect(
                    &self.spec.server_id,
                    &sf.ctx.user_fee_username,
                    d,
                );
            }
        }
        self.fee_pause_transition(&mut sf).await;
        self.fee = Some(sf);
        if let Some(dm) = miner_diff {
            self.session_diff = Some(dm);
        }
        swallowed
    }

    /// 切换/收尾：routed 在途的诚实回执（矿工原 id；结果未知≠静默）+
    /// 注 5/§7.5.1 难度域随连接复位。
    #[cfg(feature = "v2")]
    async fn fee_flush_lost(&mut self) {
        let Some(mut sf) = self.fee.take() else {
            return;
        };
        let drained: Vec<(Id, crate::fee::accumulator::Route)> = sf
            .routed
            .values()
            .map(|(route, miner_id)| (miner_id.clone(), *route))
            .collect();
        sf.routed.clear();
        for (miner_id, route) in drained {
            // 对账口径：routed+1/accepted+0（注 3；counters.routed_rejected++）
            sf.ctx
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
        // 难度域复位（§7.5.1：主备切换发生在该会话自己的连接上）
        sf.chan.reset_for_new_connection();
        sf.pending_auth.clear();
        self.fee = Some(sf);
    }

    /// 主备切换重放成功后：在新连接上重新 authorize fee 账号（§7.5.1
    /// 「fee 账号 authorize 随之复位」；注 5 域随连接重建）。
    #[cfg(feature = "v2")]
    async fn fee_reauth_after_failover(&mut self) {
        let Some(mut sf) = self.fee.take() else {
            return;
        };
        self.fee_send_fee_authorizes(&mut sf).await;
        self.fee = Some(sf);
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
                // stop 臂不用 `if *stop.borrow()` 守卫：守卫在 select 构造
                // 时定格，空闲会话会永久错过 stop 翻转（server.rs 同注）。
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
                }
            };
            let mut cont = match ev {
                Ev::Stop => false,
                Ev::Nop => true,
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
            c = stop.changed() => {
                // Init 相位收到任何 stop 翻转即断（true=停机；false=防御：
                // 首帧超时窗本就短，不值得重挂）
                let _ = c;
                return Err(());
            }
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
                // v2 fee 路由决策（§3.3：每次提交至多路由 1 条；无效份额已在
                // 上方拦截 ⇒ 进累加器流水线的只有本地有效份额；池端结果仍如实
                // 回执，守恒式 pool.accepted+rejected==submitted 不变，T15 断言）。
                #[cfg(feature = "v2")]
                if self.fee.is_some() && self.fee_try_route(&msg, id.clone()).await {
                    return true;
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
        // 守恒红线：本帧若为 submit（failover 的 flush 已对 forward_pending/routed
        // 发过丢失回执）或「待补 ack 的最新握手帧」（begin_replay 重放+改写覆盖），
        // 重新入队=同请求第二条回执；仅无回执映射的透传帧续投新连接。
        if !self.frame_settled(&line) {
            self.replay_queue.push_back(line);
        }
        true
    }

    /// 「本帧在本会话生命周期内已获或将获唯一诚实回执」判据（守恒不变量，
    /// 模块头）：所有 `mining.submit` 在入队前必已登记 forward_pending（原始 id）
    /// 或 fee.routed（路由内部 id）——failover 的两个 flush 对其逐条回执并清映射；
    /// 待补 ack 的最新 subscribe/authorize 由 begin_replay 重放 + `on_replay_ack`
    /// id 改写补发。其余帧（其他方法/非 JSON/无 id/更早 re-sub/re-auth）无任何
    /// 回执映射，透明重发不产生第二条回执。
    fn frame_settled(&self, frame: &Bytes) -> bool {
        let Ok(m) = Msg::parse(frame.clone()) else {
            return false;
        };
        match m.method() {
            Some("mining.submit") => true,
            Some("mining.subscribe") => {
                self.awaiting_sub_ack && m.id().as_ref() == self.miner_sub_id.as_ref()
            }
            Some("mining.authorize") => {
                self.awaiting_auth_ack && m.id().as_ref() == self.miner_auth_id.as_ref()
            }
            _ => false,
        }
    }

    /// 丢弃重放队列中「已定回执」的帧（`frame_settled`），其余保序保留。
    fn drop_settled_queued_frames(&mut self) {
        let n = self.replay_queue.len();
        for _ in 0..n {
            let Some(frame) = self.replay_queue.pop_front() else {
                break;
            };
            if !self.frame_settled(&frame) {
                self.replay_queue.push_back(frame);
            }
        }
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
        // §7.5/#20「非法 20/10min ⇒ 软封 15min」：检测窗与封禁时长解耦
        //（安全审查修复；此前 softban_secs 一个值两用且审计文案硬编码 10min）。
        let ip = self.peer.to_string();
        let port = self.spec.port as i32;
        let now = self.now_ms();
        let window_ms = self.deps.cfg.softban_window_ms;
        let ban_ms = self.deps.cfg.authorize_invalid_ban_ms;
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
                        ban_ms,
                        threshold_per_window,
                    )
                })
                .await
                .unwrap_or(false);
            if res {
                guards.softban.fetch_add(1, Ordering::Relaxed);
                let mut e =
                    AuditEvent::new(now, iid, EventType::AuthorizeInvalidBan, ResultKind::Denied);
                e.reason = Some(format!(
                    "authorize_invalid x20/{}min -> softban {}min",
                    window_ms / 60_000,
                    ban_ms / 60_000
                ));
                e.severity = Severity::Medium;
                audit.emit(e).await;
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
                // v2 fee 路由：先判「代理改写 id 的 routed submit 应答」与「fee
                // authorize 应答」（注 2 的 id 映射 + 注 5 归属窗口），再回主路径。
                #[cfg(feature = "v2")]
                if self.fee.is_some() {
                    if let Some(cont) = self.fee_on_routed_response(&id, &msg).await {
                        return cont;
                    }
                    // fee authorize 应答（id ∈ pending_auth 时消费，否则交回主路径）
                    if self.fee_has_pending_auth_id(&id) {
                        self.fee_on_auth_ack(&id, msg.response_accepted() == Some(true))
                            .await;
                        return true;
                    }
                }
                if let Some(kind) = self.proxy_pending.remove(&id) {
                    return self.on_replay_ack(kind, &msg, &line).await;
                }
            }
        }
        // 方法帧：观测性 sniff（不改写、不改难度）
        #[cfg(feature = "v2")]
        {
            if self.fee.is_some() && self.fee_sniff_pool_frame(&msg).await {
                // 注 5：归 fee 账号的 set_difficulty/set_extranonce 帧 → 吞下，
                // 永不转发矿工侧（对矿工伪造难度=红线⑤）。
                return true;
            }
            if self.fee.is_none() {
                if let Some(d) = msg.set_difficulty() {
                    self.session_diff = Some(d);
                }
            }
        }
        #[cfg(not(feature = "v2"))]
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

    /// v2：id 是否落在 fee authorize 归属窗（pending_auth）。
    #[cfg(feature = "v2")]
    fn fee_has_pending_auth_id(&self, id: &Id) -> bool {
        self.fee
            .as_ref()
            .is_some_and(|sf| sf.pending_auth.iter().any(|(i, _)| i == id))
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
                    // v2：矿工身份就绪后挂载 fee 通道（INV-1 生效行判据 → 无
                    // 生效行则 None，ShareRouter 永不构造）。
                    #[cfg(feature = "v2")]
                    self.fee_attach().await;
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
                        // v2：本条=路由判定 Miner 且被池接受 → 记账基数 A++。
                        // §3.3 伪码冻结/封顶 + §3.5 Suspended 入队欠账。
                        #[cfg(feature = "v2")]
                        {
                            let held = self
                                .fee
                                .as_ref()
                                .map(|sf| (sf.ctx.entry.clone(), sf.chan.routing_paused()));
                            if let (Some(access), Some((entry, paused))) =
                                (self.deps.fee.clone(), held)
                            {
                                access.on_miner_share_accepted(&entry, paused);
                            }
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
                    // v2：重放 authorize 成功 ⇒ 新连接上重新 authorize fee 账号
                    //（§7.5.1 复位语义；首连丢失 ack 的边缘路径则首次挂载）。
                    #[cfg(feature = "v2")]
                    if self.fee.is_some() {
                        self.fee_reauth_after_failover().await;
                    } else {
                        self.fee_attach().await;
                    }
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

    /// Err(PoolConnectRetry)=失败类别（Extended=瞬态忙/资源紧张；Brief=瞬时
    /// 被拒含 backlog RST；None=确定性失败）。
    async fn connect_pool_at(
        &mut self,
        idx: usize,
    ) -> Result<Conn, super::connection::PoolConnectRetry> {
        use super::connection::{pool_connect_retry_class, PoolConnectRetry};
        let p = match self.pools[idx].as_ref() {
            Some(p) => p,
            None => return Err(PoolConnectRetry::None),
        };
        match connect_pool(&p.addr, p.tls, &self.deps.tls_client).await {
            Ok(c) => Ok(c),
            Err(e) => {
                let cls = pool_connect_retry_class(&e);
                self.guards()
                    .up_connect_fail
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!("Pool address {} connect error, try next: {e}", p.addr);
                Err(cls)
            }
        }
    }

    /// 首次建连（Init 相位）：primary 失败即试 backup（§B4 建连探测）。
    /// 瞬态失败按类别在预算内重试：Extended（超时/ENOBUFS/EADDRNOTAVAIL）用
    /// [`INIT_UP_CONNECT_BUDGET`]；纯被拒（含真实池 accept 风暴下的 backlog
    /// RST）用 [`INIT_UP_REFUSED_BUDGET`]——必须远小于下游错误帧等待窗，
    /// 保住 §B4「死端口快速探测」与 all-pools-dead 的时序契约。首连被杀会
    /// 吞掉矿机已整段写入的 submit（T3 零吞帧红线），故值得短暂等待恢复。
    async fn ensure_up_initial(&mut self) -> bool {
        use super::connection::PoolConnectRetry as R;
        let started = Instant::now();
        loop {
            let mut ext = false;
            let mut brief = false;
            for idx in 0..self.pools.len() {
                match self.connect_pool_at(idx).await {
                    Ok(c) => {
                        self.up = Some(c);
                        self.active_pool = idx;
                        return true;
                    }
                    Err(R::Extended) => ext = true,
                    Err(R::Brief) => brief = true,
                    Err(R::None) => {}
                }
            }
            let retry = if ext {
                started.elapsed() < INIT_UP_CONNECT_BUDGET
            } else if brief {
                started.elapsed() < INIT_UP_REFUSED_BUDGET
            } else {
                false
            };
            if !retry {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    }

    /// 运行期 IO 错误 ⇒ UpLost：原位重建 + 重放 subscribe/authorize（§7.5.1）。
    /// 返回 false=全灭（已发标准错误帧 `all pools unavailable`，调用方断会话）。
    async fn failover(&mut self) -> bool {
        // 在途 submit 的诚实回执（结果未知 ≠ 静默；回执 reason 明示、计 fail）
        self.flush_pending_submits_lost().await;
        // v2：fee 路由在途 submit 同口径诚实回执 + 难度域/authorize 复位（注 3/§7.5.1）
        #[cfg(feature = "v2")]
        self.fee_flush_lost().await;
        self.up = None;
        self.state = SessionState::UpLost;
        self.authorized = false;
        self.saw_upstream_frame = false;
        // 注 5 难度域复位：新池难度独立推送，旧值不得污染本地低难度判定
        self.session_diff = None;
        self.forward_pending.clear();
        self.proxy_pending.clear();
        // 守恒红线（安全审查②）：重放队列里此刻仍在的 submit 帧——原始 id 版已入
        // forward_pending、路由帧（代理内部 id）已入 fee.routed——上方两个 flush
        // 已对它们逐条发过唯一一次诚实丢失回执；最新 subscribe/authorize（awaiting
        // 旗标在位）将由 begin_replay 重放并以 id 改写补发。若继续留在队列中于
        // 重连后重发新池 = 矿工先收 lost 回执后又见同一请求的池响应（二次故障
        // 切换双回执），路由份额还会计入 routed_rejected 而池可能实际入账（披露
        // 两列失真）。丢弃这些「已定回执」帧；无回执映射的透传帧（其他方法/无
        // id/更早的 re-sub/re-auth）保留继续透明重发。
        self.drop_settled_queued_frames();
        if let Some(w) = &self.worker {
            w.dc.fetch_add(1, Ordering::Relaxed);
        }
        let deadline = Instant::now() + FAILOVER_BUDGET;
        let start_bad = self.active_pool;
        loop {
            for idx in self.pool_candidates(start_bad) {
                if let Ok(c) = self.connect_pool_at(idx).await {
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
        // 掉线告警（M4.8 webhook）：本会话结束且该端口在线数归零 ⇒ 非阻塞
        // 入队（NotifyHandle 内部抑制窗防抖动风暴；未配置 URL=零出站）。
        if self.port_rt.conn() == 0 {
            self.deps
                .notify
                .port_offline(&self.spec.server_id, &format!("port {}", self.spec.port));
        }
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
    /// watch 的非停机变更（单通道语义下不发生；防御分支=本轮空转）。
    Nop,
}

async fn read_opt(c: Option<&mut Conn>) -> LineResult {
    match c {
        Some(c) => c.read_line().await,
        None => std::future::pending::<LineResult>().await,
    }
}

pub(crate) fn build_request(id: u64, method: &str, params: Value) -> Bytes {
    let body = serde_json::json!({"id": id, "method": method, "params": params});
    let mut v = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    v.push(b'\n');
    Bytes::from(v)
}

/// 本地合成帧：保留池端 ack 的全部字段，仅 `id` 替换为矿工原 id（模块头有
/// 唯一改写例外的语义说明）。
pub(crate) fn rewrite_id(msg: &Msg, miner_id: &Id) -> Vec<u8> {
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

/// v2 注 2：换身份转发 = params[0]（username）替换为 fee 账号 + `id` 改写为代理
/// 上游新 id；其余字段（job/extranonce2/nonce/time 等）**逐字节保留**——被路由
/// 份额与原矿工份额共用同一 job，物理上不可跨池重放（§3.2 跨池约束）。
/// 回执映射在会话 `SessionFee::routed`（上游新 id ↔ 矿工原 id）。
#[cfg(feature = "v2")]
pub(crate) fn rewrite_submit_identity(msg: &Msg, fee_username: &str, new_id: u64) -> Bytes {
    let mut v = msg.json.clone();
    if let Some(arr) = v.get_mut("params").and_then(|p| p.as_array_mut()) {
        if !arr.is_empty() {
            arr[0] = Value::String(fee_username.to_string());
        }
    }
    v["id"] = Value::from(new_id);
    let mut out = serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec());
    out.push(b'\n');
    Bytes::from(out)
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
