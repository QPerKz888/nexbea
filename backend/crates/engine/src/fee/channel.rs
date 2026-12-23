//! fee 钱包通道（§3.3 注 2/注 5）。
//!
//! 连接模型 = §7.5.1：每矿工专属上游连接 1:1 ⇒ 一条连接恒为「矿工账号 + fee
//! 账号」，`d_fee` 连接粒度单域（无跨会话交织，D21 排除共享连接）。
//!
//! **难度域归属规则（全工程唯一定义点，注 5 的机械实现）**：
//! stratum 的 `mining.set_difficulty`/`mining.set_extranonce` 帧本身不带
//! username 字段，归属按**推送时点窗口**判定——
//! - 窗口在 **fee `mining.authorize` 的 ack 到达时开启**（池对新授权账号的
//!   难度答复紧随 ack），至**首个** set_difficulty/set_extranonce/notify 帧
//!   到达即关闭；窗口内到达的 set_difficulty/set_extranonce 归 **fee 账号**
//!   （记入 `d_fee`/置 extranonce 暂停信号），**永不转发给矿工侧**（对矿工
//!   伪造难度=红线⑤）；
//! - 窗口外到达 ⇒ 归矿工账号：照常透明中继并更新 `d_miner`；
//! - 池从未在窗口内推送 ⇒ `d_fee=None` ⇒ 保守默认 `d_fee = d_miner`
//!   （注 5：避免整批误拒，路由照常）；
//! - 诚实披露：帧面无 username ⇒ 启发式归属；两种误判方向都有界——
//!   误归 fee（池 ack 后不推、后续矿工 retarget 被吞）⇒ 该帧矿工不可见、
//!   d_fee=d_miner 保守默认失效走暂停=少收方向；误归矿工 ⇒ fee submit 被池
//!   拒按注 3 如实回执，无静默。notify 作为关闭界保证每个 job 周期至多一次
//!   误归属，且 mock 池 per-user 推送用例（T16-⑥⑦）钉死常规时序。
//! - **误归属方向性观测（安全审查 F5）**：窗口内被吞帧若 `d > d_miner`
//!   （唯一会把矿工卡在低难度、遭池批量拒 share 的形状），置
//!   [`ChannelState::swallowed_raise`]——会话层据此发一条 high 审计
//!   （`fee_channel_diff_mismatch` + 实例计数，面板 fee 面可见），把有界的
//!   「矿工停在旧难度直到下一次 retarget/notify」变成操作者可见异常。
//!   归属规则本身不变：转帧给矿工=对矿工下发未经确认的难度（红线⑤，
//!   T16-⑥ 钉死「矿工可见难度序列不含 fee 域值」），不可用违背红线的方式
//!   消除有界启发式冲突，只能观测+披露（登记的有界残余=未尽事项如实说明）。
//!
//! 暂停（宁少收不批量拒，E4）：`d_fee > d_miner` 或收到 fee 侧
//! `set_extranonce`（job/nonce 空间与会话不一致）⇒ [`ChannelState::routing_paused`]
//! = true：route_next 恒 Miner + 记账冻结（§3.3 伪码/D22）。恢复：
//! - 难度：池后续推送使 `d_fee ≤ d_miner` ⇒ 自动恢复，无补缴洪峰；
//! - extranonce：池推送新 `mining.notify`（会话 job 以新 extranonce1 重建）⇒ 恢复。
//!
//! 进入/退出各审计一条 `fee_channel_diff_mismatch`（high）。

use bytes::{Bytes, BytesMut};

/// 每会话一份（= 每上游连接一份，§7.5.1）。
#[derive(Debug, Default, Clone)]
pub struct ChannelState {
    /// fee authorize 已写出、ack 未回（authorize 归属管理用；难度窗不在此开）。
    pub fee_auth_pending: bool,
    /// **难度归属窗**：fee authorize 的 ack 到达后开启，至首个
    /// set_difficulty/set_extranonce/notify 关闭（模块头归属规则）。
    pub awaiting_fee_diff: bool,
    /// fee 账号已获池授权成功。
    pub fee_authorized: bool,
    /// 池对 fee 账号推送的最新难度（None=从未显式推送 ⇒ 默认=d_miner）。
    pub d_fee: Option<f64>,
    /// 矿工账号会话难度（透明中继值的本地副本；切换连接即复位）。
    pub d_miner: Option<f64>,
    /// fee 侧 set_extranonce 暂停信号（至下一条 notify）。
    pub extranonce_paused: bool,
    /// F5 观测位：窗口内吞下过 `d > d_miner` 的 set_difficulty（疑似矿工域
    /// retarget 被误吞=份额可能被批量拒）。会话层读取后清零，转审计/计数。
    pub swallowed_raise: bool,
    /// 上一次上报给审计的暂停态（转移检测；None=从未进入过暂停）。
    last_reported_paused: Option<bool>,
}

/// 暂停态转移事件（进入/退出各审计一条，注 5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseTransition {
    Entered { reason: &'static str },
    Exited,
}

impl ChannelState {
    /// fee 钱包账号名 = `addr + worker_suffix`（注 2 示例 `0x….ETH.nb01`；
    /// suffix 缺省 `.nb` 由 fee-config 提供，此处只做拼接）。
    pub fn fee_username(addr: &str, worker_suffix: &str) -> String {
        format!("{addr}{worker_suffix}")
    }

    /// 当前是否暂停路由+记账（注 5 判定式）。
    pub fn routing_paused(&self) -> bool {
        if self.extranonce_paused {
            return true;
        }
        matches!((self.d_fee, self.d_miner), (Some(f), Some(m)) if f > m)
    }

    fn pause_reason(&self) -> &'static str {
        if self.extranonce_paused {
            "fee extranonce mismatch"
        } else {
            "d_fee > d_miner"
        }
    }

    /// 状态变更后调用；返回**真实**转移事件：
    /// - None→false（会话初始态建立）⇒ 不审计——否则每个带 fee 会话的
    ///   首帧评估都会伪报一条「resumed」（T16 e2e 抓出的缺陷）；
    /// - 进入暂停 ⇒ Entered（附原因）；从暂停退出 ⇒ Exited；同态 ⇒ None。
    pub fn transition_event(&mut self) -> Option<PauseTransition> {
        let now = self.routing_paused();
        let prev = self.last_reported_paused.replace(now);
        match (prev, now) {
            (Some(true), false) => Some(PauseTransition::Exited),
            (Some(false) | None, true) => Some(PauseTransition::Entered {
                reason: self.pause_reason(),
            }),
            _ => None,
        }
    }

    /// 池推 `mining.set_difficulty(d)`。`in_fee_window`=归属窗口内（fee authorize
    /// 在途）。返回 Some(d)=应照常中继给矿工的矿工域难度；None=fee 域帧，吞下
    /// （不得让矿工看到与自己无关的难度）。
    pub fn on_set_difficulty(&mut self, d: f64, in_fee_window: bool) -> Option<f64> {
        if in_fee_window {
            self.d_fee = Some(d);
            self.awaiting_fee_diff = false; // 首个窗口帧关闭窗
                                            // F5 观测：raise 形状的被吞帧是唯一可能批量坑矿工的误判方向
            if self.d_miner.is_some_and(|m| d > m) {
                self.swallowed_raise = true;
            }
            None
        } else {
            self.d_miner = Some(d);
            Some(d)
        }
    }

    /// 池推 `mining.set_extranonce(..)`；fee 窗口内 ⇒ 置暂停、吞帧。
    pub fn on_set_extranonce(&mut self, in_fee_window: bool) -> bool {
        if in_fee_window {
            self.extranonce_paused = true;
            self.awaiting_fee_diff = false;
            false // 吞
        } else {
            true // 中继
        }
    }

    /// 收到池 notify：job 以新 extranonce1 重建 ⇒ extranonce 暂停解除（注 5）。
    pub fn on_notify(&mut self) {
        self.extranonce_paused = false;
        // notify=job 周期边界：关闭归属窗（误归属至多一次/周期，模块头披露）
        self.awaiting_fee_diff = false;
    }

    /// fee authorize ack 到达。accepted=false ⇒ fee 通道不可用（本会话零路由，
    /// 不影响矿工路径；池风控/未注册账号），后续 submit 全走 Miner。
    pub fn on_fee_auth_ack(&mut self, accepted: bool) {
        self.fee_auth_pending = false;
        self.fee_authorized = accepted;
        // 归属窗在 ack 后开启（池对 fee 账号的难度答复紧随 ack）
        self.awaiting_fee_diff = accepted;
    }

    /// 主备切换（§7.5.1 原位重建）：难度域随连接复位——新池独立推送。
    pub fn reset_for_new_connection(&mut self) {
        self.fee_auth_pending = false;
        self.awaiting_fee_diff = false;
        self.fee_authorized = false;
        self.d_fee = None;
        self.d_miner = None;
        self.extranonce_paused = false;
        self.swallowed_raise = false;
    }
}

/// 构造 fee 账号 `mining.authorize` 帧（stratum 标准参数形态 [username, password]；
/// 密码沿用矿工原密码占位——fee 账号在同池同连接上二次授权是标准行为，注 2）。
pub fn build_fee_authorize(id: u64, fee_username: &str, password: &str) -> Bytes {
    let body = serde_json::json!({
        "id": id, "method": "mining.authorize",
        "params": [fee_username, password],
    });
    let mut buf = BytesMut::from(
        serde_json::to_vec(&body)
            .unwrap_or_else(|_| b"{}".to_vec())
            .as_slice(),
    );
    buf.extend_from_slice(b"\n");
    buf.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_username_concat() {
        assert_eq!(
            ChannelState::fee_username("0xABcd.ETH", ".nb"),
            "0xABcd.ETH.nb"
        );
        assert_eq!(ChannelState::fee_username("R9wu", ""), "R9wu");
    }

    #[test]
    fn diff_attribution_and_pause_resume() {
        let mut c = ChannelState::default();
        // 矿工授权推 d_miner=16（窗口外 ⇒ 中继）
        assert_eq!(c.on_set_difficulty(16.0, false), Some(16.0));
        assert!(
            !c.routing_paused(),
            "无 d_fee ⇒ 保守默认 d_fee=d_miner 不暂停"
        );
        // fee ack 开窗（awaiting_fee_diff），池推 32 ⇒ fee 域、吞帧、窗关
        c.on_fee_auth_ack(true);
        assert!(c.awaiting_fee_diff, "ack 后开窗");
        assert_eq!(c.on_set_difficulty(32.0, c.awaiting_fee_diff), None);
        assert!(!c.awaiting_fee_diff, "首个窗口帧关闭窗");
        assert!(c.routing_paused(), "d_fee(32) > d_miner(16) ⇒ 暂停");
        assert_eq!(
            c.transition_event(),
            Some(PauseTransition::Entered {
                reason: "d_fee > d_miner"
            })
        );
        assert_eq!(c.transition_event(), None, "同态不重复审计");
        // 池给矿工域推高 32（窗已关 ⇒ miner 域）⇒ 恢复
        assert_eq!(c.on_set_difficulty(32.0, c.awaiting_fee_diff), Some(32.0));
        assert!(!c.routing_paused());
        assert_eq!(c.transition_event(), Some(PauseTransition::Exited));
    }

    #[test]
    fn extranonce_pause_until_notify() {
        let mut c = ChannelState {
            awaiting_fee_diff: true,
            ..Default::default()
        };
        assert!(!c.on_set_extranonce(true), "fee 侧 extranonce 吞帧");
        assert!(c.routing_paused());
        c.on_notify();
        assert!(!c.routing_paused(), "新 notify 重建 job ⇒ 恢复");
        assert!(c.on_set_extranonce(false), "窗口外 extranonce 照常中继");
    }

    #[test]
    fn reset_clears_domain_state() {
        let mut c = ChannelState {
            d_fee: Some(64.0),
            d_miner: Some(8.0),
            extranonce_paused: true,
            awaiting_fee_diff: true,
            ..Default::default()
        };
        c.reset_for_new_connection();
        assert!(!c.routing_paused());
        assert_eq!((c.d_fee, c.d_miner), (None, None));
    }
}
