//! 面板「开发费披露」区块聚合（§3.6；`GET /api/nexbea/fee/disclosure`）。
//!
//! 缺一不可的六要素（§3.6）：
//! 1. 用户抽水：各端口 fee_bps 汇总 + fee 钱包（中段打码）；
//! 2. 开发费：当前生效值 + 来源(live|cache|suspended) + version + fetched_at +
//!    宽限倒计时 + 平台钱包 + worker_suffix + routed/accepted 两列（对账口径）+
//!    补缴状态；
//! 3. 开发费为 0 时显示「未触发：本端口未配置用户抽水（INV-1）」——把「为什么
//!    没收」讲清楚；
//! 4. 少收/异常态同区块：INV-3 钳制、多费率行黄条、`fee_channel_diff_mismatch`
//!    暂停窗口、`fee_acc_unbanked{paused|capped}` 冻结/封顶少收额；
//! 5. 矿工自证入口：每个 active_user_fee_bps>0 端口给可复制的 /fee/verify
//!    示例 URL（D13-E2）；
//! 6. 审计琥珀样式由前端按 brand.md 执行（后端只给数据 + 显式文案键）。

use serde_json::{json, Value};

use crate::fee::FeeAccess;

/// 中段打码：保留头 6 尾 4（悬停全量由前端从同行明文键取；列表响应即含
/// `addr_full`——面板是管理员面，矿工面只有 /fee/verify 精确匹配）。
pub fn mask_addr(addr: &str) -> String {
    let chars: Vec<char> = addr.chars().collect();
    if chars.len() <= 12 {
        return addr.to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// `GET /api/nexbea/fee/disclosure` 全量负载。
pub async fn disclosure_payload(fee: &FeeAccess) -> Value {
    let now = fee.clock.now_ms();
    let servers = fee
        .db
        .send(|conn| crate::db::query::servers::list_servers(conn))
        .await
        .unwrap_or_default();
    let mut ports = Vec::new();
    for s in servers {
        let (row, extra_rows) = fee
            .db
            .send({
                let id = s.id.clone();
                move |conn| crate::db::query::fee::active_fee_row(conn, &id)
            })
            .await
            .unwrap_or((None, 0));
        let coin = s.currency.clone().unwrap_or_default().trim().to_uppercase();
        let user_bps = row.as_ref().map(|r| r.fee_bps).unwrap_or(0);
        let st = if coin.is_empty() {
            None
        } else {
            Some(fee.states.get(&coin))
        };
        // 端口级路由计数（workers 内存态汇总；重启丢=与原版方言一致的观测面，
        // 持久对账走 fee_ledger）。
        let workers = fee.stats.0.workers_of(&s.id);
        let routed_user: i64 = workers.iter().map(|w| w.nexbea_routed_user).sum();
        let routed_dev: i64 = workers.iter().map(|w| w.nexbea_routed_dev).sum();
        let routed_accepted: i64 = workers.iter().map(|w| w.nexbea_routed_accepted).sum();
        let dev_state = st
            .as_ref()
            .map(|x| x.state)
            .unwrap_or(crate::models::fee::FeeState::Inactive);
        let dev_effective = st
            .as_ref()
            .filter(|_| !fee.manual_pause.paused())
            .map(|x| x.effective_dev_bps() as i32)
            .unwrap_or(0);
        // INV-3 钳制展示：user+dev 超 2000 时生效 dev 被截断
        let dev_requested = st.as_ref().map(|x| x.fee_bps as i32).unwrap_or(0);
        let clamped = user_bps + dev_effective > crate::fee::accumulator::MAX_TOTAL_BPS
            || (dev_requested + user_bps > crate::fee::accumulator::MAX_TOTAL_BPS
                && dev_effective < dev_requested);
        ports.push(json!({
            "server_id": s.id,
            "port": s.port,
            "currency": s.currency,
            "user_fee_bps": user_bps,
            "fee_wallet": row.as_ref().map(|r| json!({
                "masked": mask_addr(&r.addr), "full": r.addr, "wallet_id": r.id
            })).unwrap_or(Value::Null),
            "multiple_fee_rows": extra_rows,          // >0 ⇒ 面板黄条（D15）
            "dev_fee": {
                "active": user_bps > 0 && dev_effective > 0,
                "triggered": user_bps > 0,
                "not_triggered_reason": if user_bps == 0 {
                    Some("未触发：本端口未配置用户抽水（INV-1）")
                } else { None },
                "effective_bps": dev_effective,
                "requested_bps": dev_requested,
                "clamped": clamped,                    // §3.2「已被上限截断」标注
                "state": dev_state.as_str(),
                "source": st.as_ref().map(|x| x.source()).unwrap_or("none"),
                "version": st.as_ref().map(|x| x.version).unwrap_or(0),
                "fetched_at_ms": st.as_ref().map(|x| x.fetched_at_ms).unwrap_or(0),
                "grace_remaining_ms": st.as_ref()
                    .and_then(|x| x.grace_deadline_ms.map(|d| (d - now).max(0)))
                    .unwrap_or(0),
                "platform_wallet": st.as_ref().filter(|x| !x.wallet.is_empty())
                    .map(|x| json!({"masked": mask_addr(&x.wallet), "full": x.wallet}))
                    .unwrap_or(Value::Null),
                "worker_suffix": st.as_ref().map(|x| x.worker_suffix.clone()).unwrap_or_default(),
            },
            "routed_user": routed_user,
            "routed_dev": routed_dev,
            "routed_accepted": routed_accepted,
            // 矿工自证示例 URL（§3.6-5；操作者部署地址前端用 location 拼接）
            "verify_url_example": format!(
                "/fee/verify?wallet=<你的钱包>&worker=<你的工人>&port={}", s.port),
        }));
    }
    let pending = fee
        .db
        .send(|conn| crate::db::query::fee::repay_pending_sum(conn))
        .await
        .unwrap_or(0);
    json!({
        "build_feature": crate::BUILD_FEATURE,
        "instance": fee.instance_hint,
        "manual_dev_pause": fee.manual_pause.paused(),
        "coins": fee.states.snapshot().into_iter().map(|s| json!({
            "coin": s.coin, "state": s.state.as_str(), "source": s.source(),
            "fee_bps": s.fee_bps, "effective_bps": s.effective_dev_bps(),
            "version": s.version, "etag": s.etag, "wallet_masked": if s.wallet.is_empty() { Value::Null } else { json!(mask_addr(&s.wallet)) },
            "fetched_at_ms": s.fetched_at_ms,
            "grace_deadline_ms": s.grace_deadline_ms,
            "grace_remaining_ms": s.grace_deadline_ms.map(|d| (d - now).max(0)).unwrap_or(0),
            "last_error": s.last_error,
            "repay_allowed": s.repay_allowed,
        })).collect::<Vec<_>>(),
        "repay": {
            "pending_units": pending,
            "approx_shares_at_10bps": pending / crate::fee::accumulator::BPS_BASE as i64,
        },
        "ports": ports,
        "unbanked": {
            // 全实例少收合计（暂停冻结 + 封顶截断），≈单位/10000 条份额
            "paused_units": fee.total_unbanked().0,
            "capped_units": fee.total_unbanked().1,
        },
        "note": "开发费只来自平台下发（INV-2）；10 bps=0.1%；(user+dev)≤2000（INV-3）",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_middle() {
        assert_eq!(
            mask_addr("0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE"),
            "0x63d8…01FE"
        );
        assert_eq!(mask_addr("short"), "short");
    }
}
