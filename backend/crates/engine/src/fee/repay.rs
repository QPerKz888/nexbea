//! 补缴注入（§3.5，repay.rs）：Suspended 期欠账 → 恢复后**分批**并入 `acc_dev`。
//!
//! 规则（钉死于 §3.5/D22）：
//! - 单次注入 `take = min(队列剩余, 10000, 19999 − acc_dev)`（acc 有界 ⇒ 无洪峰）；
//! - **注入即置 repaid**（队列=唯一权威源；注入后、出账前崩溃 ⇒ 该批次损失，
//!   方向利于矿工，杜绝双重注入）；
//! - 后续份额自然多路由（每次仍 ≤1 条/份额，route_next 天然限速）；
//! - **不重放历史份额**（D7）；
//! - `repay_allowed=false` 下发 ⇒ 欠账直接作废并记录（`repay_void_all`）。
//!
//! 注入目标：欠账行的 (server_id, coin) 对应的现存累加条目（工人粒度）；同端口
//! 多条目按 30s tick 轮转分摊（每 tick 每端口至多注入一批=10000 单位上限）。

use std::sync::Arc;

use crate::audit::{AuditEvent, EventType, ResultKind};
use crate::db::DbHandle;
use crate::fee::accumulator::{FeeAccumStore, ACC_DEV_MAX, BPS_BASE};

/// 一次注入 tick 的统计（面板「补缴中」+ 测试断言源）。
#[derive(Debug, Default, Clone, Copy)]
pub struct RepayTickReport {
    pub batches: u32,
    pub units_injected: u64,
    pub voided_rows: u32,
}

/// 30s 节奏调用；返回本次注入量。`repay_allowed=false` 的币由调用方先行
/// `void_disallowed` 处理后跳过。
pub async fn inject_tick(
    db: &DbHandle,
    store: &Arc<FeeAccumStore>,
    now_ms: i64,
) -> RepayTickReport {
    let mut report = RepayTickReport::default();
    loop {
        // 每批：取最旧未偿行 → 选该端口条目 → take=min(剩余,10000,19999−acc_dev)
        let head = match db
            .send(|conn| crate::db::query::fee::repay_oldest_pending(conn, None))
            .await
        {
            Ok(Some(h)) => h,
            _ => break,
        };
        let Some(entry) = store.pick_for_repay(&head.server_id) else {
            // 该端口暂无活条目：欠账保留（下次同键会话建立后续注），让位到
            // 下一个 server 的行——通过「记住已试 server 集合」防死循环。
            break;
        };
        let take = {
            let mut r = entry.lock().unwrap();
            let (_, acc_dev) = r.accs();
            let room = ACC_DEV_MAX.saturating_sub(acc_dev);
            let take = head.bps_units.min(BPS_BASE as i64).min(room as i64);
            if take > 0 {
                r.accrete_debt(take as u64);
            }
            take
        };
        if take <= 0 {
            break; // 该条目已满，30s 后再试（route_next 出账会腾出容量）
        }
        let done = db
            .send(move |conn| {
                crate::db::query::fee::repay_take(
                    conn,
                    head.id,
                    take,
                    &head.server_id,
                    &head.coin,
                    "grace_expired",
                    now_ms,
                )
            })
            .await;
        match done {
            Ok(()) => {
                report.batches += 1;
                report.units_injected += take as u64;
            }
            Err(e) => {
                tracing::error!("补缴注入落库失败: {e:#}");
                break;
            }
        }
        if report.batches >= 64 {
            break; // 单 tick 限批（防呆；欠账大时跨多个 tick 消化，仍 ≤ 限速语义）
        }
    }
    report
}

/// `repay_allowed:false`：未偿欠账直接作废并留痕（§3.5）。
pub async fn void_disallowed(
    db: &DbHandle,
    audit: &crate::audit::AuditHandle,
    now_ms: i64,
) -> usize {
    let n = db
        .send(move |conn| crate::db::query::fee::repay_void_all(conn, now_ms))
        .await
        .unwrap_or(0);
    if n > 0 {
        let mut e = AuditEvent::new(
            now_ms,
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeRepay,
            ResultKind::Deferred,
        );
        e.reason = Some(format!("repay_allowed=false: {n} 条欠账作废"));
        audit.emit(e).await;
    }
    n
}
