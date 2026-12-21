//! audit_log 写入面（追加式；UPDATE/DELETE 被 V9 触发器封死——append-only 测试见
//! tests/audit_append_only.rs）。

use anyhow::Result;
use rusqlite::Connection;

use crate::audit::AuditEvent;

pub fn insert_event(conn: &mut Connection, e: &AuditEvent) -> Result<()> {
    conn.execute(
        "INSERT INTO audit_log (
            ts_ms, interaction_id, actor_id, actor_name, source_ip, source_port, user_agent,
            event_type, target_type, target_id, diff_before, diff_after, result, reason,
            http_status, severity, build_feature, app_name, app_version, code_location
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
        rusqlite::params![
            e.ts_ms,
            e.interaction_id,
            e.actor_id,
            e.actor_name,
            e.source_ip,
            e.source_port,
            e.user_agent,
            e.event_type.as_str(),
            e.target_type,
            e.target_id,
            e.diff_before,
            e.diff_after,
            e.result.as_str(),
            e.reason,
            e.http_status,
            e.severity.as_str(),
            crate::BUILD_FEATURE,
            "nexbea",
            env!("CARGO_PKG_VERSION"),
            e.code_location,
        ],
    )?;
    Ok(())
}

/// 审计事件计数（测试/面板聚合用）。
pub fn count_by_event(conn: &Connection, event_type: &str) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE event_type = ?1",
        rusqlite::params![event_type],
        |r| r.get(0),
    )?)
}
