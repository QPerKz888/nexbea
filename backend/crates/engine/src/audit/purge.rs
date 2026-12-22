//! `audit-purge`（§6.2-V9/参数表 #21）：审计保留 ≥180 天的**到期清理**。
//!
//! `UPDATE/DELETE audit_log` 被 append-only 触发器封死（T13）⇒ 清理走
//! 「RENAME 旧表 → 按谓词 INSERT 保留集到重建的新表（含索引+触发器原样
//! 重建）→ DROP 旧表」；全程结束后在**新表**里落一条 `audit_purge`
//! （severity=critical）事件留痕——清理动作本身必须可审计，否则 180 天
//! 承诺可以被无痕蒸发。
//!
//! 表/索引/触发器 DDL 从 `sqlite_master` **现场读取**（不复制第二份 schema
//! 真相源；未来迁移改动自动跟随）。

use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use serde::Serialize;

/// 参数表 #21：保留下限（低于此值的清理请求直接拒绝——防手滑毁证）。
pub const MIN_RETENTION_DAYS: i64 = 180;
const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Serialize)]
pub struct PurgeReport {
    pub cutoff_ms: i64,
    pub retention_days: i64,
    pub kept: i64,
    pub purged: i64,
    pub retired_table: String,
}

/// 执行一次清理（同步；CLI/xtask 单点入口）。`now_ms`=注入时钟（测试可
/// 确定性驱动）。
pub fn purge(conn: &mut Connection, retention_days: i64, now_ms: i64) -> Result<PurgeReport> {
    if retention_days < MIN_RETENTION_DAYS {
        bail!("保留期必须 ≥{MIN_RETENTION_DAYS} 天（参数表 #21），收到 {retention_days}");
    }
    let cutoff = now_ms - retention_days * DAY_MS;

    // —— 现场抓取现 schema（表 + 全部索引 + 全部触发器；无第二真相源）——
    let table_sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'",
            [],
            |r| r.get(0),
        )
        .context("audit_log 表不存在（先跑迁移）")?;
    let mut stmt = conn
        .prepare("SELECT type, sql FROM sqlite_master WHERE tbl_name='audit_log' AND type IN ('index','trigger') AND sql IS NOT NULL")?;
    let aux: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let retired = format!("audit_log_retired_{now_ms}");
    let tx = conn.transaction()?;
    let kept: i64;
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
    {
        // 1) 旧表整建制退场。注意 SQLite 语义：RENAME 不带走**索引名**
        //    （全局命名空间仍属旧表占用）、触发器随表绑定 ⇒ 必须先 DROP
        //    旧表释放名字，再重建索引/触发器（同一事务内原子，无裸露窗口）。
        tx.execute_batch(&format!("ALTER TABLE audit_log RENAME TO {retired};"))?;
        // 2) 原表 DDL 重建空 audit_log
        tx.execute_batch(&table_sql)?;
        // 3) 保留集搬迁（ts ≥ cutoff；id 原样保留=审计游标语义跨 purge 稳定）
        tx.execute(
            &format!("INSERT INTO audit_log SELECT * FROM {retired} WHERE ts_ms >= ?1"),
            [cutoff],
        )?;
        kept = tx.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
        // 4) 退场表删除（这一步才是真删除；连带释放索引名与旧触发器）
        tx.execute_batch(&format!("DROP TABLE {retired};"))?;
        // 5) 索引 + 触发器原样重建（append-only 在新表上恢复）
        for (_t, sql) in &aux {
            tx.execute_batch(sql)?;
        }
    }
    tx.commit()?;

    // —— 5) 留痕（新表；critical）——
    let mut e = crate::audit::AuditEvent::new(
        now_ms,
        uuid::Uuid::now_v7().to_string(),
        crate::audit::EventType::AuditPurge,
        crate::audit::ResultKind::Success,
    );
    e.reason = Some(format!(
        "retention_days={retention_days} cutoff_ms={cutoff} kept={kept} purged={}",
        total - kept
    ));
    e.severity = crate::audit::Severity::Critical;
    e.target_type = Some("audit_log".into());
    e.diff_after = Some(serde_json::json!({"retired_table": retired}).to_string());
    crate::audit::insert_sync(conn, &e)?;

    Ok(PurgeReport {
        cutoff_ms: cutoff,
        retention_days,
        kept,
        purged: total - kept,
        retired_table: retired,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::configure_conn(&c).unwrap();
        crate::db::migrate::run(&mut c).unwrap();
        c
    }

    #[test]
    fn rejects_short_retention() {
        let mut c = conn();
        assert!(purge(&mut c, 179, 1_700_000_000_000)
            .unwrap_err()
            .to_string()
            .contains("180"));
    }

    #[test]
    fn moves_out_old_keeps_new_and_stays_append_only() {
        let mut c = conn();
        let now = 1_700_000_000_000i64;
        let ins = |conn: &mut Connection, ts: i64, ev: &str| {
            let mut e = crate::audit::AuditEvent::new(
                ts,
                format!("it-{ts}-{ev}"),
                crate::audit::EventType::LoginSuccess,
                crate::audit::ResultKind::Success,
            );
            e.severity = crate::audit::Severity::Low;
            crate::audit::insert_sync(conn, &e).unwrap();
        };
        for k in 0..3 {
            ins(&mut c, now - 200 * DAY_MS - k, "old");
        }
        ins(&mut c, now - 10 * DAY_MS, "new");
        ins(&mut c, now - DAY_MS, "new");

        let r = purge(&mut c, 180, now)
            .map_err(|e| panic!("purge 失败: {e:#}"))
            .unwrap();
        assert_eq!((r.purged, r.kept), (3, 2), "{r:?}");
        // 新近行原样在场（id 稳定=游标语义）
        let n: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE ts_ms >= ?1",
                [r.cutoff_ms],
                |x| x.get(0),
            )
            .unwrap();
        assert_eq!(n, 3, "2 保留 + 1 留痕");
        // 留痕事件在案（critical）
        let p: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event_type='audit_purge'",
                [],
                |x| x.get(0),
            )
            .unwrap();
        assert_eq!(p, 1);
        // append-only 触发器已在新表重建：DELETE/UPDATE 依旧封死
        assert!(c
            .execute_batch("DELETE FROM audit_log WHERE 1=0; DELETE FROM audit_log;")
            .is_err());
        assert!(c
            .execute_batch(
                "UPDATE audit_log SET reason='x' WHERE 1=0; UPDATE audit_log SET reason='x';"
            )
            .is_err());
        // 幂等：再 purge 无老行可清
        let r2 = purge(&mut c, 180, now).unwrap();
        assert_eq!(r2.purged, 0);
        // 索引在场（查询面不回归）
        let idx: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND tbl_name='audit_log' AND sql IS NOT NULL",
                [],
                |x| x.get(0),
            )
            .unwrap();
        assert_eq!(idx, 3);
    }
}
