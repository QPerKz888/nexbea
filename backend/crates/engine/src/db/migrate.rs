//! refinery 迁移（§6.1/§6.2）。
//!
//! V1–V4 **逐字节**取自原版二进制字符串证据（已用 SipHash-1-3 对 `0.d1.backup`
//! `refinery_schema_history` 四行 checksum 验证一致，见 tests/migrate_both_paths），
//! 保证原版库直升；V5–V17 为 Nexbea 新增。
//!
//! 若未来发现某库历史 checksum 与文本不符（理论不可能：checksum 即文本哈希），
//! 退路 = `Runner::set_version` 重放登记（§6.1），本任务两条路径都有 T1 覆盖。

use anyhow::Result;
use rusqlite::Connection;
pub const DB_FILE_NAME: &str = "0.d1";

refinery::embed_migrations!("migrations");

/// 最新迁移版本（T1 断言；V19=panel_settings，M4.8）。
pub const LATEST_VERSION: u32 = 19;

/// 在给定连接上跑全部未应用迁移，返回应用的版本号列表。
pub fn run(conn: &mut Connection) -> Result<Vec<u32>> {
    // refinery 0.9：embed_migrations! 生成 `runner()`（旧版为 `run(conn)`）。
    let report = migrations::runner()
        .run(conn)
        .map_err(|e| anyhow::anyhow!("refinery 迁移失败: {e}"))?;
    let applied: Vec<u32> = report
        .applied_migrations()
        .iter()
        .map(|m| m.version() as u32)
        .collect();
    if !applied.is_empty() {
        tracing::info!(
            "refinery 迁移完成，应用版本: {applied:?}（当前={}）",
            LATEST_VERSION
        );
    }
    Ok(applied)
}

/// 当前库的已应用版本（无表=0）。
pub fn current_version(conn: &Connection) -> Result<i32> {
    let v: Option<i32> = conn
        .query_row(
            "SELECT MAX(version) FROM refinery_schema_history",
            [],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    Ok(v.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_db_reaches_v20() {
        let conn = &mut Connection::open_in_memory().unwrap();
        crate::db::configure_conn(conn).unwrap();
        let applied = run(conn).unwrap();
        // V20=report_tokens（安全审查 F6，§4.7 注册制准入）新增
        assert_eq!(applied.len(), 20, "空库应一次应用 V1..V20");
        assert_eq!(current_version(conn).unwrap(), 20);
    }
}
