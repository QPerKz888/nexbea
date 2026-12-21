//! wallets 写入面。**v1 无钱包写路由**（§2.2 行为门，T2：POST /api/wallet/new ⇒ 405）；
//! 本文件的 upsert 仅供 wallet-config **文件导入**与 v2 CRUD（M3.4）使用——
//! 导入路径的禁用/钳位策略在 config::legacy::plan_wallet_import（§6.2-V6 同源）。

use anyhow::Result;
use rusqlite::{params, Connection};

use crate::models::wallet::WalletRow;

pub fn upsert_wallet(conn: &mut Connection, w: &WalletRow) -> Result<()> {
    let n = conn.execute(
        "UPDATE wallets SET server_id=?2,addr=?3,device=?4,pool_address=?5,pool_protocol=?6,fee_bps=?7,
                enabled=?8,note=?9,status=?10,error=?11,updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![w.id, w.server_id, w.addr, w.device, w.pool_address, w.pool_protocol, w.fee_bps,
                w.enabled, w.note, w.status, w.error],
    )?;
    if n == 0 {
        conn.execute(
            "INSERT INTO wallets (id,server_id,addr,device,pool_address,pool_protocol,fee_bps,enabled,note,
                    status,error,created_at,updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,COALESCE(?12,CURRENT_TIMESTAMP),COALESCE(?13,CURRENT_TIMESTAMP))",
            params![w.id, w.server_id, w.addr, w.device, w.pool_address, w.pool_protocol, w.fee_bps,
                    w.enabled, w.note, w.status, w.error, w.created_at, w.updated_at],
        )?;
    }
    Ok(())
}

pub fn insert_migration_note(conn: &mut Connection, migration: &str, detail: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO migration_notes (migration, detail) VALUES (?1, ?2)",
        params![migration, detail],
    )?;
    Ok(())
}

/// 首启上抛：未 surfaced 的 migration_notes（§6.2-V6 配套语义）。
pub fn unsurfaced_notes(conn: &Connection) -> Result<Vec<crate::models::audit::MigrationNote>> {
    let mut stmt = conn.prepare(
        "SELECT id, migration, detail FROM migration_notes WHERE surfaced = 0 ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(crate::models::audit::MigrationNote {
            id: r.get(0)?,
            migration: r.get(1)?,
            detail: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn mark_notes_surfaced(conn: &mut Connection) -> Result<usize> {
    // migration_notes 非 append-only（V6 表），允许 UPDATE 标记。
    Ok(conn.execute(
        "UPDATE migration_notes SET surfaced = 1 WHERE surfaced = 0",
        [],
    )?)
}
