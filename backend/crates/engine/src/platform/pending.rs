//! 未上架币聚合（§4.4 `POST /v1/pending-coin` → `pending_coins` 表；§4.5 管理面
//! 「运营加币依据」）。
//!
//! 聚合语义：**一币一行**，`hits` 累计、`sample_pool` 首见即定格（后续上报不
//! 覆盖——保留最初现场，排查价值最高）、`dismissed` 软删除（保留计数与历史，
//! 重见 ⇒ 复位 dismissed=0：运营忽略后该币又开始出现，值得再看一眼）。
//! 24h/币的上报频控在 **v2 客户端**（T7-④ 去重窗口）；平台侧限流是
//! per-IP 桶（api.rs），此处只管聚合。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PendingRow {
    pub coin: String,
    pub hits: i64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub sample_pool: Option<String>,
    pub dismissed: bool,
}

/// 上报入表（UPSERT，单语句原子）。`coin` 已在上层归一（大写、字符集、长度）。
pub fn note_hit(
    conn: &mut Connection,
    coin: &str,
    pool_host: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO pending_coins (coin, hits, first_seen_ms, last_seen_ms, sample_pool, dismissed)
         VALUES (?1, 1, ?2, ?2, ?3, 0)
         ON CONFLICT(coin) DO UPDATE SET
           hits = hits + 1,
           last_seen_ms = ?2,
           dismissed = 0",
        params![coin, now_ms, pool_host],
    )?;
    Ok(())
}

/// 运营列表（默认只出未忽略项；`include_dismissed=true` 全量）。
pub fn list(
    conn: &Connection,
    since_ms: Option<i64>,
    include_dismissed: bool,
) -> Result<Vec<PendingRow>> {
    let mut stmt = conn.prepare(
        "SELECT coin, hits, first_seen_ms, last_seen_ms, sample_pool, dismissed
         FROM pending_coins
         WHERE (?1 IS NULL OR last_seen_ms >= ?1)
           AND (?2 OR dismissed = 0)
         ORDER BY last_seen_ms DESC",
    )?;
    let rows = stmt
        .query_map(params![since_ms, include_dismissed as i64], |r| {
            Ok(PendingRow {
                coin: r.get(0)?,
                hits: r.get(1)?,
                first_seen_ms: r.get(2)?,
                last_seen_ms: r.get(3)?,
                sample_pool: r.get(4)?,
                dismissed: r.get::<_, i64>(5)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// 忽略（软删；行不存在 ⇒ false，API 回 404）。
pub fn dismiss(conn: &mut Connection, coin: &str) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE pending_coins SET dismissed = 1 WHERE coin = ?1",
        params![coin],
    )? > 0)
}

/// 「一键加为币种」预填源（api 面板用；含被忽略项——运营点开预填即视为重新关注）。
pub fn get(conn: &Connection, coin: &str) -> Result<Option<PendingRow>> {
    Ok(conn
        .query_row(
            "SELECT coin, hits, first_seen_ms, last_seen_ms, sample_pool, dismissed
             FROM pending_coins WHERE coin = ?1",
            params![coin],
            |r| {
                Ok(PendingRow {
                    coin: r.get(0)?,
                    hits: r.get(1)?,
                    first_seen_ms: r.get(2)?,
                    last_seen_ms: r.get(3)?,
                    sample_pool: r.get(4)?,
                    dismissed: r.get::<_, i64>(5)? != 0,
                })
            },
        )
        .optional()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE pending_coins (
               coin TEXT NOT NULL PRIMARY KEY, hits INTEGER NOT NULL DEFAULT 1,
               first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL,
               sample_pool TEXT, dismissed SMALLINT NOT NULL DEFAULT 0);",
        )
        .unwrap();
        c
    }

    #[test]
    fn aggregation_and_dismiss_lifecycle() {
        let mut c = conn();
        note_hit(&mut c, "PRL", Some("prl-hk.kryptex.network"), 100).unwrap();
        note_hit(&mut c, "PRL", Some("other.example"), 200).unwrap();
        note_hit(&mut c, "ABC", None, 150).unwrap();
        let v = list(&c, None, false).unwrap();
        assert_eq!(v.len(), 2);
        let prl = v.iter().find(|r| r.coin == "PRL").unwrap();
        assert_eq!(prl.hits, 2);
        assert_eq!(prl.first_seen_ms, 100);
        assert_eq!(prl.last_seen_ms, 200, "末见随上报推进");
        assert_eq!(
            prl.sample_pool.as_deref(),
            Some("prl-hk.kryptex.network"),
            "样例池首见定格"
        );
        // since 过滤（首见早、末见新 ⇒ 仍入选）
        assert_eq!(list(&c, Some(160), false).unwrap().len(), 1);
        // 忽略 ⇒ 默认列表不见；重报 ⇒ 复位
        assert!(dismiss(&mut c, "PRL").unwrap());
        assert_eq!(list(&c, None, false).unwrap().len(), 1);
        assert_eq!(list(&c, None, true).unwrap().len(), 2);
        note_hit(&mut c, "PRL", None, 300).unwrap();
        assert_eq!(
            list(&c, None, false).unwrap().len(),
            2,
            "重见自动复位 dismissed"
        );
        assert!(!dismiss(&mut c, "NOPE").unwrap(), "不存在 ⇒ false");
    }
}
