//! 平台台账（§4.7）：`auto_local`（M4.4 auto 通道本地直记）+
//! `engine_report`（v2 客户端批量上报，`batch_id` 幂等）两源统一入 `fee_ledger`。
//!
//! **不可信遥测边界（诚实设计）**：上报体不签名 ⇒ 视作对账参考而非权威账本；
//! 面板明示「权威账本 = 平台钱包在各池的收益」（§4.7），source 列原样透出。
//! 准入侧仅有 per-IP 限流（§4.4）+ 结构校验 + 单批行数上限；注册制
//! report_token 是 M5 增强（§4.7 尾注），此处不假装已做。

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

/// 单批行数上限（§4.7「每 500 条先到为准」+ 4 倍安全垫；越界 400 拒整批——
/// 半收半拒会让 batch 幂等语义失效）。
pub const MAX_ROWS_PER_BATCH: usize = 2000;

/// `POST /v1/fee-report` 行（§4.7 rows schema，字段名与 v2 客户端
/// `fee::mod::ledger_and_report_tick` 逐字节对齐）。
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReportRow {
    pub device_id: String,
    #[serde(default)]
    pub coin: String,
    #[serde(default)]
    pub pool_address: String,
    #[serde(default)]
    pub fee_wallet: String,
    #[serde(default)]
    pub fee_bps: i32,
    #[serde(default)]
    pub config_version: Option<i64>,
    #[serde(default)]
    pub routed_shares: i64,
    #[serde(default)]
    pub accepted_shares: i64,
    #[serde(default)]
    pub ts_from_ms: i64,
    #[serde(default)]
    pub ts_to_ms: i64,
}

/// 结构校验（api 层 400 前闸；返回第一个问题描述）。
pub fn row_issue(r: &ReportRow) -> Option<&'static str> {
    let ok_len = |s: &str, max: usize| !s.is_empty() && s.len() <= max;
    if !ok_len(&r.device_id, 200) {
        return Some("device_id");
    }
    if r.coin.is_empty()
        || r.coin.len() > 12
        || !r
            .coin
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some("coin");
    }
    if !ok_len(&r.fee_wallet, 128) {
        return Some("fee_wallet");
    }
    if r.pool_address.len() > 253 {
        return Some("pool_address");
    }
    if !(0..=2000).contains(&r.fee_bps) {
        return Some("fee_bps");
    }
    if r.routed_shares < 0 || r.routed_shares > 1_000_000_000_000 {
        return Some("routed_shares");
    }
    if r.accepted_shares < 0 || r.accepted_shares > 1_000_000_000_000 {
        return Some("accepted_shares");
    }
    if r.ts_to_ms < 0 || r.ts_from_ms < 0 || r.ts_to_ms < r.ts_from_ms {
        return Some("ts_window");
    }
    if let Some(v) = r.config_version {
        if v < 0 {
            return Some("config_version");
        }
    }
    None
}

pub fn batch_id_ok(s: &str) -> bool {
    (8..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug)]
pub enum Ingest {
    /// 新 batch：落库 N 行。
    Inserted { rows: usize },
    /// batch_id 已存在（重复上报/重试）：零写入，幂等应答 200。
    /// `gap=true` ⇒ 同一 batch_id 却报来**不同行数**（对账缺口，§4.7
    /// `ledger_reconcile_gap`）——调用方据此发 critical 审计。
    Duplicate { gap: bool },
}

/// 幂等摄入（单写者事务：batch 头 + 明细同事务，重复整批跳过）。
///
/// **不用 `INSERT OR IGNORE` 判重**（T-平台 e2e 抓出的陷阱）：OR IGNORE 吞掉
/// *一切*约束违约（NOT NULL/CHECK/FK），把代码缺陷伪装成「重复批次」静默丢数据。
/// 显式 SELECT 判重 + 普通 INSERT——真违约必须 500 冒泡。`engine_id` 列
/// NOT NULL（V14 原文），v2 客户端上报体不含实例标识（report_token 注册制
/// =M5，§4.7）⇒ 无标识时落 `"anon"` 而非 NULL。
pub fn ingest_report(
    conn: &mut Connection,
    batch_id: &str,
    engine_id: Option<&str>,
    rows: &[ReportRow],
    now_ms: i64,
) -> Result<Ingest> {
    let tx = conn.transaction()?;
    let exists: i64 = tx.query_row(
        "SELECT COUNT(*) FROM fee_report_batches WHERE batch_id = ?1",
        params![batch_id],
        |r| r.get(0),
    )?;
    if exists > 0 {
        // 幂等重复：仍读已存行数，行数不符=对账缺口（同 batch 不可能报来
        // 不同行数，除非客户端 bug / 篡改 ⇒ 交调用方发 ledger_reconcile_gap）。
        let stored: i64 = tx
            .query_row(
                "SELECT rows_count FROM fee_report_batches WHERE batch_id = ?1",
                params![batch_id],
                |r| r.get(0),
            )
            .unwrap_or(-1);
        tx.commit()?;
        return Ok(Ingest::Duplicate {
            gap: stored != rows.len() as i64,
        });
    }
    tx.execute(
        "INSERT INTO fee_report_batches (batch_id, engine_id, received_at_ms, rows_count)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            batch_id,
            engine_id.unwrap_or("anon"),
            now_ms,
            rows.len() as i64
        ],
    )?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO fee_ledger (ts_ms, source, engine_id, device_id, miner_wallet, coin,
                     pool_address, fee_wallet, fee_bps, config_version, routed_shares,
                     accepted_shares, batch_id)
             VALUES (?1,'engine_report',?2,?3,NULL,?4,?5,?6,?7,?8,?9,?10,?11)",
        )?;
        for r in rows {
            stmt.execute(params![
                if r.ts_to_ms > 0 { r.ts_to_ms } else { now_ms },
                engine_id.unwrap_or("anon"),
                r.device_id,
                r.coin,
                r.pool_address,
                r.fee_wallet,
                r.fee_bps,
                r.config_version,
                r.routed_shares,
                r.accepted_shares,
                batch_id,
            ])?;
        }
    }
    tx.commit()?;
    Ok(Ingest::Inserted { rows: rows.len() })
}

/// `auto_local` 直记（M4.4 auto 调度器调用；platform 自有连接全字段可得）。
#[allow(clippy::too_many_arguments)]
pub fn insert_auto_local(
    conn: &mut Connection,
    ts_ms: i64,
    device_id: &str,
    miner_wallet: Option<&str>,
    coin: &str,
    pool_address: &str,
    fee_wallet: &str,
    fee_bps: i32,
    config_version: Option<i64>,
    routed: i64,
    accepted: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO fee_ledger (ts_ms, source, engine_id, device_id, miner_wallet, coin,
                 pool_address, fee_wallet, fee_bps, config_version, routed_shares, accepted_shares)
         VALUES (?1,'auto_local',NULL,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            ts_ms,
            device_id,
            miner_wallet,
            coin,
            pool_address,
            fee_wallet,
            fee_bps,
            config_version,
            routed,
            accepted
        ],
    )?;
    Ok(())
}

// —————————————————————————— 查询面（§4.5 GET /ledger + Tab 区块①） ——————————————————————————

#[derive(Debug, Clone, Serialize)]
pub struct LedgerPageRow {
    pub ts_ms: i64,
    pub source: String,
    pub engine_id: Option<String>,
    pub device_id: String,
    pub coin: String,
    pub fee_wallet: String,
    pub fee_bps: i32,
    pub config_version: Option<i64>,
    pub routed_shares: i64,
    pub accepted_shares: i64,
    pub batch_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LedgerFilter {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub device: Option<String>,
    pub coin: Option<String>,
    pub source: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

pub fn page(conn: &Connection, f: &LedgerFilter) -> Result<(Vec<LedgerPageRow>, i64)> {
    let page = f.page.unwrap_or(1).clamp(1, 100_000);
    let per = f.per_page.unwrap_or(50).clamp(1, 500);
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM fee_ledger
         WHERE (?1 IS NULL OR ts_ms >= ?1) AND (?2 IS NULL OR ts_ms <= ?2)
           AND (?3 IS NULL OR device_id = ?3) AND (?4 IS NULL OR coin = ?4)
           AND (?5 IS NULL OR source = ?5)",
        params![f.from, f.to, f.device, f.coin, f.source],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT ts_ms, source, engine_id, device_id, coin, fee_wallet, fee_bps,
                config_version, routed_shares, accepted_shares, batch_id
         FROM fee_ledger
         WHERE (?1 IS NULL OR ts_ms >= ?1) AND (?2 IS NULL OR ts_ms <= ?2)
           AND (?3 IS NULL OR device_id = ?3) AND (?4 IS NULL OR coin = ?4)
           AND (?5 IS NULL OR source = ?5)
         ORDER BY id DESC LIMIT ?6 OFFSET ?7",
    )?;
    let rows = stmt
        .query_map(
            params![
                f.from,
                f.to,
                f.device,
                f.coin,
                f.source,
                per,
                (page - 1) * per
            ],
            |r| {
                Ok(LedgerPageRow {
                    ts_ms: r.get(0)?,
                    source: r.get(1)?,
                    engine_id: r.get(2)?,
                    device_id: r.get(3)?,
                    coin: r.get(4)?,
                    fee_wallet: r.get(5)?,
                    fee_bps: r.get(6)?,
                    config_version: r.get(7)?,
                    routed_shares: r.get(8)?,
                    accepted_shares: r.get(9)?,
                    batch_id: r.get(10)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((rows, total))
}

#[derive(Debug, Clone, Serialize)]
pub struct CoinSum {
    pub coin: String,
    pub routed_shares: i64,
    pub accepted_shares: i64,
}

/// 台账总览（面板区块①：今日/7d/30d 分币种 + 设备 TopN + 来源占比）。
pub fn overview(conn: &Connection, now_ms: i64) -> Result<serde_json::Value> {
    let day = 86_400_000i64;
    let by_coin = |since: i64| -> Result<Vec<CoinSum>> {
        let mut stmt = conn.prepare(
            "SELECT coin, SUM(routed_shares), SUM(accepted_shares) FROM fee_ledger
             WHERE ts_ms >= ?1 GROUP BY coin ORDER BY SUM(accepted_shares) DESC LIMIT 50",
        )?;
        let v = stmt
            .query_map(params![since], |r| {
                Ok(CoinSum {
                    coin: r.get(0)?,
                    routed_shares: r.get(1)?,
                    accepted_shares: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    };
    let mut top: Vec<(String, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT device_id, SUM(accepted_shares) s FROM fee_ledger
             WHERE ts_ms >= ?1 GROUP BY device_id ORDER BY s DESC LIMIT 10",
        )?;
        let rows = stmt
            .query_map(params![now_ms - 30 * day], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let mut src: Vec<(String, i64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT source, COUNT(*), SUM(accepted_shares) FROM fee_ledger GROUP BY source",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    let batches: i64 =
        conn.query_row("SELECT COUNT(*) FROM fee_report_batches", [], |r| r.get(0))?;
    top.sort_by_key(|x| std::cmp::Reverse(x.1));
    src.sort();
    Ok(serde_json::json!({
        "today": by_coin(now_ms - day)?,
        "d7": by_coin(now_ms - 7 * day)?,
        "d30": by_coin(now_ms - 30 * day)?,
        "top_devices_30d": top,
        "sources": src,
        "report_batches": batches,
        "disclaimer": "engine_report 为不可信遥测（未签名）；权威账本 = 平台钱包在各池的收益",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE fee_report_batches (
               batch_id TEXT NOT NULL PRIMARY KEY, engine_id TEXT NOT NULL,
               received_at_ms INTEGER NOT NULL, rows_count INTEGER NOT NULL);
             CREATE TABLE fee_ledger (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
               source TEXT NOT NULL, engine_id TEXT, device_id TEXT NOT NULL,
               miner_wallet TEXT, coin TEXT NOT NULL, pool_address TEXT NOT NULL,
               fee_wallet TEXT NOT NULL, fee_bps INTEGER NOT NULL, config_version INTEGER,
               routed_shares INTEGER NOT NULL DEFAULT 0, accepted_shares INTEGER NOT NULL DEFAULT 0,
               batch_id TEXT);",
        )
        .unwrap();
        c
    }

    fn row(coin: &str, dev: &str) -> ReportRow {
        ReportRow {
            device_id: dev.into(),
            coin: coin.into(),
            pool_address: "etc.f2pool.com:8008".into(),
            fee_wallet: "0xabc".into(),
            fee_bps: 10,
            config_version: Some(42),
            routed_shares: 5,
            accepted_shares: 4,
            ts_from_ms: 1000,
            ts_to_ms: 2000,
        }
    }

    #[test]
    fn idempotent_batch_ingest() {
        let mut c = conn();
        let rows = vec![row("ETC", "s1:w1"), row("KAS", "s1:w2")];
        assert!(matches!(
            ingest_report(&mut c, "b-1", Some("eng-a"), &rows, 9).unwrap(),
            Ingest::Inserted { rows: 2 }
        ));
        // 重复 batch_id ⇒ Duplicate 零写入
        assert!(matches!(
            ingest_report(&mut c, "b-1", Some("eng-a"), &rows, 10).unwrap(),
            Ingest::Duplicate { gap: false }
        ));
        // 同 batch 行数不符 ⇒ gap 标记（对账缺口的唯一产线路径）
        assert!(matches!(
            ingest_report(&mut c, "b-1", Some("eng-a"), &rows[..1], 11).unwrap(),
            Ingest::Duplicate { gap: true }
        ));
        let (r, total) = page(&c, &LedgerFilter::default()).unwrap();
        assert_eq!(total, 2);
        assert_eq!(r[0].batch_id.as_deref(), Some("b-1"));
        assert_eq!(r[0].ts_ms, 2000, "ts 取上报窗口右端");
    }

    #[test]
    fn validation_gates() {
        let mut r = row("ETC", "d");
        assert!(row_issue(&r).is_none());
        r.coin = "etc".into();
        assert_eq!(
            row_issue(&r),
            Some("coin"),
            "小写币名拒（入库即大写规范域）"
        );
        r.coin = "ETC".into();
        r.fee_bps = 2001;
        assert_eq!(row_issue(&r), Some("fee_bps"));
        r.fee_bps = 10;
        r.accepted_shares = -1;
        assert_eq!(row_issue(&r), Some("accepted_shares"));
        r.accepted_shares = 1;
        r.ts_from_ms = 3000;
        assert_eq!(row_issue(&r), Some("ts_window"));
        assert!(batch_id_ok("018f5c7a-1234-7000-8000-000000000000"));
        assert!(!batch_id_ok("short"));
        assert!(!batch_id_ok(&"x".repeat(65)));
    }

    #[test]
    fn filters_and_overview_shape() {
        let mut c = conn();
        ingest_report(&mut c, "b-a", Some("e1"), &[row("ETC", "d1")], 5000).unwrap();
        insert_auto_local(
            &mut c,
            5500,
            "auto:lid1:w",
            None,
            "ETC",
            "pool:1",
            "0xdev",
            30,
            Some(7),
            3,
            3,
        )
        .unwrap();
        let f = LedgerFilter {
            source: Some("auto_local".into()),
            ..Default::default()
        };
        let (_, t) = page(&c, &f).unwrap();
        assert_eq!(t, 1);
        let f2 = LedgerFilter {
            coin: Some("ETC".into()),
            device: Some("d1".into()),
            ..Default::default()
        };
        let (r, t) = page(&c, &f2).unwrap();
        assert_eq!((r.len(), t), (1, 1));
        let ov = overview(&c, 6000).unwrap();
        assert_eq!(ov["report_batches"], 1);
        assert!(ov["disclaimer"].as_str().unwrap().contains("不可信"));
        assert_eq!(ov["sources"].as_array().unwrap().len(), 2);
    }
}
