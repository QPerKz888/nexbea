//! fee 域持久化读写（V8 fee_config_cache / V13 fee_repay_queue / V17 fee_accum /
//! V14 fee_ledger；仅 v2/platform 编译，§2.2）。
//!
//! 全部是单写者闭包内的同步 SQL（`DbHandle::send`），无业务判断——状态机在
//! `fee::client`，算术在 `fee::accumulator`。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

use crate::models::wallet::WalletRow;

// —————————————————————————— INV-1 生效费率行（§3.2/D15） ——————————————————————————

/// 端口生效行：`enabled=1 AND fee_bps>0` 按 `(created_at, id)` 升序**首行**
/// （每端口至多一个生效费率钱包；其余行不参与路由，仅黄条提示，D15）。
/// 返回 `(生效行, 同端口其余启用费率行数)`——第二条起触发
/// `wallet_multiple_fee_rows` 审计 + 面板黄条（§3.2）。
pub fn active_fee_row(conn: &Connection, server_id: &str) -> Result<(Option<WalletRow>, usize)> {
    let mut stmt = conn.prepare(
        "SELECT id, server_id, addr, device, pool_address, pool_protocol, fee_bps, enabled,
                note, status, error, created_at, updated_at
         FROM wallets
         WHERE server_id = ?1 AND enabled = 1 AND fee_bps > 0
         ORDER BY created_at ASC, id ASC",
    )?;
    let rows = stmt
        .query_map(params![server_id], |r| {
            Ok(WalletRow {
                id: r.get(0)?,
                server_id: r.get(1)?,
                addr: r.get(2)?,
                device: r.get(3)?,
                pool_address: r.get(4)?,
                pool_protocol: r.get(5)?,
                fee_bps: r.get(6)?,
                enabled: r.get(7)?,
                note: r.get(8)?,
                status: r.get(9)?,
                error: r.get(10)?,
                created_at: r.get(11)?,
                updated_at: r.get(12)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let extra = rows.len().saturating_sub(1);
    Ok((rows.into_iter().next(), extra))
}

/// 端口币种（fee-config 的 coin 参数源；servers.currency 观测值大写归一）。
pub fn server_coin(conn: &Connection, server_id: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT currency FROM servers WHERE id = ?1",
            params![server_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .map(|c| c.trim().to_uppercase())
        .filter(|c| !c.is_empty()))
}

// —————————————————————————— V17 fee_accum（§3.3 注 6） ——————————————————————————

pub struct AccumRow {
    pub server_id: String,
    pub worker_key: String,
    pub acc_user: i64,
    pub acc_dev: i64,
}

/// 启动装载：读全部累加条目（INV-1 生效端口过滤在装配层做——表恒存在，
/// 禁用端口的残值保留在库中不参与路由，值域 CHECK 仍由 DB 兜底）。
pub fn load_accum(conn: &Connection) -> Result<Vec<AccumRow>> {
    let mut stmt =
        conn.prepare("SELECT server_id, worker_key, acc_user, acc_dev FROM fee_accum")?;
    let out = stmt
        .query_map([], |r| {
            Ok(AccumRow {
                server_id: r.get(0)?,
                worker_key: r.get(1)?,
                acc_user: r.get(2)?,
                acc_dev: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(out)
}

/// dirty flush（30s 节奏 + 停机全量）；值域 CHECK 违约=代码缺陷，冒泡不上调（§6.2-V17）。
pub fn upsert_accum(
    conn: &mut Connection,
    server_id: &str,
    worker_key: &str,
    acc_user: i64,
    acc_dev: i64,
    now_ms: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO fee_accum (server_id, worker_key, acc_user, acc_dev, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(server_id, worker_key) DO UPDATE SET
           acc_user = excluded.acc_user, acc_dev = excluded.acc_dev,
           updated_at_ms = excluded.updated_at_ms",
        params![server_id, worker_key, acc_user, acc_dev, now_ms],
    )?;
    Ok(())
}

// —————————————————————————— V8 fee_config_cache（§3.4） ——————————————————————————

#[derive(Debug, Clone)]
pub struct ConfigCacheRow {
    pub coin: String,
    pub pool: Option<String>,
    pub wallet: Option<String>,
    pub fee_bps: i64,
    pub worker_suffix: Option<String>,
    pub version: i64,
    pub etag: Option<String>,
    pub signature: Option<String>,
    pub key_id: Option<String>,
    pub status: String,
    pub fetched_at_ms: i64,
    pub grace_deadline_ms: Option<i64>,
    pub last_error: Option<String>,
    pub raw_body: Option<String>,
}

pub fn cache_get(conn: &Connection, coin: &str) -> Result<Option<ConfigCacheRow>> {
    Ok(conn
        .query_row(
            "SELECT coin, pool, wallet, fee_bps, worker_suffix, version, etag, signature,
                    key_id, status, fetched_at_ms, grace_deadline_ms, last_error, raw_body
             FROM fee_config_cache WHERE coin = ?1",
            params![coin],
            |r| {
                Ok(ConfigCacheRow {
                    coin: r.get(0)?,
                    pool: r.get(1)?,
                    wallet: r.get(2)?,
                    fee_bps: r.get(3)?,
                    worker_suffix: r.get(4)?,
                    version: r.get(5)?,
                    etag: r.get(6)?,
                    signature: r.get(7)?,
                    key_id: r.get(8)?,
                    status: r.get(9)?,
                    fetched_at_ms: r.get(10)?,
                    grace_deadline_ms: r.get(11)?,
                    last_error: r.get(12)?,
                    raw_body: r.get(13)?,
                })
            },
        )
        .optional()?)
}

#[allow(clippy::too_many_arguments)]
pub fn cache_upsert(
    conn: &mut Connection,
    coin: &str,
    pool: Option<&str>,
    wallet: Option<&str>,
    fee_bps: i64,
    worker_suffix: Option<&str>,
    version: i64,
    etag: Option<&str>,
    signature: Option<&str>,
    key_id: Option<&str>,
    status: &str,
    fetched_at_ms: i64,
    grace_deadline_ms: Option<i64>,
    last_error: Option<&str>,
    raw_body: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO fee_config_cache (coin, pool, wallet, fee_bps, worker_suffix, version,
                etag, signature, key_id, status, fetched_at_ms, grace_deadline_ms, last_error, raw_body)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
         ON CONFLICT(coin) DO UPDATE SET
           pool=excluded.pool, wallet=excluded.wallet, fee_bps=excluded.fee_bps,
           worker_suffix=excluded.worker_suffix, version=excluded.version, etag=excluded.etag,
           signature=excluded.signature, key_id=excluded.key_id, status=excluded.status,
           fetched_at_ms=excluded.fetched_at_ms, grace_deadline_ms=excluded.grace_deadline_ms,
           last_error=excluded.last_error, raw_body=excluded.raw_body",
        params![
            coin,
            pool,
            wallet,
            fee_bps,
            worker_suffix,
            version,
            etag,
            signature,
            key_id,
            status,
            fetched_at_ms,
            grace_deadline_ms,
            last_error,
            raw_body
        ],
    )?;
    Ok(())
}

// —————————————————————————— V13 fee_repay_queue（§3.5） ——————————————————————————

/// 挂起期欠账**聚合入队**（§3.5）：先 UPDATE 同 (server,coin,reason) 的最旧未偿行，
/// 未命中再 INSERT（同一单写者事务内无竞态）。每接受份额插一行在 7 天宽限下会
/// 爆炸；聚合保 Σ 语义——T7-⑤「bps_units==Σdev_bps」按列求和口径成立。
pub fn repay_add_units(
    conn: &mut Connection,
    server_id: &str,
    coin: &str,
    units: i64,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let touched = conn.execute(
        "UPDATE fee_repay_queue SET bps_units = bps_units + ?1
         WHERE id = (
           SELECT id FROM fee_repay_queue
           WHERE server_id = ?2 AND coin = ?3 AND reason = ?4 AND repaid_at_ms IS NULL
           ORDER BY id ASC LIMIT 1)",
        params![units, server_id, coin, reason],
    )?;
    if touched == 0 {
        conn.execute(
            "INSERT INTO fee_repay_queue (server_id, coin, bps_units, reason, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![server_id, coin, units, reason, now_ms],
        )?;
    }
    Ok(())
}

/// 未偿总量（面板「补缴中：待 N 单位」+ T7 断言源）。
pub fn repay_pending_sum(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COALESCE(SUM(bps_units), 0) FROM fee_repay_queue WHERE repaid_at_ms IS NULL",
        [],
        |r| r.get(0),
    )?)
}

pub fn repay_pending_sum_for(conn: &Connection, server_id: &str, coin: &str) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COALESCE(SUM(bps_units), 0) FROM fee_repay_queue
         WHERE repaid_at_ms IS NULL AND server_id = ?1 AND coin = ?2",
        params![server_id, coin],
        |r| r.get(0),
    )?)
}

/// 分批注入取批（§3.5：单次 take = min(队列剩余, 10000, 19999−acc_dev)）：
/// 按 FIFO 返回 (id, server_id, coin, available)。
pub struct RepayHead {
    pub id: i64,
    pub server_id: String,
    pub coin: String,
    pub bps_units: i64,
}

pub fn repay_oldest_pending(
    conn: &Connection,
    server_id: Option<&str>,
) -> Result<Option<RepayHead>> {
    Ok(conn
        .query_row(
            "SELECT id, server_id, coin, bps_units FROM fee_repay_queue
             WHERE repaid_at_ms IS NULL AND (?1 IS NULL OR server_id = ?1)
             ORDER BY id ASC LIMIT 1",
            params![server_id],
            |r| {
                Ok(RepayHead {
                    id: r.get(0)?,
                    server_id: r.get(1)?,
                    coin: r.get(2)?,
                    bps_units: r.get(3)?,
                })
            },
        )
        .optional()?)
}

/// 注入即置 repaid（§3.5/D22）：原行扣减 take；单独落一条已偿还审计行
/// （队列=唯一权威源；注入后、出账前崩溃 ⇒ 该批次损失，方向利于矿工）。
pub fn repay_take(
    conn: &mut Connection,
    head_id: i64,
    take: i64,
    server_id: &str,
    coin: &str,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let tx = conn.transaction()?;
    let remain: i64 = tx.query_row(
        "SELECT bps_units - ?1 FROM fee_repay_queue WHERE id = ?2",
        params![take, head_id],
        |r| r.get(0),
    )?;
    if remain <= 0 {
        tx.execute(
            "UPDATE fee_repay_queue SET bps_units = 0, repaid_at_ms = ?1 WHERE id = ?2",
            params![now_ms, head_id],
        )?;
    } else {
        tx.execute(
            "UPDATE fee_repay_queue SET bps_units = ?1 WHERE id = ?2",
            params![remain, head_id],
        )?;
        tx.execute(
            "INSERT INTO fee_repay_queue (server_id, coin, bps_units, reason, created_at_ms, repaid_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![server_id, coin, take, reason, now_ms, now_ms],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// 运维「直接作废」：`repay_allowed=false` 下发时 Suspended 期欠账作废并留痕
/// （§3.5；置 repaid_at_ms 并保留行，reason 不变可审计）。
pub fn repay_void_all(conn: &mut Connection, now_ms: i64) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE fee_repay_queue SET repaid_at_ms = ?1 WHERE repaid_at_ms IS NULL",
        params![now_ms],
    )?)
}

// —————————————————————————— V14 fee_ledger（本地持久对账，§6.3） ——————————————————————————

#[allow(clippy::too_many_arguments)]
pub fn ledger_insert(
    conn: &mut Connection,
    ts_ms: i64,
    source: &str,
    engine_id: &str,
    device_id: &str,
    miner_wallet: Option<&str>,
    coin: &str,
    pool_address: &str,
    fee_wallet: &str,
    fee_bps: i32,
    config_version: Option<i64>,
    routed_shares: i64,
    accepted_shares: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO fee_ledger (ts_ms, source, engine_id, device_id, miner_wallet, coin,
                 pool_address, fee_wallet, fee_bps, config_version, routed_shares, accepted_shares)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            ts_ms,
            source,
            engine_id,
            device_id,
            miner_wallet,
            coin,
            pool_address,
            fee_wallet,
            fee_bps,
            config_version,
            routed_shares,
            accepted_shares
        ],
    )?;
    Ok(())
}

pub struct LedgerRow {
    pub ts_ms: i64,
    pub source: String,
    pub device_id: String,
    pub coin: String,
    pub fee_wallet: String,
    pub fee_bps: i32,
    pub routed_shares: i64,
    pub accepted_shares: i64,
}

/// `GET /api/nexbea/fee/ledger`（分页、时间倒序）。
pub fn ledger_query(
    conn: &Connection,
    server_id: Option<&str>,
    from: Option<i64>,
    to: Option<i64>,
    page: i64,
    per_page: i64,
) -> Result<(Vec<LedgerRow>, i64)> {
    // device_id 对 engine 本地行 = "server_id:worker_key"，按前缀过滤 server 维度。
    let like = server_id.map(|s| format!("{s}:%"));
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM fee_ledger
         WHERE (?1 IS NULL OR device_id LIKE ?2)
           AND (?3 IS NULL OR ts_ms >= ?3) AND (?4 IS NULL OR ts_ms <= ?4)",
        params![server_id, like, from, to],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT ts_ms, source, device_id, coin, fee_wallet, fee_bps, routed_shares, accepted_shares
         FROM fee_ledger
         WHERE (?1 IS NULL OR device_id LIKE ?2)
           AND (?3 IS NULL OR ts_ms >= ?3) AND (?4 IS NULL OR ts_ms <= ?4)
         ORDER BY id DESC LIMIT ?5 OFFSET ?6",
    )?;
    let rows = stmt
        .query_map(
            params![
                server_id,
                like,
                from,
                to,
                per_page,
                (page - 1).max(0) * per_page
            ],
            |r| {
                Ok(LedgerRow {
                    ts_ms: r.get(0)?,
                    source: r.get(1)?,
                    device_id: r.get(2)?,
                    coin: r.get(3)?,
                    fee_wallet: r.get(4)?,
                    fee_bps: r.get(5)?,
                    routed_shares: r.get(6)?,
                    accepted_shares: r.get(7)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((rows, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        // 只建本模块用到的表（全量迁移由 T1 覆盖）。
        c.execute_batch(
            "CREATE TABLE servers (id TEXT PRIMARY KEY, currency TEXT);
             CREATE TABLE wallets (id TEXT PRIMARY KEY, server_id TEXT, addr TEXT DEFAULT '',
               device TEXT DEFAULT '', pool_address TEXT DEFAULT '', pool_protocol INTEGER DEFAULT 0,
               fee_bps INTEGER NOT NULL DEFAULT 0 CHECK (fee_bps BETWEEN 0 AND 2000),
               enabled INTEGER NOT NULL DEFAULT 1, note TEXT, status INTEGER DEFAULT 0,
               error TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
               updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL);
             CREATE TABLE fee_accum (server_id TEXT NOT NULL, worker_key TEXT NOT NULL,
               acc_user INTEGER NOT NULL DEFAULT 0 CHECK (acc_user BETWEEN 0 AND 11999),
               acc_dev INTEGER NOT NULL DEFAULT 0 CHECK (acc_dev BETWEEN 0 AND 19999),
               updated_at_ms INTEGER NOT NULL, PRIMARY KEY(server_id, worker_key));
             CREATE TABLE fee_config_cache (coin TEXT PRIMARY KEY, pool TEXT, wallet TEXT,
               fee_bps INTEGER NOT NULL DEFAULT 0, worker_suffix TEXT DEFAULT '.nb',
               version INTEGER NOT NULL DEFAULT 0, etag TEXT, signature TEXT, key_id TEXT,
               status TEXT NOT NULL DEFAULT 'unknown', fetched_at_ms INTEGER NOT NULL DEFAULT 0,
               grace_deadline_ms INTEGER, last_error TEXT, raw_body TEXT);
             CREATE TABLE fee_repay_queue (id INTEGER PRIMARY KEY AUTOINCREMENT,
               server_id TEXT NOT NULL, coin TEXT NOT NULL, bps_units INTEGER NOT NULL,
               reason TEXT NOT NULL, created_at_ms INTEGER NOT NULL, repaid_at_ms INTEGER);
             CREATE TABLE fee_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
               source TEXT NOT NULL, engine_id TEXT, device_id TEXT NOT NULL, miner_wallet TEXT,
               coin TEXT NOT NULL, pool_address TEXT NOT NULL, fee_wallet TEXT NOT NULL,
               fee_bps INTEGER NOT NULL, config_version INTEGER, routed_shares INTEGER NOT NULL DEFAULT 0,
               accepted_shares INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        c
    }

    #[test]
    fn active_fee_row_first_created_wins() {
        let c = conn();
        c.execute(
            "INSERT INTO wallets (id, server_id, fee_bps, enabled, created_at)
             VALUES ('a','s',100,1,'2025-01-01 00:00:00')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO wallets (id, server_id, fee_bps, enabled, created_at)
             VALUES ('b','s',1500,1,'2025-01-02 00:00:00')",
            [],
        )
        .unwrap();
        // 禁用行不参与（§6.2-V6 迁移行 enabled=0 ⇒ 升级零抽水）
        c.execute(
            "INSERT INTO wallets (id, server_id, fee_bps, enabled, created_at)
             VALUES ('z','s',2000,0,'2024-12-31 00:00:00')",
            [],
        )
        .unwrap();
        let (row, extra) = active_fee_row(&c, "s").unwrap();
        assert_eq!(row.unwrap().id, "a", "(created_at,id) 首行生效");
        assert_eq!(extra, 1, "第二条启用费率行计入黄条计数");
    }

    #[test]
    fn accum_roundtrip_respects_domain() {
        let mut c = conn();
        upsert_accum(&mut c, "s", "w1", 5000, 6000, 1).unwrap();
        upsert_accum(&mut c, "s", "w1", 9000, 100, 2).unwrap(); // UPSERT 覆盖
        let rows = load_accum(&c).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].acc_user, rows[0].acc_dev), (9000, 100));
        // 越界必须被 DB CHECK 拒绝冒泡（值域=代码不变量，D22）
        assert!(upsert_accum(&mut c, "s", "w1", 12000, 0, 3).is_err());
        assert!(upsert_accum(&mut c, "s", "w1", 0, 20000, 3).is_err());
    }

    #[test]
    fn repay_aggregate_enqueue_and_take() {
        let mut c = conn();
        repay_add_units(&mut c, "s", "ETC", 10, "grace_expired", 1).unwrap();
        repay_add_units(&mut c, "s", "ETC", 10, "grace_expired", 2).unwrap();
        assert_eq!(repay_pending_sum(&c).unwrap(), 20);
        let head = repay_oldest_pending(&c, Some("s")).unwrap().unwrap();
        assert_eq!(head.bps_units, 20);
        // 分批：take=15 ⇒ 原行剩 5 + 一条已偿还审计行（注入即置 repaid）
        repay_take(&mut c, head.id, 15, "s", "ETC", "grace_expired", 3).unwrap();
        assert_eq!(repay_pending_sum(&c).unwrap(), 5);
        assert_eq!(
            c.query_row::<i64, _, _>(
                "SELECT COUNT(*) FROM fee_repay_queue WHERE repaid_at_ms IS NOT NULL",
                [],
                |r| r.get(0)
            )
            .unwrap(),
            1
        );
        repay_take(&mut c, head.id, 5, "s", "ETC", "grace_expired", 4).unwrap();
        assert_eq!(repay_pending_sum(&c).unwrap(), 0);
    }

    #[test]
    fn cache_upsert_updates_in_place() {
        let mut c = conn();
        cache_upsert(
            &mut c,
            "ETC",
            None,
            Some("0xabc"),
            10,
            Some(".nb"),
            41,
            Some("W/\"41-ETC\""),
            Some("sig"),
            Some("aabbccdd"),
            "active",
            100,
            Some(200),
            None,
            Some("{}"),
        )
        .unwrap();
        cache_upsert(
            &mut c,
            "ETC",
            None,
            Some("0xdef"),
            10,
            Some(".nb"),
            42,
            Some("W/\"42-ETC\""),
            Some("sig2"),
            Some("aabbccdd"),
            "active",
            150,
            Some(250),
            Some("x"),
            Some("{}"),
        )
        .unwrap();
        let row = cache_get(&c, "ETC").unwrap().unwrap();
        assert_eq!(row.version, 42);
        assert_eq!(row.wallet.as_deref(), Some("0xdef"));
        assert_eq!(row.fetched_at_ms, 150);
    }
}
