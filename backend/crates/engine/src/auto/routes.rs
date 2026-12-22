//! 调度表与打分（§5.3；`auto_channel_routes` V15）。
//!
//! - 打分：`score = w1*latency_ms + w2*pool_fee_bps + w3*(1-accept_ewma)*1000`
//!   （权重 `[auto] score_weights`；默认 latency_ms=1.0, pool_fee_bps=50.0,
//!   accept_fail_pct=20.0）。打分是**调度元数据**（DDL=REAL 列），不是费率算术
//!   ——费率路径全程整数 bps 的纪律在本模块零例外地保持（本模块无任何 bps
//!   运算参与收益分配，pool_fee_bps 只是评分权重输入）。
//! - 探测：60s 任务对 enabled 行做 TCP/SSL 建连 RTT ⇒ `latency_ms` EWMA(α=0.2)；
//!   `accept_ewma` 由**会话份额接受率反馈**更新（会话收尾 α=0.2，无份额不更新）。
//! - 状态：`candidate | active | standby | cooldown`；cooldown=300s 惩罚（会话
//!   判死即置），探测/选池在过期后放行回 `candidate`。
//! - 未探测行的打分用 [`DEFAULT_LATENCY_MS`]（冷启动约定，登记于此）。

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

/// 未探测行的 RTT 占位（冷启动；首次探测/会话建连后即被实测 EWMA 覆盖）。
pub const DEFAULT_LATENCY_MS: f64 = 500.0;
/// cooldown 惩罚时长（§5.3）。
pub const COOLDOWN_MS: i64 = 300_000;
/// EWMA 平滑因子（§5.3 α=0.2）。
pub const EWMA_ALPHA: f64 = 0.2;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScoreWeights {
    pub latency_ms: f64,
    pub pool_fee_bps: f64,
    pub accept_fail_pct: f64,
}

impl Default for ScoreWeights {
    fn default() -> Self {
        // 规格 §1.4 示例值即出厂默认（单点定义，避免 TOML 缺省漂移）
        Self {
            latency_ms: 1.0,
            pool_fee_bps: 50.0,
            accept_fail_pct: 20.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouteRow {
    pub id: i64,
    pub listener_id: String,
    pub coin: String,
    pub pool_address: String,
    /// 0=tcp, 1=ssl（§6.2-V15 SMALLINT；与 servers.protocol 方言一致）。
    pub pool_protocol: i64,
    pub pool_fee_bps: i64,
    pub priority: i64,
    pub enabled: bool,
    pub latency_ms: Option<i64>,
    pub accept_ewma: f64,
    pub score: Option<f64>,
    pub last_probe_ms: Option<i64>,
    pub state: String,
    pub updated_at_ms: i64,
}

impl RouteRow {
    pub fn tls(&self) -> bool {
        self.pool_protocol == 1
    }
    /// §5.3 打分式（latency 未探测 ⇒ 冷启动占位；结果与存储列 `score` 同源
    /// 由 [`compute_score`] 统一产出，读写两侧零方言差）。
    pub fn scored(&self, w: &ScoreWeights) -> f64 {
        compute_score(self.latency_ms, self.accept_ewma, self.pool_fee_bps, w)
    }
    /// cooldown 是否已过惩罚窗（过窗=可重新入选）。
    pub fn cooldown_expired(&self, now_ms: i64) -> bool {
        self.state != "cooldown" || self.updated_at_ms + COOLDOWN_MS <= now_ms
    }
}

pub fn compute_score(
    latency_ms: Option<i64>,
    accept_ewma: f64,
    pool_fee_bps: i64,
    w: &ScoreWeights,
) -> f64 {
    let lat = latency_ms.unwrap_or(DEFAULT_LATENCY_MS as i64) as f64;
    w.latency_ms * lat
        + w.pool_fee_bps * pool_fee_bps as f64
        + w.accept_fail_pct * (1.0 - accept_ewma) * 1000.0
}

fn map_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RouteRow> {
    Ok(RouteRow {
        id: r.get("id")?,
        listener_id: r.get("listener_id")?,
        coin: r.get("coin")?,
        pool_address: r.get("pool_address")?,
        pool_protocol: r.get("pool_protocol")?,
        pool_fee_bps: r.get("pool_fee_bps")?,
        priority: r.get("priority")?,
        enabled: r.get::<_, i64>("enabled")? == 1,
        latency_ms: r.get("latency_ms")?,
        accept_ewma: r.get("accept_ewma")?,
        score: r.get("score")?,
        last_probe_ms: r.get("last_probe_ms")?,
        state: r.get("state")?,
        updated_at_ms: r.get("updated_at_ms")?,
    })
}

const COLS: &str = "id, listener_id, coin, pool_address, pool_protocol, pool_fee_bps, priority, enabled, latency_ms, accept_ewma, score, last_probe_ms, state, updated_at_ms";

pub fn list_all(conn: &mut Connection, listener_id: Option<&str>) -> anyhow::Result<Vec<RouteRow>> {
    let sql = match listener_id {
        Some(_) => format!("SELECT {COLS} FROM auto_channel_routes WHERE listener_id=?1 ORDER BY coin, score IS NULL, score, priority, id"),
        None => format!("SELECT {COLS} FROM auto_channel_routes ORDER BY listener_id, coin, score IS NULL, score, priority, id"),
    };
    let mut stmt = conn.prepare(&sql)?;
    let rows = match listener_id {
        Some(l) => stmt.query_map(params![l], map_row)?,
        None => stmt.query_map([], map_row)?,
    };
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_by_id(conn: &mut Connection, id: i64) -> anyhow::Result<Option<RouteRow>> {
    let sql = format!("SELECT {COLS} FROM auto_channel_routes WHERE id=?1");
    let r = conn.query_row(&sql, params![id], map_row).optional()?;
    Ok(r)
}

/// 新行（UNIQUE(listener_id, coin, pool_address) 冲突 ⇒ Err，调用方映射 400）。
#[allow(clippy::too_many_arguments)]
pub fn insert(
    conn: &mut Connection,
    listener_id: &str,
    coin: &str,
    pool_address: &str,
    pool_protocol: i64,
    pool_fee_bps: i64,
    priority: i64,
    w: &ScoreWeights,
    now_ms: i64,
) -> anyhow::Result<i64> {
    let score = compute_score(None, 1.0, pool_fee_bps, w);
    conn.execute(
        "INSERT INTO auto_channel_routes(listener_id, coin, pool_address, pool_protocol, pool_fee_bps, priority, enabled, accept_ewma, score, state, updated_at_ms)
         VALUES(?1,?2,?3,?4,?5,?6,1,1.0,?7,'candidate',?8)",
        params![listener_id, coin, pool_address, pool_protocol, pool_fee_bps, priority, score, now_ms],
    )?;
    Ok(conn.last_insert_rowid())
}

#[allow(clippy::too_many_arguments)]
pub fn update(
    conn: &mut Connection,
    id: i64,
    pool_address: &str,
    pool_protocol: i64,
    pool_fee_bps: i64,
    priority: i64,
    w: &ScoreWeights,
    now_ms: i64,
) -> anyhow::Result<bool> {
    // 编辑=重置观测值（池地址/协议换了，旧 RTT/接受率不再适用；状态回 candidate）
    let score = compute_score(None, 1.0, pool_fee_bps, w);
    let n = conn.execute(
        "UPDATE auto_channel_routes SET pool_address=?2, pool_protocol=?3, pool_fee_bps=?4, priority=?5,
         latency_ms=NULL, accept_ewma=1.0, score=?6, state='candidate', updated_at_ms=?7 WHERE id=?1",
        params![id, pool_address, pool_protocol, pool_fee_bps, priority, score, now_ms],
    )?;
    Ok(n > 0)
}

pub fn set_enabled(
    conn: &mut Connection,
    id: i64,
    enabled: bool,
    now_ms: i64,
) -> anyhow::Result<bool> {
    let n = conn.execute(
        "UPDATE auto_channel_routes SET enabled=?2, updated_at_ms=?3 WHERE id=?1",
        params![id, enabled as i64, now_ms],
    )?;
    Ok(n > 0)
}

pub fn remove(conn: &mut Connection, id: i64) -> anyhow::Result<bool> {
    Ok(conn.execute("DELETE FROM auto_channel_routes WHERE id=?1", params![id])? > 0)
}

/// 会话收尾的接受率反馈：EWMA(α=0.2) 更新 accept_ewma + 重算 score。
/// 无份额样本（total=0）⇒ 不更新（无信息）。
pub fn feedback_accept(
    conn: &mut Connection,
    id: i64,
    accepted: u64,
    total: u64,
    w: &ScoreWeights,
) -> anyhow::Result<()> {
    if total == 0 {
        return Ok(());
    }
    let ratio = (accepted.min(total)) as f64 / total as f64;
    conn.execute(
        "UPDATE auto_channel_routes SET accept_ewma = ?2*?3 + (1-?2)*accept_ewma WHERE id=?1",
        params![id, EWMA_ALPHA, ratio],
    )?;
    rescore(conn, id, w)?;
    Ok(())
}

/// 探测 RTT 反馈：latency EWMA(α=0.2)。
pub fn feedback_latency(
    conn: &mut Connection,
    id: i64,
    rtt_ms: i64,
    now_ms: i64,
    w: &ScoreWeights,
) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE auto_channel_routes SET latency_ms = CAST(ROUND(COALESCE(?2*?3 + (1-?2)*latency_ms, ?3)) AS INTEGER),
         last_probe_ms=?4 WHERE id=?1",
        params![id, EWMA_ALPHA, rtt_ms, now_ms],
    )?;
    rescore(conn, id, w)?;
    Ok(())
}

fn rescore(conn: &mut Connection, id: i64, w: &ScoreWeights) -> anyhow::Result<()> {
    // 读回观测值再算（保持与 RouteRow::scored 同一公式，零方言漂移）
    let (lat, ewma, fee): (Option<i64>, f64, i64) = conn.query_row(
        "SELECT latency_ms, accept_ewma, pool_fee_bps FROM auto_channel_routes WHERE id=?1",
        params![id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let score = compute_score(lat, ewma, fee, w);
    conn.execute(
        "UPDATE auto_channel_routes SET score=?2 WHERE id=?1",
        params![id, score],
    )?;
    Ok(())
}

/// 会话判死 ⇒ cooldown 惩罚（§5.3 state 迁移；updated_at 即惩罚起点）。
pub fn mark_cooldown(conn: &mut Connection, id: i64, now_ms: i64) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE auto_channel_routes SET state='cooldown', updated_at_ms=?2 WHERE id=?1",
        params![id, now_ms],
    )?;
    Ok(())
}

/// 会话占用成功 ⇒ active（面板可见的「当前在用」标记；同池多会话重复置位幂等）。
pub fn mark_active(conn: &mut Connection, id: i64, now_ms: i64) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE auto_channel_routes SET state='active', updated_at_ms=?2 WHERE id=?1",
        params![id, now_ms],
    )?;
    Ok(())
}

/// 探测通过后 cooldown 过期行回 candidate。
pub fn expire_cooldowns(conn: &mut Connection, now_ms: i64) -> anyhow::Result<u64> {
    let n = conn.execute(
        "UPDATE auto_channel_routes SET state='candidate', updated_at_ms=?1
         WHERE state='cooldown' AND updated_at_ms + ?2 <= ?1",
        params![now_ms, COOLDOWN_MS],
    )?;
    Ok(n as u64)
}

/// 币种表并集成员（§5.2：auto_channel_routes.coin 侧数据源）。
pub fn distinct_coins(conn: &mut Connection) -> anyhow::Result<Vec<String>> {
    let mut stmt = conn.prepare("SELECT DISTINCT coin FROM auto_channel_routes")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 V15 迁移同构的最小表（迁移链在集成测试覆盖；单元测聚焦本模块 SQL）。
    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE auto_channel_routes (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              listener_id TEXT NOT NULL, coin TEXT NOT NULL,
              pool_address TEXT NOT NULL, pool_protocol SMALLINT NOT NULL DEFAULT 0,
              pool_fee_bps INTEGER NOT NULL DEFAULT 0,
              priority INTEGER NOT NULL DEFAULT 100,
              enabled SMALLINT NOT NULL DEFAULT 1,
              latency_ms INTEGER, accept_ewma REAL NOT NULL DEFAULT 1.0, score REAL,
              last_probe_ms INTEGER,
              state TEXT NOT NULL DEFAULT 'candidate',
              updated_at_ms INTEGER NOT NULL,
              UNIQUE(listener_id, coin, pool_address)
            );",
        )
        .unwrap();
        c
    }

    #[test]
    fn score_formula_matches_spec() {
        let w = ScoreWeights::default();
        // 冷启动：latency=None ⇒ 500 占位；ewma=1.0 ⇒ fail 项=0
        assert!((compute_score(None, 1.0, 0, &w) - 500.0).abs() < 1e-9);
        // RTT 120ms + 池费 1bps + 接受率 50%：120 + 50 + 20*0.5*1000 = 10170
        let s = compute_score(Some(120), 0.5, 1, &w);
        assert!((s - (120.0 + 50.0 + 10000.0)).abs() < 1e-9);
    }

    #[test]
    fn lifecycle_states_and_ewma() {
        let c = &mut conn();
        let now = 1_000_000i64;
        let w = ScoreWeights::default();
        let id = insert(c, "al1", "ETC", "a.example:8008", 0, 1, 100, &w, now).unwrap();
        // 重复池冲突（UNIQUE）
        assert!(insert(c, "al1", "ETC", "a.example:8008", 0, 1, 100, &w, now).is_err());
        // 接受率反馈 50%（100 条中 50）：ewma 1.0 → 0.8*1+0.2*0.5 = 0.9
        feedback_accept(c, id, 50, 100, &w).unwrap();
        let r = get_by_id(c, id).unwrap().unwrap();
        assert!((r.accept_ewma - 0.9).abs() < 1e-9);
        assert_eq!(r.state, "candidate");
        // 0 样本不更新
        feedback_accept(c, id, 0, 0, &w).unwrap();
        assert!((get_by_id(c, id).unwrap().unwrap().accept_ewma - 0.9).abs() < 1e-9);
        // latency EWMA：首探测 100 ⇒ 直接 100；再 200 ⇒ 0.2*200+0.8*100=120
        feedback_latency(c, id, 100, now, &w).unwrap();
        feedback_latency(c, id, 200, now, &w).unwrap();
        let r = get_by_id(c, id).unwrap().unwrap();
        assert_eq!(r.latency_ms, Some(120));
        assert_eq!(r.last_probe_ms, Some(now));
        // cooldown 置位与过期
        mark_cooldown(c, id, now).unwrap();
        let r = get_by_id(c, id).unwrap().unwrap();
        assert_eq!(r.state, "cooldown");
        assert!(!r.cooldown_expired(now + COOLDOWN_MS - 1));
        assert!(r.cooldown_expired(now + COOLDOWN_MS));
        expire_cooldowns(c, now + COOLDOWN_MS).unwrap();
        assert_eq!(get_by_id(c, id).unwrap().unwrap().state, "candidate");
        // enable/disable/delete
        set_enabled(c, id, false, now).unwrap();
        assert!(!get_by_id(c, id).unwrap().unwrap().enabled);
        assert!(remove(c, id).unwrap());
        assert!(get_by_id(c, id).unwrap().is_none());
    }

    #[test]
    fn list_orders_by_score_and_scope_by_listener() {
        let c = &mut conn();
        let w = ScoreWeights::default();
        insert(c, "al1", "ETC", "cheap.example:8008", 0, 0, 100, &w, 1).unwrap();
        insert(c, "al1", "ETC", "pricy.example:8008", 0, 10, 100, &w, 1).unwrap();
        insert(c, "al2", "KAS", "other.example:443", 1, 0, 100, &w, 1).unwrap();
        let l1 = list_all(c, Some("al1")).unwrap();
        assert_eq!(l1.len(), 2);
        assert_eq!(l1[0].pool_address, "cheap.example:8008", "低分在前");
        assert_eq!(distinct_coins(c).unwrap().len(), 2);
    }
}
