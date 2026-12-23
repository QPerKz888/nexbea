//! stratum 侧 bans 查询（§7.5 accept 闸门 / 软封落库；V12 表结构与 login_burst 共用）。
//!
//! reason 值域（本模块产生的）：`handshake_flood`（订阅洪泛）、`authorize_invalid`
//! （非法钱包格式软封）。`kind='auto'`，到期由 scheduler GC 置 active=0（不删行）。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

/// accept 闸门查询：该 (ip, port) 是否有活跃封禁（port=NULL 行=全局，如 login_burst
/// 同样拦 stratum accept——同一 bans 数据面，§7.5-15「bans 命中 ⇒ 立即断」）。
/// 命中 ⇒ 调用方 `hits+1` 更新 + 断连。
pub fn active_ban_for(
    conn: &Connection,
    ip: &str,
    port: i32,
    now_ms: i64,
) -> Result<Option<(i64, String)>> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, reason FROM bans
              WHERE ip = ?1 AND active = 1
                AND (port IS NULL OR port = ?2)
                AND (expires_at_ms IS NULL OR expires_at_ms > ?3)
              ORDER BY created_at_ms DESC LIMIT 1",
            params![ip, port, now_ms],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row)
}

/// 命中计数（§7.5「计数 hits+1 更新」）。
pub fn bump_hits(conn: &mut Connection, ban_id: i64) -> Result<()> {
    conn.execute(
        "UPDATE bans SET hits = hits + 1 WHERE id = ?1",
        params![ban_id],
    )?;
    Ok(())
}

/// 插入/续期软封（同 (ip,port) 已有活跃行 ⇒ 续期 + hits+1，返回 false=非新增）。
pub fn apply_ban(
    conn: &mut Connection,
    ip: &str,
    port: Option<i32>,
    reason: &str,
    now_ms: i64,
    duration_ms: i64,
) -> Result<bool> {
    let existing: Option<i64> = conn
        .query_row(
            "SELECT id FROM bans WHERE ip = ?1 AND IFNULL(port,-1) = IFNULL(?2,-1) AND active = 1",
            params![ip, port],
            |r| r.get(0),
        )
        .optional()?;
    match existing {
        Some(id) => {
            conn.execute(
                "UPDATE bans SET hits = hits + 1, expires_at_ms = ?2, created_at_ms = ?3 WHERE id = ?1",
                params![id, now_ms + duration_ms, now_ms],
            )?;
            Ok(false)
        }
        None => {
            conn.execute(
                "INSERT INTO bans (ip, port, reason, kind, hits, created_at_ms, expires_at_ms, active)
                 VALUES (?1, ?2, ?3, 'auto', 1, ?4, ?5, 1)",
                params![ip, port, reason, now_ms, now_ms + duration_ms],
            )?;
            Ok(true)
        }
    }
}

/// 某 IP 在窗口内某 reason 的 bans 行计数（软封触发判定的持久面；
/// 实时窗口在内存 IpViolationWindow，DB 只存结果行——两口径以 DB 为审计准）。
pub fn count_recent(
    conn: &Connection,
    ip: &str,
    reason: &str,
    from_ms: i64,
    to_ms: i64,
) -> Result<i64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM bans WHERE ip = ?1 AND reason = ?2 AND created_at_ms BETWEEN ?3 AND ?4",
        params![ip, reason, from_ms, to_ms],
        |r| r.get(0),
    )?;
    Ok(n)
}

/// §7.5/#20「authorize：非法 20 次/10min ⇒ 软封 **15min**」：ip_buckets(V11)
/// 违规计数窗（单写者线程内自增=无竞态）；到阈值 ⇒ 落 bans 行 + 清零计数。
/// `window_ms`=检测窗；`ban_ms`=封禁时长——安全审查修复：二者解耦（修复前
/// 「窗长即封长」，封禁被误配成 10min，规格 #20 要求 15min）。
/// 返回 `true`=本次产生了**新**封禁行（调用方审计 authorize_invalid_ban）。
#[allow(clippy::too_many_arguments)]
pub fn note_authorize_invalid(
    conn: &mut Connection,
    ip: &str,
    port: i32,
    now_ms: i64,
    window_ms: i64,
    ban_ms: i64,
    threshold: i64,
) -> Result<bool> {
    let prev: Option<(i64, i64)> = conn
        .query_row(
            "SELECT handshake_violations, updated_at_ms FROM ip_buckets WHERE ip = ?1",
            params![ip],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (count, ts) = prev.unwrap_or((0, now_ms));
    let count = if now_ms - ts <= window_ms {
        count + 1
    } else {
        1
    };
    if count >= threshold {
        conn.execute(
            "INSERT INTO ip_buckets (ip, captcha_required, fail_streak, handshake_violations, softban_until_ms, updated_at_ms)
             VALUES (?1, 0, 0, 0, ?2, ?3)
             ON CONFLICT(ip) DO UPDATE SET handshake_violations = 0, softban_until_ms = ?2, updated_at_ms = ?3",
            params![ip, now_ms + ban_ms, now_ms],
        )?;
        let is_new = apply_ban(conn, ip, Some(port), "authorize_invalid", now_ms, ban_ms)?;
        return Ok(is_new);
    }
    conn.execute(
        "INSERT INTO ip_buckets (ip, captcha_required, fail_streak, handshake_violations, softban_until_ms, updated_at_ms)
         VALUES (?1, 0, 0, ?2, NULL, ?3)
         ON CONFLICT(ip) DO UPDATE SET handshake_violations = ?2, updated_at_ms = ?3",
        params![ip, count, now_ms],
    )?;
    Ok(false)
}

// ——————————————————————————— 面板安全页（§8.3 security/bans，M3）———————————————————————————

/// `GET /api/nexbea/security/bans` 行形态（V12 全列）。
#[derive(serde::Serialize)]
pub struct BanRowWire {
    pub id: i64,
    pub ip: String,
    pub port: Option<i32>,
    pub reason: String,
    pub kind: String,
    pub hits: i64,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub active: i32,
}

pub fn list_bans(conn: &Connection, limit: i64) -> Result<Vec<BanRowWire>> {
    let mut stmt = conn.prepare(
        "SELECT id, ip, port, reason, kind, hits, created_at_ms, expires_at_ms, active
           FROM bans ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(BanRowWire {
                id: r.get(0)?,
                ip: r.get(1)?,
                port: r.get(2)?,
                reason: r.get(3)?,
                kind: r.get(4)?,
                hits: r.get(5)?,
                created_at_ms: r.get(6)?,
                expires_at_ms: r.get(7)?,
                active: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// 手动封禁（面板操作，`kind='manual'` 区别于自动软封；duration=None=永久，
/// 到期语义同 `active_ban_for`：expires_at_ms IS NULL ⇒ 恒活跃）。
pub fn insert_manual_ban(
    conn: &mut Connection,
    ip: &str,
    reason: &str,
    now_ms: i64,
    duration_ms: Option<i64>,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO bans (ip, port, reason, kind, hits, created_at_ms, expires_at_ms, active)
         VALUES (?1, NULL, ?2, 'manual', 0, ?3, ?4, 1)",
        params![ip, reason, now_ms, duration_ms.map(|d| now_ms + d)],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 解封：置 active=0（bans 行不删——审计链要求封禁历史可回溯；scheduler GC 同口径）。
pub fn deactivate_ban(conn: &mut Connection, id: i64) -> Result<bool> {
    Ok(conn.execute(
        "UPDATE bans SET active = 0 WHERE id = ?1 AND active = 1",
        params![id],
    )? > 0)
}

/// 窗口内该 IP 的违规计数（面板安全 Tab 展示 / 测试断言）。
pub fn bucket_violations(conn: &Connection, ip: &str) -> Result<i64> {
    let v: Option<i64> = conn
        .query_row(
            "SELECT handshake_violations FROM ip_buckets WHERE ip = ?1",
            params![ip],
            |r| r.get(0),
        )
        .optional()?;
    Ok(v.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE bans (
               id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, port INTEGER,
               reason TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'auto',
               hits INTEGER NOT NULL DEFAULT 1, created_at_ms INTEGER NOT NULL,
               expires_at_ms INTEGER, active SMALLINT NOT NULL DEFAULT 1);
             CREATE UNIQUE INDEX bans_active_idx ON bans(ip, IFNULL(port,-1)) WHERE active=1;
             CREATE TABLE ip_buckets (
               ip TEXT NOT NULL PRIMARY KEY, captcha_required SMALLINT NOT NULL DEFAULT 0,
               fail_streak INTEGER NOT NULL DEFAULT 0, handshake_violations INTEGER NOT NULL DEFAULT 0,
               softban_until_ms INTEGER, updated_at_ms INTEGER NOT NULL);",
        )
        .unwrap();
        c
    }

    #[test]
    fn apply_hit_query_and_expiry() {
        let mut c = conn();
        assert!(apply_ban(
            &mut c,
            "1.1.1.1",
            Some(3333),
            "handshake_flood",
            1000,
            60_000
        )
        .unwrap());
        // 命中：本端口 + 全局行都拦
        assert!(active_ban_for(&c, "1.1.1.1", 3333, 2000).unwrap().is_some());
        // 其他端口不被端口级封禁误伤（无全局行时）
        assert!(active_ban_for(&c, "1.1.1.1", 4444, 2000).unwrap().is_none());
        // 到期不可见
        assert!(active_ban_for(&c, "1.1.1.1", 3333, 70_000)
            .unwrap()
            .is_none());
        // 续期不新增行、hits++
        assert!(!apply_ban(
            &mut c,
            "1.1.1.1",
            Some(3333),
            "handshake_flood",
            3000,
            60_000
        )
        .unwrap());
        let (id, _) = active_ban_for(&c, "1.1.1.1", 3333, 3000).unwrap().unwrap();
        bump_hits(&mut c, id).unwrap();
        let hits: i64 = c
            .query_row("SELECT hits FROM bans WHERE id = ?1", params![id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(hits, 3); // 1(初) + 1(续期) + 1(bump)
                             // 全局行（port NULL）拦所有端口
        apply_ban(&mut c, "2.2.2.2", None, "authorize_invalid", 0, 60_000).unwrap();
        assert!(active_ban_for(&c, "2.2.2.2", 9999, 1000).unwrap().is_some());
    }

    #[test]
    fn authorize_invalid_window_triggers_softban_once() {
        let mut c = conn();
        // 19 次不触发
        for i in 1..20 {
            assert!(!note_authorize_invalid(
                &mut c,
                "3.3.3.3",
                3333,
                i * 1000,
                600_000,
                900_000,
                20
            )
            .unwrap());
        }
        assert_eq!(bucket_violations(&c, "3.3.3.3").unwrap(), 19);
        // 第 20 次 ⇒ 新封禁行
        assert!(
            note_authorize_invalid(&mut c, "3.3.3.3", 3333, 20_000, 600_000, 900_000, 20).unwrap()
        );
        assert_eq!(
            bucket_violations(&c, "3.3.3.3").unwrap(),
            0,
            "触发后计数清零"
        );
        assert!(active_ban_for(&c, "3.3.3.3", 3333, 21_000)
            .unwrap()
            .is_some());
        // 规格 #20：封禁时长=15min，与 10min 检测窗解耦（F8 钉）——
        // now=20s 触发 ⇒ 窗尾(620s)仍在封、封尾(919.999s)在封、920s+ 解封
        assert!(
            active_ban_for(&c, "3.3.3.3", 3333, 620_000)
                .unwrap()
                .is_some(),
            "检测窗(10min)≠封禁时长(15min)：窗尾仍处封禁中"
        );
        assert!(active_ban_for(&c, "3.3.3.3", 3333, 919_000)
            .unwrap()
            .is_some());
        assert!(
            active_ban_for(&c, "3.3.3.3", 3333, 930_000)
                .unwrap()
                .is_none(),
            "15min 封禁到期自动失效"
        );
        // 窗口外的旧违规不复活（新窗从 1 起）
        assert!(
            !note_authorize_invalid(&mut c, "3.3.3.3", 3333, 5_000_000, 600_000, 900_000, 20)
                .unwrap()
        );
        assert_eq!(bucket_violations(&c, "3.3.3.3").unwrap(), 1);
    }
}
