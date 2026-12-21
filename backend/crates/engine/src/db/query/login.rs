//! login_attempts / ip_buckets / bans 的防爆破数据面（§7.2 双轨；V10/V11/V12）。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

/// §7.2-②：同源 IP 15min 窗口失败 ≥5 ⇒ login_burst 软封。
pub const BURST_WINDOW_MS: i64 = 15 * 60 * 1000;
pub const BURST_THRESHOLD: i64 = 5;

/// login_attempts.outcome 值域（V10 注释单点复制为类型，避免自由字符串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    PasswordFail,
    UnknownUser,
    CaptchaFail,
    CaptchaMissing,
    TotpFail,
    Locked,
    BucketDenied,
    RecoveryUsed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::PasswordFail => "password_fail",
            Outcome::UnknownUser => "unknown_user",
            Outcome::CaptchaFail => "captcha_fail",
            Outcome::CaptchaMissing => "captcha_missing",
            Outcome::TotpFail => "totp_fail",
            Outcome::Locked => "locked",
            Outcome::BucketDenied => "bucket_denied",
            Outcome::RecoveryUsed => "recovery_used",
        }
    }
}

pub fn insert_attempt(
    conn: &mut Connection,
    ts_ms: i64,
    username: &str,
    source_ip: &str,
    outcome: Outcome,
    captcha_required: bool,
    user_agent: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO login_attempts (ts_ms, username, source_ip, outcome, captcha_required, user_agent)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts_ms, username, source_ip, outcome.as_str(), captcha_required as i32, user_agent],
    )?;
    Ok(())
}

/// 面板「安全」页：爆破痕迹查询（§8.3 security/login-attempts 数据面）。
pub fn recent_attempts(
    conn: &Connection,
    username: Option<&str>,
    from_ms: i64,
    limit: i64,
) -> Result<Vec<(i64, String, String, String)>> {
    let mut sql = String::from(
        "SELECT ts_ms, username, source_ip, outcome FROM login_attempts WHERE ts_ms >= ?1",
    );
    if username.is_some() {
        sql.push_str(" AND lower(username) = lower(?2)");
    }
    sql.push_str(&format!(
        " ORDER BY ts_ms DESC LIMIT ?{}",
        if username.is_some() { 3 } else { 2 }
    ));
    let mut stmt = conn.prepare(&sql)?;
    let map = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
    let rows: Vec<_> = if let Some(u) = username {
        stmt.query_map(params![from_ms, u, limit], map)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        stmt.query_map(params![from_ms, limit], map)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(rows)
}

// ——————————————————————————————— ip_buckets ———————————————————————————————

pub fn ip_streak(conn: &Connection, ip: &str) -> Result<i64> {
    Ok(conn
        .query_row(
            "SELECT fail_streak FROM ip_buckets WHERE ip = ?1",
            params![ip],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten()
        .unwrap_or(0))
}

/// 失败 → streak+1 并置 captcha_required（§7.2-①IP 维度；双键的另一半在账号侧）。
pub fn bump_ip_streak(conn: &mut Connection, ip: &str, now_ms: i64) -> Result<i64> {
    conn.execute(
        "INSERT INTO ip_buckets (ip, captcha_required, fail_streak, updated_at_ms) VALUES (?1, 1, 1, ?2)
         ON CONFLICT(ip) DO UPDATE SET fail_streak = fail_streak + 1, captcha_required = 1, updated_at_ms = ?2",
        params![ip, now_ms],
    )?;
    ip_streak(conn, ip)
}

/// 该 IP 登录成功 → 销毁该 IP 位（§7.2-①）。
pub fn clear_ip_bucket(conn: &mut Connection, ip: &str) -> Result<()> {
    conn.execute("DELETE FROM ip_buckets WHERE ip = ?1", params![ip])?;
    Ok(())
}

// ——————————————————————————————— bans（login_burst 软封） ———————————————————————————————

/// 是否存在对该 IP 生效的封禁（active 且未过期，§7.5 accept 同款判定复用）。
pub fn has_active_ban(conn: &Connection, ip: &str, reason: &str, now_ms: i64) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM bans WHERE ip = ?1 AND reason = ?2 AND active = 1
           AND (expires_at_ms IS NULL OR expires_at_ms > ?3)",
        params![ip, reason, now_ms],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// §7.2-②：同源 IP 15min 窗口失败 ≥5 ⇒ bans(login_burst, 15min)；
/// 已有活跃行则续 hits（V12 部分唯一索引面）。
pub fn apply_login_burst(
    conn: &mut Connection,
    ip: &str,
    now_ms: i64,
    duration_ms: i64,
) -> Result<bool> {
    let existing: Option<i64> = conn
        .query_row(
            "SELECT id FROM bans WHERE ip = ?1 AND IFNULL(port,-1) = -1 AND active = 1",
            params![ip],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        conn.execute(
            "UPDATE bans SET hits = hits + 1, expires_at_ms = ?2, created_at_ms = ?3 WHERE id = ?1",
            params![id, now_ms + duration_ms, now_ms],
        )?;
        Ok(false) // 非新封（续期）
    } else {
        conn.execute(
            "INSERT INTO bans (ip, port, reason, kind, hits, created_at_ms, expires_at_ms, active)
             VALUES (?1, NULL, 'login_burst', 'auto', 1, ?2, ?3, 1)",
            params![ip, now_ms, now_ms + duration_ms],
        )?;
        Ok(true)
    }
}

/// 窗口内该 IP 的失败次数（outcome ∈ 失败集；用于 login_burst 触发判定）。
pub fn ip_failures_in_window(conn: &Connection, ip: &str, from_ms: i64, to_ms: i64) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM login_attempts
         WHERE source_ip = ?1 AND ts_ms BETWEEN ?2 AND ?3
           AND outcome IN ('password_fail','unknown_user','captcha_fail','captcha_missing','totp_fail')",
        params![ip, from_ms, to_ms],
        |r| r.get(0),
    )?)
}

/// 全局面板级失败速率（§7.2-③ 全局验证码升级门的数据面；内存滑窗为主，本函数供面板展示）。
pub fn global_failures_in_window(conn: &Connection, from_ms: i64, to_ms: i64) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM login_attempts WHERE ts_ms BETWEEN ?1 AND ?2
           AND outcome IN ('password_fail','unknown_user','captcha_fail','captcha_missing','totp_fail')",
        params![from_ms, to_ms],
        |r| r.get(0),
    )?)
}
