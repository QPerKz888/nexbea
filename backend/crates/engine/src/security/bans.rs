//! bans 数据面（§7.2-②㉒ / §7.5 accept 闸门共用；V12）。
//! M1 只接入 login_burst 自动封禁；stratum 侧闸门（handshake_flood 等）M2.4 接。
//! 到期由 scheduler GC 置 active=0（§6.2-V12；调度任务 M2.5 落地，本文件提供纯函数）。

use anyhow::Result;
use rusqlite::Connection;

use crate::db::query::login;

/// login_burst 时长：15min（§7.2-②）。
pub const LOGIN_BURST_MS: i64 = 15 * 60 * 1000;

pub fn login_burst_active(conn: &Connection, ip: &str, now_ms: i64) -> Result<bool> {
    login::has_active_ban(conn, ip, "login_burst", now_ms)
}

/// §7.2-②：同源 IP 15min 窗口失败 ≥5 ⇒ bans(ip, kind=auto, reason=login_burst, 15min)。
/// 返回是否**新**产生封禁行（调用方审计 ban_add）。
pub fn maybe_apply_login_burst(conn: &mut Connection, ip: &str, now_ms: i64) -> Result<bool> {
    let fails = login::ip_failures_in_window(conn, ip, now_ms - login::BURST_WINDOW_MS, now_ms)?;
    if fails < login::BURST_THRESHOLD {
        return Ok(false);
    }
    let is_new = login::apply_login_burst(conn, ip, now_ms, LOGIN_BURST_MS)?;
    Ok(is_new)
}

/// scheduler GC 用：到期置 active=0（不删行，保留审计价值，§6.2-V12）。
pub fn gc_expired(conn: &mut Connection, now_ms: i64) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE bans SET active = 0 WHERE active = 1 AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
        rusqlite::params![now_ms],
    )?)
}
