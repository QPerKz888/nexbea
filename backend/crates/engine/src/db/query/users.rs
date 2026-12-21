//! nexbea_users 读写（认证 + 锁定状态机落库，§7.2/§7.3）。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

use crate::models::user::NexUser;

const USER_COLS: &str = "id,username,password_hash,role,token_epoch,totp_enabled,totp_secret_enc,\
     totp_failed_streak,recovery_codes,must_change_password,failed_count,window_started_at_ms,\
     lock_generation,locked_until_ms,created_at,updated_at";

fn map_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<NexUser> {
    Ok(NexUser {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        role: row.get(3)?,
        token_epoch: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
        totp_enabled: row.get::<_, Option<i32>>(5)?.unwrap_or(0),
        totp_secret_enc: row.get(6)?,
        totp_failed_streak: row.get::<_, Option<i32>>(7)?.unwrap_or(0),
        recovery_codes: row.get(8)?,
        must_change_password: row.get::<_, Option<i32>>(9)?.unwrap_or(0),
        failed_count: row.get::<_, Option<i64>>(10)?.unwrap_or(0),
        window_started_at_ms: row.get(11)?,
        lock_generation: row.get::<_, Option<i32>>(12)?.unwrap_or(0),
        locked_until_ms: row.get(13)?,
        created_at: row.get::<_, Option<String>>(14)?.unwrap_or_default(),
        updated_at: row.get::<_, Option<String>>(15)?.unwrap_or_default(),
    })
}

pub fn find_by_username(conn: &Connection, username: &str) -> Result<Option<NexUser>> {
    let sql = format!("SELECT {USER_COLS} FROM nexbea_users WHERE lower(username) = lower(?1)");
    Ok(conn
        .query_row(&sql, params![username], map_user)
        .optional()?)
}

pub fn find_by_id(conn: &Connection, id: &str) -> Result<Option<NexUser>> {
    let sql = format!("SELECT {USER_COLS} FROM nexbea_users WHERE id = ?1");
    Ok(conn.query_row(&sql, params![id], map_user).optional()?)
}

pub fn count_users(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM nexbea_users", [], |r| r.get(0))?)
}

/// 首启创建管理员（§7.1：随机口令只打印一次 + must_change_password=1）。
pub fn insert_admin(
    conn: &mut Connection,
    id: &str,
    username: &str,
    password_hash: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO nexbea_users (id, username, password_hash, role, must_change_password)
         VALUES (?1, ?2, ?3, 'admin', 1)",
        params![id, username, password_hash],
    )?;
    Ok(())
}

/// 失败落库：failed_count/窗口/锁定（由 security::lockout 计算新值后写回；
/// 本函数不做策略，策略单点在 lockout.rs）。
pub struct LockStateWrite {
    pub failed_count: i64,
    pub window_started_at_ms: Option<i64>,
    pub lock_generation: i32,
    pub locked_until_ms: Option<i64>,
}

pub fn write_lock_state(conn: &mut Connection, user_id: &str, s: &LockStateWrite) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET failed_count=?2, window_started_at_ms=?3, lock_generation=?4,
                locked_until_ms=?5, updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![
            user_id,
            s.failed_count,
            s.window_started_at_ms,
            s.lock_generation,
            s.locked_until_ms
        ],
    )?;
    Ok(())
}

/// 登录成功销毁账号侧计数（§7.2-①「账号位在全局面板登录成功时销毁」）。
pub fn reset_login_counters(conn: &mut Connection, user_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET failed_count=0, window_started_at_ms=NULL, lock_generation=0,
                locked_until_ms=NULL, updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![user_id],
    )?;
    Ok(())
}

/// 改密/登出/CLI 重置 → token_epoch+1（§7.3 全量吊销）。
pub fn bump_token_epoch(conn: &mut Connection, user_id: &str) -> Result<i64> {
    conn.execute(
        "UPDATE nexbea_users SET token_epoch = token_epoch + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
        params![user_id],
    )?;
    Ok(conn.query_row(
        "SELECT token_epoch FROM nexbea_users WHERE id = ?1",
        params![user_id],
        |r| r.get(0),
    )?)
}

/// 改密（新 Argon2id PHC 串 + 清 must_change + 清锁定计数）。
pub fn set_password(conn: &mut Connection, user_id: &str, new_hash: &str) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET password_hash=?2, must_change_password=0, failed_count=0,
                window_started_at_ms=NULL, lock_generation=0, locked_until_ms=NULL,
                updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![user_id, new_hash],
    )?;
    Ok(())
}

/// CLI `reset-password`：重设随机口令 + 清零锁定计数（epoch 由调用方 bump，§7.1）。
pub fn cli_reset_password(conn: &mut Connection, user_id: &str, new_hash: &str) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET password_hash=?2, must_change_password=1, failed_count=0,
                window_started_at_ms=NULL, lock_generation=0, locked_until_ms=NULL,
                updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![user_id, new_hash],
    )?;
    Ok(())
}

/// CLI `lock` / 面板「锁定至重置」：永久锁哨兵（自动路径永不可达，§7.2/D17）。
pub fn set_permanent_lock(conn: &mut Connection, user_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET locked_until_ms=?2, updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![user_id, crate::models::user::PERMANENT_LOCK_SENTINEL],
    )?;
    Ok(())
}

/// 面板/CLI 解锁。
pub fn clear_lock(conn: &mut Connection, user_id: &str) -> Result<()> {
    conn.execute(
        "UPDATE nexbea_users SET locked_until_ms=NULL, failed_count=0, window_started_at_ms=NULL,
                lock_generation=0, updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        params![user_id],
    )?;
    Ok(())
}
