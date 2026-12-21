//! TOTP（§7.2 参数表 #9/#10：默认关；SHA1/30s/6 位/±1 窗；secret AES-GCM(master_key)
//! 加密入库；恢复码 10×SHA-256；连错 3 ⇒ 计 1 次密码失败 + 锁 10min）。
//!
//! M1 只落**数据结构与锁通道**：`nexbea_users.totp_enabled=0` 时登录路径完全跳过本模块；
//! 实装（totp-rs 依赖 + `/api/nexbea/security/totp/*`）在 M4.7/M3.1（面板安全 Tab）。

use anyhow::Result;
use rusqlite::Connection;

/// TOTP 连错 3 → 锁 10min（参数表 #10；锁定写入复用 lockout 引擎的显式入口，
/// M1 提供函数面，M4 接入 verify 路径）。
pub const TOTP_FAIL_LOCK_MS: i64 = 10 * 60 * 1000;
pub const TOTP_FAIL_STREAK_LIMIT: i32 = 3;

/// 读取 TOTP 开关（登录门用；密文永不出本模块，解密在 M4 的 vault 例程）。
pub fn totp_state(conn: &Connection, user_id: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT totp_enabled FROM nexbea_users WHERE id = ?1",
            rusqlite::params![user_id],
            |r| r.get::<_, Option<i32>>(0),
        )?
        .unwrap_or(0)
        == 1)
}
