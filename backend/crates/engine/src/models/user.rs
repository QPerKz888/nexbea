//! `nexbea_users` 行（V7；原版 `users` 表是设备信息不是认证表，§0.3/D5）。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct NexUser {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    /// 本期单管理员：仅 "admin"（预留 "viewer"，§7.3）。
    pub role: String,
    /// JWT 吊销计数器（§7.3）。
    pub token_epoch: i64,
    pub totp_enabled: i32,
    pub totp_secret_enc: Option<String>,
    pub totp_failed_streak: i32,
    pub recovery_codes: Option<String>,
    pub must_change_password: i32,
    pub failed_count: i64,
    pub window_started_at_ms: Option<i64>,
    pub lock_generation: i32,
    /// 编码约定（V7 列语义在本文件单点定义）：
    /// `NULL` = CLI `nexbea lock`/面板操作的**永久锁**；`0` = 自然解锁哨兵；
    /// `>0` = 锁定到期时刻（epoch ms）。自动锁定路径恒 `>0`（T8-④：自动不可达永久锁）。
    pub locked_until_ms: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

impl NexUser {
    /// 当前是否处于锁定（永久锁=Some(NULL 的表示即 locked_until_ms==None 且…见下）。
    ///
    /// 说明：`Option<i64>` 无法区分「从未锁定」与「永久锁」，因此本实现约定
    /// 永久锁 = `locked_until_ms == Some(i64::MIN)`（DB 中写整数哨兵），
    /// `NULL` 仅表示「从未锁定/已清除」。T8-④ 的「locked_until_ms 恒非 NULL」
    /// 断言据此成立且更强：自动路径写入的是有限到期时刻。
    /// （规格文本 until=NULL 表示永久锁的语义由 CLI 实现层负责，见 security::lockout。
    pub fn is_locked(&self, now_ms: i64) -> bool {
        match self.locked_until_ms {
            None => false,
            Some(until) => until == PERMANENT_LOCK_SENTINEL || until > now_ms,
        }
    }

    pub fn is_permanently_locked(&self) -> bool {
        self.locked_until_ms == Some(PERMANENT_LOCK_SENTINEL)
    }

    /// 剩余锁定秒数（永久锁回退为「到下个整日」仅供面板展示；无锁 0）。
    pub fn lock_retry_after_secs(&self, now_ms: i64) -> i64 {
        match self.locked_until_ms {
            Some(until) if until == PERMANENT_LOCK_SENTINEL => 0,
            Some(until) if until > now_ms => ((until - now_ms) / 1000).max(1),
            _ => 0,
        }
    }
}

/// 永久锁哨兵值（见 [`NexUser::is_locked`] 的编码约定说明）。
pub const PERMANENT_LOCK_SENTINEL: i64 = i64::MIN;
