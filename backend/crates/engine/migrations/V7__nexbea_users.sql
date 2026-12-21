-- V7__nexbea_users（规格 §6.2-V7）：真正的管理账号表
-- （原版 users 表是设备信息不是认证表，§0.3/D5；首启随机口令写此表 + must_change_password=1，
-- 修复 docs §B6 明文进 stdout）。
-- locked_until_ms 编码约定（models/user.rs 单点定义）：NULL=从未锁定；
-- i64::MIN 哨兵=永久锁（仅 CLI nexbea lock / 面板口令操作可达）；>0=到期时刻。
-- 自动锁定路径恒写有限到期时刻（T8-④：自动路径不可达永久锁，locked_until_ms 恒非 NULL）。
CREATE TABLE nexbea_users (
  id TEXT NOT NULL PRIMARY KEY,
  username TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  token_epoch INTEGER NOT NULL DEFAULT 0,
  totp_enabled SMALLINT NOT NULL DEFAULT 0,
  totp_secret_enc TEXT,
  totp_failed_streak INTEGER NOT NULL DEFAULT 0,
  recovery_codes TEXT,
  must_change_password SMALLINT NOT NULL DEFAULT 1,
  failed_count INTEGER NOT NULL DEFAULT 0,
  window_started_at_ms INTEGER,
  lock_generation SMALLINT NOT NULL DEFAULT 0,
  locked_until_ms INTEGER,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX nexbea_users_username_idx ON nexbea_users(lower(username));
