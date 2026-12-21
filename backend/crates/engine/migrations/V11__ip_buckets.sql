-- V11__ip_buckets（规格 §6.2-V11）：governor 实时桶在内存；本表持久化跨重启的防爆破关联态。
CREATE TABLE ip_buckets (
  ip TEXT NOT NULL PRIMARY KEY,
  captcha_required SMALLINT NOT NULL DEFAULT 0,
  fail_streak INTEGER NOT NULL DEFAULT 0,
  handshake_violations INTEGER NOT NULL DEFAULT 0,
  softban_until_ms INTEGER,
  updated_at_ms INTEGER NOT NULL
);
