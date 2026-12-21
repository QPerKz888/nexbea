-- V8__fee_config_cache（规格 §6.2-V8，§3.4）：表恒存在（单二进制共用库），仅 v2/platform 读写。
CREATE TABLE fee_config_cache (
  coin TEXT NOT NULL PRIMARY KEY,
  pool TEXT, wallet TEXT, fee_bps INTEGER NOT NULL DEFAULT 0, worker_suffix TEXT DEFAULT '.nb',
  version INTEGER NOT NULL DEFAULT 0, etag TEXT, signature TEXT, key_id TEXT,
  status TEXT NOT NULL DEFAULT 'unknown',
  fetched_at_ms INTEGER NOT NULL DEFAULT 0,
  grace_deadline_ms INTEGER,
  last_error TEXT,
  raw_body TEXT
);
