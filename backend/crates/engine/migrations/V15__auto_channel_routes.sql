-- V15__auto_channel_routes（规格 §6.2-V15，§5.3；platform 读写，表恒存在）。
CREATE TABLE auto_channel_routes (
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
);
