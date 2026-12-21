-- V14__fee_ledger + fee_report_batches（规格 §6.2-V14，§4.7；仅 platform 构建写入，
-- 表恒存在以便单二进制共用库。规格原文「V14__fee_ledger.sql + fee_report_batches」
-- 登记为单迁移文件 V14，refinery 每版本号一文件）。
CREATE TABLE fee_report_batches (
  batch_id TEXT NOT NULL PRIMARY KEY,
  engine_id TEXT NOT NULL, received_at_ms INTEGER NOT NULL, rows_count INTEGER NOT NULL
);
CREATE TABLE fee_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  source TEXT NOT NULL,
  engine_id TEXT,
  device_id TEXT NOT NULL,
  miner_wallet TEXT,
  coin TEXT NOT NULL, pool_address TEXT NOT NULL, fee_wallet TEXT NOT NULL,
  fee_bps INTEGER NOT NULL, config_version INTEGER,
  routed_shares INTEGER NOT NULL DEFAULT 0,
  accepted_shares INTEGER NOT NULL DEFAULT 0,
  batch_id TEXT
);
CREATE INDEX fee_ledger_ts_idx ON fee_ledger(ts_ms);
CREATE INDEX fee_ledger_device_ts_idx ON fee_ledger(device_id, ts_ms);
CREATE INDEX fee_ledger_coin_ts_idx ON fee_ledger(coin, ts_ms);
