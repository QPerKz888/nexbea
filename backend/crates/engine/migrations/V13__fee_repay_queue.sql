-- V13__fee_repay_queue（规格 §6.2-V13，§3.5）：补缴队列（仅 v2/platform 读写；表恒存在）。
CREATE TABLE fee_repay_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id TEXT NOT NULL, coin TEXT NOT NULL,
  bps_units INTEGER NOT NULL,
  reason TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  repaid_at_ms INTEGER
);
CREATE INDEX fee_repay_pending_idx ON fee_repay_queue(bps_units) WHERE repaid_at_ms IS NULL;
