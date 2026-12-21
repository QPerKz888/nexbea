-- V6__wallets_explicit_fee（规格 §6.2-V6，D19）：ratio REAL → fee_bps 整数；
-- 越界钳位留痕、迁移行一律 enabled=0（升级/导入都不自动恢复抽水）。
ALTER TABLE wallets RENAME TO wallets_pre_v6;
CREATE TABLE wallets (
  id TEXT NOT NULL PRIMARY KEY,
  server_id TEXT NOT NULL,
  addr TEXT NOT NULL DEFAULT '',
  device TEXT NOT NULL DEFAULT '',
  pool_address TEXT NOT NULL DEFAULT '',
  pool_protocol SMALLINT DEFAULT 0,
  fee_bps INTEGER NOT NULL DEFAULT 0 CHECK (fee_bps BETWEEN 0 AND 2000),
  enabled SMALLINT NOT NULL DEFAULT 1,
  note TEXT DEFAULT NULL,
  status SMALLINT DEFAULT 0,
  error TEXT DEFAULT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE TABLE migration_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  migration TEXT NOT NULL, detail TEXT NOT NULL,
  surfaced SMALLINT NOT NULL DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
INSERT INTO migration_notes (migration, detail)
SELECT 'V6', 'fee_bps_clamped id=' || id || ' raw_ratio=' || COALESCE(CAST(ratio AS TEXT), 'NULL')
FROM wallets_pre_v6
WHERE COALESCE(ratio,0) <> 0 AND CAST(ROUND(ratio*10000) AS INTEGER) NOT BETWEEN 0 AND 2000;
INSERT INTO migration_notes (migration, detail)
SELECT 'V6', 'fee_row_disabled_needs_manual_enable id=' || id || ' fee_bps='
       || MIN(2000, MAX(0, CAST(ROUND(COALESCE(ratio,0)*10000) AS INTEGER)))
FROM wallets_pre_v6 WHERE COALESCE(ratio,0) > 0;
INSERT INTO wallets (id,server_id,addr,device,pool_address,pool_protocol,fee_bps,enabled,note,created_at,updated_at)
SELECT id,server_id,addr,device,pool_address,pool_protocol,
       MIN(2000, MAX(0, CAST(ROUND(COALESCE(ratio,0)*10000) AS INTEGER))),
       0,
       'migrated_from_ratio', created_at, updated_at
FROM wallets_pre_v6;
DROP TABLE wallets_pre_v6;
CREATE INDEX wallets_server_id_idx ON wallets(server_id);
