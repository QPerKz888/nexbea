-- V16__pending_coins + fee_config_history（规格 §6.2-V16，§4.4/§4.5；
-- 登记为单迁移文件 V16，理由同 V14 注记）。
CREATE TABLE pending_coins (
  coin TEXT NOT NULL PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 1,
  first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL,
  sample_pool TEXT, dismissed SMALLINT NOT NULL DEFAULT 0
);
CREATE TABLE fee_config_history (
  version INTEGER NOT NULL PRIMARY KEY,
  snapshot TEXT NOT NULL,
  published_at_ms INTEGER NOT NULL,
  actor TEXT NOT NULL, source TEXT NOT NULL,
  note TEXT
);
