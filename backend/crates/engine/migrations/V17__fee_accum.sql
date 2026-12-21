-- V17__fee_accum（规格 §6.2-V17，§3.3 注 6 / D16 / D22）：累加器跨会话/重启持久化，
-- 表恒存在、仅 v2/platform 读写。worker_key = authorize 解析出的完整 username 观测串
-- （工人粒度，终审修订口径；flush 节奏 30s dirty + 优雅停机全量）。
CREATE TABLE fee_accum (
  server_id TEXT NOT NULL,
  worker_key TEXT NOT NULL,
  acc_user INTEGER NOT NULL DEFAULT 0 CHECK (acc_user BETWEEN 0 AND 11999),
  acc_dev  INTEGER NOT NULL DEFAULT 0 CHECK (acc_dev  BETWEEN 0 AND 19999),
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY(server_id, worker_key)
);
