-- V9__audit_log（规格 §6.2-V9，§7.6）：追加式审计（UPDATE/DELETE 触发器封死；
-- 到期清理走 xtask audit-purge 的 RENAME+重建路径，§6.2-V9 保留 ≥180 天注记）。
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  interaction_id TEXT NOT NULL,
  actor_id TEXT, actor_name TEXT,
  source_ip TEXT, source_port INTEGER, user_agent TEXT,
  event_type TEXT NOT NULL,
  target_type TEXT, target_id TEXT,
  diff_before TEXT, diff_after TEXT,
  result TEXT NOT NULL,
  reason TEXT, http_status INTEGER,
  severity TEXT NOT NULL,
  build_feature TEXT NOT NULL,
  app_name TEXT NOT NULL, app_version TEXT NOT NULL, code_location TEXT
);
CREATE INDEX audit_ts_idx ON audit_log(ts_ms);
CREATE INDEX audit_event_ts_idx ON audit_log(event_type, ts_ms);
CREATE INDEX audit_actor_ts_idx ON audit_log(actor_id, ts_ms);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
