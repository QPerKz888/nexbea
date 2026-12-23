-- V20__report_tokens（规格 §4.7：v2 engine 用注册制 report_token（platform 面板
-- 签发、绑定实例哈希）做基础准入，防灌数据——安全审查 F6 修复；此前 M5 增强
-- 未接=任何第三方可向平台台账注入伪造 device 行）。
-- 明文 token 仅在签发响应中出现一次；库内只存 SHA-256 hex。
CREATE TABLE report_tokens (
  token_hash TEXT NOT NULL PRIMARY KEY,           -- sha256(明文) hex64
  instance_hint TEXT NOT NULL,                    -- 绑定实例（哈希/标识，签发者登记）
  label TEXT,                                     -- 运维备注（可选）
  created_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER                           -- NULL=有效
);
CREATE INDEX report_tokens_active_idx ON report_tokens(revoked_at_ms);
