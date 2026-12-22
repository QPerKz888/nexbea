-- V19__panel_settings（§8.2 web/tls 保名族 + M4.8）：面板运行态 KV。
-- 引擎从不回写 proxy.toml（全工程一致策略）；需要「面板可改且跨重启保留」
-- 的开关落这张表（现载：web_tls；后续 webhook_url 亦可复用）。
-- 优先级：本表值 > proxy.toml/legacy 配置值（面板显式操作=最近意图）。
CREATE TABLE panel_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
