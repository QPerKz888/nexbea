-- V18__auto_listeners（规格 §5.1/§8.3 auto 组；表恒存在，仅 platform 读写）。
-- 语义（施工决策登记于阶段报告）：proxy.toml [[auto_listener]] 是**声明源**，
-- 启动时逐条 INSERT OR IGNORE 播种进本表；此后**面板 CRUD 以本表为运行时真源**
-- （引擎从不静默回写操作者的 proxy.toml——与 [platform] signing_key 临时密钥
-- 策略同源决策，M4.2）。desired_enabled 持久化面板启停意图，重启自动恢复。
CREATE TABLE auto_listeners (
  id TEXT PRIMARY KEY,
  bind TEXT NOT NULL,
  transport TEXT NOT NULL DEFAULT 'tcp',          -- tcp | wss（§5.1/§5.4）
  default_coin TEXT,
  fee_bps INTEGER NOT NULL DEFAULT 30,            -- 托管服务费档位（§5.5；0=纯转发）
  fee_wallet TEXT,
  max_connections INTEGER NOT NULL DEFAULT 65535,
  desired_enabled SMALLINT NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'stopped',          -- stopped|listening|failed（面板可见）
  last_error TEXT,
  updated_at_ms INTEGER NOT NULL
);
