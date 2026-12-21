CREATE TABLE servers (
  id TEXT NOT NULL PRIMARY KEY, 
  port INTEGER NOT NULL, -- 端口
  name TEXT DEFAULT NULL, -- 名称
  currency TEXT DEFAULT NULL, -- 币种
	category TEXT DEFAULT NULL, -- 算法分类
  protocol SMALLINT DEFAULT 0, -- 协议类型 0 -> tcp 1 -> tls 2 -> rms
  limit_connections INTEGER DEFAULT 20000, -- 最大支持链接
  pool_address TEXT DEFAULT NULL, -- 代理矿池地址
  pool_address2 TEXT DEFAULT NULL, -- 备用代理矿池地址
  connect_mode SMALLINT DEFAULT 0, --- 代理协议类型
	connect_mode2 SMALLINT DEFAULT 0, -- 备用代理协议类型
	mode SMALLINT DEFAULT 0, -- 高效 0 兼容 1 矿池 2
  proxy_addr TEXT DEFAULT NULL, --- 矿池模式统一钱包
  proxy_device TEXT DEFAULT NULL, --- 矿池模式统一设备名
  pattern_addr TEXT DEFAULT NULL, --- 矿池模式统一设备名
  replace_addr TEXT DEFAULT NULL, --- 矿池模式统一设备名
	status SMALLINT DEFAULT 0,
	error TEXT DEFAULT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX servers_port_idx ON servers(port);

CREATE TABLE wallets (
  id TEXT NOT NULL PRIMARY KEY, 
  server_id TEXT NOT NULL, -- 关联服务ID
  addr TEXT NOT NULL, -- 钱包地址
  device TEXT NOT NULL, -- 设备名称
  pool_address TEXT NOT NULL, -- 矿池地址
  pool_protocol SMALLINT DEFAULT 0, -- 矿池协议
  ratio REAL DEFAULT 0.1, --- 手续费比例
	status SMALLINT DEFAULT 0,
	error TEXT DEFAULT NULL,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE INDEX wallets_server_id_idx ON wallets(server_id);

CREATE TABLE certs (
	id TEXT NOT NULL PRIMARY KEY,
	pem TEXT DEFAULT NULL,
	key TEXT DEFAULT NULL,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE stats (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	online INTEGER DEFAULT 0,
	offline INTEGER DEFAULT 0,
	delay INTEGER DEFAULT 0,
	time DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);