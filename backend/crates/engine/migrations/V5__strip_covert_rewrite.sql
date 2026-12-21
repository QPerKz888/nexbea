-- V5__strip_covert_rewrite（规格 §6.2-V5）：删除四个隐蔽改写列（重建表法）。
-- 2=rms(废)⇒0；mode=2(矿池统一钱包,废)⇒0；protocol=3(nginx 隧道监听)为观测值 ⇒ 原值保留（D14）。
ALTER TABLE servers RENAME TO servers_pre_v5;
CREATE TABLE servers (
  id TEXT NOT NULL PRIMARY KEY,
  port INTEGER NOT NULL,
  name TEXT DEFAULT NULL,
  currency TEXT DEFAULT NULL,
  category TEXT DEFAULT NULL,
  protocol SMALLINT DEFAULT 0,
  limit_connections INTEGER DEFAULT 20000,
  pool_address TEXT DEFAULT NULL,
  pool_address2 TEXT DEFAULT NULL,
  connect_mode SMALLINT DEFAULT 0,
  connect_mode2 SMALLINT DEFAULT 0,
  mode SMALLINT DEFAULT 0,
  status SMALLINT DEFAULT 0,
  error TEXT DEFAULT NULL,
  nc SMALLINT DEFAULT 0,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
  updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
);
INSERT INTO servers (id,port,name,currency,category,protocol,limit_connections,pool_address,pool_address2,
                     connect_mode,connect_mode2,mode,status,error,nc,created_at,updated_at)
SELECT id,port,name,currency,category,
       CASE WHEN protocol=2 THEN 0 ELSE protocol END,
       limit_connections,pool_address,pool_address2,connect_mode,connect_mode2,
       CASE WHEN mode=2 THEN 0 ELSE mode END,
       status,error,nc,created_at,updated_at
FROM servers_pre_v5;
DROP TABLE servers_pre_v5;
CREATE UNIQUE INDEX servers_port_idx ON servers(port);
