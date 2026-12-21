-- V12__bans（规格 §6.2-V12，§7.2-②/⑳/㉒）：stratum 侧封禁全程可见可审计；
-- login_burst 触发点=同源 IP 15min 窗失败 ≥5（§7.2-②），到期由 scheduler GC 置 active=0。
CREATE TABLE bans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  port INTEGER,
  reason TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'auto',
  hits INTEGER NOT NULL DEFAULT 1,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER,
  active SMALLINT NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX bans_active_idx ON bans(ip, IFNULL(port,-1)) WHERE active=1;
CREATE INDEX bans_expiry_idx ON bans(expires_at_ms) WHERE active=1;
