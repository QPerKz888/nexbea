-- V10__login_attempts（规格 §6.2-V10）：防爆破计数挂账号（OWASP Auth_CS:269）。
CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_ms INTEGER NOT NULL,
  username TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  outcome TEXT NOT NULL,
  captcha_required SMALLINT NOT NULL DEFAULT 0,
  user_agent TEXT
);
CREATE INDEX login_attempts_uname_ts_idx ON login_attempts(username, ts_ms);
CREATE INDEX login_attempts_ip_ts_idx ON login_attempts(source_ip, ts_ms);
