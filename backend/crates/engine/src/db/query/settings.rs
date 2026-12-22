//! `panel_settings` KV（V19；§8.2 web/tls 保名族的持久面）。
//! 约定见 V19 注释：面板显式操作 > proxy.toml/legacy（最近意图优先）。

use anyhow::Result;
use rusqlite::{params, Connection};

pub fn get(conn: &Connection, key: &str) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM panel_settings WHERE key=?1",
            params![key],
            |r| r.get(0),
        )
        .ok())
}

pub fn put(conn: &mut Connection, key: &str, value: &str, now_ms: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO panel_settings(key, value, updated_at_ms) VALUES(?1,?2,?3)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at_ms=excluded.updated_at_ms",
        params![key, value, now_ms],
    )?;
    Ok(())
}

/// web TLS 有效位：DB 覆盖 ?? 配置值。
pub fn web_tls_effective(conn: &Connection, config_default: bool) -> Result<bool> {
    Ok(match get(conn, "web_tls")?.as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => config_default,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_overrides_and_precedence() {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::configure_conn(&c).unwrap();
        crate::db::migrate::run(&mut c).unwrap();
        assert_eq!(get(&c, "web_tls").unwrap(), None);
        assert!(!web_tls_effective(&c, false).unwrap());
        assert!(web_tls_effective(&c, true).unwrap());
        put(&mut c, "web_tls", "1", 1).unwrap();
        assert!(web_tls_effective(&c, false).unwrap(), "DB 覆盖配置默认开");
        put(&mut c, "web_tls", "0", 2).unwrap();
        assert!(!web_tls_effective(&c, true).unwrap(), "DB 覆盖配置默认关");
    }
}
