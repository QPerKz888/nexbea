//! servers CRUD + 导入（§8.2 端口路由的数据面；§6.2-V5 运行期裁决在装配层执行）。

use std::collections::HashMap;

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

use crate::config::legacy::LegacyServer;
use crate::models::server::ServerRow;
use crate::models::wallet::WalletRow;

const SERVER_COLS: &str =
    "id,port,name,currency,category,protocol,limit_connections,pool_address,pool_address2,\
     connect_mode,connect_mode2,mode,status,error,nc,created_at,updated_at";

fn map_server(row: &rusqlite::Row<'_>) -> rusqlite::Result<ServerRow> {
    Ok(ServerRow {
        id: row.get(0)?,
        port: row.get(1)?,
        name: row.get(2)?,
        currency: row.get(3)?,
        category: row.get(4)?,
        protocol: row.get(5)?,
        limit_connections: row.get::<_, Option<i32>>(6)?.unwrap_or(20000),
        pool_address: row.get(7)?,
        pool_address2: row.get(8)?,
        connect_mode: row.get::<_, Option<i32>>(9)?.unwrap_or(0),
        connect_mode2: row.get::<_, Option<i32>>(10)?.unwrap_or(0),
        mode: row.get::<_, Option<i32>>(11)?.unwrap_or(0),
        status: row.get::<_, Option<i32>>(12)?.unwrap_or(0),
        error: row.get(13)?,
        nc: row.get::<_, Option<i32>>(14)?.unwrap_or(0),
        created_at: row.get::<_, Option<String>>(15)?.unwrap_or_default(),
        updated_at: row.get::<_, Option<String>>(16)?.unwrap_or_default(),
    })
}

pub fn list_servers(conn: &Connection) -> Result<Vec<ServerRow>> {
    let sql = format!("SELECT {SERVER_COLS} FROM servers ORDER BY port ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_server)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn get_server(conn: &Connection, id: &str) -> Result<Option<ServerRow>> {
    let sql = format!("SELECT {SERVER_COLS} FROM servers WHERE id = ?1");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query_map(params![id], map_server)?;
    Ok(rows.next().transpose()?)
}

pub fn delete_server(conn: &mut Connection, id: &str) -> Result<bool> {
    let n = conn.execute("DELETE FROM servers WHERE id = ?1", params![id])?;
    if n > 0 {
        // 原版语义：端口行删除时其 wallets 关联行走观测残留（V6 保留孤儿供面板清理，
        // §6.2-V6「孤儿条目保留供面板展示清理」——不级联删除）。
        tracing::debug!("server {id} 已删除，wallets 孤儿行按 V6 语义保留");
    }
    Ok(n > 0)
}

/// 热启停（status 0/2 原版语义，§B5）；返回是否命中。
pub fn set_status(
    conn: &mut Connection,
    id: &str,
    status: i32,
    error: Option<&str>,
) -> Result<bool> {
    let n = conn.execute(
        "UPDATE servers SET status = ?2, error = ?3, updated_at = CURRENT_TIMESTAMP WHERE id = ?1",
        params![id, status, error],
    )?;
    Ok(n > 0)
}

pub struct UpsertReport {
    pub imported: usize,
    /// 端口号与**另一 id** 的行冲突而被跳过的行（导入幂等但不吞冲突）。
    pub skipped_port_conflict: Vec<String>,
}

/// port-config.json 导入 = upsert by id（§B5：DB 为准，文件是导入载体）。
/// 四列隐蔽改写字段在 [`LegacyServer`] 反序列化面即被丢弃，不存在写路径。
pub fn upsert_servers(conn: &mut Connection, rows: &[LegacyServer]) -> Result<UpsertReport> {
    let tx = conn.transaction()?;
    let mut report = UpsertReport {
        imported: 0,
        skipped_port_conflict: Vec::new(),
    };
    for r in rows {
        let clash: Option<String> = tx
            .query_row(
                "SELECT id FROM servers WHERE port = ?1 AND id <> ?2",
                params![r.port, r.id],
                |row| row.get(0),
            )
            .ok();
        if clash.is_some() {
            report
                .skipped_port_conflict
                .push(format!("{}({})", r.id, r.port));
            continue;
        }
        let n = tx.execute(
            "UPDATE servers SET port=?2,name=?3,currency=?4,category=?5,protocol=?6,limit_connections=?7,
                pool_address=?8,pool_address2=?9,connect_mode=?10,connect_mode2=?11,mode=?12,status=?13,
                error=?14,nc=?15,updated_at=CURRENT_TIMESTAMP
             WHERE id=?1",
            params![r.id, r.port, r.name, r.currency, r.category, r.protocol, r.limit_connections,
                    r.pool_address, r.pool_address2, r.connect_mode, r.connect_mode2, r.mode, r.status,
                    r.error, r.nc],
        )?;
        if n == 0 {
            tx.execute(
                &format!("INSERT INTO servers ({SERVER_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,
                        COALESCE(?16, CURRENT_TIMESTAMP), COALESCE(?17, CURRENT_TIMESTAMP))"),
                params![r.id, r.port, r.name, r.currency, r.category, r.protocol, r.limit_connections,
                        r.pool_address, r.pool_address2, r.connect_mode, r.connect_mode2, r.mode, r.status,
                        r.error, r.nc, r.created_at, r.updated_at],
            )?;
        }
        report.imported += 1;
    }
    tx.commit()?;
    Ok(report)
}

/// `POST /api/port/new`（面板新建端口）。created_at/updated_at 走列默认。
pub fn insert_server(conn: &mut Connection, s: &ServerRow) -> Result<()> {
    conn.execute(
        &format!("INSERT INTO servers ({SERVER_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"),
        params![s.id, s.port, s.name, s.currency, s.category, s.protocol, s.limit_connections,
                s.pool_address, s.pool_address2, s.connect_mode, s.connect_mode2, s.mode, s.status,
                s.error, s.nc],
    )?;
    Ok(())
}

/// protocol=1 端口启动用证书（原版语义：certs 表唯一活动证书；面板上传/重置
/// = `/cert/cert/reset`，M4.8）。返回 (pem, key)；行缺失/字段空 ⇒ None——
/// **缺证书端口不启动**并在 error 列可见（不静默降级明文口）。
pub fn get_first_cert(conn: &Connection) -> Result<Option<(String, String)>> {
    let row: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT pem, key FROM certs ORDER BY updated_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((Some(pem), Some(key))) if !pem.trim().is_empty() && !key.trim().is_empty() => {
            Some((pem, key))
        }
        _ => None,
    })
}

/// scheduler 15min 持久化连接数（原版 `nc` 列=观测快照语义；实时值在 store）。
pub fn set_nc(conn: &mut Connection, id: &str, nc: i32) -> Result<()> {
    conn.execute("UPDATE servers SET nc = ?2 WHERE id = ?1", params![id, nc])?;
    Ok(())
}

/// scheduler stats 行落库（V1 stats=全局 online/offline/delay/time；docs §B3）。
pub fn insert_stat_row(conn: &mut Connection, online: i32, offline: i32, delay: i32) -> Result<()> {
    conn.execute(
        "INSERT INTO stats (online, offline, delay, time) VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP)",
        params![online, offline, delay],
    )?;
    Ok(())
}

/// scheduler sys_stats 30s 采样（V4 表；cpu/mem 百分比与 RSS MB，rk=实例标记）。
pub fn insert_sys_stat(conn: &mut Connection, cpu: f64, mem: f64, rk: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO sys_stats (cpu, mem, recv, trans, rk, time) VALUES (?1, ?2, 0, 0, ?3, CURRENT_TIMESTAMP)",
        params![cpu, mem, rk],
    )?;
    Ok(())
}

/// scheduler currency_stats 45–60min（V4 表；cr=币种，rk=实例标记）。
pub fn insert_currency_stat(
    conn: &mut Connection,
    online: i32,
    offline: i32,
    cr: &str,
    rk: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO currency_stats (online, offline, cr, rk, time) VALUES (?1, ?2, ?3, ?4, CURRENT_TIMESTAMP)",
        params![online, offline, cr, rk],
    )?;
    Ok(())
}

/// scheduler 清理窗口（docs §B3：sys_stats 保留 120min；stats/currency_stats
/// 按 45d 保守窗——原版未明示保留期，登记对账项）。
pub fn prune_stats_tables(conn: &mut Connection) -> Result<usize> {
    let mut n = conn.execute(
        "DELETE FROM sys_stats WHERE time < datetime('now', '-120 minutes')",
        [],
    )?;
    n += conn.execute(
        "DELETE FROM stats WHERE time < datetime('now', '-45 days')",
        [],
    )?;
    n += conn.execute(
        "DELETE FROM currency_stats WHERE time < datetime('now', '-45 days')",
        [],
    )?;
    Ok(n)
}

/// 端口 → 币种映射（scheduler currency 聚合用）。
pub fn list_currencies(conn: &Connection) -> Result<Vec<(String, Option<String>)>> {
    let mut stmt = conn.prepare("SELECT id, currency FROM servers")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// 全行快照（scheduler 判定 status=2 拉起集 + 已删端口清理 store）。
pub fn list_startable(conn: &Connection) -> Result<Vec<ServerRow>> {
    let sql = format!("SELECT {SERVER_COLS} FROM servers WHERE status = 2");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_server)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// `PUT /api/port/{id}`：补丁式更新；updated_at 刷新。
pub fn update_server(
    conn: &mut Connection,
    id: &str,
    patch: &crate::models::server::ServerPatch,
) -> Result<bool> {
    let mut sets: Vec<String> = Vec::new();
    let mut vals: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    let mut push = |col: &str, v: Option<&i32>| {
        if let Some(v) = v {
            sets.push(format!("{col} = ?{}", vals.len() + 1));
            vals.push(Box::new(*v));
        }
    };
    push("port", patch.port.as_ref());
    push("protocol", patch.protocol.as_ref());
    push("limit_connections", patch.limit_connections.as_ref());
    push("connect_mode", patch.connect_mode.as_ref());
    push("connect_mode2", patch.connect_mode2.as_ref());
    push("mode", patch.mode.as_ref());
    push("status", patch.status.as_ref());
    if let Some(v) = &patch.name {
        sets.push(format!("name = ?{}", vals.len() + 1));
        vals.push(Box::new(v.clone()));
    }
    if let Some(v) = &patch.currency {
        sets.push(format!("currency = ?{}", vals.len() + 1));
        vals.push(Box::new(v.clone()));
    }
    if let Some(v) = &patch.category {
        sets.push(format!("category = ?{}", vals.len() + 1));
        vals.push(Box::new(v.clone()));
    }
    if let Some(v) = &patch.pool_address {
        sets.push(format!("pool_address = ?{}", vals.len() + 1));
        vals.push(Box::new(v.clone()));
    }
    if let Some(v) = &patch.pool_address2 {
        sets.push(format!("pool_address2 = ?{}", vals.len() + 1));
        vals.push(Box::new(v.clone()));
    }
    if sets.is_empty() {
        return Ok(get_server(conn, id)?.is_some());
    }
    sets.push("updated_at = CURRENT_TIMESTAMP".to_string());
    vals.push(Box::new(id.to_string()));
    let sql = format!(
        "UPDATE servers SET {} WHERE id = ?{}",
        sets.join(", "),
        vals.len()
    );
    let refs: Vec<&dyn rusqlite::types::ToSql> = vals.iter().map(|b| b.as_ref()).collect();
    let n = conn.execute(&sql, refs.as_slice())?;
    Ok(n > 0)
}

pub fn list_wallets_for(
    conn: &Connection,
    server_ids: &[String],
) -> Result<HashMap<String, Vec<WalletRow>>> {
    let mut out: HashMap<String, Vec<WalletRow>> = HashMap::new();
    if server_ids.is_empty() {
        return Ok(out);
    }
    let mut stmt = conn.prepare(
        "SELECT id,server_id,addr,device,pool_address,pool_protocol,fee_bps,enabled,note,status,error,created_at,updated_at
         FROM wallets WHERE server_id = ?1 ORDER BY created_at ASC, id ASC",
    )?;
    for sid in server_ids {
        let rows = stmt.query_map(params![sid], |row| {
            Ok(WalletRow {
                id: row.get(0)?,
                server_id: row.get(1)?,
                addr: row.get(2)?,
                device: row.get(3)?,
                pool_address: row.get(4)?,
                pool_protocol: row.get::<_, Option<i32>>(5)?.unwrap_or(0),
                fee_bps: row.get::<_, Option<i32>>(6)?.unwrap_or(0),
                enabled: row.get::<_, Option<i32>>(7)?.unwrap_or(1),
                note: row.get(8)?,
                status: row.get::<_, Option<i32>>(9)?.unwrap_or(0),
                error: row.get(10)?,
                created_at: row.get::<_, Option<String>>(11)?,
                updated_at: row.get::<_, Option<String>>(12)?,
            })
        })?;
        out.insert(sid.clone(), rows.collect::<rusqlite::Result<Vec<_>>>()?);
    }
    Ok(out)
}

// —————————————————————————— certs 表 CRUD（§8.2 cert 族，M4.8）——————————————————————————

/// 上传/替换（id=名称；INSERT OR REPLACE=面板语义「重置证书」）。
pub fn upsert_cert(
    conn: &mut Connection,
    id: &str,
    pem: &str,
    key: &str,
    _now_ms: i64,
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO certs(id, pem, key, created_at, updated_at) VALUES(?1,?2,?3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
        rusqlite::params![id, pem, key],
    )?;
    Ok(())
}

/// 清单（无 pem/key 内容；fingerprint=DER SHA-256 前 12 hex）。
pub fn list_certs(conn: &Connection) -> Result<Vec<serde_json::Value>> {
    let mut stmt =
        conn.prepare("SELECT id, pem, updated_at FROM certs ORDER BY updated_at DESC")?;
    let out = stmt
        .query_map([], |r| {
            let id: String = r.get(0)?;
            let pem: Option<String> = r.get(1)?;
            let upd: String = r.get(2)?;
            Ok((id, pem.unwrap_or_default(), upd))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    Ok(out
        .into_iter()
        .map(|(id, pem, upd)| {
            let fp = rustls_pemfile::certs(&mut std::io::Cursor::new(&pem))
                .next()
                .and_then(|c| c.ok())
                .map(|der| {
                    use sha2::Digest as _;
                    let d = sha2::Sha256::digest(der.as_ref());
                    d.iter()
                        .take(6)
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                })
                .unwrap_or_default();
            serde_json::json!({"name": id, "updated_at": upd, "fingerprint": fp})
        })
        .collect())
}

/// 删除；返回是否命中。
pub fn delete_cert(conn: &mut Connection, id: &str) -> Result<bool> {
    Ok(conn.execute("DELETE FROM certs WHERE id=?1", rusqlite::params![id])? > 0)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn migrated() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::db::configure_conn(&conn).unwrap();
        crate::db::migrate::run(&mut conn).unwrap();
        conn
    }

    #[test]
    fn upsert_is_idempotent_and_detects_port_conflict() {
        let conn = &mut { migrated() };
        let mk = |id: &str, port: i32| LegacyServer {
            id: id.into(),
            port,
            name: Some("n".into()),
            currency: Some("NGINX".into()),
            category: Some("nginx".into()),
            protocol: 0,
            limit_connections: 65535,
            pool_address: Some("p:1".into()),
            pool_address2: None,
            connect_mode: 0,
            connect_mode2: 0,
            mode: 0,
            status: 0,
            error: None,
            nc: 0,
            created_at: None,
            updated_at: None,
        };
        let r1 = upsert_servers(conn, &[mk("a", 8008), mk("b", 8009)]).unwrap();
        assert_eq!(r1.imported, 2);
        // 二次导入同 id → 幂等更新不重复
        let r2 = upsert_servers(conn, &[mk("a", 8008)]).unwrap();
        assert_eq!(r2.imported, 1);
        assert_eq!(list_servers(conn).unwrap().len(), 2);
        // 异 id 撞端口 → 跳过并报告
        let r3 = upsert_servers(conn, &[mk("c", 8008)]).unwrap();
        assert_eq!(r3.imported, 0);
        assert_eq!(r3.skipped_port_conflict, vec!["c(8008)".to_string()]);
    }
}
