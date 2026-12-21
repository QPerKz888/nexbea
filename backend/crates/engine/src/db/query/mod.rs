//! SQL 查询实现（每表域一个文件；全部签名 `(&Connection/&mut Connection, ...)`，
//! 由单写者线程执行——见 db::mod 边界注释）。

pub mod audit;
pub mod bans;
pub mod login;
pub mod servers;
pub mod users;
pub mod wallets;

use rusqlite::Row;

/// DATETIME 列以 TEXT 存储；统一读取为 String（原版文本形态如
/// `2024-02-28 00:02:47.051567802` 原样保留，对账友好）。
pub fn text_or_now(row: &Row<'_>, idx: usize) -> rusqlite::Result<String> {
    let v: Option<String> = row.get(idx)?;
    Ok(v.unwrap_or_default())
}
