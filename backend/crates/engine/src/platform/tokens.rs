//! 注册制 `report_token`（§4.7：platform 面板签发、绑定实例哈希，v2 engine
//! 上报 `/v1/fee-report` 的基础准入=防灌数据；安全审查 F6 修复）。
//!
//! 形态裁决（如实登记）：
//! - 明文 token 仅在**签发响应**中出现一次；库内只存 SHA-256 hex（拖库不可
//!   反用）；
//! - **注册表为空 ⇒ 不启用准入**——§4.7 前段语义保持：「上报不签名时视为
//!   不可信遥测（面板标注 source）」，未注册的匿名上报仍按 `engine_id=anon`
//!   入账供对账参考；一旦运营开始签发（注册表非空），未带/带错 token 的
//!   上报即 401 拒收（fail-closed，杜绝「半启用半灌数据」的中间态）；
//! - token 有效 ⇒ 台账行 `engine_id`=绑定的 instance_hint（不再 anon，
//!   对账可指认来源实例）。

use anyhow::Result;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

/// 明文 token 形态：32B 随机 ⇒ base64url（43 字符，无 padding）。
pub fn new_plain_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, buf)
}

/// 入库哈希（SHA-256 hex64）。
pub fn hash_token(plain: &str) -> String {
    let mut h = Sha256::new();
    h.update(plain.as_bytes());
    h.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

/// 签发（重复明文概率=2^-256 级，PK 冲突直接冒泡由调用方 500）。
pub fn issue(
    conn: &mut Connection,
    instance_hint: &str,
    label: Option<&str>,
    now_ms: i64,
) -> Result<(String, String)> {
    let plain = new_plain_token();
    let hash = hash_token(&plain);
    conn.execute(
        "INSERT INTO report_tokens (token_hash, instance_hint, label, created_at_ms, revoked_at_ms)
         VALUES (?1, ?2, ?3, ?4, NULL)",
        params![hash, instance_hint, label, now_ms],
    )?;
    Ok((plain, hash))
}

/// 校验：明文有效（存在且未吊销）⇒ 返回绑定的 instance_hint。
pub fn verify(conn: &Connection, plain: &str) -> Result<Option<String>> {
    let hash = hash_token(plain);
    let out: Option<String> = conn
        .query_row(
            "SELECT instance_hint FROM report_tokens WHERE token_hash = ?1 AND revoked_at_ms IS NULL",
            params![hash],
            |r| r.get(0),
        )
        .ok();
    Ok(out)
}

/// 注册表是否已有**有效** token（非空 ⇒ /v1/fee-report 准入生效）。
pub fn has_active(conn: &Connection) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM report_tokens WHERE revoked_at_ms IS NULL",
        [],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// 面板列表（不含明文；只出 hash 前 8 位指纹）。
pub fn list(conn: &Connection) -> Result<Vec<serde_json::Value>> {
    let mut stmt = conn.prepare(
        "SELECT token_hash, instance_hint, label, created_at_ms, revoked_at_ms
         FROM report_tokens ORDER BY created_at_ms DESC LIMIT 200",
    )?;
    let out = stmt
        .query_map([], |r| {
            let hash: String = r.get(0)?;
            Ok(serde_json::json!({
                "hash8": hash.chars().take(8).collect::<String>(),
                "instance_hint": r.get::<_, String>(1)?,
                "label": r.get::<_, Option<String>>(2)?,
                "created_at_ms": r.get::<_, i64>(3)?,
                "revoked_at_ms": r.get::<_, Option<i64>>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(out)
}

/// 吊销（按 hash8 前缀唯一命中；多义/未命中 ⇒ false，调用方 404/400）。
pub fn revoke(conn: &mut Connection, hash8: &str, now_ms: i64) -> Result<bool> {
    if hash8.len() < 8 || !hash8.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let n = conn.execute(
        "UPDATE report_tokens SET revoked_at_ms = ?2
         WHERE token_hash LIKE ?1 AND revoked_at_ms IS NULL",
        params![format!("{}%", hash8.to_ascii_lowercase()), now_ms],
    )?;
    Ok(n >= 1)
}
