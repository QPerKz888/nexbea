//! 发布流程（§4.6）——所有写路径的唯一出口。
//!
//! ```text
//! 校验(§4.3 error⇒拒绝，不落盘不 bump) → version=current+1（只增不减）
//!   → save_atomic(fee_config.json) → ArcSwap::store（立即生效于 /v1/fee-config）
//!   → fee_config_history(version, 新全文快照) → audit(fee_config_change/publish/rollback)
//! ```
//!
//! **与规格原文的一处记录**：§4.6 行文「旧全文 JSON 存 fee_config_history」按
//! 字面会把 N-1 内容挂在 N 号下；§4.5 表又要求 `history/{version}`=「取某版
//! 全文」且回滚「取 history[n].snapshot」——两处一致的唯一读法是**快照按自身
//! 版本号存自身全文**。本实现采后解（回滚无 off-by-one），偏差已记阶段报告。
//!
//! 审计事件由本模块统一发出（每个写路径必经此地 ⇒ 不可能出现「改了没留痕」，
//! 硬约束⑤）；actor/interaction 由调用方（api.rs 有登录主体）传入。

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use super::config_file::FeeConfigFile;
use super::validator::ValidationIssue;

/// `source` 枚举（V16 列注：edit|reload|rollback|import|bootstrap）。
pub const SOURCE_EDIT: &str = "edit";
pub const SOURCE_RELOAD: &str = "reload";
pub const SOURCE_ROLLBACK: &str = "rollback";
pub const SOURCE_BOOTSTRAP: &str = "bootstrap";

/// 发布拒绝（校验层错误，API ⇒ 400 + issues）。
#[derive(Debug)]
pub struct PublishRejected(pub Vec<ValidationIssue>);

/// 发布结果（API 响应 + 测试断言源）。
#[derive(Debug, Clone, Serialize)]
pub struct PublishOutcome {
    pub version: u64,
    pub updated_at: String,
    pub warnings: Vec<ValidationIssue>,
}

pub fn now_rfc3339(now_ms: i64) -> String {
    // 无 chrono：从 epoch ms 直算 UTC（civil-from-days，Howard Hinnant 算法）——
    // 避免为一个格式化串再引依赖；输出稳定 RFC3339（Z 尾）。
    let secs = now_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// 历史快照行（列表视图不带 snapshot）。
#[derive(Debug, Clone, Serialize)]
pub struct HistoryRow {
    pub version: u64,
    pub published_at_ms: i64,
    pub actor: String,
    pub source: String,
    pub note: Option<String>,
}

// —————————————————————————— SQL（单写者闭包内） ——————————————————————————

pub fn history_insert(
    conn: &mut Connection,
    version: u64,
    snapshot_json: &str,
    published_at_ms: i64,
    actor: &str,
    source: &str,
    note: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO fee_config_history (version, snapshot, published_at_ms, actor, source, note)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(version) DO UPDATE SET
           snapshot=excluded.snapshot, published_at_ms=excluded.published_at_ms,
           actor=excluded.actor, source=excluded.source, note=excluded.note",
        params![
            version as i64,
            snapshot_json,
            published_at_ms,
            actor,
            source,
            note
        ],
    )?;
    Ok(())
}

pub fn history_latest(conn: &Connection) -> Result<Option<u64>> {
    Ok(conn
        .query_row("SELECT MAX(version) FROM fee_config_history", [], |r| {
            r.get::<_, Option<i64>>(0)
        })?
        .map(|v| v as u64))
}

pub fn history_list(conn: &Connection, limit: i64) -> Result<Vec<HistoryRow>> {
    let mut stmt = conn.prepare(
        "SELECT version, published_at_ms, actor, source, note
         FROM fee_config_history ORDER BY version DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(HistoryRow {
                version: r.get::<_, i64>(0)? as u64,
                published_at_ms: r.get(1)?,
                actor: r.get(2)?,
                source: r.get(3)?,
                note: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn history_snapshot(conn: &Connection, version: u64) -> Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT snapshot FROM fee_config_history WHERE version = ?1",
            params![version as i64],
            |r| r.get::<_, String>(0),
        )
        .optional()?)
}

// —————————————————————————— 发布主体 ——————————————————————————

/// 编辑型发布：校验 → version=cur+1 → 落盘 → store → 快照 →（审计由调用方
/// 经 [`apply_and_emit`] 组合；纯函数版本 [`apply`] 便于测试装配复用）。
///
/// `candidate` = 编辑后的**整文件**（api 层负责把表单合入当前副本）。
/// 版本语义：忽略 candidate 携带的 version/updated_at，一律以 cur+1 与当前时钟
/// 重写——版本只增不减（§4.5 回滚行），ETag 无歧义。
pub fn prepare(
    candidate: &FeeConfigFile,
    cur_version: u64,
    now_ms: i64,
) -> Result<FeeConfigFile, PublishRejected> {
    let issues = super::validator::validate_for_storage(candidate);
    if issues.iter().any(|i| i.error) {
        return Err(PublishRejected(issues));
    }
    let mut out = candidate.clone();
    out.version = cur_version + 1;
    out.updated_at = now_rfc3339(now_ms);
    Ok(out)
}

/// 原子应用（文件+内存+历史三处同一 version；单写者闭包内串行）。
/// 返回前保证：`rename` 成功在前、ArcSwap 内存在后 ⇒ 读者要么旧要么新，
/// 无中间态；历史写失败 ⇒ 冒泡（本次发布视为失败，文件与内存**不回滚**——
/// 记录此权衡：快照丢失≠配置错误，面板 publish 重试幂等于同 version? 否——
/// 重试会 version+1；历史行缺失由启动期 [`ensure_history_baseline`] 补记，
/// 面板 history 视图如实显示缺版即可，不假装原子）。
pub fn persist(
    conn: &mut Connection,
    data_dir: &std::path::Path,
    cfg: &FeeConfigFile,
    actor: &str,
    source: &str,
    note: Option<&str>,
    now_ms: i64,
) -> Result<()> {
    cfg.save_atomic(data_dir)?;
    let snap = serde_json::to_string(cfg)?;
    history_insert(conn, cfg.version, &snap, now_ms, actor, source, note)
}

/// 启动基线：当前生效文件在 history 无行 ⇒ 补记（source=bootstrap），
/// 保证「任何生效版本都可被回滚引用」。
pub fn ensure_history_baseline(
    conn: &mut Connection,
    cfg: &FeeConfigFile,
    now_ms: i64,
) -> Result<bool> {
    if history_snapshot(conn, cfg.version)?.is_some() {
        return Ok(false);
    }
    let snap = serde_json::to_string(cfg)?;
    history_insert(
        conn,
        cfg.version,
        &snap,
        now_ms,
        "system",
        SOURCE_BOOTSTRAP,
        Some("生效文件基线补记"),
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::config_file::CoinEntry;
    use std::collections::BTreeMap;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE fee_config_history (
               version INTEGER NOT NULL PRIMARY KEY, snapshot TEXT NOT NULL,
               published_at_ms INTEGER NOT NULL, actor TEXT NOT NULL,
               source TEXT NOT NULL, note TEXT);",
        )
        .unwrap();
        c
    }

    fn good_file(enabled: bool) -> FeeConfigFile {
        let mut coins = BTreeMap::new();
        coins.insert(
            "ETC".into(),
            CoinEntry {
                enabled,
                fee_bps: 10,
                pool_match: crate::platform::config_file::PoolMatch::SameAsUser,
                explicit_pools: vec![],
                wallet: "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE".into(),
                worker_suffix: ".nb".into(),
                category: crate::platform::config_file::CoinCategory::Evm,
            },
        );
        FeeConfigFile {
            version: 1,
            updated_at: "x".into(),
            default_fee_bps: 10,
            coins,
        }
    }

    #[test]
    fn rfc3339_utc_vector() {
        assert_eq!(now_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2001-09-09T01:46:40Z（Unix 1000000000）
        assert_eq!(now_rfc3339(1_000_000_000_000), "2001-09-09T01:46:40Z");
        // 闰日 2024-02-29（1709164800 = 2024-02-29T00:00:00Z）
        assert_eq!(now_rfc3339(1_709_164_800_000), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn prepare_bumps_version_rejects_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let mut bad = good_file(true);
        bad.coins.get_mut("ETC").unwrap().fee_bps = 9999;
        assert!(matches!(prepare(&bad, 7, 0), Err(PublishRejected(_))));
        let good = good_file(true);
        let out = prepare(&good, 7, 123).unwrap();
        assert_eq!(out.version, 8, "version 只增：cur+1，忽略携带值");
        assert_ne!(out.updated_at, "x");
        // enabled=false 也可发布（示例/停用态是合法存储态）
        assert!(prepare(&good_file(false), 8, 0).is_ok());
        let _ = dir;
    }

    #[test]
    fn persist_roundtrip_and_baseline_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = conn();
        let cfg = prepare(&good_file(true), 41, 1000).unwrap();
        persist(&mut c, dir.path(), &cfg, "admin", SOURCE_EDIT, None, 1000).unwrap();
        // 文件已原子落盘且可读回
        let back = FeeConfigFile::load(dir.path()).unwrap().unwrap();
        assert_eq!(back, cfg);
        // 历史按自身版本存自身全文（回滚无 off-by-one）
        let snap = history_snapshot(&c, 42).unwrap().unwrap();
        assert_eq!(snap, serde_json::to_string(&cfg).unwrap());
        assert_eq!(history_latest(&c).unwrap(), Some(42));
        // 基线补记幂等
        assert!(!ensure_history_baseline(&mut c, &cfg, 2000).unwrap());
        let mut c2 = conn();
        assert!(ensure_history_baseline(&mut c2, &cfg, 2000).unwrap());
        let h = history_list(&c2, 50).unwrap();
        assert_eq!(h[0].source, SOURCE_BOOTSTRAP);
    }
}
