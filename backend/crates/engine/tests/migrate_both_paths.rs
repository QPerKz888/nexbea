//! T1 `tests/migrate_both_paths.rs`（规格 §10-T1，M1.3 验收）：
//!
//! 路径 A：复制夹具 `server-snapshot/extra/db-backup/0.d1.backup`（原版库，
//!   refinery 历史 V1–V4）→ 注入合成越界 wallets 行 → 跑 V5–V17。
//! 路径 B：空库跑全部 V1–V17。
//! 断言（逐条对表 T1）：
//!   1. refinery 版本 = 17；
//!   2. servers 行数 = 8 且 `PRAGMA table_info(servers)` 无 pattern_addr/replace_addr/
//!      proxy_addr/proxy_device；
//!   3. `protocol NOT IN (0,1,3) OR mode NOT IN (0,1)` == 0 且 1688 行 protocol==3 原值保留；
//!   4. 夹具两条 ratio=0.15 ⇒ fee_bps=1500 AND enabled=0 AND note='migrated_from_ratio'；
//!   5. 注入 ratio=0.2001 / -0.5 ⇒ 迁移不中断、落库 fee_bps=2000/0、migration_notes 各含
//!      fee_bps_clamped；ratio>0 行数 == fee_row_disabled 条数；
//!   6. audit_log UPDATE/DELETE 触发 `audit_log is append-only` 中止；
//!   7. 两路径最终 schema 文本逐字节相等。
//!
//! 附加强断言（本任务核心验证）：路径 A 成功本身即证明 V1–V4 文件与
//! `0.d1.backup.refinery_schema_history` 的 **checksum（SipHasher13）逐字节兼容**——
//! refinery 0.9.2 Runner 对已应用版本做校验和比对，不一致直接报错。

mod common;

use common::{fixture_db_backup, fixtures_dir};
use rusqlite::Connection;

/// 业务 schema 全量转储。
///
/// 注：排除 `refinery_schema_history`——该表由 **refinery 库自身**建表：原版 0.8.7 写
/// `INT4`、本仓库 0.9.2 写 `int4`（库内 DDL 大小写差异，非迁移脚本内容），不属于
/// 「两路径最终 schema」的业务面；业务对象（表/索引/触发器）仍逐字节对比。
fn schema_dump(conn: &Connection) -> Vec<(String, String, String)> {
    let mut stmt = conn
        .prepare("SELECT type, name, COALESCE(sql,'') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name <> 'refinery_schema_history' ORDER BY type, name")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

fn copy_fixture() -> tempfile::TempDir {
    // 在线一致性备份 = 单文件、已 checkpoint（无 -wal/-shm 伴随文件），直接复制。
    let tmp = tempfile::tempdir().unwrap();
    std::fs::copy(fixture_db_backup(), tmp.path().join("0.d1")).unwrap();
    tmp
}

fn open(dir: &std::path::Path) -> Connection {
    let conn = Connection::open(dir.join("0.d1")).unwrap();
    nexbea::db::configure_conn(&conn).unwrap();
    // 升级路径的预置历史校验：V1–V4 checksum 必须与文件一致（refinery 在 run 时比对；
    // 这里显式断言历史在位）
    let hist: i64 = conn
        .query_row("SELECT COUNT(*) FROM refinery_schema_history", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(hist, 4, "夹具应自带 V1–V4 历史");
    conn
}

#[test]
fn path_a_original_backup_upgrades_to_v20() {
    let tmp = copy_fixture();
    let mut conn = open(tmp.path());

    // 迁移前注入合成越界行（T1：0.2001 与 -0.5；夹具 ratio 列为 REAL 且无上限约束）
    conn.execute(
        "INSERT INTO wallets (id,server_id,addr,device,pool_address,pool_protocol,ratio,created_at,updated_at)
         VALUES ('synth_hi','OaadP.26','0xhi','d','p',0,0.2001,'2024-01-01 00:00:00','2024-01-01 00:00:00')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO wallets (id,server_id,addr,device,pool_address,pool_protocol,ratio,created_at,updated_at)
         VALUES ('synth_neg','OaadP.26','0xneg','d','p',0,-0.5,'2024-01-01 00:00:00','2024-01-01 00:00:00')",
        [],
    )
    .unwrap();
    let ratio_pos_before: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wallets WHERE COALESCE(ratio,0) > 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ratio_pos_before, 3, "夹具两条 0.15 + 注入 0.2001");

    // —— 跑 V5–V20（对已有 V1–V4 历史的库；V18=auto_listeners M4.4，V19=panel_settings
    //    M4.8，V20=report_tokens 安全审查 F6）——
    let applied =
        nexbea::db::migrate::run(&mut conn).expect("路径 A 升级必须成功（含 checksum 校验）");
    assert_eq!(
        applied,
        (5..=20).collect::<Vec<u32>>(),
        "已应用版本恰为 V5–V20"
    );
    assert_eq!(nexbea::db::migrate::current_version(&conn).unwrap(), 20);

    // 2. servers 行数与四列删除
    let n_servers: i64 = conn
        .query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_servers, 8);
    let cols: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT name FROM pragma_table_info('servers')")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    for gone in ["pattern_addr", "replace_addr", "proxy_addr", "proxy_device"] {
        assert!(
            !cols.iter().any(|c| c == gone),
            "V5 后 servers 不得含 {gone}"
        );
    }

    // 3. 值域裁决 + 1688 隧道观测值保留（D14）
    let invalid: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM servers WHERE protocol NOT IN (0,1,3) OR mode NOT IN (0,1)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(invalid, 0);
    let p1688: i32 = conn
        .query_row("SELECT protocol FROM servers WHERE port = 1688", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(p1688, 3, "1688 行 protocol==3 原值保留（隧道唯一判据）");

    // 4. 夹具两条 0.15 ⇒ 1500/禁用/留痕（升级零抽水）
    let migrated: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wallets WHERE fee_bps = 1500 AND enabled = 0 AND note = 'migrated_from_ratio'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(migrated, 2);

    // 5. 合成越界钳位 + 不中断 + migration_notes
    let hi: i32 = conn
        .query_row(
            "SELECT fee_bps FROM wallets WHERE id = 'synth_hi'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let neg: i32 = conn
        .query_row(
            "SELECT fee_bps FROM wallets WHERE id = 'synth_neg'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        (hi, neg),
        (2000, 0),
        "ratio>0.2 ⇒ 2000；负值 ⇒ 0（钳位，CHECK 不中断）"
    );
    let clamped: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM migration_notes WHERE detail LIKE 'fee_bps_clamped%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(clamped, 2);
    let disabled: i64 = conn
        .query_row("SELECT COUNT(*) FROM migration_notes WHERE detail LIKE 'fee_row_disabled_needs_manual_enable%'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        disabled, ratio_pos_before,
        "ratio>0 行数 == disabled 留痕条数"
    );
    // 全部迁移行 enabled=0
    let still_enabled: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wallets WHERE note = 'migrated_from_ratio' AND enabled = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still_enabled, 0, "升级不自动恢复抽水（D19）");

    // 6. audit_log 追加式（触发器）
    conn.execute("INSERT INTO audit_log (ts_ms, interaction_id, event_type, result, severity, build_feature, app_name, app_version) VALUES (1,'i','login_success','success','low','v1','nexbea','0.1.0')", []).unwrap();
    let upd = conn.execute("UPDATE audit_log SET result='fail' WHERE id=1", []);
    assert!(
        upd.is_err()
            && upd
                .unwrap_err()
                .to_string()
                .contains("audit_log is append-only")
    );
    let del = conn.execute("DELETE FROM audit_log WHERE id=1", []);
    assert!(
        del.is_err()
            && del
                .unwrap_err()
                .to_string()
                .contains("audit_log is append-only")
    );

    // 夹具数据无损抽查：rust-config/port-config 与库内一致（8 端口、1688 pool 主备）
    let pool1688: String = conn
        .query_row(
            "SELECT pool_address FROM servers WHERE port=1688",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pool1688, "stratum+tcp://etc.f2pool.com:8008");
    let _ = fixtures_dir();
}

#[test]
fn path_b_empty_db_applies_all_19() {
    let tmp = tempfile::tempdir().unwrap();
    let conn = &mut Connection::open_in_memory().unwrap();
    nexbea::db::configure_conn(conn).unwrap();
    let applied = nexbea::db::migrate::run(conn).unwrap();
    assert_eq!(
        applied,
        (1..=20).collect::<Vec<u32>>(),
        "空库一次应用 V1..V20"
    );
    let _ = tmp;
}

#[test]
fn both_paths_final_schema_identical() {
    // 路径 B（全 17 版）
    let mut b = Connection::open_in_memory().unwrap();
    nexbea::db::configure_conn(&b).unwrap();
    nexbea::db::migrate::run(&mut b).unwrap();

    // 路径 A（备份升级）
    let tmp = copy_fixture();
    let mut a = open(tmp.path());
    nexbea::db::migrate::run(&mut a).unwrap();

    let sa = schema_dump(&a);
    let sb = schema_dump(&b);
    // 逐字节对比 sqlite_master 的 type/name/sql 全量文本
    assert_eq!(sa.len(), sb.len(), "对象数量不一致");
    for (x, y) in sa.iter().zip(sb.iter()) {
        assert_eq!(x, y, "schema 文本必须逐字节一致（type,name 定位）");
    }
}
