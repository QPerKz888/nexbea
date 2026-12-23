//! T13 `tests/audit_append_only.rs`（规格 §10-T13 子集，M1.5 验收）：
//! - 审计事件经 AuditHandle 通道 → writer → 单写者落库（login_success 可见）；
//! - `audit_log` 的 UPDATE/DELETE 被 V9 触发器中止，错误消息 `audit_log is append-only`；
//! - `migration_notes`（非审计表）允许 UPDATE surfaced 标记（V6 语义不误伤）；
//! - redact 后的 diff 落库不含敏感值（§7.6 集成面；算法面见 audit::diff 单测）。

mod common;

use common::TestApp;
use nexbea::audit::{AuditEvent, EventType, ResultKind};

#[tokio::test]
async fn audit_rows_land_and_update_delete_are_blocked() {
    let app = TestApp::new().await;

    // 经通道写一条审计（writer → db 单写者）
    let e = AuditEvent::new(
        1_700_000_000_000,
        "inter-test-1",
        EventType::LoginSuccess,
        ResultKind::Success,
    );
    app.state.audit.emit(e).await;
    app.wait_for_audit_count("login_success", 1).await;

    // UPDATE / DELETE 必须被触发器中止
    let upd = app
        .state
        .db
        .send(|conn| {
            Ok(conn
                .execute("UPDATE audit_log SET result='fail' WHERE id=1", [])
                .err()
                .map(|e| e.to_string()))
        })
        .await
        .unwrap();
    assert!(upd.is_some(), "UPDATE 必须失败");
    assert!(
        upd.unwrap().contains("audit_log is append-only"),
        "中止消息（T1）"
    );

    let del = app
        .state
        .db
        .send(|conn| {
            Ok(conn
                .execute("DELETE FROM audit_log WHERE id=1", [])
                .err()
                .map(|e| e.to_string()))
        })
        .await
        .unwrap();
    assert!(del.is_some() && del.unwrap().contains("audit_log is append-only"));

    // migration_notes 不在触发器保护面（V6 首启上抛要改 surfaced）
    let note_ok = app
        .state
        .db
        .send(|conn| {
            conn.execute(
                "INSERT INTO migration_notes (migration, detail) VALUES ('test','x')",
                [],
            )?;
            let n = conn.execute(
                "UPDATE migration_notes SET surfaced=1 WHERE migration='test'",
                [],
            )?;
            Ok(n)
        })
        .await
        .unwrap();
    assert_eq!(note_ok, 1);
}

#[tokio::test]
async fn diff_is_stored_redacted() {
    let app = TestApp::new().await;
    let diff = nexbea::audit::diff::redacted_json(&serde_json::json!({
        "new_rate": 1500, "password": "hunter2", "confirm_text": "我确认对本端口矿工启用 1500 bps 费率"
    }));
    let mut e = AuditEvent::new(
        1_700_000_000_001,
        "inter-test-2",
        EventType::WalletUpdate,
        ResultKind::Success,
    );
    e.diff_after = Some(diff);
    app.state.audit.emit(e).await;
    app.wait_for_audit_count("wallet_update", 1).await;

    let stored = app
        .state
        .db
        .send(|conn| {
            Ok::<Option<String>, anyhow::Error>(
                conn.query_row(
                    "SELECT diff_after FROM audit_log WHERE event_type='wallet_update'",
                    [],
                    |r| r.get(0),
                )
                .ok(),
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert!(stored.contains("1500"));
    assert!(
        stored.contains("我确认对本端口矿工启用 1500 bps 费率"),
        "确认句原文入审计（D13-E1）"
    );
    assert!(!stored.contains("hunter2"), "敏感键值不得落盘");
    assert!(stored.contains("[redacted]"));
}
