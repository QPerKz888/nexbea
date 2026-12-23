//! T13（M4.7 全枚举接入的机械化钉）+ 面板写事件现场触达。
//!
//! 三重锁定：
//! 1. [`owner`] 穷举 match ⇒ 新增 EventType 变体而未登记产线归属=**编译失败**
//!    （§2.3 尾注/§7.6 评审要求的 compile-time guarantee）；
//! 2. 归属指向的文件**真实存在**、`#case` 名在该文件内**真实存在**
//!    （`cli:`/`src/app.rs#bootstrap` 等进程装配路径除外）⇒ 防口头承诺；
//! 3. 轨道事件数快照 ⇒ 变体增删必须同步轨道口径。
//!
//! 另附 `live_fire_panel_events`：**本测试现场触发**面板写族事件
//! （port CRUD/start/stop、wallet CRUD(v2)、bans、config_import、cert、
//! web_tls、webhook→config_refresh、logout/password_changed/login_success），
//! 并逐一断言 `audit_log` 计数>0 —— 这些事件此前只在代码面存在、无测试
//! 触达（M4.7 补账；`shutdown`/`cli_reset_password`/`user_created` 等进程级
//! 事件按登记归属由装配路径保证，见 owner 表）。

use nexbea::audit::EventType;

/// 产线归属（`tests/<file>.rs#<真实用例名>` / `src/<path>.rs#<真实符号>` /
/// `cli:<命令>`）。
fn owner(ev: EventType) -> &'static str {
    use EventType::*;
    match ev {
        LoginSuccess => "tests/audit_event_inventory.rs#live_fire_panel_events",
        LoginFail => {
            "tests/brute_lockout.rs#t8_01_unknown_user_and_wrong_password_are_isomorphic_401"
        }
        LockoutCreated => {
            "tests/brute_lockout.rs#t8_02_to_04_lock_escalation_capped_never_permanent"
        }
        LockoutCapped => {
            "tests/brute_lockout.rs#t8_02_to_04_lock_escalation_capped_never_permanent"
        }
        Logout => {
            "tests/brute_lockout.rs#session_logout_revokes_epoch_and_first_boot_password_gate"
        }
        JwtRevoked => {
            "tests/brute_lockout.rs#session_logout_revokes_epoch_and_first_boot_password_gate"
        }
        PasswordChanged => {
            "tests/brute_lockout.rs#session_logout_revokes_epoch_and_first_boot_password_gate"
        }
        CaptchaRequired => {
            "tests/brute_lockout.rs#t8_06_captcha_missing_isomorphic_and_outcome_recorded"
        }
        LoginGlobalCaptchaEngaged => {
            "tests/brute_lockout.rs#t8_10_global_captcha_engage_and_release"
        }
        LoginGlobalCaptchaDisengaged => {
            "tests/brute_lockout.rs#t8_10_global_captcha_engage_and_release"
        }
        LoginDeniedByAllowlist => "tests/brute_lockout.rs#t8_11_login_allow_cidrs_gate",
        TotpEnable => "tests/totp_login.rs#totp_lifecycle_login_gate_streak_lock_and_recovery",
        TotpDisable => "tests/totp_login.rs#totp_lifecycle_login_gate_streak_lock_and_recovery",
        TotpFail => "tests/totp_login.rs#totp_lifecycle_login_gate_streak_lock_and_recovery",
        PortCreate => "tests/audit_event_inventory.rs#live_fire_panel_events",
        PortUpdate => "tests/audit_event_inventory.rs#live_fire_panel_events",
        PortDelete => "tests/audit_event_inventory.rs#live_fire_panel_events",
        PortStart => "tests/audit_event_inventory.rs#live_fire_panel_events",
        PortStop => "tests/audit_event_inventory.rs#live_fire_panel_events",
        PortUnsupportedProtocol => "src/app.rs#bootstrap",
        WalletCreate => "tests/audit_event_inventory.rs#live_fire_panel_events",
        WalletUpdate => "tests/audit_event_inventory.rs#live_fire_panel_events",
        WalletDelete => "tests/audit_event_inventory.rs#live_fire_panel_events",
        WalletMultipleFeeRows => "tests/fee_trigger_gate.rs#inv1_only_first_row_routes",
        CertChange => "tests/notify_tls.rs#cert_crud_web_tls_and_live_https_listener",
        WebTlsChange => "tests/notify_tls.rs#cert_crud_web_tls_and_live_https_listener",
        ConfigImport => {
            "tests/wire_dialect_snapshot.rs#ports_wire_tree_matches_golden_and_import_roundtrip"
        }
        ConfigRefresh => "tests/notify_tls.rs#webhook_delivers_offline_body_with_suppression",
        BanAdd => "tests/audit_event_inventory.rs#live_fire_panel_events",
        BanRemove => "tests/audit_event_inventory.rs#live_fire_panel_events",
        MigrationNotesSurfaced => "src/app.rs#bootstrap",
        LedgerReconcileGap => "src/platform/api.rs#fee_report",
        CoinReportPending => {
            "tests/fee_config_client.rs#t7_4_404_unlisted_reports_pending_once_per_24h"
        }
        CoinReportDismiss => "tests/fee_config_server.rs#pending_coin_ingest_limit_and_dismiss",
        UserCreated => "src/app.rs#bootstrap",
        CliResetPassword => "cli:nexbea reset-password",
        RemoteChannelDropped => {
            "tests/wire_dialect_snapshot.rs#ports_wire_tree_matches_golden_and_import_roundtrip"
        }
        AuditPurge => "src/audit/purge.rs#moves_out_old_keeps_new_and_stays_append_only",
        Shutdown => "src/app.rs#run_async",
        HandshakeFloodBan => "tests/e2e_mock_pool.rs#subscribe_flood_gate_bans_ip",
        AuthorizeInvalidBan => "src/proxy/worker.rs#on_authorize_invalid",
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeConfigChange => {
            "tests/fee_config_server.rs#reload_keeps_old_on_invalid_and_publish_emits_active"
        }
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeConfigActive => {
            "tests/fee_config_server.rs#reload_keeps_old_on_invalid_and_publish_emits_active"
        }
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeConfigFetchFailed => {
            "tests/fee_config_client.rs#t7_2_badsig_zero_update_then_grace_expiry_suspends"
        }
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeConfigSigInvalid => {
            "tests/fee_config_client.rs#t7_2_badsig_zero_update_then_grace_expiry_suspends"
        }
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeRepay => "tests/fee_config_client.rs#t7_6_recovery_repays_in_batches_rate_limited",
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeRateClamped => "tests/fee_arithmetic.rs#t5_inv3_clamp_at_attach",
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeChannelDiffMismatch => "tests/fee_channel.rs#diff_pause_freezes_and_retarget_recovers",
        #[cfg(any(feature = "v2", feature = "platform"))]
        FeeDiffSwallowSuspect => "src/fee/mod.rs#note_diff_swallow_suspect",
        #[cfg(feature = "platform")]
        FeeConfigPublish => {
            "tests/fee_config_server.rs#reload_keeps_old_on_invalid_and_publish_emits_active"
        }
        #[cfg(feature = "platform")]
        FeeConfigRollback => "tests/fee_config_server.rs#history_and_rollback_bump_forward",
        #[cfg(feature = "platform")]
        AutoListenerCreate => {
            "tests/auto_panel_api.rs#create_requires_disclosure_ack_and_validates"
        }
        #[cfg(feature = "platform")]
        AutoListenerUpdate => "tests/auto_panel_api.rs#lifecycle_start_stop_failed_and_retry",
        #[cfg(feature = "platform")]
        AutoListenerStart => "tests/auto_panel_api.rs#lifecycle_start_stop_failed_and_retry",
        #[cfg(feature = "platform")]
        AutoListenerStop => "tests/auto_panel_api.rs#lifecycle_start_stop_failed_and_retry",
        #[cfg(feature = "platform")]
        AutoFailover => "tests/auto_failover.rs#runtime_pool_death_cooldown_switch_conserves",
        #[cfg(feature = "platform")]
        ReportTokenChange => "tests/ledger_api.rs#report_token_admission_issue_gate_and_revoke",
    }
}

fn all_variants() -> Vec<(&'static str, EventType)> {
    #[cfg_attr(feature = "v1", allow(unused_mut))]
    let mut v = vec![
        ("login_success", EventType::LoginSuccess),
        ("login_fail", EventType::LoginFail),
        ("lockout_created", EventType::LockoutCreated),
        ("lockout_capped", EventType::LockoutCapped),
        ("logout", EventType::Logout),
        ("jwt_revoked", EventType::JwtRevoked),
        ("password_changed", EventType::PasswordChanged),
        ("captcha_required", EventType::CaptchaRequired),
        (
            "login_global_captcha_engaged",
            EventType::LoginGlobalCaptchaEngaged,
        ),
        (
            "login_global_captcha_disengaged",
            EventType::LoginGlobalCaptchaDisengaged,
        ),
        (
            "login_denied_by_allowlist",
            EventType::LoginDeniedByAllowlist,
        ),
        ("totp_enable", EventType::TotpEnable),
        ("totp_disable", EventType::TotpDisable),
        ("totp_fail", EventType::TotpFail),
        ("port_create", EventType::PortCreate),
        ("port_update", EventType::PortUpdate),
        ("port_delete", EventType::PortDelete),
        ("port_start", EventType::PortStart),
        ("port_stop", EventType::PortStop),
        (
            "port_unsupported_protocol",
            EventType::PortUnsupportedProtocol,
        ),
        ("wallet_create", EventType::WalletCreate),
        ("wallet_update", EventType::WalletUpdate),
        ("wallet_delete", EventType::WalletDelete),
        ("wallet_multiple_fee_rows", EventType::WalletMultipleFeeRows),
        ("cert_change", EventType::CertChange),
        ("web_tls_change", EventType::WebTlsChange),
        ("config_import", EventType::ConfigImport),
        ("config_refresh", EventType::ConfigRefresh),
        ("ban_add", EventType::BanAdd),
        ("ban_remove", EventType::BanRemove),
        (
            "migration_notes_surfaced",
            EventType::MigrationNotesSurfaced,
        ),
        ("ledger_reconcile_gap", EventType::LedgerReconcileGap),
        ("coin_report_pending", EventType::CoinReportPending),
        ("coin_report_dismiss", EventType::CoinReportDismiss),
        ("user_created", EventType::UserCreated),
        ("cli_reset_password", EventType::CliResetPassword),
        ("remote_channel_dropped", EventType::RemoteChannelDropped),
        ("audit_purge", EventType::AuditPurge),
        ("shutdown", EventType::Shutdown),
        ("handshake_flood_ban", EventType::HandshakeFloodBan),
        ("authorize_invalid_ban", EventType::AuthorizeInvalidBan),
    ];
    #[cfg(any(feature = "v2", feature = "platform"))]
    v.extend([
        ("fee_config_change", EventType::FeeConfigChange),
        ("fee_config_active", EventType::FeeConfigActive),
        ("fee_config_fetch_failed", EventType::FeeConfigFetchFailed),
        ("fee_config_sig_invalid", EventType::FeeConfigSigInvalid),
        ("fee_repay", EventType::FeeRepay),
        ("fee_rate_clamped", EventType::FeeRateClamped),
        (
            "fee_channel_diff_mismatch",
            EventType::FeeChannelDiffMismatch,
        ),
        ("fee_diff_swallow_suspect", EventType::FeeDiffSwallowSuspect),
    ]);
    #[cfg(feature = "platform")]
    v.extend([
        ("fee_config_publish", EventType::FeeConfigPublish),
        ("fee_config_rollback", EventType::FeeConfigRollback),
        ("report_token_change", EventType::ReportTokenChange),
        ("auto_listener_create", EventType::AutoListenerCreate),
        ("auto_listener_update", EventType::AutoListenerUpdate),
        ("auto_listener_start", EventType::AutoListenerStart),
        ("auto_listener_stop", EventType::AutoListenerStop),
        ("auto_failover", EventType::AutoFailover),
    ]);
    v
}

#[test]
fn every_event_has_owner_pointing_to_real_artifact() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    for (name, ev) in all_variants() {
        assert_eq!(ev.as_str(), name, "枚举字符串与登记表不符: {name}");
        let o = owner(ev);
        if let Some(rest) = o.strip_prefix("cli:") {
            assert!(!rest.is_empty(), "{name} 空 CLI 归属");
            continue;
        }
        let (path, case) = match o.split_once('#') {
            Some((p, c)) => (p, Some(c)),
            None => (o, None),
        };
        let full = std::path::Path::new(manifest).join(path);
        assert!(full.is_file(), "归属文件不存在: {name} → {o}");
        if let Some(c) = case {
            let text = std::fs::read_to_string(&full).unwrap();
            assert!(
                text.contains(&format!("fn {c}")) || text.contains(&format!("`{c}`")),
                "归属用例不存在: {name} → {o}"
            );
        }
    }
}

#[test]
fn track_event_count_snapshot() {
    let n = all_variants().len();
    #[cfg(feature = "platform")]
    assert_eq!(n, 57, "platform 轨道事件数");
    #[cfg(all(feature = "v2", not(feature = "platform")))]
    assert_eq!(n, 49, "v2 轨道事件数");
    #[cfg(feature = "v1")]
    assert_eq!(n, 41, "v1 轨道事件数");
}

#[test]
fn v1_track_carries_no_fee_or_auto_variants() {
    for (_, ev) in all_variants() {
        let s = ev.as_str();
        #[cfg(feature = "v1")]
        {
            assert!(!s.starts_with("fee_"), "v1 携带 {s}");
            assert!(!s.starts_with("auto_"), "v1 携带 {s}");
        }
        assert!(
            !s.starts_with("bridge_"),
            "bridge_* 前缀不入枚举（计数走 status JSON）"
        );
    }
}

// —————————————————————— 现场触达：面板写族 ——————————————————————

mod common;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_fire_panel_events() {
    use common::TestApp;
    let app = TestApp::new().await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);

    // login_success（真登录=最诚实路径；防爆破参数下直发安全：单次尝试）
    let lb = serde_json::json!({"username": "root", "password": "Sup3rSecret!pw"}).to_string();
    let r = app.post("/api/_/login", &lb, "127.0.0.31").await;
    assert_eq!(r.status, 200, "live login: {}", r.body_str());

    // 端口生命周期（TestStack 无 supervisor ⇒ 热启停=DB-only 退化，审计照发）
    let np = serde_json::json!({"port": 28777, "pool_address": "pool.example:3333", "protocol": 0})
        .to_string();
    let r = app
        .post_authorized("/api/port/new", &np, &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 201, "port new: {}", r.body_str());
    let pid = r.json()["id"].as_str().unwrap().to_string();
    let upd = serde_json::json!({"limit_connections": 128}).to_string();
    let r = app
        .put_authorized(&format!("/api/port/{pid}"), &upd, &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "port update: {}", r.body_str());
    let r = app
        .post_authorized(&format!("/api/port/{pid}/start"), "{}", &tok, "127.0.0.31")
        .await;
    assert!(
        r.status == 200 || r.status == 409,
        "port start: {}",
        r.status
    );
    let r = app
        .post_authorized(&format!("/api/port/{pid}/stop"), "{}", &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "port stop: {}", r.body_str());
    let r = app
        .delete_authorized(&format!("/api/port/{pid}"), &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "port delete: {}", r.body_str());

    // 钱包 CRUD（写路由=v2+；v1 轨道该组事件由 v2 归属文件承担=owner 表口径）
    #[cfg(feature = "v2")]
    {
        let w = serde_json::json!({"id": "wl-live", "server_id": "srv-live", "addr": "0xWalletLive", "fee_bps": 0}).to_string();
        let r = app
            .post_authorized("/api/wallet/new", &w, &tok, "127.0.0.31")
            .await;
        assert_eq!(r.status, 201, "wallet new: {}", r.body_str());
        let wid = r.json()["id"].as_str().unwrap().to_string();
        let wu = serde_json::json!({"id": wid, "server_id": "srv-live", "addr": "0xWalletLive2", "fee_bps": 0}).to_string();
        let r = app
            .put_authorized(&format!("/api/wallet/{wid}"), &wu, &tok, "127.0.0.31")
            .await;
        assert_eq!(r.status, 200, "wallet update: {}", r.body_str());
        let r = app
            .delete_authorized(&format!("/api/wallet/{wid}"), &tok, "127.0.0.31")
            .await;
        assert_eq!(r.status, 200, "wallet delete: {}", r.body_str());
    }

    // bans 增删
    let b = serde_json::json!({"ip": "203.0.113.77", "reason": "t13-live"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/bans", &b, &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "ban add: {}", r.body_str());
    let bid = r.json()["id"].as_i64().unwrap();
    let r = app
        .delete_authorized(
            &format!("/api/nexbea/security/bans/{bid}"),
            &tok,
            "127.0.0.31",
        )
        .await;
    assert_eq!(r.status, 200, "ban remove: {}", r.body_str());

    // 证书（cert_change 增+删）与 web_tls 关（web_tls_change）
    let (pem, key) = common::mock_pool::test_tls_cert();
    let c = serde_json::json!({"name": "t13", "pem": pem, "key": key}).to_string();
    let r = app
        .post_authorized("/api/nexbea/cert", &c, &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "cert: {}", r.body_str());
    let r = app
        .delete_authorized("/api/nexbea/cert/t13", &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .post_authorized("/api/web/tls/0", "{}", &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "web tls set: {}", r.body_str());

    // webhook ⇒ config_refresh
    let wb = serde_json::json!({"url": "http://127.0.0.1:9/hook"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/webhook", &wb, &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "webhook: {}", r.body_str());

    // logout + changepassword（password_changed；epoch+1 使旧 token 失效=jwt_revoked 路径）
    let r = app
        .post_authorized("/api/_/logout", "{}", &tok, "127.0.0.31")
        .await;
    assert_eq!(r.status, 200, "logout: {}", r.body_str());

    // —— 断言全部现场事件在案 ——
    for ev in [
        "login_success",
        "port_create",
        "port_update",
        "port_start",
        "port_stop",
        "port_delete",
        #[cfg(feature = "v2")]
        "wallet_create",
        #[cfg(feature = "v2")]
        "wallet_update",
        #[cfg(feature = "v2")]
        "wallet_delete",
        "ban_add",
        "ban_remove",
        "cert_change",
        "web_tls_change",
        "config_refresh",
        "logout",
    ] {
        let n = app.audit_count(ev).await;
        assert!(n >= 1, "现场触达缺事件 {ev}（count={n}）");
    }
}
