//! M4.2 台账查询面（§4.5 `GET /ledger` + Tab 区块① overview）：
//!
//! - engine_report 批量摄入 → 分页/筛选（from/to/device/coin/source）/total；
//! - auto_local 直记与 report 两源共存、source 占比如实；
//! - overview 聚合（今日/7d/30d + TopN + sources + 不可信遥测免责声明）；
//! - 幂等 batch 在查询侧的最终可见性（重复上报不双计）。
//!
//! 全程本地（platform 构建）。

#![cfg(feature = "platform")]

mod common;

use common::TestApp;
use nexbea::security::Clock as _;

const SEED: [u8; 32] = [9u8; 32];

fn seed_b64() -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SEED)
}

async fn admin() -> (TestApp, String) {
    let mut app = TestApp::new().await;
    app.attach_platform(Some(&seed_b64())).await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    (app, tok)
}

fn row(dev: &str, coin: &str, routed: i64, accepted: i64, ts: i64) -> serde_json::Value {
    serde_json::json!({
        "device_id": dev, "coin": coin, "pool_address": "etc.example:8008",
        "fee_wallet": "0xLedgerPay", "fee_bps": 10, "config_version": 7,
        "routed_shares": routed, "accepted_shares": accepted,
        "ts_from_ms": ts, "ts_to_ms": ts,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_pages_filters_and_never_double_counts() {
    let (app, tok) = admin().await;
    let now = app.clock.now_ms();
    // 两个 batch（各自幂等键）+ 一个重放
    let b1 = serde_json::json!({
        "batch_id": "L-BATCH-1",
        "rows": [row("s1:0xA.r1", "ETC", 5, 4, now - 3_600_000),
                 row("s1:0xA.r1", "KAS", 2, 2, now - 3_600_000)],
    })
    .to_string();
    let b2 = serde_json::json!({
        "batch_id": "L-BATCH-2",
        "rows": [row("s2:0xB.r1", "ETC", 7, 7, now)],
    })
    .to_string();
    assert_eq!(
        app.post("/v1/fee-report", &b1, "127.0.0.51").await.status,
        200
    );
    assert_eq!(
        app.post("/v1/fee-report", &b2, "127.0.0.51").await.status,
        200
    );
    assert_eq!(
        app.post("/v1/fee-report", &b1, "127.0.0.51").await.json()["duplicate"],
        true
    );

    // 全量分页
    let all = app
        .get_authorized(
            "/api/nexbea/platform/ledger?page=1&per_page=50",
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(all["total"].as_i64().unwrap(), 3, "重放不双计");
    // 时间倒序（ts=now 在前）
    assert_eq!(all["rows"][0]["device_id"], "s2:0xB.r1");
    assert_eq!(all["rows"][0]["source"], "engine_report");
    // 币种/设备/时间筛
    let kas = app
        .get_authorized("/api/nexbea/platform/ledger?coin=KAS", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(kas["total"].as_i64().unwrap(), 1);
    let dev = app
        .get_authorized(
            "/api/nexbea/platform/ledger?device=s1:0xA.r1",
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(dev["total"].as_i64().unwrap(), 2);
    let recent = app
        .get_authorized(
            &format!("/api/nexbea/platform/ledger?from={}", now - 60_000),
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(recent["total"].as_i64().unwrap(), 1, "from 过滤生效");
    // 分页第二页
    let p2 = app
        .get_authorized(
            "/api/nexbea/platform/ledger?page=2&per_page=2",
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(p2["rows"].as_array().unwrap().len(), 1);
    assert_eq!(p2["total"].as_i64().unwrap(), 3);

    // auto_local 直记（M4.4 数据源；此处经内部 API 直插验证查询面双源共存）
    let rt = app.state.platform.clone().unwrap();
    rt.db
        .send(move |conn| {
            nexbea::platform::ledger::insert_auto_local(
                conn,
                now,
                "auto:L1:0xC.r9",
                Some("0xC"),
                "ETC",
                "etc.example:8008",
                "0xManagedFee30",
                30,
                None,
                9,
                9,
            )
        })
        .await
        .unwrap();
    let auto = app
        .get_authorized(
            "/api/nexbea/platform/ledger?source=auto_local",
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(auto["total"].as_i64().unwrap(), 1);
    assert_eq!(auto["rows"][0]["fee_bps"].as_i64().unwrap(), 30);

    // overview：来源占比 + 免责 + 币种聚合
    let ov = app
        .get_authorized("/api/nexbea/platform/ledger/overview", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(ov["report_batches"].as_i64().unwrap(), 2);
    let d30 = ov["d30"].as_array().unwrap();
    let etc = d30.iter().find(|c| c["coin"] == "ETC").unwrap();
    assert_eq!(etc["accepted_shares"].as_i64().unwrap(), 4 + 7 + 9);
    let srcs = ov["sources"].as_array().unwrap();
    assert!(srcs.iter().any(|s| s[0] == "auto_local" && s[1] == 1));
    assert!(ov["disclaimer"].as_str().unwrap().contains("权威账本"));
    let top = ov["top_devices_30d"].as_array().unwrap();
    assert!(top.iter().any(|t| t[0] == "s2:0xB.r1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_list_since_filter_via_api() {
    let (app, tok) = admin().await;
    // 两币上报（不同末见）
    app.post(
        "/v1/pending-coin",
        r#"{"coin":"OLD","pool_host":"a.example"}"#,
        "127.0.0.61",
    )
    .await;
    // 注意：时钟推进不得超面板会话空闲窗（30min），否则管理面 401（§7.3 语义，
    // 本测试正是被这条真实防线挡下——留注释备忘）；20min 足够拉开末见差。
    app.clock.advance_ms(20 * 60_000);
    app.post(
        "/v1/pending-coin",
        r#"{"coin":"NEW","pool_host":"b.example"}"#,
        "127.0.0.61",
    )
    .await;
    let rall = app
        .get_authorized("/api/nexbea/platform/pending-coins", &tok, "127.0.0.2")
        .await;
    println!("DBG pending list: {} {}", rall.status, rall.body_str());
    let all = rall.json();
    assert_eq!(all["pending_coins"].as_array().unwrap().len(), 2);
    let since = all["pending_coins"].as_array().unwrap()[0]["last_seen_ms"]
        .as_i64()
        .unwrap();
    let filtered = app
        .get_authorized(
            &format!("/api/nexbea/platform/pending-coins?since={}", since),
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    assert_eq!(filtered["pending_coins"].as_array().unwrap().len(), 1);
    assert_eq!(
        filtered["pending_coins"][0]["coin"], "NEW",
        "倒序=最近末见在前"
    );
}
