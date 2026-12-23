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

/// F6（安全审查）：`/v1/fee-report` 注册制 report_token 准入——
/// 签发→未带/错 token 401（同构体）→带 token 200 且 engine_id=绑定实例→
/// 吊销后 401；签发/吊销各产 `report_token_change` 审计（audit-v1 的
/// audit_event_inventory owner 指向本用例）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_token_admission_issue_gate_and_revoke() {
    let (app, tok) = admin().await;
    let now = app.clock.now_ms();
    let body = serde_json::json!({
        "batch_id": "RT-BATCH-1",
        "rows": [row("s9:0xT.r9", "ETC", 3, 3, now)],
    })
    .to_string();

    // 注册表为空 ⇒ §4.7「不可信遥测」匿名档维持（签发前行为不变）
    assert_eq!(
        app.post("/v1/fee-report", &body, "127.0.0.61").await.status,
        200
    );

    // 签发（管理面 JWT+admin）
    let issue = app
        .post_authorized(
            "/api/nexbea/platform/report-token",
            &serde_json::json!({"instance": "engine-rt-test", "label": "t"}).to_string(),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(issue.status, 200, "issue: {}", issue.body_str());
    let plain = issue.json()["token"].as_str().unwrap().to_string();
    assert!(
        !plain.is_empty() && plain.len() >= 32,
        "明文 token 仅签发响应携带"
    );
    assert_eq!(issue.json()["hash8"].as_str().unwrap().len(), 8);

    // 注册表非空 ⇒ fail-closed：无头/错头 ⇒ 401 同构（无枚举面）
    let b2 =
        serde_json::json!({"batch_id": "RT-BATCH-2", "rows": [row("s9:0xT.r9", "ETC", 1, 1, now)]})
            .to_string();
    let r = app.post("/v1/fee-report", &b2, "127.0.0.62").await;
    assert_eq!(r.status, 401, "缺 token 必须拒收: {}", r.body_str());
    let r2 = app
        .call_with_headers(
            axum::http::Method::POST,
            "/v1/fee-report",
            &b2,
            None,
            "127.0.0.62",
            &[("x-report-token", "bogus-token-AAAA".into())],
        )
        .await;
    assert_eq!(r2.status, 401, "错 token 与缺 token 同构 401");
    assert_eq!(
        r.body_str(),
        r2.body_str(),
        "401 体同构=不区分缺/错（无枚举面）"
    );

    // 有效 token ⇒ 200，台账 engine_id=绑定实例（不再是 anon）
    let b3 =
        serde_json::json!({"batch_id": "RT-BATCH-3", "rows": [row("s9:0xT.r9", "ETC", 9, 8, now)]})
            .to_string();
    let ok = app
        .call_with_headers(
            axum::http::Method::POST,
            "/v1/fee-report",
            &b3,
            None,
            "127.0.0.63",
            &[("x-report-token", plain.clone())],
        )
        .await;
    assert_eq!(ok.status, 200, "带 token 放行: {}", ok.body_str());
    let page = app
        .get_authorized(
            "/api/nexbea/platform/ledger?page=1&per_page=50&device=s9%3A0xT.r9",
            &tok,
            "127.0.0.2",
        )
        .await
        .json();
    let bound = page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["device_id"] == "s9:0xT.r9" && i["routed_shares"] == 9)
        .expect("token 批次已入账");
    assert_eq!(bound["engine_id"], "engine-rt-test", "准入命中⇒实例可指认");
    // 匿名档（b1）=anon
    let anon = page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["routed_shares"] == 3)
        .expect("匿名档已入账");
    assert_eq!(anon["engine_id"], "anon");

    // 列表（只出指纹）
    let list = app
        .get_authorized("/api/nexbea/platform/report-tokens", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(list["tokens"].as_array().unwrap().len(), 1);
    let hash8 = list["tokens"][0]["hash8"].as_str().unwrap().to_string();

    // 再签发一枚（保持注册表非空——吊销**最后一枚**会回到 §4.7 匿名遥测档，
    // 那是登记语义而非泄漏；本用例钉「吊销的 token 即刻失效」）。
    let issue2 = app
        .post_authorized(
            "/api/nexbea/platform/report-token",
            &serde_json::json!({"instance": "engine-rt-keep"}).to_string(),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(issue2.status, 200, "issue2: {}", issue2.body_str());
    // 吊销 ⇒ 该 token 再报 401（注册表仍非空 ⇒ 准入持续 fail-closed）
    let rev = app
        .post_authorized(
            &format!("/api/nexbea/platform/report-token/{hash8}/revoke"),
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(rev.status, 200, "revoke: {}", rev.body_str());
    let b4 =
        serde_json::json!({"batch_id": "RT-BATCH-4", "rows": [row("s9:0xT.r9", "ETC", 1, 1, now)]})
            .to_string();
    let r4 = app
        .call_with_headers(
            axum::http::Method::POST,
            "/v1/fee-report",
            &b4,
            None,
            "127.0.0.64",
            &[("x-report-token", plain)],
        )
        .await;
    assert_eq!(r4.status, 401, "吊销后即刻失效");
    // 未吊销的另一枚仍可用
    let plain2 = issue2.json()["token"].as_str().unwrap().to_string();
    let b5 =
        serde_json::json!({"batch_id": "RT-BATCH-5", "rows": [row("s9:0xT.r9", "ETC", 2, 2, now)]})
            .to_string();
    let r5 = app
        .call_with_headers(
            axum::http::Method::POST,
            "/v1/fee-report",
            &b5,
            None,
            "127.0.0.65",
            &[("x-report-token", plain2)],
        )
        .await;
    assert_eq!(r5.status, 200, "另一枚有效 token 不受吊销影响");

    // 审计：issue×2 + revoke = 3 条 report_token_change
    app.wait_for_audit_count("report_token_change", 3).await;
    assert_eq!(app.audit_count("report_token_change").await, 3);
}
