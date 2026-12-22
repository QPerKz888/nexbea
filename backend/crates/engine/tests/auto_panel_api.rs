//! M4.4 面板 auto 面（§5.1/§8.3 auto 组/§5.5 明示门）：
//!
//! - 创建必须 `disclosure_ack=true`（未勾选=422，不落库）；
//! - 生命周期：start⇒listening（EADDRINUSE⇒409+Failed{error} 面板可见+可重试
//!   审计 auto_listener_start fail）；stop⇒draining；
//! - CRUD 幂等/校验（bind/transport/fee_bps 域、钱包校验、重复 id=400）；
//! - 路由 CRUD + 打分行（前端裸数组契约 {listener,coin,pool,score}）；
//! - /auto/status：监听器实时态 + 计数器 + 币种表；钱包输出恒打码（§5.5）；
//! - 审计事件流：auto_listener_create/update/start/stop 全可查。
//!
//! 全程 127.0.0.1；platform 构建。

#![cfg(feature = "platform")]

mod common;

use common::TestApp;
use nexbea::auto::AutoTuning;
use nexbea::fee::FeeRuntimeConfig;

const WALLET: &str = "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE";

async fn admin_auto() -> (TestApp, String, std::sync::Arc<nexbea::auto::AutoRuntime>) {
    let mut app = TestApp::new().await;
    app.attach_fee(FeeRuntimeConfig::default()).await;
    app.attach_platform(None).await;
    let auto = app.attach_auto(AutoTuning {
        no_notify_secs: 3600,
        drain_grace_ms: 60, // 测试里让 Draining 快速走完
        ..Default::default()
    });
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    (app, tok, auto)
}

fn body(id: &str, bind: &str) -> String {
    serde_json::json!({
        "id": id, "bind": bind, "transport": "tcp",
        "fee_bps": 30, "fee_wallet": WALLET, "disclosure_ack": true,
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_requires_disclosure_ack_and_validates() {
    let (app, tok, _auto) = admin_auto().await;
    let g = |p: &str| p.to_string();

    // 未勾选 ⇒ 422，不落库
    let no_ack =
        serde_json::json!({"id":"p1","bind":"127.0.0.1:22071","fee_bps":30,"fee_wallet":WALLET})
            .to_string();
    let r = app
        .post_authorized("/api/nexbea/auto/listeners", &no_ack, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 422, "§5.5 明示门: {}", r.body_str());
    let l = app
        .get_authorized("/api/nexbea/auto/listeners", &tok, "127.0.0.2")
        .await;
    assert_eq!(l.json()["listeners"].as_array().unwrap().len(), 0);

    // 钱包形态不过 ⇒ 400
    let bad_w = serde_json::json!({"id":"p1","bind":"127.0.0.1:22071","fee_bps":30,"fee_wallet":"not-a-wallet","disclosure_ack":true}).to_string();
    let r = app
        .post_authorized("/api/nexbea/auto/listeners", &bad_w, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "钱包校验: {}", r.body_str());

    // bind 非法 / transport 非法 / fee_bps 越界
    for patch in [
        serde_json::json!({"bind":"http://x"}),
        serde_json::json!({"transport":"quic"}),
        serde_json::json!({"fee_bps":9999}),
    ] {
        let mut v: serde_json::Value =
            serde_json::from_str(&body("p1", "127.0.0.1:22071")).unwrap();
        for (k, val) in patch.as_object().unwrap() {
            v[k] = val.clone();
        }
        let r = app
            .post_authorized(
                "/api/nexbea/auto/listeners",
                &v.to_string(),
                &tok,
                "127.0.0.2",
            )
            .await;
        assert_eq!(r.status, 400, "字段校验: {}", r.body_str());
    }

    // 正常创建 ⇒ 200，状态 stopped（不自动上线）+ 审计 create + 列表可见
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners",
            &body("p1", "127.0.0.1:22071"),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200, "create: {}", r.body_str());
    let l = app
        .get_authorized("/api/nexbea/auto/listeners", &tok, "127.0.0.2")
        .await
        .json();
    let row = &l["listeners"][0];
    assert_eq!(row["state"], "stopped");
    assert_eq!(row["desired_enabled"], false);
    // 钱包打码（§5.5 面板常驻展示=打码钱包）
    let masked = row["fee_wallet"].as_str().unwrap();
    assert!(
        masked.contains('…') && !masked.contains("8E32Fae"),
        "打码: {masked}"
    );
    // 重复 id ⇒ 400
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners",
            &body("p1", "127.0.0.1:22072"),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 400);
    app.wait_for_audit_count("auto_listener_create", 1).await;
    let _ = g("");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_start_stop_failed_and_retry() {
    let (app, tok, auto) = admin_auto().await;
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners",
            &body("p2", "127.0.0.1:22073"),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200);

    // start ⇒ listening（status JSON 实时态）
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners/p2/start",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200, "start: {}", r.body_str());
    assert_eq!(r.json()["state"], "listening");
    let st = app
        .get_authorized("/api/nexbea/auto/status", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(st["listeners"][0]["state"], "listening");
    assert!(st["listeners"][0]["runtime"]["addr"].is_string());
    // desired 持久化（重启恢复语义）
    assert!(
        auto.listener_def("p2")
            .await
            .unwrap()
            .unwrap()
            .desired_enabled
    );

    // 端口被占 ⇒ 第二个监听器同 bind ⇒ start 409 + Failed 可见
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners",
            &body("p3", "127.0.0.1:22073"),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners/p3/start",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 409, "EADDRINUSE=409: {}", r.body_str());
    let l = app
        .get_authorized("/api/nexbea/auto/listeners", &tok, "127.0.0.2")
        .await
        .json();
    let p3 = l["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "p3")
        .unwrap();
    assert_eq!(p3["state"], "failed", "Failed 面板可见");
    assert!(
        p3["last_error"].as_str().unwrap().contains("bind"),
        "last_error: {p3}"
    );
    app.wait_for_audit_count("auto_listener_start", 2).await; // 1 成 1 败

    // stop ⇒ draining→stopped（grace=60ms 注入）
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners/p2/stop",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["state"], "draining");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let st2 = app
        .get_authorized("/api/nexbea/auto/status", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(st2["listeners"][0]["state"], "stopped");
    // stop 后重试 p3 仍 409（端口未换）——面板可重试语义 + update 改 bind 后成功
    let upd = serde_json::json!({
        "id": "p3", "bind": "127.0.0.1:22074", "transport": "tcp",
        "fee_bps": 30, "fee_wallet": WALLET, "disclosure_ack": true,
    })
    .to_string();
    let r = app
        .put_authorized("/api/nexbea/auto/listeners/p3", &upd, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "update: {}", r.body_str());
    let r = app
        .post_authorized(
            "/api/nexbea/auto/listeners/p3/start",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200, "改 bind 后重试成功: {}", r.body_str());

    app.wait_for_audit_count("auto_listener_update", 1).await;
    app.wait_for_audit_count("auto_listener_stop", 1).await;
    // delete ⇒ 行消失（运行中先 stop）
    let r = app
        .delete_authorized("/api/nexbea/auto/listeners/p3", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routes_crud_scoring_and_validation() {
    let (app, tok, _auto) = admin_auto().await;
    app.seed_listener("pr", "127.0.0.1:22075", "tcp", 30, Some(WALLET), None)
        .await;

    // 非法池地址 ⇒ 400（带 issues 结构化）
    let bad =
        serde_json::json!({"listener_id":"pr","coin":"ETC","pool_address":"::bad::"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/auto/routes", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400);
    assert!(
        r.json().get("issues").is_some() || r.body_str().contains("pool"),
        "issues: {}",
        r.body_str()
    );

    // 未知监听器 ⇒ 400
    let r = app
        .post_authorized("/api/nexbea/auto/routes", &serde_json::json!({"listener_id":"ghost","coin":"ETC","pool_address":"a.example:8008"}).to_string(), &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400);

    // 两条路由（不同池费 ⇒ 打分差=50·Δfee_bps；池地址归一化保留）
    let r1 = app
        .post_authorized("/api/nexbea/auto/routes", &serde_json::json!({"listener_id":"pr","coin":"ETC","pool_address":"stratum+tcp://cheap.example:8008","pool_fee_bps":0}).to_string(), &tok, "127.0.0.2")
        .await;
    assert_eq!(r1.status, 200, "route1: {}", r1.body_str());
    assert_eq!(r1.json()["pool"], "cheap.example:8008", "scheme 归一化");
    let r2 = app
        .post_authorized("/api/nexbea/auto/routes", &serde_json::json!({"listener_id":"pr","coin":"ETC","pool_address":"pricy.example:8008","pool_fee_bps":10,"priority":50}).to_string(), &tok, "127.0.0.2")
        .await;
    assert_eq!(r2.status, 200);
    // 重复 ⇒ 400（UNIQUE）
    let r = app
        .post_authorized("/api/nexbea/auto/routes", &serde_json::json!({"listener_id":"pr","coin":"ETC","pool_address":"cheap.example:8008"}).to_string(), &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400);

    // 列表=裸数组契约（前端 AutoChannelsView）+ 分数与 §5.3 权重公式一致
    let l = app
        .get_authorized("/api/nexbea/auto/routes", &tok, "127.0.0.2")
        .await;
    assert_eq!(l.status, 200);
    let arr = l.json();
    assert!(arr.is_array(), "前端契约=裸数组");
    assert_eq!(arr.as_array().unwrap().len(), 2);
    let cheap = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["pool"] == "cheap.example:8008")
        .unwrap();
    let pricy = arr
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["pool"] == "pricy.example:8008")
        .unwrap();
    // 未探测 ⇒ latency 占位 500：cheap=500；pricy=500+500=1000
    assert_eq!(cheap["score"].as_f64().unwrap(), 500.0);
    assert_eq!(pricy["score"].as_f64().unwrap(), 1000.0);
    assert_eq!(cheap["listener"], "pr");
    assert_eq!(cheap["coin"], "ETC");
    assert_eq!(cheap["state"], "candidate");

    // disable/enable/PUT/DELETE
    let rid = cheap["id"].as_i64().unwrap();
    let r = app
        .post_authorized(
            &format!("/api/nexbea/auto/routes/{rid}/disable"),
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200);
    let l2 = app
        .get_authorized("/api/nexbea/auto/routes?listener=pr", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(
        l2.as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == rid)
            .unwrap()["enabled"],
        false
    );
    let upd =
        serde_json::json!({"pool_address":"pricy2.example:8008","pool_fee_bps":20}).to_string();
    let r = app
        .put_authorized(
            &format!("/api/nexbea/auto/routes/{rid}"),
            &upd,
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .delete_authorized(&format!("/api/nexbea/auto/routes/{rid}"), &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    let r = app
        .delete_authorized("/api/nexbea/auto/routes/999999", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_counters_expose_protection_actions() {
    // 规则 5 未识别币 ⇒ coin_unresolved 进 /sys/info 大盘（§5.2 可见性）
    let (app, tok, auto) = admin_auto().await;
    let pool = common::mock_pool::MockPool::start(common::mock_pool::PoolPolicy::default()).await;
    app.seed_listener("pc", "127.0.0.1:22076", "tcp", 0, None, None)
        .await;
    app.seed_route("pc", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    auto.start("pc").await.unwrap();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut ck = tokio::net::TcpStream::connect("127.0.0.1:22076")
        .await
        .unwrap();
    let mut wire = String::new();
    wire.push_str(
        "{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"m/1\"]}
",
    );
    wire.push_str(
        "{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"wallet.worker\",\"x\"]}
",
    );
    ck.write_all(wire.as_bytes()).await.unwrap();
    // 规则 5 必断：读到 EOF
    let mut sink = vec![0u8; 512];
    loop {
        let n = AsyncReadExt::read(&mut ck, &mut sink).await.unwrap_or(0);
        if n == 0 {
            break;
        }
    }
    let si = app
        .get_authorized("/api/sys/info", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(
        si["auto"]["counters"]["coin_unresolved"].as_i64().unwrap(),
        1,
        "coin_unresolved 进 /sys/info 大盘"
    );
    let st = app
        .get_authorized("/api/nexbea/auto/status", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(st["counters"]["coin_unresolved"].as_i64().unwrap(), 1);
    assert!(st["coin_table"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("ETC")));
    // 管理端点不回私钥/钱包全值面：status 内钱包恒打码
    assert!(st["listeners"][0]["fee_wallet"].is_null());
    auto.stop_all().await;
}
