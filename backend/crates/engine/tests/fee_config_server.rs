//! M4.2 platform 下发面（§4.4/§4.5/§4.6）——规格点名断言：
//! **同 body 签名=发送字节**、304/404、限流、幂等 batch，另加管理面关键语义：
//!
//! - 示例配置 enabled=false ⇒ `/v1/fee-config` 404（未上架/禁用同构体）；
//! - 管理上架 ⇒ 200 + ETag `W/"<version>-<coin>"` + `X-Nexbea-Signature` 对
//!   **发送的原始字节**验签通过（用平台 status 回显的 pin 公钥）；篡改一字节 ⇒ 失败；
//! - If-None-Match ⇒ 304 空体带 ETag；disable ⇒ 回到 404；version 只增不减；
//! - 校验失败 400+逐字段 issues ⇒ **不落盘不 bump**；手打确认句缺失/不符 ⇒ 422；
//! - reload：坏文件 400 保持旧生效副本；version 倒退拒；publish ⇒ fee_config_active；
//! - pending-coin：入聚合表 + 60/min/IP（governor 独立桶）+ dismiss 审计；
//! - fee-report：batch_id 幂等（重复=Duplicate 零写入）+ 6/min/IP + 整批结构闸；
//! - 历史/回滚：history 列表+全文；rollback ⇒ 旧内容以**新 version** 再发布。
//!
//! 全程本地（platform 构建；零外联）。

#![cfg(feature = "platform")]

mod common;

use common::TestApp;
use nexbea::platform::sign::SigningMaterial;

const SEED: [u8; 32] = [7u8; 32];
const GOOD_WALLET: &str = "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE";

fn seed_b64() -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SEED)
}

fn entry_json(enabled: bool, fee_bps: u64, wallet: &str) -> serde_json::Value {
    serde_json::json!({
        "enabled": enabled,
        "fee_bps": fee_bps,
        "pool_match": "same_as_user",
        "explicit_pools": [],
        "wallet": wallet,
        "worker_suffix": ".nb",
        "category": "evm",
    })
}

/// 装配：TestApp + 固定签名钥平台 + admin 会话。
async fn platform_admin() -> (TestApp, String) {
    let mut app = TestApp::new().await;
    app.attach_platform(Some(&seed_b64())).await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    (app, tok)
}

/// 示例基线含**占位 ETC（enabled=false）**——运营的真实路径=编辑转正
/// （PUT + 手打钱包确认句），正是 §4.8「编辑表单」的接口形态。
async fn add_etc_coin(app: &TestApp, tok: &str, fee_bps: u64, wallet: &str) -> u64 {
    let body = serde_json::json!({
        "entry": entry_json(true, fee_bps, wallet),
        "confirm_text": format!("我确认将开发费钱包改为 {wallet}"),
    })
    .to_string();
    let r = app
        .put_authorized("/api/nexbea/platform/coin/ETC", &body, tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "转正上架: {}", r.body_str());
    r.json()["version"].as_u64().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sample_is_disabled_and_404_isomorphic() {
    let (app, _tok) = platform_admin().await;
    let listed = app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await;
    let unknown = app.get("/v1/fee-config?coin=NOPE", "127.0.0.5").await;
    assert_eq!(listed.status, 404);
    assert_eq!(unknown.status, 404);
    assert_eq!(listed.body_str(), unknown.body_str(), "未上架/禁用同构 404");
    let h = app.get("/v1/health", "127.0.0.5").await;
    assert_eq!(h.status, 200);
    assert_eq!(h.json()["ok"], true);
    assert_eq!(h.json()["fee_config_version"], 1, "示例基线 version=1");
    // 缺 coin 参数 ⇒ 400（明确参数错误，与「未知币」区分不泄露币种表信息）
    assert_eq!(app.get("/v1/fee-config", "127.0.0.5").await.status, 400);
    // 管理面在 mode≠platform 时才会拒；这里已装配 ⇒ 公开面直接可读
    let cfg = app
        .get("/api/nexbea/platform/fee-config", "127.0.0.2")
        .await;
    assert_eq!(cfg.status, 401, "管理面必须 JWT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signature_covers_exact_sent_bytes() {
    let (app, tok) = platform_admin().await;
    let v = add_etc_coin(&app, &tok, 10, GOOD_WALLET).await;
    assert_eq!(v, 2, "示例 v1 + 上架 ⇒ v2");
    let r = app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("etag").as_deref(),
        Some(format!("W/\"{v}-ETC\"").as_str())
    );
    let body = r.body.clone();
    let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["coin"], "ETC");
    assert_eq!(j["fee_bps"], 10);
    assert_eq!(j["pool"], "same_as_user");
    // 仅该币必要字段（不泄全表）：无 coins/wallets 等结构
    assert!(j.get("coins").is_none() && j.as_object().unwrap().len() <= 8);
    // 验签：pin 公钥来自平台 status；对象=收到的原始字节
    let st = app
        .get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(st["ephemeral_key"], false, "固定 seed 非临时钥");
    let vk = nexbea::fee::sig::pubkey_from_b64(st["pubkey_b64"].as_str().unwrap()).unwrap();
    let sig = r.header("X-Nexbea-Signature").unwrap();
    let sig_b64 = sig.strip_prefix("ed25519=").unwrap();
    assert!(
        nexbea::fee::sig::verify_body(&vk, &body, sig_b64),
        "签名对发送字节必须可验"
    );
    let mut tampered = body.clone();
    tampered[10] ^= 0x01;
    assert!(
        !nexbea::fee::sig::verify_body(&vk, &tampered, sig_b64),
        "一字节篡改即失败"
    );
    assert_eq!(
        r.header("X-Nexbea-Key-Id").as_deref(),
        Some(nexbea::fee::sig::key_id_of(&vk).as_str())
    );
    // 304 流程
    let c304 = app
        .call_with_headers(
            axum::http::Method::GET,
            "/v1/fee-config?coin=ETC",
            "",
            None,
            "127.0.0.5",
            &[("if-none-match", format!("W/\"{v}-ETC\""))],
        )
        .await;
    assert_eq!(c304.status, 304);
    assert!(c304.body.is_empty(), "304 空体");
    assert_eq!(
        c304.header("etag").as_deref(),
        Some(format!("W/\"{v}-ETC\"").as_str())
    );
    // 其它 etag ⇒ 仍 200
    let c200 = app
        .call_with_headers(
            axum::http::Method::GET,
            "/v1/fee-config?coin=ETC",
            "",
            None,
            "127.0.0.5",
            &[("if-none-match", "W/\"999-ETC\"".to_string())],
        )
        .await;
    assert_eq!(c200.status, 200);
    // 签名与字节稳定性：同版本连续两次拉取 body 逐字节相等（ETag/签名/发送同源）
    let r2 = app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await;
    assert_eq!(r2.body, body);

    // disable ⇒ 下发 404，但管理面全文仍含该币
    let d = app
        .post_authorized(
            "/api/nexbea/platform/coin/ETC/disable",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(d.status, 200);
    assert_eq!(
        app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await.status,
        404
    );
    let full = app
        .get_authorized("/api/nexbea/platform/fee-config", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(full["coins"]["ETC"]["enabled"], false);
    assert_eq!(full["version"].as_u64().unwrap(), 3, "启停也 bump version");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validation_rejects_do_not_bump_version() {
    let (app, tok) = platform_admin().await;
    let v0 = app
        .get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
        .await
        .json()["version"]
        .as_u64()
        .unwrap();
    // 坏钱包（EVM 形状错）⇒ 400 + issues，不落盘不 bump（PUT 转正路径同样过闸）
    let bad = serde_json::json!({
        "entry": entry_json(true, 10, "0xZZZZ"),
        "confirm_text": "我确认将开发费钱包改为 0xZZZZ",
    })
    .to_string();
    let r = app
        .put_authorized("/api/nexbea/platform/coin/ETC", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "坏钱包必须拒: {}", r.body_str());
    let iss = r.json()["issues"].as_array().unwrap().clone();
    assert!(iss.iter().any(|i| i["code"] == "evm_shape"));
    let v1 = app
        .get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
        .await
        .json()["version"]
        .as_u64()
        .unwrap();
    assert_eq!(v1, v0, "校验失败 ⇒ 不 bump version");
    // 确认句缺失 ⇒ 422（valid 数据也不落）
    let noconfirm = serde_json::json!({"entry": entry_json(true, 10, GOOD_WALLET)}).to_string();
    let r2 = app
        .put_authorized(
            "/api/nexbea/platform/coin/ETC",
            &noconfirm,
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r2.status, 422);
    // 确认句不符 ⇒ 422
    let wrongconfirm = serde_json::json!({
        "entry": entry_json(true, 10, GOOD_WALLET),
        "confirm_text": "我确认",
    })
    .to_string();
    assert_eq!(
        app.put_authorized(
            "/api/nexbea/platform/coin/ETC",
            &wrongconfirm,
            &tok,
            "127.0.0.2"
        )
        .await
        .status,
        422
    );
    // 真正的新增（POST）：不存在的新币可走此路（示例表外的币）
    let newcoin = serde_json::json!({
        "coin": "KAS",
        "entry": entry_json(true, 10, GOOD_WALLET),
        "confirm_text": "我确认将开发费钱包改为 0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE",
    })
    .to_string();
    // 注：示例配置只含 ETC ⇒ KAS 走 POST 新增通道（此处只验「已存在报 400」
    // 的反面用例由 e2e 的 PRL 承担；这里快速断言 201 语义=200）
    let rk = app
        .post_authorized("/api/nexbea/platform/coin", &newcoin, &tok, "127.0.0.2")
        .await;
    assert_eq!(rk.status, 200, "新币 POST: {}", rk.body_str());
    assert_eq!(rk.json()["version"].as_u64().unwrap(), v0 + 1);
    // validate 草稿接口（无副作用）+ 服务端确认句单点回显
    let draft = serde_json::json!({
        "version": 9, "updated_at": "x", "default_fee_bps": 10,
        "coins": { "ETC": entry_json(true, 25, GOOD_WALLET) },
    });
    let vd = app
        .post_authorized(
            "/api/nexbea/platform/validate?coin=ETC",
            &draft.to_string(),
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(vd.status, 200);
    assert_eq!(vd.json()["ok"], true);
    assert_eq!(
        vd.json()["confirm_text_expected"].as_str().unwrap(),
        format!("我确认将开发费钱包改为 {GOOD_WALLET}"),
        "新币上架的确认句=钱包句式（服务端生成）"
    );
    assert_eq!(
        app.get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
            .await
            .json()["version"]
            .as_u64()
            .unwrap(),
        v0 + 1,
        "validate 零副作用（相对上一步 KAS 新增后的版本）"
    );
    // explicit 空池 ⇒ error 级（§4.3）
    let exp = serde_json::json!({
        "coin": "LTC",
        "entry": {
            "enabled": true, "fee_bps": 10, "pool_match": "explicit", "explicit_pools": [],
            "wallet": "ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            "worker_suffix": ".nb", "category": "bech32",
        },
        "confirm_text": "我确认将开发费钱包改为 ltc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    })
    .to_string();
    let re = app
        .post_authorized("/api/nexbea/platform/coin", &exp, &tok, "127.0.0.2")
        .await;
    assert_eq!(re.status, 400);
    assert!(re.json()["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["code"] == "required"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_keeps_old_on_invalid_and_publish_emits_active() {
    let (app, tok) = platform_admin().await;
    let rt = app.state.platform.clone().unwrap();
    add_etc_coin(&app, &tok, 10, GOOD_WALLET).await; // v2
    let file = rt.data_dir.join("fee_config.json");
    // 手工改成坏文件 ⇒ reload 400 + 生效副本不变
    std::fs::write(
        &file,
        r#"{"version":5,"updated_at":"x","default_fee_bps":10,"coins":{"ETC":{"enabled":true,"fee_bps":10,"wallet":"0xBAD","worker_suffix":".nb","category":"evm","pool_match":"same_as_user","explicit_pools":[]}}}"#,
    )
    .unwrap();
    let rl = app
        .post_authorized("/api/nexbea/platform/reload", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(rl.status, 400, "坏文件 reload ⇒ 400: {}", rl.body_str());
    let cur = app
        .get_authorized("/api/nexbea/platform/fee-config", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(cur["version"].as_u64().unwrap(), 2, "保持旧生效副本");
    assert_eq!(cur["coins"]["ETC"]["wallet"].as_str().unwrap(), GOOD_WALLET);
    // 版本倒退也拒
    std::fs::write(
        &file,
        r#"{"version":1,"updated_at":"x","default_fee_bps":10,"coins":{}}"#,
    )
    .unwrap();
    assert_eq!(
        app.post_authorized("/api/nexbea/platform/reload", "{}", &tok, "127.0.0.2")
            .await
            .status,
        400,
        "version 只增不减"
    );
    // 好文件（v5）⇒ reload 生效 + publish 额外 active 审计
    std::fs::write(
        &file,
        format!(
            r#"{{"version":5,"updated_at":"2025-02-01T00:00:00Z","default_fee_bps":10,"coins":{{"ETC":{{"enabled":true,"fee_bps":20,"wallet":"{GOOD_WALLET}","worker_suffix":".nb","category":"evm","pool_match":"same_as_user","explicit_pools":[]}}}}}}"#
        ),
    )
    .unwrap();
    let rl2 = app
        .post_authorized("/api/nexbea/platform/reload", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(rl2.status, 200, "reload: {}", rl2.body_str());
    let s = app
        .get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(s["version"].as_u64().unwrap(), 5);
    // 下发即时用新字节（etag v5）
    let r = app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await;
    assert_eq!(r.header("etag").as_deref(), Some("W/\"5-ETC\""));
    assert_eq!(r.json()["fee_bps"], 20);
    let pb = app
        .post_authorized("/api/nexbea/platform/publish", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(pb.status, 200);
    app.wait_for_audit_count("fee_config_active", 1).await;
    app.wait_for_audit_count("fee_config_change", 3).await; // 上架+reload+publish
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_coin_ingest_limit_and_dismiss() {
    let (app, tok) = platform_admin().await;
    let ok = app
        .post(
            "/v1/pending-coin",
            r#"{"coin":"prl","pool_host":"prl-hk.kryptex.network","engine_hint":"h1"}"#,
            "127.0.0.31",
        )
        .await;
    assert_eq!(ok.status, 200, "小写币名归一大写: {}", ok.body_str());
    // 同币再报 ⇒ 聚合 hits=2，样例池保持首见
    app.post(
        "/v1/pending-coin",
        r#"{"coin":"PRL","pool_host":"other.example","engine_hint":"h2"}"#,
        "127.0.0.31",
    )
    .await;
    // 垃圾币名 ⇒ 400
    assert_eq!(
        app.post("/v1/pending-coin", r#"{"coin":"???"}"#, "127.0.0.31")
            .await
            .status,
        400
    );
    // 60/min/IP governor 独立桶：第 61 发 429；另一 IP 不受影响
    let mut denied = 0;
    for i in 0..70 {
        let r = app
            .post(
                "/v1/pending-coin",
                &format!(r#"{{"coin":"X{i}"}}"#),
                "127.0.0.31",
            )
            .await;
        if r.status == 429 {
            denied += 1;
        }
    }
    assert!(denied >= 1, "溢出发必须 429");
    assert_eq!(
        app.post("/v1/pending-coin", r#"{"coin":"ABC"}"#, "127.0.0.32")
            .await
            .status,
        200,
        "per-IP 独立"
    );
    // 管理面列表（默认不含 dismissed）
    let list = app
        .get_authorized("/api/nexbea/platform/pending-coins", &tok, "127.0.0.2")
        .await
        .json();
    let prl = list["pending_coins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["coin"] == "PRL")
        .expect("PRL 聚合行");
    assert_eq!(prl["hits"].as_i64().unwrap(), 2);
    assert_eq!(
        prl["sample_pool"].as_str().unwrap(),
        "prl-hk.kryptex.network"
    );
    // dismiss + 审计；再报复位
    let dm = app
        .post_authorized(
            "/api/nexbea/platform/pending-coins/PRL/dismiss",
            "{}",
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(dm.status, 200);
    app.wait_for_audit_count("coin_report_dismiss", 1).await;
    let list2 = app
        .get_authorized("/api/nexbea/platform/pending-coins", &tok, "127.0.0.2")
        .await
        .json();
    assert!(list2["pending_coins"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["coin"] != "PRL"));
    assert_eq!(
        app.post_authorized(
            "/api/nexbea/platform/pending-coins/NOPE/dismiss",
            "{}",
            &tok,
            "127.0.0.2"
        )
        .await
        .status,
        404
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fee_report_batch_idempotent_and_limited() {
    let (app, _tok) = platform_admin().await;
    let rows = serde_json::json!([
        {"device_id":"s1:0xA.r1","coin":"ETC","pool_address":"etc.example:8008",
         "fee_wallet":"0xPay1","fee_bps":10,"config_version":7,
         "routed_shares":5,"accepted_shares":4,"ts_from_ms":1000,"ts_to_ms":2000},
        {"device_id":"s1:0xA.r2","coin":"KAS","pool_address":"kas.example:1430",
         "fee_wallet":"0xPay2","fee_bps":20,"config_version":7,
         "routed_shares":3,"accepted_shares":3,"ts_from_ms":1000,"ts_to_ms":2000},
    ]);
    let body = serde_json::json!({"batch_id":"b-000001","rows":rows}).to_string();
    let r1 = app.post("/v1/fee-report", &body, "127.0.0.41").await;
    assert_eq!(r1.status, 200, "首报: {}", r1.body_str());
    assert_eq!(r1.json()["inserted"].as_i64().unwrap(), 2);
    // 同 batch 重放 ⇒ duplicate 零写入
    let r2 = app.post("/v1/fee-report", &body, "127.0.0.41").await;
    assert_eq!(r2.json()["duplicate"], true);
    // 整批结构闸：一行坏 ⇒ 400 且不留半批
    let mixed = serde_json::json!({
        "batch_id": "b-000002",
        "rows": [
            {"device_id":"ok","coin":"ETC","pool_address":"p:1","fee_wallet":"0x1","fee_bps":10,
             "config_version":7,"routed_shares":1,"accepted_shares":1,"ts_from_ms":1,"ts_to_ms":2},
            {"device_id":"bad","coin":"lowercase","pool_address":"p:1","fee_wallet":"0x1","fee_bps":10,
             "config_version":7,"routed_shares":1,"accepted_shares":1,"ts_from_ms":1,"ts_to_ms":2},
        ],
    })
    .to_string();
    assert_eq!(
        app.post("/v1/fee-report", &mixed, "127.0.0.41")
            .await
            .status,
        400
    );
    // batch_id 非法
    assert_eq!(
        app.post(
            "/v1/fee-report",
            r#"{"batch_id":"x","rows":[]}"#,
            "127.0.0.41"
        )
        .await
        .status,
        400
    );
    // 6/min/IP（ManualRateGate 挂 TestClock）：b-000001+坏批已占 3 发 ⇒ 补 3 好批到顶，
    // 第 7 发 429；时钟 +61s 恢复
    let good = |i: u32| {
        serde_json::json!({
            "batch_id": format!("b-ok-{i:03}"),
            "rows": [
                {"device_id":"s2:0xB.r1","coin":"ETC","pool_address":"p:1","fee_wallet":"0x1",
                 "fee_bps":10,"config_version":1,"routed_shares":1,"accepted_shares":1,
                 "ts_from_ms":1,"ts_to_ms":2}
            ]
        })
        .to_string()
    };
    let mut codes = vec![r1.status, r2.status];
    for i in 0..5 {
        codes.push(
            app.post("/v1/fee-report", &good(i), "127.0.0.41")
                .await
                .status,
        );
    }
    assert!(codes.contains(&429), "6/min 封顶必须触发: {codes:?}");
    app.clock.advance_ms(61_000);
    assert_eq!(
        app.post("/v1/fee-report", &good(99), "127.0.0.41")
            .await
            .status,
        200,
        "过窗恢复"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_and_rollback_bump_forward() {
    let (app, tok) = platform_admin().await;
    add_etc_coin(&app, &tok, 10, GOOD_WALLET).await; // v2
                                                     // 编辑费率（费率确认句）
    let edit = serde_json::json!({
        "entry": entry_json(true, 33, GOOD_WALLET),
        "confirm_text": "我确认将 ETC 费率改为 33bps",
    })
    .to_string();
    let r = app
        .put_authorized("/api/nexbea/platform/coin/ETC", &edit, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "编辑: {}", r.body_str());
    assert_eq!(r.json()["version"].as_u64().unwrap(), 3);
    // 历史列表 + 全文
    let h = app
        .get_authorized("/api/nexbea/platform/history?limit=10", &tok, "127.0.0.2")
        .await
        .json();
    let vs: Vec<u64> = h["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["version"].as_u64().unwrap())
        .collect();
    assert_eq!(vs, vec![3, 2, 1], "倒序含基线");
    assert_eq!(h["history"][1]["source"], "edit");
    assert_eq!(h["history"][2]["source"], "bootstrap");
    let full2 = app
        .get_authorized("/api/nexbea/platform/history/2", &tok, "127.0.0.2")
        .await
        .json();
    assert_eq!(full2["snapshot"]["coins"]["ETC"]["fee_bps"], 10);
    // 回滚到 v2 ⇒ 以新 version=4 承载旧内容（只增不减）
    let rb = app
        .post_authorized("/api/nexbea/platform/rollback/2", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(rb.status, 200, "rollback: {}", rb.body_str());
    assert_eq!(rb.json()["version"].as_u64().unwrap(), 4);
    assert_eq!(rb.json()["rolled_back_to"].as_u64().unwrap(), 2);
    let live = app.get("/v1/fee-config?coin=ETC", "127.0.0.5").await;
    assert_eq!(live.json()["fee_bps"], 10, "内容=旧快照");
    assert_eq!(
        live.header("etag").as_deref(),
        Some("W/\"4-ETC\""),
        "版本前进防 ETag 歧义"
    );
    app.wait_for_audit_count("fee_config_rollback", 1).await;
    // 不存在的版本 ⇒ 404
    assert_eq!(
        app.post_authorized("/api/nexbea/platform/rollback/99", "{}", &tok, "127.0.0.2")
            .await
            .status,
        404
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_exposes_pin_material_but_never_private_key() {
    let (app, tok) = platform_admin().await;
    let st = app
        .get_authorized("/api/nexbea/platform/status", &tok, "127.0.0.2")
        .await
        .json();
    let m = SigningMaterial::load_or_generate(Some(&seed_b64())).unwrap();
    assert_eq!(st["key_id"].as_str().unwrap(), m.key_id);
    assert_eq!(st["pubkey_b64"].as_str().unwrap(), m.pubkey_b64);
    // 响应全文不得出现私钥痕迹（seed b64 或其派生 hex 都不允许）
    let raw = st.to_string();
    assert!(!raw.contains(&seed_b64()), "响应泄露 seed!");
    assert!(!raw.contains(&hex_of(&SEED)), "响应泄露 seed hex!");
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
