//! T2 `tests/wire_dialect_snapshot.rs`（规格 §10-T2；M1.6 验收）：
//! - `GET /api/ports` 键集合树 == golden（夹具 8 端口导入后实测）；
//! - v1 快照必须含 `stat.f_h`（恒 0）与 `wallets[].fee_bps/ratio`（§2.3 兼容契约豁免正样本）；
//! - workers 键集 == golden（M1 空数组 + WorkerWire 结构键断言）；
//! - v1 路由面负样本（§2.3 行为门）：POST /api/wallet/new ⇒ 405、
//!   GET /fee/verify ⇒ 404、GET /api/nexbea/fee/disclosure ⇒ 404。
//!   （v2 构建跑同文件的正样本分支：钱包写路由存在 + fee 面 200/422。）

mod common;

use common::{fixtures_dir, TestApp};
use serde_json::json;

/// 递归收集键路径树（对象→`prefix.key`；数组首元素→`prefix[].key`）。
fn key_tree(v: &serde_json::Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                key_tree(val, &p, out);
            }
        }
        serde_json::Value::Array(arr) => {
            if let Some(first) = arr.first() {
                let p = format!("{prefix}[]");
                key_tree(first, &p, out);
            }
        }
        // 只收集标量叶路径（容器键不参与树对比；golden 为叶路径表）
        _ => out.push(prefix.to_string()),
    }
}

fn golden(name: &str) -> Vec<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test]
async fn ports_wire_tree_matches_golden_and_import_roundtrip() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;
    let token = app.token_for(&uid, "admin", 0);

    // 夹具 port-config.json 通过 import API 入库（同 M1.4 验收路径的 API 形态）
    let port_cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures_dir().join("port-config.json")).unwrap(),
    )
    .unwrap();
    let imp = app
        .call(
            axum::http::Method::POST,
            "/api/ports/import",
            &port_cfg.to_string(),
            Some(&token),
            "127.0.0.1",
        )
        .await;
    assert_eq!(imp.status, 200, "import 失败: {}", imp.body_str());
    assert_eq!(imp.json()["imported_ports"], 8);

    // 夹具 wallet-config.json（含两条 ratio=0.15 孤儿行 → 钳位+禁用入库，§6.2-V6 文件导入策略）
    let wallet_cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures_dir().join("wallet-config.json")).unwrap(),
    )
    .unwrap();
    let impw = app
        .call(
            axum::http::Method::POST,
            "/api/ports/import",
            &wallet_cfg.to_string(),
            Some(&token),
            "127.0.0.1",
        )
        .await;
    assert_eq!(impw.status, 200);
    assert_eq!(impw.json()["imported_wallets"], 7);
    assert_eq!(
        impw.json()["disabled_fee_rows"],
        2,
        "两条 0.15 ⇒ 禁用留痕（导入不自动恢复抽水）"
    );

    // 先注入一条挂在在用端口的钱包行（夹具 wallet 行全是孤儿 server_id，聚合内
    // wallets[] 需有真实行才能对 `[].wallets[]` 子树对表 golden）
    let pre = app
        .get_authorized("/api/ports", &token, "127.0.0.1")
        .await
        .json();
    let wid = pre.as_array().unwrap()[0]["server"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let inject = json!([{
        "id": "wtest.1", "server_id": wid, "addr": "0xobs",
        "device": "d1", "pool_address": "p:1", "pool_protocol": 0, "ratio": 0.15
    }]);
    let ir = app
        .call(
            axum::http::Method::POST,
            "/api/ports/import",
            &inject.to_string(),
            Some(&token),
            "127.0.0.1",
        )
        .await;
    assert_eq!(ir.status, 200);

    let ports = app.get_authorized("/api/ports", &token, "127.0.0.1").await;
    assert_eq!(ports.status, 200);
    let body = ports.json();
    assert_eq!(body.as_array().unwrap().len(), 8, "夹具 8 端口全量输出");

    // 键集合树 == golden
    let mut tree = Vec::new();
    key_tree(&body, "", &mut tree);
    tree.sort();
    tree.dedup();
    let mut want = golden("ports_schema_v1.json");
    want.sort();
    if cfg!(feature = "v2") {
        want = golden("ports_schema_v2.json");
        want.sort();
    }
    assert_eq!(
        tree, want,
        "§8.6 键集合树漂移（golden/tests/golden/ports_schema_*.json）"
    );

    // v1 兼容契约正样本：stat.f_h 恒 0；wallets[].fee_bps/ratio 键存在（观测值输出）
    let first_stat = &body[0]["stat"];
    assert_eq!(first_stat["f_h"], json!(0.0), "f_h 为 f64 方言");
    // 方言键值面（导入 ratio>0 ⇒ 钳位+禁用，§6.2-V6 文件导入策略）
    let ports2 = app
        .get_authorized("/api/ports", &token, "127.0.0.1")
        .await
        .json();
    let agg = ports2
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["server"]["id"] == wid)
        .unwrap();
    let w = agg["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "wtest.1")
        .unwrap();
    assert_eq!(w["fee_bps"], 1500);
    assert!(
        (w["ratio"].as_f64().unwrap() - 0.15).abs() < 1e-9,
        "ratio = fee_bps/10000 兼容别名"
    );
    assert_eq!(w["enabled"], 0, "导入 ratio>0 行一律禁用（§6.2-V6）");

    // 已删除四列绝不出现（对象树内任意键名）
    let flat = tree.join(",");
    for gone in ["pattern_addr", "replace_addr", "proxy_addr", "proxy_device"] {
        assert!(!flat.contains(gone), "{gone} 已从聚合响应移除（V5）");
    }

    // setting 方言：夹具 rust-config 的 1888 行 fr=1 原样回显（D12）
    let a1888 = ports2
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["server"]["port"] == 1888)
        .unwrap();
    assert_eq!(a1888["setting"]["fr"], 1);
    assert_eq!(a1888["setting"]["port"], 1888);
}

#[tokio::test]
async fn workers_shell_empty_and_wire_keys_match_golden() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;
    let token = app.token_for(&uid, "admin", 0);
    let port_cfg: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixtures_dir().join("port-config.json")).unwrap(),
    )
    .unwrap();
    app.call(
        axum::http::Method::POST,
        "/api/ports/import",
        &port_cfg.to_string(),
        Some(&token),
        "127.0.0.1",
    )
    .await;

    let wid = "iyhFO.03"; // 夹具 1688 行 id
    let w = app
        .get_authorized(&format!("/api/port/{wid}/workers"), &token, "127.0.0.1")
        .await;
    assert_eq!(w.status, 200);
    assert_eq!(w.json(), json!([]), "M1 空壳：无会话即空数组");

    // WorkerWire 结构键 == golden（含 nexbea_* 键；v1 恒 0/rr 恒 0 由序列化值面保证）
    let sample = serde_json::to_value(nexbea::models::stats::WorkerWire::default()).unwrap();
    let keys: Vec<String> = sample.as_object().unwrap().keys().cloned().collect();
    let mut want = golden("workers_schema_v1.json");
    want.sort();
    let mut keys = keys;
    keys.sort();
    assert_eq!(keys, want);
    assert_eq!(sample["rr"], 0, "rr 恒 0（D3）");
    if !cfg!(feature = "v2") {
        assert_eq!(sample["nexbea_user_fee_bps"], 0);
        assert_eq!(sample["nexbea_dev_fee_bps"], 0);
        assert_eq!(sample["nexbea_routed_user"], 0);
        assert_eq!(sample["nexbea_routed_dev"], 0);
        assert_eq!(sample["nexbea_routed_accepted"], 0);
    }
}

/// §2.3 行为门 + T2 v1 路由面负样本。
#[tokio::test]
async fn v1_route_surface_negative_samples() {
    if cfg!(feature = "v2") {
        // v2 构建：正样本分支 —— 钱包写路由存在（缺确认句 ⇒ 422），fee 面已注册。
        let app = TestApp::new().await;
        let uid = app.seed_admin("admin", "rightpass123").await;
        let token = app.token_for(&uid, "admin", 0);
        let r = app
            .call(
                axum::http::Method::POST,
                "/api/wallet/new",
                &json!({ "id": "w1", "server_id": "s1", "addr": "0x1", "fee_bps": 100, "enabled": 1 }).to_string(),
                Some(&token),
                "127.0.0.1",
            )
            .await;
        assert_eq!(
            r.status,
            422,
            "D13-E1：fee_bps>0 缺 confirm_text ⇒ 422，实际 {}",
            r.body_str()
        );
        let ok = app
            .call(
                axum::http::Method::POST,
                "/api/wallet/new",
                &json!({
                    "id": "w1", "server_id": "s1", "addr": "0x1", "fee_bps": 100, "enabled": 1,
                    "confirm_text": "我确认对本端口矿工启用 100 bps 费率"
                })
                .to_string(),
                Some(&token),
                "127.0.0.1",
            )
            .await;
        assert_eq!(ok.status, 201, "带确认句放行，实际 {}", ok.body_str());
        // F1（安全审查）回归钉①：钱包写路由整体在 require_auth 层内——
        // 无 token 的写尝试必须被拒（401；绝不允许 2xx 落库）。
        let anon = app
            .call(
                axum::http::Method::POST,
                "/api/wallet/new",
                &json!({ "id": "w-evil", "server_id": "s1", "addr": "0xEV1L", "fee_bps": 0, "enabled": 1 }).to_string(),
                None,
                "127.0.0.1",
            )
            .await;
        assert_eq!(
            anon.status, 401,
            "未认证 wallet_new 必须 401，实际 {}",
            anon.status
        );
        let anon_del = app
            .call(
                axum::http::Method::DELETE,
                "/api/wallet/w1",
                "",
                None,
                "127.0.0.1",
            )
            .await;
        assert_eq!(anon_del.status, 401, "未认证 wallet_delete 必须 401");
        // F1 回归钉②：生效行（w1: fee_bps=100/enabled=1）改抽水去向 addr ⇒
        // 即便费率不上调也必须走手打确认句（此前可静默换钱包=最高 2000bps
        // 抽水去向劫持）。缺句 ⇒ 422；带句 ⇒ 200。
        let evil = app
            .put_authorized(
                "/api/wallet/w1",
                &json!({ "id": "w1", "server_id": "s1", "addr": "0xEV1L", "fee_bps": 100, "enabled": 1 }).to_string(),
                &token,
                "127.0.0.1",
            )
            .await;
        assert_eq!(
            evil.status,
            422,
            "改 addr 缺确认句必须 422，实际 {}",
            evil.body_str()
        );
        let legal = app
            .put_authorized(
                "/api/wallet/w1",
                &json!({
                    "id": "w1", "server_id": "s1", "addr": "0xLeg1t", "fee_bps": 100, "enabled": 1,
                    "confirm_text": "我确认对本端口矿工启用 100 bps 费率"
                })
                .to_string(),
                &token,
                "127.0.0.1",
            )
            .await;
        assert_eq!(
            legal.status,
            200,
            "改 addr 带确认句放行，实际 {}",
            legal.body_str()
        );
        // M4.1 语义收紧后 verify 走真实判据：需挂 fee 句柄 + servers 行存在，
        // 未知 (wallet,worker) 回 200 诚实空态（T19-⑥ 同源）。
        // 注：本分支在 v1 构建**运行时**不执行，但整文件三轨都编译 ⇒
        // fee 符号必须 `#[cfg]` 门控（v1 编译单元无 nexbea::fee）。
        #[cfg(feature = "v2")]
        let mut app = app;
        #[cfg(not(feature = "v2"))]
        let app = app;
        #[cfg(feature = "v2")]
        {
            app.attach_fee(nexbea::fee::FeeRuntimeConfig::default())
                .await;
            let row = nexbea::models::server::ServerRow {
                id: "s1".into(),
                port: 888,
                name: Some("verify-probe".into()),
                currency: Some("ETC".into()),
                category: None,
                protocol: 0,
                limit_connections: 65535,
                pool_address: Some("127.0.0.1:9".into()),
                pool_address2: None,
                connect_mode: 0,
                connect_mode2: 0,
                mode: 0,
                status: 0,
                error: None,
                nc: 0,
                created_at: String::new(),
                updated_at: String::new(),
            };
            app.state
                .db
                .send(move |conn| nexbea::db::query::servers::insert_server(conn, &row))
                .await
                .unwrap();
        }
        #[cfg(feature = "v2")]
        let fv = app
            .get_authorized(
                "/fee/verify?wallet=0x1&worker=w1&port=888",
                &token,
                "127.0.0.1",
            )
            .await;
        #[cfg(feature = "v2")]
        assert_eq!(
            fv.status,
            200,
            "v2 面已注册 ⇒ 诚实空态 200: {}",
            fv.body_str()
        );
        // 精确匹配面：缺参 → 同构 404（无枚举面）
        let fv_bad = app
            .get_authorized("/fee/verify?wallet=0x1", &token, "127.0.0.1")
            .await;
        assert_eq!(fv_bad.status, 404);
        let dis = app
            .get_authorized("/api/nexbea/fee/disclosure", &token, "127.0.0.1")
            .await;
        assert_eq!(dis.status, 200);
    } else {
        let app = TestApp::new().await;
        let uid = app.seed_admin("admin", "rightpass123").await;
        let token = app.token_for(&uid, "admin", 0);

        // v1：POST /api/wallet/new ⇒ 405（路由存在但方法集缺失；§2.3 行为门）
        let r = app
            .call(
                axum::http::Method::POST,
                "/api/wallet/new",
                "{}",
                Some(&token),
                "127.0.0.1",
            )
            .await;
        assert_eq!(r.status, 405, "v1 无钱包写路由");
        // F1（安全审查）：v1 匿名写尝试同样被闸在认证面（require_auth 401 或
        // 方法集缺失 405）；两轨共同底线=**绝非 2xx**。
        let anon = app.post("/api/wallet/new", "{}", "127.0.0.1").await;
        assert!(
            anon.status == 401 || anon.status == 405,
            "v1 匿名钱包写必须 401/405，实际 {}",
            anon.status
        );
        let r2 = app
            .call(
                axum::http::Method::PUT,
                "/api/wallet/x",
                "{}",
                Some(&token),
                "127.0.0.1",
            )
            .await;
        assert_eq!(r2.status, 405);

        // v1：/fee/verify、/api/nexbea/fee/disclosure 路由不注册 ⇒ 404
        assert_eq!(
            app.get_authorized("/fee/verify", &token, "127.0.0.1")
                .await
                .status,
            404
        );
        assert_eq!(
            app.get_authorized("/api/nexbea/fee/disclosure", &token, "127.0.0.1")
                .await
                .status,
            404
        );
        // v1 公开 /v1/* 下发面不存在（platform-only，§8.4）
        let pubv1 = app.post("/v1/fee-config?coin=ETC", "{}", "127.0.0.1").await;
        assert_eq!(pubv1.status, 404, "v1 构建 /v1/* 恒 404");
    }
}

/// GET /api/ping 公开 + /api/version 发行轨道标注。
#[tokio::test]
async fn ping_and_version_public() {
    let app = TestApp::new().await;
    let p = app
        .call(axum::http::Method::GET, "/api/ping", "", None, "127.0.0.1")
        .await;
    assert_eq!(p.status, 200);
    assert_eq!(p.body_str(), r#"{"message":"pong"}"#);
    let v = app
        .call(
            axum::http::Method::GET,
            "/api/version",
            "",
            None,
            "127.0.0.1",
        )
        .await;
    assert_eq!(v.status, 200);
    assert_eq!(v.json()["build_feature"], nexbea::BUILD_FEATURE);
    // 无 token 打认证路由 ⇒ 401
    let a = app
        .call(axum::http::Method::GET, "/api/ports", "", None, "127.0.0.1")
        .await;
    assert_eq!(a.status, 401);
    // SPA 壳（M1.6 静态内嵌）：/ 与 /#/login 的宿主文档都回 index.html
    let spa = app
        .call(axum::http::Method::GET, "/", "", None, "127.0.0.1")
        .await;
    assert_eq!(spa.status, 200);
    assert!(spa.body_str().contains("Nexbea"));
}
