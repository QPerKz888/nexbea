//! 安全审查④回归钉：§8.2 原版保名路由（legacy 兼容子集，web/api/legacy.rs）
//! + 删除的隐蔽 ratio 通道必须 410+指路 message（评审复测原为 405/404 无指引）。
//!
//! 覆盖端点族（全构建，v1 轨跑通即代表三轨装配一致）：日志族 / 币种字典 /
//! 聚合观测（g/workers、g/wallet*、wallet/collect、stat/worker、stat/currency）/
//! 系统盘（device/stats、sysinfo、sys/base|stat|starttime）/ cert 别名族 /
//! config/refresh / web/port/restart 如实 501 / ratio 410。

mod common;

use common::mock_pool::test_tls_cert;
use common::server_row;
use common::{ProxyTestApp, TestApp};
use nexbea::security::Clock as _;
use serde_json::json;
use tower::ServiceExt as _;

async fn seeded_token(app: &TestApp) -> String {
    let uid = app.seed_admin("admin", "rightpass123").await;
    app.token_for(&uid, "admin", 0)
}

// ————————————————————————— 日志族（TermConsole 数据源） —————————————————————————

#[tokio::test]
async fn log_family_endpoints_registered_and_array_shaped() {
    let app = TestApp::new().await;
    let token = seeded_token(&app).await;

    for p in ["/api/running/log", "/api/error/log", "/api/request/log"] {
        let r = app.get_authorized(p, &token, "127.0.0.1").await;
        assert_eq!(r.status, 200, "{p} 必须保名注册（§8.2 日志族）");
        assert!(r.json().is_array(), "{p} 返回行数组（原版 §C 方言）");
    }
    // worker 维度：未知设备=空 lines + 口径 message（不 404，端点存在）
    let w = app
        .get_authorized("/api/worker/srv:rig1/error/log", &token, "127.0.0.1")
        .await;
    assert_eq!(w.status, 200);
    let wj = w.json();
    assert!(wj["lines"].is_array() && wj["message"].is_string(), "{wj}");

    // 免 JWT 一律 401（§8.1-2 认证面）
    let anon = app.get("/api/running/log", "127.0.0.1").await;
    assert_eq!(anon.status, 401);
}

// ————————————————————————— 币种字典 / 聚合观测 / 系统盘 —————————————————————————

#[tokio::test]
async fn sys_stats_and_currency_compat_surface() {
    let app = ProxyTestApp::with_proxy(false, false).await;
    let token = seeded_token(&app.app).await;
    let (_sid, _addr) = app
        .start_port(server_row("srv-cp", "127.0.0.1:1".into(), None, 0, 0, 0))
        .await;

    // 币种字典（server_row currency=ETC）
    let cc = app
        .app
        .get_authorized("/api/currency/config", &token, "127.0.0.1")
        .await;
    assert_eq!(cc.status, 200);
    assert_eq!(
        cc.json()["ETC"]["ports"].as_u64(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&cc.body)
    );

    // 聚合观测
    assert!(app
        .app
        .get_authorized("/api/g/workers", &token, "127.0.0.1")
        .await
        .json()
        .is_array());
    assert!(app
        .app
        .get_authorized("/api/g/wallet/list", &token, "127.0.0.1")
        .await
        .json()
        .is_array());
    let sc = app
        .app
        .get_authorized("/api/stat/currency/ETC", &token, "127.0.0.1")
        .await;
    assert_eq!(sc.status, 200);
    assert!(sc.json()["stat"].is_object() && sc.json()["ports"].is_array());
    // 未知币种=全零聚合（图表层可继续渲染），未知 worker=404
    assert_eq!(
        app.app
            .get_authorized("/api/stat/currency/nosuchcoin", &token, "127.0.0.1")
            .await
            .status,
        200
    );
    assert_eq!(
        app.app
            .get_authorized("/api/stat/worker/srv-cp:ghost", &token, "127.0.0.1")
            .await
            .status,
        404
    );

    // 系统盘族
    for (p, key) in [
        ("/api/device/stats", "online"),
        ("/api/sysinfo", "guards"),
        ("/api/sys/base/info", "build_feature"),
        ("/api/sys/stat", "guards"),
        ("/api/sys/starttime", "start_time_ms"),
    ] {
        let r = app.app.get_authorized(p, &token, "127.0.0.1").await;
        assert_eq!(r.status, 200, "{p} 必须保名注册（§8.2 系统族）");
        assert!(
            r.json().get(key).is_some(),
            "{p} 缺键 {key}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }
    // sysinfo 必须带防护计数器（§8.2「sysinfo 增加防护计数器字段」）
    let si = app
        .app
        .get_authorized("/api/sysinfo", &token, "127.0.0.1")
        .await
        .json();
    assert!(si["guards"].get("handshake_dropped").is_some());

    // web 监听重启：如实 501（不假 200）
    let wr = app
        .app
        .post_authorized("/api/web/port/restart", "{}", &token, "127.0.0.1")
        .await;
    assert_eq!(wr.status, 501);
    assert!(String::from_utf8_lossy(&wr.body).contains("message"));
}

// ————————————————————————— 钱包聚合开关 —————————————————————————

#[tokio::test]
async fn wallet_collect_switch_persists_and_filters() {
    let app = ProxyTestApp::with_proxy(false, false).await;
    let token = seeded_token(&app.app).await;
    let (sid, _addr) = app
        .start_port(server_row("srv-wc", "127.0.0.1:1".into(), None, 0, 0, 0))
        .await;

    let on = app
        .app
        .post_authorized(
            &format!("/api/port/{sid}/wallet/collect"),
            &json!({"enable": 1}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(on.status, 200);
    assert_eq!(on.json()["wallet_collect"], json!(true));
    // 聚合列表（collect=1 过滤面）与全量列表都是数组
    assert!(app
        .app
        .get_authorized("/api/g/wallets/1", &token, "127.0.0.1")
        .await
        .json()
        .is_array());
    assert!(app
        .app
        .get_authorized("/api/g/wallets/0", &token, "127.0.0.1")
        .await
        .json()
        .is_array());
    // 翻转=省略 enable 时取反
    let flip = app
        .app
        .post_authorized(
            &format!("/api/port/{sid}/wallet/collect"),
            "{}",
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(flip.json()["wallet_collect"], json!(false));
    // 未知端口 404
    assert_eq!(
        app.app
            .post_authorized(
                "/api/port/no-such/wallet/collect",
                "{}",
                &token,
                "127.0.0.1"
            )
            .await
            .status,
        404
    );
    app.app.flush_db().await;
    assert!(
        app.app.audit_count("config_refresh").await >= 1,
        "开关变更须审计"
    );
}

// ————————————————————————— cert 别名族 + reset —————————————————————————

#[tokio::test]
async fn cert_alias_family_and_reset() {
    let app = TestApp::new().await;
    let token = seeded_token(&app).await;
    let (pem, key) = test_tls_cert();

    let up = app
        .post_authorized(
            "/api/cert",
            &json!({"name": "panel-a", "pem": pem, "key": key}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(up.status, 200, "POST /api/cert=上传别名（§8.2 cert 族）");
    let up2 = app
        .post_authorized(
            "/api/cert/upload",
            &json!({"name": "panel-b", "pem": pem, "key": key}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(up2.status, 200);
    let list = app.get_authorized("/api/cert", &token, "127.0.0.1").await;
    assert_eq!(list.json()["certs"].as_array().unwrap().len(), 2);
    let reset = app
        .post_authorized("/api/cert/reset", "{}", &token, "127.0.0.1")
        .await;
    assert_eq!(reset.status, 200);
    assert_eq!(reset.json()["deleted"], json!(2));
    assert_eq!(
        app.get_authorized("/api/cert", &token, "127.0.0.1")
            .await
            .json()["certs"]
            .as_array()
            .map(|a| a.len()),
        Some(0)
    );
}

// ————————————————————————— config/refresh（只重读本机文件） —————————————————————————

#[tokio::test]
async fn config_refresh_reads_local_files_only() {
    // TestApp 临时目录无 proxy.toml ⇒ 如实 400 + report 指明（不假 200）
    let app = TestApp::new().await;
    let token = seeded_token(&app).await;
    let r = app
        .post_authorized("/api/config/refresh", "{}", &token, "127.0.0.1")
        .await;
    assert_eq!(r.status, 400, "无 proxy.toml ⇒ 如实报错");
    let body = String::from_utf8_lossy(&r.body).to_string();
    assert!(body.contains("proxy_toml"), "{body}");
    app.flush_db().await;
    assert!(app.audit_count("config_refresh").await >= 1);

    // 在位 proxy.toml ⇒ 200（run 部署形态必有：LoadPurpose::Run 缺文件即生成）
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("proxy.toml"),
        "[mode]\nname = \"engine\"\n[panel]\nbind = \"127.0.0.1\"\n",
    )
    .unwrap();
    let stack = nexbea::app::TestStack::build(tmp.path(), common::T0_MS)
        .await
        .unwrap();
    let uid = "test-uid-cfg".to_string();
    let hash = nexbea::security::argon::hash_password("rightpass123").unwrap();
    stack
        .state
        .db
        .send(move |conn| {
            nexbea::db::query::users::insert_admin(conn, &uid, "admin", &hash)?;
            conn.execute(
                "UPDATE nexbea_users SET must_change_password=0 WHERE username='admin'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let token2 = stack
        .state
        .jwt
        .issue("test-uid-cfg", "admin", "admin", 0, stack.clock.now_ms())
        .unwrap();
    stack
        .state
        .idle_sessions
        .lock()
        .unwrap()
        .insert("test-uid-cfg".into(), stack.clock.now_ms());
    let router = nexbea::web::router::build(stack.state.clone());
    let resp = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/config/refresh")
                .header("authorization", format!("Bearer {token2}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "有效 proxy.toml ⇒ 200");
}

// ————————————————————————— ratio 通道 410 + 指路 —————————————————————————

#[tokio::test]
async fn removed_ratio_channels_answer_410_with_guidance() {
    let app = TestApp::new().await;
    let token = seeded_token(&app).await;
    let paths = [
        "/api/port/srv1/worker/ratio",
        "/api/port/srv1/wallet/ratio",
        "/api/wallet/w1/worker/s1/ratio",
    ];
    for p in paths {
        // 免 JWT 也被认证链先拦（401）——携带合法 token 才见 410 语义面
        let anon = app.post(p, "{}", "127.0.0.1").await;
        assert_eq!(anon.status, 401);
        let g = app.get_authorized(p, &token, "127.0.0.1").await;
        assert_eq!(g.status, 410, "{p} 删除通道必须 410（§8.2，非 405/404）");
        let m = g.json()["message"].as_str().unwrap_or_default().to_string();
        assert!(
            m.contains("fee_bps") && m.contains("gone"),
            "{p} 410 必须带指路 message，got {m}"
        );
        let put = app.put_authorized(p, "{}", &token, "127.0.0.1").await;
        assert_eq!(put.status, 410, "写方法同样 410");
    }
}
