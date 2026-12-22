//! M4.7/M4.8 告警与 TLS 面：
//!
//! - webhook：mock 接收端断言**掉线通知体**（T「webhook mock 断言掉线通知体」：
//!   event/text/title/body 字段）；未配置 URL ⇒ 零出站；同键 60s 抑制；
//!   GET 面板视图脱敏（path=token 不外泄）；非法 URL 400；
//! - 面板证书 CRUD（cert_upload 实解析校验 + cert_change 审计 + 清单/删除）；
//! - web_tls：持久化开关（重启生效语义如实 active=false）+ 审计；
//! - T17：`axum_server::bind_rustls` 真实 HTTPS 端到端（自签根信任，
//!   GET /api/ping 200——面板 TLS 监听器可用性的现场证明）。
//!
//! 全程 127.0.0.1。

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use common::TestApp;

// ———————————————————————————— webhook ————————————————————————————

#[derive(Clone, Default)]
struct Mock {
    hits: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl Mock {
    async fn serve() -> (SocketAddr, Self) {
        let m = Mock::default();
        let m2 = m.clone();
        let app = axum::Router::new().route(
            "/hook/{token}",
            axum::routing::post(
                |axum::extract::Path(token): axum::extract::Path<String>,
                 body: axum::body::Bytes| async move {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(
                        serde_json::json!({"raw": String::from_utf8_lossy(&body).to_string()}),
                    );
                    let mut v = v;
                    if let Some(o) = v.as_object_mut() {
                        o.insert("_token".into(), serde_json::json!(token));
                    }
                    m2.hits.lock().unwrap().push(v);
                    (axum::http::StatusCode::OK, "ok")
                },
            ),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(l, app).await.ok();
        });
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (addr, m)
    }
    async fn wait_hits(&self, n: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            if self.hits.lock().unwrap().len() >= n {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "webhook 投递未达 {n} 条"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

async fn stack_with_notify() -> (TestApp, Arc<nexbea::notify::NotifyHandle>, Mock, String) {
    let app = TestApp::new().await;
    let (addr, mock) = Mock::serve().await;
    let (handle, rx) = nexbea::notify::channel();
    let tls = nexbea::proxy::connection::pool_client_config(None).unwrap();
    nexbea::notify::spawn_webhook(app.state.db.clone(), tls, rx);
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    // 配置 URL（ServerChan 形态 path 带 token——脱敏断言用）
    let body = serde_json::json!({"url": format!("http://{addr}/hook/SCTPsecret123")}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/webhook", &body, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "配置 webhook: {}", r.body_str());
    // 测试直投句柄=与 worker finish 同一入口（TestStack 装配的是 disabled 句柄，
    // 出站面由本测试独立验证，避免污染其余用例的零出站前提）
    (app, handle, mock, tok)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn webhook_delivers_offline_body_with_suppression() {
    let (app, handle, mock, tok) = stack_with_notify().await;
    // 未配置面的对偶检查：先打两条同端口事件 ⇒ 抑制窗内只投递 1 条
    handle.port_offline("s1", "port 8008");
    handle.port_offline("s1", "port 8008");
    mock.wait_hits(1).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(mock.hits.lock().unwrap().len(), 1, "同键 60s 抑制");
    let h = mock.hits.lock().unwrap()[0].clone();
    assert_eq!(h["event"], "port_offline");
    assert_eq!(h["server_id"], "s1");
    assert!(
        h["text"].as_str().unwrap().contains("8008"),
        "通用文本字段: {h}"
    );
    assert!(
        h["title"].is_string() && h["body"].is_string(),
        "ServerChan 兼容三件套"
    );
    assert_eq!(h["_token"], "SCTPsecret123");
    // 不同端口=不同键 ⇒ 第二条照发
    handle.port_offline("s2", "port 14444");
    mock.wait_hits(2).await;
    // 面板视图脱敏：GET 不回显 token path
    let r = app
        .get_authorized("/api/nexbea/security/webhook", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    let j = r.json();
    assert_eq!(j["enabled"], true);
    let masked = j["url_masked"].as_str().unwrap();
    assert!(
        masked.contains("/···") && !masked.contains("SCTPsecret123"),
        "脱敏: {masked}"
    );
    // 非法 URL 400
    let bad = serde_json::json!({"url": "ftp://x"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/webhook", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400);
    // 清空 ⇒ 关闭；后续事件零出站（默认关语义）
    let off = serde_json::json!({"url": ""}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/webhook", &off, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    handle.port_offline("s3", "port 1");
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(mock.hits.lock().unwrap().len(), 2, "清空后零出站");
    app.wait_for_audit_count("config_refresh", 2).await; // set×2 留痕
}

// ———————————————————————————— 证书 + web_tls + T17 HTTPS ————————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cert_crud_web_tls_and_live_https_listener() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);

    // 未上传证书 ⇒ web_tls 开了也不 active（诚实披露）
    let r = app
        .post_authorized("/api/web/tls/1", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["restart_required"], true);
    let r = app.get_authorized("/api/web/tls", &tok, "127.0.0.2").await;
    let j = r.json();
    assert_eq!(j["enabled"], true);
    assert_eq!(j["active"], false);
    assert_eq!(j["cert_present"], false);
    app.wait_for_audit_count("web_tls_change", 1).await;

    // 坏证书 400（rustls 实解析）
    let bad = serde_json::json!({"name": "panel", "pem": "junk", "key": "junk"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/cert", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "坏证书必须拒收");

    // 好证书上传 ⇒ 清单+指纹 ⇒ cert_change 审计
    let (pem, key) = common::mock_pool::test_tls_cert();
    let good = serde_json::json!({"name": "panel", "pem": pem, "key": key}).to_string();
    let r = app
        .post_authorized("/api/nexbea/cert", &good, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "上传: {}", r.body_str());
    assert_eq!(r.json()["fingerprint"].as_str().unwrap().len(), 12);
    let r = app
        .get_authorized("/api/nexbea/cert", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.json()["certs"].as_array().unwrap().len(), 1);
    let r = app
        .delete_authorized("/api/nexbea/cert/nope", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 404);
    app.wait_for_audit_count("cert_change", 1).await;

    // —— T17：用同一套装配（rustls ServerConfig 来自上传的证书）真起 HTTPS 面 ——
    let st = app.state.clone();
    let router = nexbea::web::router::build(st.clone());
    let cfg =
        nexbea::proxy::connection::miner_server_config(pem.as_bytes(), key.as_bytes()).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l); // 让 axum-server 自绑同口（本机瞬时重绑，失败重试）
    tokio::spawn(async move {
        // drop 与 axum-server bind 之间有微小窗口，端口偶发占用 ⇒ 重试
        for _ in 0..50 {
            let svc = router
                .clone()
                .into_make_service_with_connect_info::<SocketAddr>();
            let res = axum_server::bind_rustls(
                addr,
                axum_server::tls_rustls::RustlsConfig::from_config(cfg.clone()),
            )
            .serve(svc)
            .await;
            if res.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                continue;
            }
            break;
        }
    });
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            continue;
        }
        break;
    }
    // 原始 TLS 客户端（信任自签根）打 GET /api/ping
    let der = rustls_pemfile::certs(&mut std::io::Cursor::new(&pem))
        .next()
        .unwrap()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    // ring provider 与 src/proxy/connection.rs 同一口径：本仓 rustls 特性
    // 刻意钉 ring（Cargo.toml：避开 aws-lc 在 Windows 的构建负担），
    // deprecation 提示只针对 PQ 默认迁移，非本仓可用性问题。
    #[allow(deprecated)]
    let ccfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    let ok = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let tcp = match tokio::net::TcpStream::connect(addr).await {
                Ok(t) => t,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let conn = tokio_rustls::TlsConnector::from(ccfg.clone())
                .connect("localhost".try_into().unwrap(), tcp);
            let Ok(mut tls) = conn.await else {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let req = "GET /api/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            if tls.write_all(req.as_bytes()).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf).await;
            let text = String::from_utf8_lossy(&buf).to_string();
            if text.contains("200 OK") {
                return text;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("HTTPS 面板应在 10s 内应答");
    assert!(ok.contains("200 OK"), "T17 HTTPS: {ok}");
}
