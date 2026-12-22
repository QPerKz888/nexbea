//! T17（stratum-over-WebSocket，§5.4）——wss 监听器端到端：
//!
//! - TLS（certs 表证书）+ WebSocket 握手；端点路径任意（`/stratum`）；
//! - **一个文本帧 = 一行 stratum JSON**：无 `\n` 输入被接受；下行帧无 `\n`；
//! - **二进制帧拒绝**、>4096B 文本帧拒绝（断会话）；
//! - keepalive：服务器周期 Ping（参数注入 150ms）；客户端不读=不 pong ⇒
//!   pong 超时断链；持续读取（自动 pong）⇒ 会话存活；
//! - `?coin=` 提示（§5.2 规则 2）与 **后缀冲突时后缀恒获胜 + hint_conflict
//!   计数**（§5.6 桥语义的 auto 侧收口）。
//!
//! 全程 127.0.0.1 + rcgen 自签证书（零外联）。

#![cfg(feature = "platform")]

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use common::mock_pool::{test_tls_cert, MockPool, PoolPolicy};
use common::TestApp;
use futures_util::{SinkExt, StreamExt};
use nexbea::auto::{AutoRuntime, AutoTuning};
use nexbea::fee::FeeRuntimeConfig;
use tokio_tungstenite::tungstenite::Message;

/// 全测试共享**同一对**自签证书（test_tls_cert 每次调用新生成密钥对 ⇒
/// 服务端表内证书与客户端信任根必须同源，否则 BadSignature）。
fn shared_cert() -> &'static (String, String) {
    static C: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    C.get_or_init(test_tls_cert)
}

async fn auto_app_wss(
    app: &mut TestApp,
) -> (Arc<AutoRuntime>, Arc<nexbea::platform::PlatformRuntime>) {
    auto_app_wss_tuning(
        app,
        AutoTuning {
            no_notify_secs: 3600,
            ..Default::default()
        },
    )
    .await
}

async fn auto_app_wss_tuning(
    app: &mut TestApp,
    tuning: AutoTuning,
) -> (Arc<AutoRuntime>, Arc<nexbea::platform::PlatformRuntime>) {
    app.attach_fee(FeeRuntimeConfig::default()).await;
    let platform = app.attach_platform(None).await;
    // 证书进 certs 表（与 protocol=1 端口同源；与客户端共享同源证书对）
    let (pem, key) = shared_cert().clone();
    app.state
        .db
        .send(move |conn| {
            conn.execute(
                "INSERT INTO certs (id, pem, key) VALUES ('default', ?1, ?2)",
                rusqlite::params![pem, key],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let auto = app.attach_auto(tuning);
    auto.refresh_coins().await;
    (auto, platform)
}

/// wss 客户端：TCP → rustls（信任自签 CA）→ ws 握手（TLS 在传输层完成，
/// tungstenite 只做 ws 协议——与 §1.1「tokio-tungstenite + tokio-rustls」同构）。
async fn ws_client(
    addr: std::net::SocketAddr,
    path: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let (pem, _key) = shared_cert().clone();
    let cfg = nexbea::proxy::connection::pool_client_config(Some(pem.as_bytes())).unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(sni, tcp)
        .await
        .unwrap();
    let url = format!("ws://localhost:{}{path}", addr.port());
    let (ws, _resp) = tokio_tungstenite::client_async(&url, tls).await.unwrap();
    ws
}

async fn send_json(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    >,
    v: serde_json::Value,
) {
    // 故意不带 `\n`（§5.4：一个文本帧=一行，不要求换行）
    ws.send(Message::Text(v.to_string())).await.unwrap();
}

async fn next_msg(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    >,
) -> Message {
    ws.next().await.unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_session_end_to_end_default_coin() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let mut app = TestApp::new().await;
    let (auto, _p) = auto_app_wss(&mut app).await;
    app.seed_listener("ws1", "127.0.0.1:22051", "wss", 0, None, Some("ETC"))
        .await;
    app.seed_route("ws1", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("ws1").await.unwrap();

    let mut ws = ws_client(addr, "/stratum").await;
    send_json(
        &mut ws,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["wminer/1"]}),
    )
    .await;
    send_json(
        &mut ws,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xWs.r1","x"]}),
    )
    .await;
    // 两枚 ack（文本帧、无行尾换行）
    let mut acks = Vec::new();
    while acks.len() < 2 {
        match next_msg(&mut ws).await {
            Message::Text(t) => {
                assert!(!t.ends_with('\n'), "下行帧不带换行: {t:?}");
                let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                if v["id"] == 2 {
                    assert_eq!(v["result"], true, "authorize 必须成功: {v}");
                }
                acks.push(v);
            }
            Message::Close(_) => panic!("握手期被断"),
            _ => {}
        }
    }
    // submit ⇒ ack（走完整 wss 会话数据面）
    send_json(
        &mut ws,
        serde_json::json!({"id":3,"method":"mining.submit","params":["0xWs.r1","job1","0000abcd","6543ab12","01020304"]}),
    )
    .await;
    loop {
        let m = next_msg(&mut ws).await;
        if let Message::Text(t) = m {
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            if v["id"] == 3 {
                assert_eq!(v["result"], true);
                break;
            }
        }
    }
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(
        users,
        vec!["0xWs.r1".to_string()],
        "default_coin 路径零改写"
    );
    ws.close(None).await.ok();
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_query_hint_and_suffix_conflict_rule1_wins() {
    let p_eth = MockPool::start(PoolPolicy::default()).await;
    let p_kas = MockPool::start(PoolPolicy::default()).await;
    let mut app = TestApp::new().await;
    let (auto, _p) = auto_app_wss(&mut app).await;
    app.seed_listener("ws2", "127.0.0.1:22052", "wss", 0, None, None)
        .await;
    app.seed_route("ws2", "ETH", &p_eth.addr_str(), 0, 0, 100)
        .await;
    app.seed_route("ws2", "KAS", &p_kas.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("ws2").await.unwrap();

    // ① 纯提示（username 无币种末段）⇒ 规则 2 采信 ⇒ 进 KAS 池
    let mut ws = ws_client(addr, "/stratum?coin=KAS").await;
    send_json(
        &mut ws,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["b/1"]}),
    )
    .await;
    send_json(
        &mut ws,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xHintOnly.w1","x"]}),
    )
    .await;
    let mut authed = false;
    while !authed {
        if let Message::Text(t) = next_msg(&mut ws).await {
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            if v["id"] == 2 {
                assert_eq!(v["result"], true, "提示定币必须成会话: {v}");
                authed = true;
            }
        }
    }
    ws.close(None).await.ok();
    let uk = p_kas.auth_users.lock().unwrap().clone();
    assert_eq!(uk, vec!["0xHintOnly.w1".to_string()], "规则 2 零改写");

    // ② 冲突：后缀 ETH vs 提示 KAS ⇒ 后缀恒获胜 + coin_hint_conflict 计数
    let before = auto.counters.coin_hint_conflict.load(Ordering::Relaxed);
    let mut ws = ws_client(addr, "/stratum?coin=KAS").await;
    send_json(
        &mut ws,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["b/1"]}),
    )
    .await;
    send_json(
        &mut ws,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xConf.ETH","x"]}),
    )
    .await;
    let mut authed = false;
    while !authed {
        if let Message::Text(t) = next_msg(&mut ws).await {
            let v: serde_json::Value = serde_json::from_str(&t).unwrap();
            if v["id"] == 2 {
                assert_eq!(v["result"], true, "后缀会话必须建立: {v}");
                authed = true;
            }
        }
    }
    ws.close(None).await.ok();
    let ue = p_eth.auth_users.lock().unwrap().clone();
    assert_eq!(ue, vec!["0xConf".to_string()], "后缀获胜：进 ETH 池且剥离");
    assert!(
        p_kas.auth_users.lock().unwrap().len() == 1,
        "KAS 池未再收流"
    );
    assert_eq!(
        auto.counters.coin_hint_conflict.load(Ordering::Relaxed),
        before + 1
    );
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_frame_rejected() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let mut app = TestApp::new().await;
    let (auto, _p) = auto_app_wss(&mut app).await;
    app.seed_listener("ws3", "127.0.0.1:22053", "wss", 0, None, Some("ETC"))
        .await;
    app.seed_route("ws3", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("ws3").await.unwrap();

    let mut ws = ws_client(addr, "/stratum").await;
    send_json(
        &mut ws,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["b/1"]}),
    )
    .await;
    send_json(
        &mut ws,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xBin.r1","x"]}),
    )
    .await;
    // 握手 ack 后注入二进制帧 ⇒ §5.4 拒绝（断会话）
    let mut saw_ack = 0;
    while saw_ack < 2 {
        if let Message::Text(_) = next_msg(&mut ws).await {
            saw_ack += 1;
        }
    }
    ws.send(Message::Binary(vec![0xff, 0xd8, 0x01]))
        .await
        .unwrap();
    // 会话必须终结（Close 帧或流错误）
    let died = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) => return true,
                Some(Ok(Message::Close(_))) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await;
    assert!(matches!(died, Ok(true)), "二进制帧必须被拒并断会话");
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversize_frame_rejected() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let mut app = TestApp::new().await;
    let (auto, _p) = auto_app_wss(&mut app).await;
    app.seed_listener("ws4", "127.0.0.1:22054", "wss", 0, None, Some("ETC"))
        .await;
    app.seed_route("ws4", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("ws4").await.unwrap();

    let mut ws = ws_client(addr, "/stratum").await;
    // 第一帧就超限（>4096）⇒ 断（§7.5 行上限同口径）
    ws.send(Message::Text("x".repeat(5000))).await.unwrap();
    let died = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) => return true,
                Some(Ok(Message::Close(_))) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await;
    assert!(matches!(died, Ok(true)), "超限帧必须断会话");
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keepalive_ping_and_pong_timeout() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let mut app = TestApp::new().await;
    // 真实时钟注入：150ms Ping / 1.2s Pong 超时
    let (auto, _p) = auto_app_wss_tuning(
        &mut app,
        AutoTuning {
            no_notify_secs: 3600,
            ws_ping_ms: 150,
            ws_pong_ms: 1200,
            ..Default::default()
        },
    )
    .await;
    app.seed_listener("ws5", "127.0.0.1:22055", "wss", 0, None, Some("ETC"))
        .await;
    app.seed_route("ws5", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("ws5").await.unwrap();

    // ① 正常读端：tungstenite 自动 pong ⇒ 至少收到 2 个 Ping 且会话存活
    let mut ws = ws_client(addr, "/stratum").await;
    send_json(
        &mut ws,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["b/1"]}),
    )
    .await;
    send_json(
        &mut ws,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xKa.r1","x"]}),
    )
    .await;
    let mut pings = 0;
    let mut auth_ok = false;
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_millis(700) {
        if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(400), ws.next()).await {
            match m.unwrap() {
                Message::Ping(_) => pings += 1,
                Message::Text(t) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap();
                    if v["id"] == 2 && v["result"] == true {
                        auth_ok = true;
                    }
                }
                _ => {}
            }
        }
    }
    assert!(auth_ok, "会话建立");
    assert!(pings >= 2, "周期 Ping 到位（收到 {pings} 个）");

    // ② 静默不读端（不产 pong）⇒ 超时断链
    let mut ws2 = ws_client(addr, "/stratum").await;
    send_json(
        &mut ws2,
        serde_json::json!({"id":1,"method":"mining.subscribe","params":["b/1"]}),
    )
    .await;
    send_json(
        &mut ws2,
        serde_json::json!({"id":2,"method":"mining.authorize","params":["0xKa.r2","x"]}),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(2200)).await; // > pong_timeout
    let died = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ws2.next().await {
                None | Some(Err(_)) => return true,
                Some(Ok(Message::Close(_))) => return true,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await;
    assert!(
        matches!(died, Ok(true)),
        "60s 无 Pong 断开的注入版（pong 超时）必须生效"
    );
    auto.stop_all().await;
}
