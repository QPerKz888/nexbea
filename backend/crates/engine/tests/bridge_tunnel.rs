//! M4.5 T14（§5.6 桥）：矿机 LAN tcp ⇄ 出站 wss **1:1 字节直通** 的现场证明。
//!
//! 断言面：
//! 1. 500 并发矿机 × 3 submit：上游收到集合与发送集合**逐字节相等**
//!    （无改写/无丢失/无重复）；`?coin=` 握手提示注入（map coin=ETH）；
//! 2. 下行字节保真：上游 Text 帧（含非 ASCII）落地矿机=原文+`\n`；
//! 3. Offline 拒接：隧道不可用时新连接 TCP 层即断 + rejected_offline 计数；
//! 4. 离线只缓冲 submit：全局 FIFO 满 10000 丢最旧计数（10005 入 ⇒
//!    dropped_full=5），非 submit 离线即弃计数；恢复后**按序** flush——
//!    上游收到 id 恰为 6..=10005 严格递增；
//! 5. max_miners 容量闸（rejected_max）；
//! 6. 面板 status/PUT map（v2 面；engine 模式 404 负样本；bridge.toml 落盘 +
//!    config_refresh 审计 + upstream host 打码）。
//!
//! 退避序列 1→2→4→…→60s 与 FIFO 单元语义在 `bridge/tunnel.rs` 单测
//! （虚拟时钟+恒等抖动）钉死；本文件=全链路行为。全程 127.0.0.1。

#![cfg(feature = "v2")]

mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::Message;

use nexbea::bridge::{BridgeConfig, BridgeMapEntry, BridgeRuntime};
use nexbea::security::{Clock, SystemClock};

fn shared_cert() -> &'static (String, String) {
    static C: OnceLock<(String, String)> = OnceLock::new();
    C.get_or_init(common::mock_pool::test_tls_cert)
}

// —————————————————————— 假官方 auto（TLS + wss，accept_hdr 记录握手 URI）——————————————————————

struct FakeUp {
    addr: SocketAddr,
    server: Arc<rustls::ServerConfig>,
    /// Some=正在听；crash 置 None（accept 任务被 abort 时 socket 关闭 ⇒
    /// 后续 connect=立即 refused，而不是挂进 OS backlog 假连通）。
    listener: Mutex<Option<tokio::net::TcpListener>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// 收到的上行帧文本（不含行尾 \n；桥剥 \n 上送=原文）。
    lines: Arc<Mutex<Vec<String>>>,
    /// 每条 wss 握手的 path+query（断言 ?coin=）。
    paths: Arc<Mutex<Vec<String>>>,
    ack_submits: AtomicBool,
}

impl FakeUp {
    fn new() -> Arc<Self> {
        let (cert, key) = shared_cert().clone();
        let server =
            nexbea::proxy::connection::miner_server_config(cert.as_bytes(), key.as_bytes())
                .unwrap();
        let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_l.local_addr().unwrap();
        std_l.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(std_l).unwrap();
        Arc::new(Self {
            addr,
            server,
            listener: Mutex::new(Some(listener)),
            tasks: Mutex::new(Vec::new()),
            lines: Arc::new(Mutex::new(Vec::new())),
            paths: Arc::new(Mutex::new(Vec::new())),
            ack_submits: AtomicBool::new(true),
        })
    }

    fn no_ack(self: &Arc<Self>) -> &Arc<Self> {
        self.ack_submits.store(false, Ordering::Relaxed);
        self
    }

    fn start(self: &Arc<Self>) -> &Arc<Self> {
        let listener = self
            .listener
            .lock()
            .unwrap()
            .take()
            .expect("already started");
        let me = self.clone();
        let h = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let me2 = me.clone();
                let me3 = me.clone();
                let ch = tokio::spawn(async move {
                    me2.conn(tcp).await;
                });
                me3.tasks.lock().unwrap().push(ch);
            }
        });
        self.tasks.lock().unwrap().push(h);
        self
    }

    /// 断链=abort 全部任务（accept+每连接）+ 清记录；端口随之释放。
    fn crash(&self) {
        let hs: Vec<_> = self.tasks.lock().unwrap().drain(..).collect();
        for h in hs {
            h.abort();
        }
        self.lines.lock().unwrap().clear();
        self.paths.lock().unwrap().clear();
    }

    /// 同地址重听（crash 后端口可能瞬时占用 ⇒ 短重试）。
    fn restart(self: &Arc<Self>) {
        let mut bound = None;
        for _ in 0..40 {
            match std::net::TcpListener::bind(self.addr) {
                Ok(s) => {
                    s.set_nonblocking(true).unwrap();
                    bound = Some(tokio::net::TcpListener::from_std(s).unwrap());
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        *self.listener.lock().unwrap() = bound;
        self.start();
    }

    async fn conn(self: &Arc<Self>, tcp: tokio::net::TcpStream) {
        let Ok(tls) = tokio_rustls::TlsAcceptor::from(self.server.clone())
            .accept(tcp)
            .await
        else {
            return;
        };
        let paths = self.paths.clone();
        let hs = tokio_tungstenite::accept_hdr_async(tls, move |req: &Request, resp: Response| {
            paths.lock().unwrap().push(
                req.uri()
                    .path_and_query()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_default(),
            );
            Ok::<_, ErrorResponse>(resp)
        })
        .await;
        let Ok(ws) = hs else { return };
        let (mut sink, mut stream) = ws.split();
        let ack = self.ack_submits.load(Ordering::Relaxed);
        while let Some(item) = stream.next().await {
            match item {
                Ok(Message::Text(t)) => {
                    if ack {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
                            if v.get("method").and_then(|m| m.as_str()) == Some("mining.submit") {
                                let id = v.get("id").cloned().unwrap_or(serde_json::json!(0));
                                let _ = sink
                                    .send(Message::Text(format!("{{\"id\":{id},\"result\":true}}")))
                                    .await;
                            }
                        }
                    }
                    if t.contains("IDENTITY-DOWN") {
                        let _ = sink.send(Message::Text("下行é世界-🚀".into())).await;
                    }
                    self.lines.lock().unwrap().push(t);
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

// —————————————————————— 桥装配 ——————————————————————

async fn make_rt(
    up: SocketAddr,
    coin: &str,
    max_miners: i64,
) -> (Arc<BridgeRuntime>, SocketAddr, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let (cert, _key) = shared_cert().clone();
    let tls = nexbea::proxy::connection::pool_client_config(Some(cert.as_bytes())).unwrap();
    let cfg = BridgeConfig {
        map: vec![BridgeMapEntry {
            listen: "127.0.0.1:0".into(),
            coin: coin.into(),
        }],
        upstream_wss: up.to_string(),
        max_miners,
        enable_beacon: false,
    };
    let rt = BridgeRuntime::new(
        tmp.path().to_path_buf(),
        cfg,
        Arc::new(SystemClock) as Arc<dyn Clock>,
        tls,
    );
    let addrs = rt.start().unwrap();
    (rt, addrs[0], tmp)
}

async fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(tokio::time::Instant::now() < deadline, "等待超时: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_online(rt: &Arc<BridgeRuntime>) {
    let r = rt.clone();
    wait_until("tunnel online", move || {
        r.status_json()["tunnel"]["uplink_state"] == "online"
    })
    .await;
}

fn submit_line(m: usize, k: usize) -> String {
    format!("{{\"id\":{k},\"method\":\"mining.submit\",\"params\":[\"m{m}\",\"j{k}\",\"n{k}\"]}}")
}

// —————————————————————— 用例 ——————————————————————

/// T14 主断言：500 并发矿机字节级相等 + coin 提示 + 面板在线数。
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t14_500_miners_byte_identity_and_coin_hint() {
    let up = FakeUp::new();
    up.start();
    let (rt, port, _tmp) = make_rt(up.addr, "ETH", 5000).await;

    let n = 500usize;
    let per = 3usize;
    let mut tasks = Vec::new();
    for i in 0..n {
        tasks.push(tokio::spawn(async move {
            let s = TcpStream::connect(port).await.expect("miner connect");
            let (r, mut w) = s.into_split();
            let mut br = BufReader::new(r);
            for k in 0..per {
                let mut line = submit_line(i, k);
                line.push('\n');
                w.write_all(line.as_bytes()).await.unwrap();
                // 读一条 ack（服务端 Text 无 \n ⇒ 桥补行尾）
                let mut got = String::new();
                br.read_line(&mut got).await.unwrap();
                assert!(got.contains("\"result\":true"), "ack: {got}");
            }
            drop(w);
            drop(br);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let expect: HashSet<String> = (0..n)
        .flat_map(|i| (0..per).map(move |k| submit_line(i, k)))
        .collect();
    let up2 = up.clone();
    wait_until("1500 lines upstream", move || {
        up2.snapshot().len() == n * per
    })
    .await;
    let got: HashSet<String> = up.snapshot().into_iter().collect();
    assert_eq!(got.len(), n * per, "重复/丢失");
    assert_eq!(got, expect, "T14 字节级相等（桥零改写）");

    let paths = up.paths.lock().unwrap().clone();
    assert_eq!(paths.len(), n, "每矿机一条出站 wss（1:1）");
    assert!(
        paths.iter().all(|p| p == "/stratum?coin=ETH"),
        "coin 提示: {paths:?}",
    );

    let r = rt.clone();
    wait_until("lan_conns 归零", move || {
        r.status_json()["lan_conns"].as_u64() == Some(0)
    })
    .await;
    let st = rt.status_json();
    assert!(st["lan_conns_peak"].as_u64().unwrap() >= 100);
    assert_eq!(st["tunnel"]["uplink_state"], "online");
    assert_eq!(st["inflight"]["dropped_full"], 0);
}

/// 下行字节保真（含非 ASCII；行尾 \n 由桥补齐）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downlink_is_byte_exact_plus_newline() {
    let up = FakeUp::new();
    up.start();
    let (rt, port, _tmp) = make_rt(up.addr, "ETH", 5000).await;
    let s = TcpStream::connect(port).await.unwrap();
    let (r, mut w) = s.into_split();
    wait_online(&rt).await;
    w.write_all(b"IDENTITY-DOWN\n").await.unwrap();
    let mut br = BufReader::new(r);
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), br.read_until(b'\n', &mut buf))
        .await
        .expect("下行应到达")
        .unwrap();
    assert_eq!(buf, "下行é世界-🚀\n".as_bytes(), "下行字节保真");
}

/// Offline 拒接：首连放行后拨号失败 ⇒ 退避窗内新连接 TCP 层即断+计数。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_rejects_new_miners_and_counts() {
    let up = FakeUp::new();
    let dead = up.addr;
    drop(up); // 端口释放 ⇒ connect=refused（快速失败，非挂 backlog）
    let (rt, port, _tmp) = make_rt(dead, "ETH", 5000).await;

    // 第一道（会话侧）：首连放行 → 拨号失败 → 会话立退
    let mut m1 = TcpStream::connect(port).await.unwrap();
    let mut sink = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), m1.read(&mut sink))
        .await
        .expect("应快速断开")
        .unwrap();
    assert_eq!(n, 0, "EOF");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 第二道（accept 层）：退避窗（≥0.8s）内 5 连全部拒接
    for _ in 0..5 {
        let mut m = TcpStream::connect(port).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), m.read(&mut sink))
            .await
            .expect("拒接=立即 EOF")
            .unwrap();
        assert_eq!(n, 0);
    }
    let st = rt.status_json();
    assert_eq!(st["rejected_offline"], 5, "accept 层拒接计数");
    assert_eq!(st["lan_conns"], 0);
    assert!(st["tunnel"]["backoff_failures"].as_u64().unwrap() >= 1);
    assert!(st["tunnel"]["uplink_state"] != "online");
}

/// 核心恢复流：离线期 10005 submit（cap=10000 ⇒ 丢最旧 5）+2 authorize
/// （即弃计数）；恢复后上游收到 id 恰为 6..=10005 严格递增。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_buffers_submits_fifo_drops_oldest_flushes_in_order() {
    let up = FakeUp::new();
    up.no_ack(); // 恢复流不 ack：10000 条回投无回压死锁（ack 语义另测）
    up.start();
    let (rt, port, _tmp) = make_rt(up.addr, "KAS", 5000).await;
    let mut miner = TcpStream::connect(port).await.unwrap();
    wait_online(&rt).await;

    up.crash();
    tokio::time::sleep(Duration::from_millis(300)).await; // 会话判死+退避起

    let w = tokio::spawn(async move {
        for id in 1..=10005u32 {
            let line = format!(
                "{{\"id\":{id},\"method\":\"mining.submit\",\"params\":[\"w\",\"j\",\"n{id}\"]}}\n"
            );
            miner.write_all(line.as_bytes()).await.unwrap();
            if id == 5000 || id == 5001 {
                miner
                    .write_all(
                        b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"w\",\"x\"]}\n",
                    )
                    .await
                    .unwrap();
            }
        }
        miner
    });

    tokio::time::sleep(Duration::from_millis(1200)).await;
    // 缓冲已成型（未恢复前不 flush）
    let mid = rt.status_json();
    assert_eq!(mid["inflight"]["buffered"], 10000, "FIFO 满=10000");
    assert_eq!(mid["inflight"]["dropped_full"], 5);
    assert_eq!(mid["dropped_nonsubmit_offline"], 2);

    up.restart();
    let miner = w.await.unwrap();
    let up2 = up.clone();
    wait_until("10000 submits flush", move || up2.snapshot().len() == 10000).await;

    let lines = up.snapshot();
    // 严格递增 6..=10005（丢最旧 5 条=id1..5；authorize 绝不出现）
    let ids: Vec<u64> = lines
        .iter()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            assert_eq!(v["method"], "mining.submit", "authorize 泄漏进在线流: {l}");
            v["id"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(ids.first().unwrap(), &6);
    assert_eq!(ids.last().unwrap(), &10005);
    assert!(
        ids.windows(2).all(|wd| wd[1] == wd[0] + 1),
        "恢复按序 flush"
    );

    let st = rt.status_json();
    assert_eq!(st["inflight"]["dropped_full"], 5);
    assert_eq!(st["inflight"]["buffered"], 0);
    drop(miner);
}

/// max_miners 容量闸：cap=1 ⇒ 第二条拒接+rejected_max；coin 空 ⇒ 无 ?coin=。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_miners_gate_and_no_coin_hint_path() {
    let up = FakeUp::new();
    up.start();
    let (rt, port, _tmp) = make_rt(up.addr, "", 1).await;
    let a = TcpStream::connect(port).await.unwrap();
    let r = rt.clone();
    wait_until("first session live", move || {
        r.status_json()["lan_conns"].as_u64() == Some(1)
    })
    .await;

    let mut b = TcpStream::connect(port).await.unwrap();
    let mut sink = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), b.read(&mut sink))
        .await
        .expect("超限=立即断")
        .unwrap();
    assert_eq!(n, 0);
    let st = rt.status_json();
    assert_eq!(st["rejected_max"], 1);
    assert_eq!(st["per_port"][port.port().to_string()], 1, "per-端口连接数");

    let up2 = up.clone();
    wait_until("握手 path", move || up2.paths.lock().unwrap().len() == 1).await;
    assert_eq!(up.paths.lock().unwrap()[0], "/stratum", "空 coin ⇒ 无提示");
    drop(a);
}

/// 面板面（v2）：engine 模式 404 负样本；status 打码；PUT map=落盘+热生效+
/// 审计；非法输入 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_panel_status_and_map() {
    let mut app = common::TestApp::new().await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);

    // 未装配（engine 模式运行态）⇒ 404，如实「不可用」
    let r = app
        .get_authorized("/api/nexbea/bridge/status", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 404, "engine 模式 bridge=None ⇒ 404");

    let cfg = BridgeConfig {
        map: Vec::new(),
        upstream_wss: "203.0.113.7:443".into(),
        max_miners: 5000,
        enable_beacon: false,
    };
    let rt = app.attach_bridge(cfg).unwrap();

    let r = app
        .get_authorized("/api/nexbea/bridge/status", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    let st: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(st["mode"], "bridge");
    assert_eq!(st["upstream_host_masked"], "20···", "发行件不泄露源站");
    assert_eq!(st["max_miners"], 5000);

    // 非法 map ⇒ 400（不落盘不重启）
    let bad = serde_json::json!({"map":[{"listen":"not-an-addr","coin":"ETH"}]}).to_string();
    let r = app
        .put_authorized("/api/nexbea/bridge/map", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "{}", r.body_str());
    let bad2 =
        serde_json::json!({"map":[{"listen":"127.0.0.1:28321","coin":"bad coin!"}]}).to_string();
    let r = app
        .put_authorized("/api/nexbea/bridge/map", &bad2, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400);
    let empty = serde_json::json!({"map":[]}).to_string();
    let r = app
        .put_authorized("/api/nexbea/bridge/map", &empty, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "空 map=砖机防线");

    // 合法：绑定生效 + bridge.toml 落盘 + 审计一条
    let good = serde_json::json!({"map":[{"listen":"127.0.0.1:0","coin":"ETH"}]}).to_string();
    let r = app
        .put_authorized("/api/nexbea/bridge/map", &good, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "{}", r.body_str());
    let out: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(out["listening"].as_array().unwrap().len(), 1);
    let st = rt.status_json();
    assert_eq!(st["map"].as_array().unwrap().len(), 1);
    assert!(
        rt.data_dir.join("bridge.toml").is_file(),
        "PUT map 必须原子落盘 bridge.toml（§5.6 便携件带配置走）"
    );
    app.wait_for_audit_count("config_refresh", 1).await;

    // 重启后语义：bridge.toml 覆盖 [bridge]（load 合并）——文件里 map 生效
    let reloaded = BridgeConfig::load(&rt.data_dir, None);
    assert_eq!(reloaded.map.len(), 1);
    assert_eq!(reloaded.upstream_wss, "203.0.113.7:443");
}
