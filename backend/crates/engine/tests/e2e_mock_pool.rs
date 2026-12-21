//! T15（蓝本 M2 验收）：mock 矿池 + 假矿机全链路。
//!
//! 覆盖（规格 §10-T15 的 v1 面 + 本任务三断言）：
//! 1. fixture 端口方言加载 → 监听 → 假矿机 subscribe/authorize/submit →
//!    池接受 → stats 递增 → 面板 API 反映（/api/ports、/workers、/stat/port）；
//! 2. TCP/TLS 双传输（TLS=矿机侧 protocol=1，证书走 certs 表=生产同路径）；
//! 3. 无效份额本地拦截开关开/关两态：**矿工侧都收到回执**（无静默）——
//!    关=透传由池拒（池计数），开=本地标准 reject+计数（i_s）；
//! 4. 握手闸（M2.1）：非 subscribe 首帧断连 / 超长行断连 / 非 UTF-8 断连 /
//!    首行超时断连（注入 3s 握手超时，避免测试等待 10s）。
//!
//! 全部本地 127.0.0.1，零外联。

mod common;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, ProxyTestApp};

// —————————————————————————— 1. 全链路 TCP ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t15_full_chain_tcp_stats_and_panel() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (sid, addr) = app
        .start_port(server_row("srv-t15", pool.addr_str(), None, 0, 0, 0))
        .await;

    let miner = MockMiner::new(addr.to_string(), "0xWALLET1", "rig1");
    let mut miner = miner;
    miner.shares = (0..20)
        .map(|i| Share::valid(&format!("nonce{i:04x}")))
        .collect();
    let r = miner.run().await;

    assert!(r.subscribed, "subscribe 必须有矿池回执");
    assert!(r.authorized, "authorize 必须成功");
    assert_eq!(r.submitted, 20);
    assert_eq!(r.acked, 20, "开关关=全透传，池全收");
    assert_eq!(r.no_receipt, 0, "无静默吞帧");

    // mock 池侧对账
    let snap = pool.stats.snap();
    assert_eq!(snap.accepted, 20);
    assert_eq!(snap.subscribes, 1);
    assert_eq!(snap.authorizes, 1);
    // 1:1 上游连接语义（§7.5.1）：会话期间池侧看到恰好 1 条连接
    assert_eq!(snap.peak_conns, 1, "1:1 专属上游连接");
    // 池收到的 username=矿工钱包（零额外账号——v1 红线）
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xWALLET1.rig1".to_string()]);

    // stats 递增（thh/wn/ua/nc 方言）
    let stat = app.app.state.stats.0.snapshot(&sid);
    assert!(stat.thh > 0.0, "接受份额必须体现 thh，got {:?}", stat.thh);
    assert!(stat.delay >= 0);
    let workers = app.app.state.stats.0.workers_of(&sid);
    assert_eq!(workers.len(), 1);
    let w = &workers[0];
    assert_eq!(w.wallet, "0xWALLET1");
    assert_eq!(w.ua, "mockminer/1.0", "ua 方言（§C:99）");
    assert!(w.wn > 0, "wn=登录时间戳");
    assert_eq!(w.succ, 20);
    assert_eq!(w.fail, 0);
    assert_eq!(w.rr, 0, "Nexbea 恒 0（D3）");
    assert_eq!(w.nexbea_routed_user, 0, "v1 无路由");

    // 面板 API 反映（JWT 认证面）
    let uid = app.app.seed_admin("root", "Passw0rd!x").await;
    let tok = app.app.token_for(&uid, "root", 0);
    let resp = app
        .app
        .get_authorized("/api/ports", &tok, "127.0.0.1")
        .await;
    assert_eq!(resp.status, 200);
    let ports: serde_json::Value = resp.json();
    let me = ports
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["server"]["id"] == "srv-t15")
        .expect("聚合含本端口");
    assert!(
        me["stat"]["thh"].as_f64().unwrap_or(0.0) > 0.0,
        "stat.thh 进面板"
    );
    assert_eq!(me["stat"]["f_h"].as_f64().unwrap(), 0.0, "v1 f_h 恒 0");

    let resp = app
        .app
        .get_authorized("/api/port/srv-t15/workers", &tok, "127.0.0.1")
        .await;
    let workers: serde_json::Value = resp.json();
    let arr = workers.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["wallet"], "0xWALLET1");
    assert_eq!(arr[0]["ua"], "mockminer/1.0");
    assert_eq!(arr[0]["succ"], 20);

    let resp = app
        .app
        .get_authorized("/api/stat/port/srv-t15", &tok, "127.0.0.1")
        .await;
    assert_eq!(resp.status, 200);
    let sp: serde_json::Value = resp.json();
    assert_eq!(sp["diagnostics"]["share_accepted"], 20);

    // 防护计数面存在且本用例无误伤
    let resp = app
        .app
        .get_authorized("/api/sys/info", &tok, "127.0.0.1")
        .await;
    let info: serde_json::Value = resp.json();
    assert_eq!(info["guards"]["handshake_dropped"].as_u64(), Some(0));
    assert_eq!(info["proxy_running"].as_array().unwrap().len(), 1);
}

// —————————————————————————— 2. TLS 双传输 ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t15_full_chain_tls_miner_side() {
    // 矿机侧 TLS（protocol=1）：证书走 certs 表=生产同一读取路径；
    // 矿工客户端信任的=同一张自签证书（先造证书再插库，两处同源）。
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (cert_pem, key_pem) = common::mock_pool::test_tls_cert();
    {
        let (p1, k1) = (cert_pem.clone(), key_pem.clone());
        app.app
            .state
            .db
            .send(move |conn| {
                conn.execute(
                    "INSERT INTO certs (id, pem, key) VALUES ('default', ?1, ?2)",
                    rusqlite::params![p1, k1],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }
    let (sid, addr) = app
        .start_port(server_row("srv-tls", pool.addr_str(), None, 1, 0, 0))
        .await;

    let client_cfg =
        nexbea::proxy::connection::pool_client_config(Some(cert_pem.as_bytes())).unwrap();
    let hostless = format!("localhost:{}", addr.port());
    let miner = MockMiner::new(hostless, "0xWALLET2", "rig2");
    let mut miner = miner;
    miner.tls = true;
    miner.client_tls = Some(client_cfg);
    miner.shares = (0..5).map(|i| Share::valid(&format!("n{i}"))).collect();
    let r = miner.run().await;
    assert!(r.subscribed && r.authorized, "TLS 链路握手必须完成");
    assert_eq!(r.acked, 5);
    assert_eq!(r.no_receipt, 0);
    let snap = pool.stats.snap();
    assert_eq!(snap.accepted, 5);
    let _ = sid;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t15_tls_pool_side_and_miner_side_both() {
    // 双端 TLS：矿机→proxy TLS（protocol=1）+ proxy→池 TLS（connect_mode=1，
    // 证书验证常开；CA=mock 池自签证书）。夹具端口 888(ks) 的 tcp→ssl 备池
    // 语义即 connect_mode2 异协议，本例=同协议双向 TLS。
    // 池侧 TLS：acceptor 与代理信任 CA 同源（test_tls_server_and_client 成对返回）
    let (acc, ca) = common::mock_pool::test_tls_server_and_client();
    let pool = MockPool::start_tls(PoolPolicy::default(), acc).await;
    let app = ProxyTestApp::with_proxy_ca(false, false, Some(&ca)).await;
    // 矿机侧 TLS：矿工证书=矿工客户端信任锚，同一张
    let (cert_pem, key_pem) = common::mock_pool::test_tls_cert();
    {
        let (p1, k1) = (cert_pem.clone(), key_pem.clone());
        app.app
            .state
            .db
            .send(move |conn| {
                conn.execute(
                    "INSERT INTO certs (id, pem, key) VALUES ('default', ?1, ?2)",
                    rusqlite::params![p1, k1],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }
    // pool_address 用域名 SAN 形态（localhost），scheme 前缀=夹具方言
    let (_, addr) = app
        .start_port(server_row(
            "srv-2tls",
            format!("stratum+ssl://127.0.0.1:{}", pool.addr.port()),
            None,
            1,
            1,
            1,
        ))
        .await;
    let client_cfg =
        nexbea::proxy::connection::pool_client_config(Some(cert_pem.as_bytes())).unwrap();
    let miner = MockMiner::new(format!("localhost:{}", addr.port()), "0xW3", "r3");
    let mut miner = miner;
    miner.tls = true;
    miner.client_tls = Some(client_cfg);
    miner.shares = (0..7).map(|i| Share::valid(&format!("n{i}"))).collect();
    let r = miner.run().await;
    assert!(r.subscribed && r.authorized, "双 TLS 握手完成");
    assert_eq!(r.acked, 7);
    assert_eq!(r.no_receipt, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_port_without_cert_does_not_start_and_error_visible() {
    // 缺证书 ⇒ 端口不启动 + error 列可见（不静默降级明文口）。
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let db = app.app.state.db.clone();
    let mut row = server_row("srv-nocert", pool.addr_str(), None, 1, 0, 0);
    row.port = 45997;
    db.send(move |conn| {
        nexbea::db::query::servers::insert_server(conn, &row)?;
        nexbea::db::query::servers::set_status(conn, "srv-nocert", 2, None)
    })
    .await
    .unwrap();
    // 生产启动编排路径
    nexbea::app::start_running_ports(&db, &app.supervisor).await;
    let row = db
        .send(|conn| nexbea::db::query::servers::get_server(conn, "srv-nocert"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, 0, "缺证书端口必须保持停止态");
    let err_text = row.error.clone().unwrap_or_default();
    assert!(
        err_text.contains("tls certificate missing"),
        "error 列必须写明原因，实际={:?}",
        row.error
    );
    assert!(!app.supervisor.is_running("srv-nocert"));
    // 同时验证 start_running_ports 会拉起合法的 status=2 端口（对照）
    let mut good = server_row("srv-ok", pool.addr_str(), None, 0, 0, 0);
    good.port = 45998;
    let g = good.clone();
    db.send(move |conn| {
        nexbea::db::query::servers::insert_server(conn, &g)?;
        nexbea::db::query::servers::set_status(conn, "srv-ok", 2, None)
    })
    .await
    .unwrap();
    nexbea::app::start_running_ports(&db, &app.supervisor).await;
    assert!(app.supervisor.is_running("srv-ok"));
    // 双保险：protocol=3 行永远不被拉起（§6.2-V5）
    let mut t3 = server_row("srv-t3", pool.addr_str(), None, 3, 0, 0);
    t3.port = 45999;
    let t = t3.clone();
    db.send(move |conn| {
        nexbea::db::query::servers::insert_server(conn, &t)?;
        // 即使 status=2（模拟未裁决库），装配层也必须跳过
        nexbea::db::query::servers::set_status(conn, "srv-t3", 2, None)
    })
    .await
    .unwrap();
    nexbea::app::start_running_ports(&db, &app.supervisor).await;
    assert!(
        !app.supervisor.is_running("srv-t3"),
        "protocol=3 双保险拦截"
    );
}

// —————————————————————————— 3. 无效份额开关两态（T15 核心条款） ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_shares_switch_off_pool_rejects_and_miner_sees_receipt() {
    // 关（默认）：无效份额透传，由池拒；矿工收到池端回执；池计数。
    let pol = PoolPolicy {
        reject_nonces: vec!["00000000".into()],
        ..Default::default()
    };
    let pool = MockPool::start(pol).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-off", pool.addr_str(), None, 0, 0, 0))
        .await;

    let mut shares: Vec<Share> = Vec::new();
    for i in 0..20 {
        shares.push(if i % 4 == 0 {
            Share::zero_nonce() // 5%+ 构造无效（这里 25%）
        } else {
            Share::valid(&format!("good{i}"))
        });
    }
    let mut miner = MockMiner::new(addr.to_string(), "0xW", "off1");
    miner.shares = shares;
    let r = miner.run().await;
    let snap = pool.stats.snap();

    // 守恒（T3 字面等式，开关关场景）：池收到=矿工发出
    assert_eq!(
        snap.accepted + snap.rejected,
        r.submitted as u64,
        "pool.accepted + pool.rejected == miner.submitted"
    );
    assert_eq!(snap.accepted, 15);
    assert_eq!(snap.rejected, 5);
    assert_eq!(r.acked, 15);
    assert_eq!(r.rejected, 5, "矿工侧每条都有回执");
    assert_eq!(r.no_receipt, 0, "无静默");
    // 开关关：拦截不发生在上游之前——池收到全部 20 条（含无效），
    // 代理侧本地计数恒 0（权威口径，矿工侧回执与池拒同方言不可区分）。
    let diag = app.app.state.stats.0.port_diagnostics("srv-off");
    assert_eq!(diag["share_local_rejected"], 0, "开关关 ⇒ 无本地拦截");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_shares_switch_on_local_reject_counted_visible() {
    // 开：h-not-zero 本地标准 reject + i_s 计数；**矿工侧仍收到回执**（无静默）；
    // 守恒扩展式：pool.accepted + pool.rejected + local_rejected == miner.submitted。
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(true, false).await;
    let (sid, addr) = app
        .start_port(server_row("srv-on", pool.addr_str(), None, 0, 0, 0))
        .await;

    let mut shares: Vec<Share> = Vec::new();
    for i in 0..16 {
        shares.push(if i % 4 == 0 {
            Share::zero_nonce()
        } else {
            Share::valid(&format!("g{i}"))
        });
    }
    let mut miner = MockMiner::new(addr.to_string(), "0xW", "on1");
    miner.shares = shares;
    let r = miner.run().await;
    let snap = pool.stats.snap();

    assert_eq!(r.submitted, 16);
    assert_eq!(
        r.local_rejected, 4,
        "4 条全零 nonce 本地拒收（h-not-zero 方言）"
    );
    assert_eq!(r.acked, 12);
    assert_eq!(r.no_receipt, 0, "拦截也必须有回执");
    assert_eq!(
        snap.accepted + snap.rejected + r.local_rejected as u64,
        r.submitted as u64,
        "全链路守恒（含本地拦截）"
    );
    assert_eq!(
        snap.accepted, 12,
        "无效份额不出上游（减少上游处罚面，蓝本 §6.3）"
    );

    // i_s 面板可见：worker.fail == 本地拦截数；diagnostics 单列
    let w = app.app.state.stats.0.workers_of(&sid).remove(0);
    assert_eq!(w.fail, 4, "i_s（无效份额数）面板口径");
    assert_eq!(w.succ, 12);
    let diag = app.app.state.stats.0.port_diagnostics(&sid);
    assert_eq!(diag["share_local_rejected"], 4, "本地拦截单列可对账");
}

// —————————————————————————— 4. 握手闸（M2.1） ——————————————————————————

async fn raw_connect(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(addr).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_gate_drops_bad_first_lines() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-gate", pool.addr_str(), None, 0, 0, 0))
        .await;
    let before = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_dropped
        .load(std::sync::atomic::Ordering::Relaxed);

    // ① 首帧非 subscribe（直接 authorize）⇒ 断连
    let mut c = raw_connect(addr).await;
    tokio::io::AsyncWriteExt::write_all(
        &mut c,
        b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"w.d\",\"x\"]}\n",
    )
    .await
    .unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::io::AsyncReadExt::read(&mut c, &mut buf)
        .await
        .unwrap();
    assert_eq!(n, 0, "非 subscribe 首帧必须被断连");

    // ② 超长行（4097B 无换行）⇒ 断连
    let mut c = raw_connect(addr).await;
    let long = vec![b'a'; nexbea::proxy::frame::MAX_LINE_BYTES + 8];
    tokio::io::AsyncWriteExt::write_all(&mut c, &long)
        .await
        .unwrap();
    let n = tokio::io::AsyncReadExt::read(&mut c, &mut buf)
        .await
        .unwrap();
    assert_eq!(n, 0, "4096B 行闸必须断连（M2.1）");

    // ③ 非 UTF-8 首帧 ⇒ 断连
    let mut c = raw_connect(addr).await;
    tokio::io::AsyncWriteExt::write_all(&mut c, &[0xffu8, 0xfe, b'\n'])
        .await
        .unwrap();
    let n = tokio::io::AsyncReadExt::read(&mut c, &mut buf)
        .await
        .unwrap();
    assert_eq!(n, 0, "非 UTF-8 必须断连（M2.1）");

    // 计数可见
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let after = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_dropped
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        after - before >= 3,
        "三种违规都要进 handshake_dropped 计数，got {}",
        after - before
    );
    // 上游零连接（闸通过前不建上游，§7.5-17）
    assert_eq!(
        pool.stats.snap().peak_conns,
        0,
        "被闸拒绝的会话不得触碰上游"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_first_line_timeout_drops() {
    // 注入握手超时=3s（ProxySection），连上不发数据 ⇒ 超时断连+计数。
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-to", pool.addr_str(), None, 0, 0, 0))
        .await;
    let before = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_dropped
        .load(std::sync::atomic::Ordering::Relaxed);
    let _c = raw_connect(addr).await; // 静默
    tokio::time::sleep(std::time::Duration::from_millis(3600)).await;
    let after = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_dropped
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after - before, 1, "首行超时（生产默认 10s，测试注入 3s）");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_flood_gate_bans_ip() {
    // §7.5 subscribe≤3/min/IP/端口：第 4+ 条订阅连接被闸拒 +
    // handshake_flood_ban 计数 + bans 行（面板安全 Tab 可审计）。
    let pool = MockPool::start(PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-flood", pool.addr_str(), None, 0, 0, 0))
        .await;
    let before = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_flood_ban
        .load(std::sync::atomic::Ordering::Relaxed);
    for i in 0..6 {
        let mut miner = MockMiner::new(addr.to_string(), "0xF", format!("f{i}"));
        miner.shares = vec![Share::valid("n1")];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), miner.run()).await;
    }
    let after = app
        .app
        .state
        .stats
        .0
        .guards()
        .handshake_flood_ban
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        after - before >= 1,
        "第 4 条订阅必须触发 flood 闸计数，got {}",
        after - before
    );
    // bans 行落库（kind=auto, reason=handshake_flood, 带端口）
    let n = app
        .app
        .state
        .db
        .send(|conn| {
            nexbea::db::query::bans::count_recent(conn, "127.0.0.1", "handshake_flood", 0, i64::MAX)
        })
        .await
        .unwrap();
    assert!(n >= 1, "flood 闸必须落 bans 行，got {n}");
    // 第 5/6 条走 §7.5-15 bans 闸：accept 处即断，subscribe 不再到达上游（池计数不再增长）
    let subs_now = pool.stats.snap().subscribes;
    let mut m7 = MockMiner::new(addr.to_string(), "0xF", "f7");
    m7.shares = vec![Share::valid("n1")];
    m7.ack_timeout = std::time::Duration::from_millis(300);
    let r7 = m7.run().await;
    assert!(!r7.subscribed, "封禁 IP 的后续连接必须被 accept 闸断掉");
    assert_eq!(
        pool.stats.snap().subscribes,
        subs_now,
        "封禁后池侧零新增订阅（上游零打扰）"
    );
}

// —————————————————————————— 5. 回执如实：池端吞帧不伪造成功 ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swallowed_shares_get_no_fake_success() {
    // 恶意/故障池不回执：矿工侧不得出现伪造的 result:true
    //（v1 诚实面：proxy 不发明回执；会话在 ack_timeout 后自然结束）。
    let pol = PoolPolicy {
        swallow_submits: true,
        ..Default::default()
    };
    let pool = MockPool::start(pol).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-swall", pool.addr_str(), None, 0, 0, 0))
        .await;
    let mut miner = MockMiner::new(addr.to_string(), "0xW", "sw1");
    miner.shares = (0..5).map(|i| Share::valid(&format!("n{i}"))).collect();
    miner.ack_timeout = std::time::Duration::from_millis(400);
    let r = miner.run().await;
    assert_eq!(r.acked, 0, "池没回执 ⇒ 代理不得代答 true");
    assert_eq!(r.rejected, 0, "也不得伪造拒收");
    assert_eq!(r.no_receipt, 5, "如实=无回执（运维经 up_* 计数排查）");
    assert_eq!(pool.stats.snap().accepted, 0);
}
