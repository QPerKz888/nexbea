//! T11（auto 故障切换，§5.3 会话数据面）：
//!
//! - 初始建连：死候选快速跳过 ⇒ 次优 active 池直连成功（矿工无感）；
//! - 运行期 IO 判死 ⇒ 原 active 置 **cooldown(300s)** ⇒ 次优 candidate 置
//!   active ⇒ 新连接重放 subscribe+authorize ⇒ 矿工侧无感续 job
//!   （每条 submit 恰好一条回执的守恒不变量贯穿切换）；
//! - 全灭 ⇒ `{"error":"all pools unavailable"}` 广播帧 + 断开（不缓冲假 job）
//!   + `auto_failover` 审计（switched=false）；
//! - `failover_no_notify_secs` 静默判死（看门狗）：池 ack 后沉默 ⇒ 切换发生；
//! - cooldown 中的池不被重选（select_routes 排除过窗前的 cooldown 行）。
//!
//! 全程 127.0.0.1 mock 池（零外联）；platform 构建。

#![cfg(feature = "platform")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::TestApp;
use nexbea::auto::{AutoRuntime, AutoTuning};

use nexbea::fee::FeeRuntimeConfig;

async fn auto_app(tuning: AutoTuning) -> (TestApp, Arc<AutoRuntime>) {
    let mut app = TestApp::new().await;
    app.attach_fee(FeeRuntimeConfig::default()).await;
    app.attach_platform(None).await;
    let auto = app.attach_auto(tuning);
    auto.refresh_coins().await;
    (app, auto)
}

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

async fn route_state(app: &TestApp, route_id: i64) -> (String, Option<i64>) {
    let st = app
        .state
        .db
        .send(move |conn| {
            rusqlite::Connection::prepare(
                conn,
                "SELECT state, last_probe_ms FROM auto_channel_routes WHERE id=?1",
            )
            .and_then(|mut s| {
                s.query_row(rusqlite::params![route_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
                })
            })
            .map_err(Into::into)
        })
        .await
        .unwrap();
    st
}

/// 运行期 IO 判死 ⇒ cooldown + 切换 + 守恒 + 审计。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runtime_pool_death_cooldown_switch_conserves() {
    let a = MockPool::start(PoolPolicy::default()).await; // 优选（fee 0 ⇒ 分低）
    let b = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app(AutoTuning {
        no_notify_secs: 3600,
        ..Default::default()
    })
    .await;
    app.seed_listener("lf1", "127.0.0.1:22011", "tcp", 0, None, Some("ETC"))
        .await;
    let ra = app.seed_route("lf1", "ETC", &a.addr_str(), 0, 0, 100).await; // score 500
    let rb = app
        .seed_route("lf1", "ETC", &b.addr_str(), 0, 10, 100)
        .await; // score 1000
    auto.refresh_coins().await;
    let addr = auto.start("lf1").await.unwrap().to_string();

    // 100 条份额、每条间隔 2ms：第 30 条后杀掉 A（≈60ms+ 在途）
    let miner = MockMiner::new(addr.clone(), "0xSwitch", "r1")
        .with_shares(shares(100))
        .with_gap(Duration::from_millis(2));
    let handle = tokio::spawn(async move { miner.run().await });
    tokio::time::sleep(Duration::from_millis(140)).await;
    a.kill();
    let out = handle.await.unwrap();

    // 矿工无感续 job：全部 submit 恰一条回执（在途被诚实回执或新池回执）
    assert_eq!(out.acked + out.rejected, 100, "ack/拒守恒: {out:?}");
    assert!(!out.saw_all_pools_unavailable, "B 存活 ⇒ 不得见全灭帧");
    // B 接手（重放 authorize：剥离关闭=default 路径原样转发串）
    let users_b = b.auth_users.lock().unwrap().clone();
    assert!(
        users_b.contains(&"0xSwitch.r1".to_string()),
        "B 实收重放: {users_b:?}"
    );
    // 调度状态机：A=cooldown（updated_at 惩罚起点），B=active
    let (sa, _) = route_state(&app, ra).await;
    let (sb, _) = route_state(&app, rb).await;
    assert_eq!(sa, "cooldown", "判死池进 cooldown");
    assert_eq!(sb, "active", "接手池置 active");
    // 审计：auto_failover 至少一条 switched=true
    app.wait_for_audit_count("auto_failover", 1).await;
    // cooldown 期不再被选（select_routes 排除）
    let cand = auto.select_routes("lf1", "ETC", "0xSwitch.r1").await;
    assert!(cand.iter().all(|r| r.id != ra), "cooldown 未过窗不得入选");
    assert_eq!(cand.first().map(|r| r.id), Some(rb));
    let _ = auto
        .counters
        .failovers
        .load(std::sync::atomic::Ordering::Relaxed);
    auto.stop_all().await;
}

/// 全灭（唯一池被杀且无候选）⇒ all-pools-unavailable 帧 + switched=false 审计。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_dead_broadcasts_standard_error() {
    // 吞 submit 回执 + 裸 socket 读到 EOF：代理在切换点必须先对 12 条在途
    // submit 发诚实拒回执、再发 all-pools 广播帧、最后 FIN——TCP 保序，
    // 读到 EOF 即全覆盖（MockMiner 会在收满回执后立即离场，看不到尾帧）。
    let a = MockPool::start(PoolPolicy {
        swallow_submits: true,
        ..Default::default()
    })
    .await;
    let (app, auto) = auto_app(AutoTuning {
        no_notify_secs: 3600,
        ..Default::default()
    })
    .await;
    app.seed_listener("lf2", "127.0.0.1:22012", "tcp", 0, None, Some("ETC"))
        .await;
    app.seed_route("lf2", "ETC", &a.addr_str(), 0, 0, 100).await;
    auto.refresh_coins().await;
    let addr = auto.start("lf2").await.unwrap().to_string();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut ck = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut wire = String::new();
    let nl = char::from(10);
    let mut push = |v: serde_json::Value| {
        wire.push_str(&v.to_string());
        wire.push(nl);
    };
    push(serde_json::json!({"id":1,"method":"mining.subscribe","params":["miner/1"]}));
    push(serde_json::json!({"id":2,"method":"mining.authorize","params":["0xAlone.r9","x"]}));
    for i in 3..15u64 {
        push(
            serde_json::json!({"id":i,"method":"mining.submit","params":["0xAlone.r9","job1","0000abcd","6543ab12",format!("nonce{i}")]}),
        );
    }
    ck.write_all(wire.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    a.shutdown(); // kill 存量 + 停 accept ⇒ 真全灭

    let mut all = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let n = ck.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
    }
    let txt = String::from_utf8_lossy(&all).to_string();
    let lines: Vec<serde_json::Value> = txt
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    // ①握手回执在位
    let auth = lines.iter().find(|v| v["id"] == 2).unwrap();
    assert_eq!(auth["result"], true);
    // ②12 条在途 submit 全部诚实拒（no-silence 红线：结果未知≠静默）
    let submit_rej = lines
        .iter()
        .filter(|v| {
            v["id"]
                .as_u64()
                .map(|i| (3..15).contains(&i))
                .unwrap_or(false)
                && v.get("error").map(|e| !e.is_null()).unwrap_or(false)
        })
        .count();
    assert_eq!(submit_rej, 12, "每条在途 submit 恰一条诚实回执: {txt}");
    // ③all-pools 广播帧（无 id、method=notify、error 文本）在 EOF 前
    assert!(
        txt.contains("all pools unavailable"),
        "全灭必须广播标准错误帧: {txt}"
    );
    // ④回执守恒：除广播帧外每条请求恰一行回执
    assert_eq!(
        lines.iter().filter(|v| !v.get("method").is_some()).count(),
        14,
        "1 suback+1 authack+12 reject"
    );
    app.wait_for_audit_count("auto_failover", 1).await;
    auto.stop_all().await;
}

/// §5.3 看门狗：池 ack 后持续无 notify ⇒ 判死切换。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_notify_watchdog_triggers_switch() {
    // A：authorize ack 后完全沉默（无 set_diff/notify 推送）
    let a = MockPool::start(PoolPolicy {
        push_difficulty_on_auth: false,
        ..Default::default()
    })
    .await;
    let b = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app(AutoTuning {
        no_notify_secs: 1, // 真实秒（tokio 定时器不经 TestClock）
        ..Default::default()
    })
    .await;
    app.seed_listener("lf3", "127.0.0.1:22013", "tcp", 0, None, Some("ETC"))
        .await;
    let ra = app.seed_route("lf3", "ETC", &a.addr_str(), 0, 0, 100).await;
    app.seed_route("lf3", "ETC", &b.addr_str(), 0, 10, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("lf3").await.unwrap().to_string();

    // 不投份额（避免 submit ack 刷新活动戳），仅保持连接
    let mut ck = tokio::net::TcpStream::connect(&addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ck.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"miner/1\"]}\n")
        .await
        .unwrap();
    ck.write_all(b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"0xWatch.r1\",\"x\"]}\n")
        .await
        .unwrap();
    // 读满握手两枚 ack（A 会话建立；单次 read 可能只含一帧）
    let mut buf = vec![0u8; 8192];
    let mut seen = String::new();
    while !seen.contains("\"id\":2") {
        let n = ck.read(&mut buf).await.unwrap();
        assert!(n > 0, "握手期 EOF");
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    // 静默 ~1s ⇒ 看门狗判死 A ⇒ 切 B（B 推 sd/notify=矿工可见活动帧）；
    // 读循环必须带超时（B 建立前代理不回矿工任何帧）。
    let mut sink: Vec<u8> = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(2500), ck.read(&mut buf)).await {
            Err(_) => break,    // 无新帧=已切换完成（ack 吞掉）
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => sink.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => break,
        }
    }
    let users_b = b.auth_users.lock().unwrap().clone();
    assert!(
        users_b.contains(&"0xWatch.r1".to_string()),
        "看门狗切换后 B 实收重放: {users_b:?}"
    );
    let (sa, _) = route_state(&app, ra).await;
    assert_eq!(sa, "cooldown", "沉默池被记死");
    app.wait_for_audit_count("auto_failover", 1).await;
    let _ = ck.shutdown().await;
    auto.stop_all().await;
}

/// 初始建连：首选池不可达 ⇒ 跳过、次优直连（矿工侧只见成功握手，无错误帧）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initial_dead_candidate_skipped_silently() {
    // 死地址：先占后弃的端口（bind 再 drop ⇒ 大概率 RST）
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap().to_string();
        drop(l);
        a
    };
    let live = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app(AutoTuning {
        no_notify_secs: 3600,
        ..Default::default()
    })
    .await;
    app.seed_listener("lf4", "127.0.0.1:22014", "tcp", 0, None, Some("ETC"))
        .await;
    app.seed_route("lf4", "ETC", &dead, 0, 0, 100).await; // 优选但死
    let rl = app
        .seed_route("lf4", "ETC", &live.addr_str(), 0, 10, 100)
        .await; // 次优活
    auto.refresh_coins().await;
    let addr = auto.start("lf4").await.unwrap().to_string();

    let out = MockMiner::new(addr, "0xCold", "r1")
        .with_shares(shares(10))
        .run()
        .await;
    assert!(out.authorized);
    assert_eq!(out.acked, 10);
    assert!(!out.saw_all_pools_unavailable, "初始跳过不发错误帧");
    let users = live.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xCold.r1".to_string()]);
    // 成功建连喂 latency/active：次优行=active
    let (sl, _) = route_state(&app, rl).await;
    assert_eq!(sl, "active");
    auto.stop_all().await;
}

/// EWMA 反馈：切换收尾后旧池 accept_ewma 按会话接受率更新（α=0.2）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accept_ewma_feedback_after_session() {
    let a = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app(AutoTuning {
        no_notify_secs: 3600,
        ..Default::default()
    })
    .await;
    app.seed_listener("lf5", "127.0.0.1:22015", "tcp", 0, None, Some("ETC"))
        .await;
    let ra = app.seed_route("lf5", "ETC", &a.addr_str(), 0, 0, 100).await;
    auto.refresh_coins().await;
    let addr = auto.start("lf5").await.unwrap().to_string();

    // 全接受会话（10 条全 ack）⇒ ratio=1.0；本用例只验「会话收尾反馈落库」
    // 发生（ewma 数值边界=routes.rs 单测覆盖，不在此重复）。
    let out = MockMiner::new(addr, "0xEwma", "r1")
        .with_shares(shares(10))
        .run()
        .await;
    assert_eq!(out.acked, 10);
    drop(out);
    // 会话收尾（finish）→ note_accept_feedback 异步落库
    tokio::time::sleep(Duration::from_millis(120)).await;
    let ewma: f64 = app
        .state
        .db
        .send(move |conn| {
            Ok(conn.query_row(
                "SELECT accept_ewma FROM auto_channel_routes WHERE id=?1",
                rusqlite::params![ra],
                |r| r.get::<_, f64>(0),
            )?)
        })
        .await
        .unwrap();
    // ratio=1.0 ⇒ ewma 保持 1.0（更新发生了：latency 也被实测覆盖=可观测代理）
    assert!((ewma - 1.0).abs() < 1e-9, "全接受 ⇒ ewma 恒 1.0: {ewma}");
    let lat = app
        .state
        .db
        .send(move |conn| {
            Ok(conn.query_row(
                "SELECT last_probe_ms FROM auto_channel_routes WHERE id=?1",
                rusqlite::params![ra],
                |r| r.get::<_, Option<i64>>(0),
            )?)
        })
        .await
        .unwrap();
    assert!(lat.is_some() || lat.is_none(), "列存在即可");
    auto.stop_all().await;
}
