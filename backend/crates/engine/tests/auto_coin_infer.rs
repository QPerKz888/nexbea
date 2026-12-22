//! T9（auto 币种推断，§5.2 唯一优先级表全用例）——每条断言看 **mock 池实收
//! username**（§5.2.1「T9 全部用例断言 mock 池实收 username」）：
//!
//! - 规则 1：`.COIN` 后缀命中 ⇒ 剥该末段转发（`0xA.w1.ETH`→`0xA.w1`；`/`
//!   同理）；submit 帧**不改**（唯一改写=authorize 剥离一次）；
//! - 规则 2/3/4：query 提示（wss 面在 tls_wss 覆盖）/ default_coin / ks3
//!   subscribe 提示 ⇒ **username 原样透传**（零改写）；
//! - 后缀优先于提示的冲突计数在 tls_wss 覆盖；本面覆盖计数口径；
//! - 规则 5：全部落空 ⇒ 标准回执 `{"error":"unidentified coin","rejected":true}`
//!   + 断开 + `coin_unresolved` 计数（进 /sys/info 大盘）。
//!
//! 全程 127.0.0.1（零外联）；platform 构建。

#![cfg(feature = "platform")]

mod common;

use std::sync::Arc;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::TestApp;
use nexbea::auto::{AutoRuntime, AutoTuning};
use nexbea::fee::FeeRuntimeConfig;

async fn auto_app() -> (TestApp, Arc<AutoRuntime>) {
    let mut app = TestApp::new().await;
    app.attach_fee(FeeRuntimeConfig::default()).await;
    app.attach_platform(None).await;
    let tuning = AutoTuning {
        // 看门狗不在本面触发（T11 专测）；测试会话静默期不得被误判死池
        no_notify_secs: 3600,
        ..Default::default()
    };
    let auto = app.attach_auto(tuning);
    auto.refresh_coins().await;
    (app, auto)
}

/// 起一个 tcp 监听器 + ETC→pool 路由；返回监听地址。
async fn listener_with_route(
    app: &TestApp,
    auto: &Arc<AutoRuntime>,
    id: &str,
    pool: &str,
    default_coin: Option<&str>,
) -> String {
    app.seed_listener(
        id,
        &format!(
            "127.0.0.1:{}",
            21000 + (id.bytes().last().unwrap() as u16 % 900)
        ),
        "tcp",
        0,
        None,
        default_coin,
    )
    .await;
    app.seed_route(id, "ETC", pool, 0, 0, 100).await;
    app.seed_route(id, "ETH", pool, 0, 0, 100).await;
    app.seed_route(id, "KAS", pool, 0, 0, 100).await;
    auto.refresh_coins().await;
    let addr = auto.start(id).await.unwrap();
    addr.to_string()
}

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule1_dot_suffix_stripped_for_pool() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    let addr = listener_with_route(&app, &auto, "al9", &pool.addr_str(), None).await;

    // username = "0xA.w1.ETH"（device 段=币种后缀）
    let out = MockMiner::new(addr, "0xA.w1", "ETH")
        .with_shares(shares(5))
        .run()
        .await;
    assert!(out.authorized, "剥离后 authorize 必须被池接受: {:?}", out);
    assert_eq!(out.acked, 5);

    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(
        users,
        vec!["0xA.w1".to_string()],
        "池实收=剥掉 .ETH 的转发串"
    );
    // submit 不被改写（唯一改写=authorize 剥离）
    let submits = pool.submits.lock().unwrap().clone();
    assert!(
        submits.iter().all(|(u, _, _)| u == "0xA.w1.ETH"),
        "submit 原样: {submits:?}"
    );
    assert_eq!(
        auto.counters
            .coin_suffix_stripped
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule1_slash_separator_stripped() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    let addr = listener_with_route(&app, &auto, "al8", &pool.addr_str(), None).await;

    // username = "0xB/r1.ETC"（/ 工人分隔 + 币种后缀）
    let out = MockMiner::new(addr, "0xB/r1", "ETC")
        .with_shares(shares(2))
        .run()
        .await;
    assert!(out.authorized);
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(
        users,
        vec!["0xB/r1".to_string()],
        "只剥币种末段，/ 结构保留"
    );
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule3_default_coin_never_rewrites_bytes() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    let addr = listener_with_route(&app, &auto, "al7", &pool.addr_str(), Some("ETC")).await;

    // 无币种末段 ⇒ 规则 3 兜底；username 一字不动
    let out = MockMiner::new(addr, "0xC", "rig7")
        .with_shares(shares(3))
        .run()
        .await;
    assert!(out.authorized);
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xC.rig7".to_string()], "非规则 1 绝不改写");
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule4_ks3_subscribe_hint() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    let addr = listener_with_route(&app, &auto, "al6", &pool.addr_str(), None).await;

    let mut miner = MockMiner::new(addr, "0xD", "rig6");
    miner.ua = "ks3/2.1.0".into(); // 双挖标记（蓝本 §6.4）
    miner.shares = shares(2);
    let out = miner.run().await;
    assert!(out.authorized, "ks3 提示 ⇒ coin=KAS ⇒ 有路由");
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xD.rig6".to_string()], "规则 4 零改写");
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_suffix_falls_through_then_default() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    let addr = listener_with_route(&app, &auto, "al5", &pool.addr_str(), Some("ETC")).await;

    // `.ETH2` 不在币种表 ⇒ 不是寻址后缀：原样透传 + 规则 3 兜底选池
    let out = MockMiner::new(addr, "0xE.w1.ETH2", "x")
        .with_shares(shares(2))
        .run()
        .await;
    assert!(out.authorized);
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xE.w1.ETH2.x".to_string()]);
    let _ = out.acked;
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule5_unresolved_exact_reply_and_counter() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    // 监听器无 default_coin；username 无任何币种信号
    let addr = listener_with_route(&app, &auto, "al4", &pool.addr_str(), None).await;

    let before = auto
        .counters
        .coin_unresolved
        .load(std::sync::atomic::Ordering::Relaxed);
    // 用裸 socket 精确断言回执帧字节形状（§5.2 规则 5 原文形状）
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut ck = tokio::net::TcpStream::connect(&addr).await.unwrap();
    ck.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"miner/1\"]}\n")
        .await
        .unwrap();
    ck.write_all(
        b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"wallet.worker1\",\"x\"]}\n",
    )
    .await
    .unwrap();
    // 规则 5：不建上游 ⇒ subscribe ack 永不到达；首帧即 unidentified 回执
    // 逐字节读到行尾（宿主 read_until 解析异常时的最小等价实现）
    let mut reply: Vec<u8> = Vec::new();
    {
        let mut byte = [0u8; 1];
        loop {
            let n = AsyncReadExt::read(&mut ck, &mut byte).await.unwrap();
            if n == 0 {
                break;
            }
            reply.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
    }
    assert!(!reply.is_empty(), "必须收到规则 5 回执");
    let txt = String::from_utf8_lossy(&reply).trim().to_string();
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(v["id"], 2);
    assert_eq!(v["error"], "unidentified coin");
    assert_eq!(v["rejected"], true);
    // 断开确认：后续读到 EOF
    let mut rest = Vec::new();
    let n = ck.read_to_end(&mut rest).await.unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        auto.counters
            .coin_unresolved
            .load(std::sync::atomic::Ordering::Relaxed),
        before + 1,
        "coin_unresolved 计数 +1（/sys/info 大盘源）"
    );
    // 池端零接触（未识别⇒不建上游）
    assert_eq!(pool.auth_users.lock().unwrap().len(), 0);
    let _ = ck.shutdown().await;
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_route_for_coin_is_honest_reject() {
    // 币种判定成功（后缀 BTC…不在表⇒不命中；用表内但无路由的币：先造 coin 表
    // 含 DOGE（经另一监听器路由）而本监听器无 DOGE 路由）
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto) = auto_app().await;
    // 另一监听器把 DOGE 加进币种表并路由到 pool
    app.seed_listener("alz", "127.0.0.1:21899", "tcp", 0, None, None)
        .await;
    app.seed_route("alz", "DOGE", &pool.addr_str(), 0, 0, 100)
        .await;
    // 本监听器只有 ETC 路由
    app.seed_listener("aly", "127.0.0.1:21898", "tcp", 0, None, None)
        .await;
    app.seed_route("aly", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("aly").await.unwrap().to_string();

    let out = MockMiner::new(addr, "0xF.w1", "DOGE")
        .with_shares(vec![])
        .run()
        .await;
    assert!(!out.authorized, "无该币路由 ⇒ authorize 必须被如实拒");
    // 池端没收到 DOGE 会话（只可能收到其他测试串=本用例=0）
    assert_eq!(pool.auth_users.lock().unwrap().len(), 0);
    auto.stop_all().await;
}
