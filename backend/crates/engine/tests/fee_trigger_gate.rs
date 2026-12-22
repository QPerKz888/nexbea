//! T6（触发门·INV-1）+ 被路由份额的诚实回执（§3.2/§3.3 注 3）。
//!
//! 核心命题（规格 §10-T6）：
//! - 端口**无生效费率行**（无行 / enabled=0 / fee_bps=0）⇒ 零 attach、零
//!   ShareRouter 构造（`SHARE_ROUTER_CTOR_COUNT` 增量=0）、池端只看到矿工本人
//!   账号（零改派=零隐藏账号）；
//! - INV-1 唯一生效行：同端口多条启用费率行 ⇒ 仅 `(created_at,id)` 首行参与
//!   路由，其余行**绝不叠加**；
//! - 生效行存在 ⇒ 用户费钱包账号在同连接二次 authorize、被路由份额的 submit
//!   以 fee username 出现在池端且数量满足上界 `routed ≤ ⌊bps·A/10000⌋`
//!   （任意交织都成立）与串行下界 ±1；
//! - dev 费账号被池拒 ⇒ 仅 dev 面熄灭（dev_disabled），矿工与用户费面零影响；
//! - 被路由份额被池拒 ⇒ 矿工收到 result:false 的**如实回执**（routed_rejected
//!   计数 + 守恒式 `accepted+rejected==submitted` 不破——绝不伪造 result:true）。
//!
//! 全程 127.0.0.1 mock 池（零外联）。

#![cfg(feature = "v2")]

mod common;

use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp};
use nexbea::fee::accumulator::ctor_count;

/// 串行闸：`SHARE_ROUTER_CTOR_COUNT` 是进程级原子量（=T4/T6/T10 自证本体）；
/// 同一测试二进制的并发用例会污染差分 ⇒ 全部用例排队执行。
static SER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

/// 手动把 coin 的开发费状态置为「刚验签通过」（不依赖 stub HTTP——T7 专测
/// 拉取面；此处只要内存态确定性）。
fn set_dev_state(access: &nexbea::fee::FeeAccess, coin: &str, bps: u16, wallet: &str) {
    let now = access.now_ms();
    access.states.update(coin, |st| {
        st.state = FeeState::Active;
        st.fee_bps = bps;
        st.wallet = wallet.into();
        st.worker_suffix = ".nb".into();
        st.version = 7;
        st.etag = Some("W/\"7-ETC\"".into());
        st.fetched_at_ms = now;
        st.grace_deadline_ms = Some(now + 3_600_000);
    });
}

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

/// 从 fee store 取端口唯一 entry 的 (counters, accs)。
fn entry_counters(
    access: &nexbea::fee::FeeAccess,
    sid: &str,
) -> (nexbea::fee::accumulator::RouterCounters, (u64, u64)) {
    let entries = access.store.entries_of_server(sid);
    assert_eq!(entries.len(), 1, "端口 {sid} 应恰有一个活路由条目");
    let e = entries[0].lock().unwrap();
    (e.counters(), e.accs())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_fee_row_zero_rerouting_ctor_zero() {
    let _ser = SER.lock().await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    let (id, addr) = app
        .start_port(server_row("s-nofee", pool.addr_str(), None, 0, 0, 0))
        .await;
    assert_eq!(id, "s-nofee");

    let ctor0 = ctor_count();
    let miner = MockMiner::new(addr.to_string(), "0xMinerA", "rig1").with_shares(shares(40));
    let out = miner.run().await;

    assert!(out.authorized && out.acked == 40, "矿工路径零影响: {out:?}");
    assert_eq!(out.no_receipt, 0);
    assert_eq!(
        ctor_count(),
        ctor0,
        "INV-1：无生效行 ⇒ 连记账都不发生（ctor 增量 0）"
    );
    // 池端只看到矿工本人账号（零隐藏钱包面）
    let au = pool.auth_users.lock().unwrap().clone();
    assert_eq!(
        au,
        vec!["0xMinerA.rig1".to_string()],
        "authorize 集合={:?} 应只含矿工本人",
        au
    );
    let snap = pool.stats.snap();
    assert_eq!(snap.accepted, 40);
    assert!(
        access.store.entries_of_server("s-nofee").is_empty(),
        "store 零条目"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_or_zero_rate_row_does_not_attach() {
    let _ser = SER.lock().await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    // enabled=0 的历史行（升级零抽水语义）+ fee_bps=0 的启用行
    app.app
        .seed_wallet(&wallet_row("w-off", "s-off", "0xWalletOff", 800, 0))
        .await;
    app.app
        .seed_wallet(&wallet_row("w-zero", "s-off", "0xWalletZero", 0, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s-off", pool.addr_str(), None, 0, 0, 0))
        .await;

    let ctor0 = ctor_count();
    let out = MockMiner::new(addr.to_string(), "0xMinerB", "rig1")
        .with_shares(shares(20))
        .run()
        .await;
    assert_eq!(out.acked, 20);
    assert_eq!(ctor_count(), ctor0, "enabled=0 / fee_bps=0 都不构成生效行");
    assert!(access.store.entries_of_server("s-off").is_empty());
    let au = pool.auth_users.lock().unwrap().clone();
    assert_eq!(au, vec!["0xMinerB.rig1".to_string()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_fee_routes_pool_sees_wallet_username() {
    let _ser = SER.lock().await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w-fee", "s-fee", "0xUserFeeWallet1", 500, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s-fee", pool.addr_str(), None, 0, 0, 0))
        .await;

    // 5% × 200 shares ⇒ 期望路由 ≈ 10；逐条 1ms 让 fee authorize 先行完成
    let out = MockMiner::new(addr.to_string(), "0xMinerC", "rig1")
        .with_shares(shares(200))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;

    let (c, (acc_u, _acc_d)) = entry_counters(&access, "s-fee");
    // 矿工侧全回执（路由份额的 ack 以矿工原 id 回映射，receipt 语义不破）
    assert_eq!(out.acked + out.rejected, 200, "回执完备: {out:?}");
    assert_eq!(out.no_receipt, 0);
    // 守恒（§3.3 不变式：bps·A = routed·10000 + acc + unbanked；unbanked 此处=0）
    assert_eq!(c.routed_dev, 0, "无 dev 配置 ⇒ dev 零路由");
    assert_eq!(
        500u64 * c.acc_events,
        c.routed_user * 10000 + acc_u + c.unbanked_paused + c.unbanked_capped,
        "守恒式（A={}, routed={}, acc={acc_u}）",
        c.acc_events,
        c.routed_user
    );
    // 上界（任意交织）与串行下界 ±1（1ms 间隔会话=近串行）
    let expect = 500 * c.acc_events / 10000;
    assert!(
        c.routed_user <= expect && (expect - c.routed_user) <= 1,
        "routed={} 应在 ⌊5%·A⌋={} 的 ±1 带内",
        c.routed_user,
        expect
    );
    assert!(
        c.routed_user >= 8,
        "200×5% 至少路由 8 条（实际 {}）",
        c.routed_user
    );

    // 池端视图：fee username = 钱包地址 + ".nb"（authorize 二次授权 + 被路由 submit）
    let au = pool.auth_users.lock().unwrap().clone();
    assert!(
        au.contains(&"0xMinerC.rig1".to_string()),
        "矿工本人: {au:?}"
    );
    assert!(
        au.contains(&"0xUserFeeWallet1.nb".to_string()),
        "fee 账号二次授权: {au:?}"
    );
    let sb = pool.submits.lock().unwrap();
    let fee_submits = sb
        .iter()
        .filter(|(u, _, _)| u.starts_with("0xUserFeeWallet1"))
        .count();
    assert_eq!(
        fee_submits as u64, c.routed_user,
        "池端 fee username 计数 == routed_user 计数"
    );
    // 每条被路由 submit 的 nonce 都来自矿工提交的 nonce 集合（同连接身份替换，非伪造）
    let miner_nonces: Vec<String> = (0..200).map(|i| format!("nonce{i:08x}")).collect();
    for (u, nonce, _) in sb
        .iter()
        .filter(|(u, _, _)| u.starts_with("0xUserFeeWallet1"))
    {
        assert!(
            miner_nonces.iter().any(|n| n == nonce),
            "被路由 nonce {nonce}({u}) 必须是矿工提交的"
        );
    }
    let psnap = pool.stats.snap();
    assert_eq!(psnap.accepted + psnap.rejected, 200, "池侧守恒（含被路由）");
    assert_eq!(
        c.accepted_user + c.routed_rejected,
        c.routed_user,
        "路由份额 ack 完备"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inv1_only_first_row_routes() {
    let _ser = SER.lock().await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    // 两条启用费率行：id 字典序 a < b ⇒ (created_at 同秒平手时) a 生效（INV-1）
    app.app
        .seed_wallet(&wallet_row("a-first", "s-two", "0xRowA", 200, 1))
        .await;
    app.app
        .seed_wallet(&wallet_row("b-second", "s-two", "0xRowB", 1500, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s-two", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerD", "rig1")
        .with_shares(shares(200))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert_eq!(out.acked + out.rejected, 200);
    let (c, _) = entry_counters(&access, "s-two");
    // 只按首行 2% 路由：上界按 200bps 校验；若按 1500+200 叠加必然越界
    assert!(
        c.routed_user <= 200 * c.acc_events / 10000,
        "routed={} 超 2% 上界 {} ⇒ 多行叠加了！",
        c.routed_user,
        200 * c.acc_events / 10000
    );
    let au = pool.auth_users.lock().unwrap().clone();
    assert!(
        au.contains(&"0xRowA.nb".to_string()),
        "首行钱包授权: {au:?}"
    );
    assert!(
        !au.iter().any(|u| u.starts_with("0xRowB")),
        "第二行绝不参与路由: {au:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_account_rejected_only_kills_dev() {
    let _ser = SER.lock().await;
    let dev_wallet = "0xDevWallet9";
    let policy = PoolPolicy {
        reject_users: vec![dev_wallet.to_string()],
        reject_users_auth_only: true,
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w-fee2", "s-dev", "0xUserFeeWallet2", 500, 1))
        .await;
    set_dev_state(&access, "ETC", 900, dev_wallet);
    let (_id, addr) = app
        .start_port(server_row("s-dev", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerE", "rig1")
        .with_shares(shares(200))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    // 矿工全量回执（dev 拒不影响任何已走路径）
    assert_eq!(out.acked + out.rejected, 200);
    assert_eq!(out.no_receipt, 0);
    let (c, _) = entry_counters(&access, "s-dev");
    assert_eq!(c.routed_dev, 0, "dev authorize 被拒 ⇒ dev 零路由");
    assert!(c.routed_user > 0, "用户费面照常路由（{}）", c.routed_user);
    let au = pool.auth_users.lock().unwrap().clone();
    assert!(
        au.contains(&"0xDevWallet9.nb".to_string()),
        "dev 账号 authorize 已发出: {au:?}"
    );
    let sb = pool.submits.lock().unwrap();
    assert!(
        !sb.iter().any(|(u, _, _)| u.starts_with(dev_wallet)),
        "dev 被拒后零 dev submit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routed_reject_gets_honest_receipt() {
    let _ser = SER.lock().await;
    // 池定向拒绝 fee username 的 submit（params[0] 口径）⇒ 矿工对这些份额收到
    // result:false（不伪造 true、不静默），routed_rejected 计数。
    let policy = PoolPolicy {
        reject_submit_users: vec!["0xUserFeeWallet3".to_string()],
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w-fee3", "s-rej", "0xUserFeeWallet3", 1000, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s-rej", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerF", "rig1")
        .with_shares(shares(100))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    let (c, _) = entry_counters(&access, "s-rej");
    assert!(
        c.routed_user >= 5,
        "10% × ~100 ⇒ 路由非零: {}",
        c.routed_user
    );
    assert_eq!(
        c.routed_rejected, c.routed_user,
        "fee submit 全被池拒 ⇒ routed_rejected == routed_user"
    );
    assert_eq!(c.accepted_user, 0);
    // 矿工侧：被拒的路由份额如实 result:false，其余 result:true——零静默
    assert_eq!(out.acked + out.rejected, 100);
    assert_eq!(out.no_receipt, 0);
    assert_eq!(
        out.rejected as u64, c.routed_rejected,
        "矿工收到的 reject 数 == 被路由被拒数"
    );
    let psnap = pool.stats.snap();
    assert_eq!(psnap.accepted + psnap.rejected, 100);
}
