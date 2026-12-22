//! T16（fee 钱包通道·难度域归属）——§3.3 注 2/注 5 的 e2e 面：
//!
//! - ①窗口吞帧：fee authorize ack 后池推送的 set_difficulty/set_extranonce
//!   归 fee 域、**永不转发矿工**（矿机侧帧计数=自己域的推送数）；
//! - ②`d_fee > d_miner` ⇒ 路由暂停（route_next 恒 Miner）+ 记账冻结
//!   （unbanked_paused 逐条入账，宁少收不批量拒）；
//! - ③池对矿工域 retarget 使 d_fee ≤ d_miner ⇒ 自动恢复路由，审计
//!   `fee_channel_diff_mismatch` 进入/退出各一条（high）；
//! - ④fee extranonce ⇒ 吞帧 + 暂停（至下一条 notify）；矿工零感知；
//! - ⑤fee authorize 悬挂/被拒 ⇒ 矿工路径零影响（全量正常回执），仅零路由；
//! - 全程守恒式 `bps·A == routed·10000 + acc + unbanked` 精确成立
//!   （T5 同族不变式在暂停/冻结分支上的推广）。
//!
//! 全程 127.0.0.1 mock 池（零外联）。

#![cfg(feature = "v2")]

mod common;

use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp};
use nexbea::fee::FeeRuntimeConfig;

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

fn counters(
    access: &nexbea::fee::FeeAccess,
    sid: &str,
) -> nexbea::fee::accumulator::RouterCounters {
    let entries = access.store.entries_of_server(sid);
    assert_eq!(entries.len(), 1);
    let c = entries[0].lock().unwrap().counters();
    c
}

fn accs(access: &nexbea::fee::FeeAccess, sid: &str) -> (u64, u64) {
    let entries = access.store.entries_of_server(sid);
    assert_eq!(entries.len(), 1);
    let a = entries[0].lock().unwrap().accs();
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn diff_pause_freezes_and_retarget_recovers() {
    let policy = PoolPolicy {
        fee_suffix: ".nb".into(),
        fee_difficulty: Some(32.0), // d_fee=32 > d_miner=16 ⇒ 暂停
        retarget_after_submits: Some((50, 48.0)), // 矿工域 retarget 48 ≥ d_fee ⇒ 恢复（48≠32 便于「谁被吞」取证）
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w1", "s1", "0xChannelWallet1", 500, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s1", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerA", "rig1")
        .with_shares(shares(200))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;

    let c = counters(&access, "s1");
    let (acc_u, _ad) = accs(&access, "s1");
    // ①矿工只见自己域的难度推送：可见值=[16(自),48(retarget)]，fee 域的 32 被吞
    assert_eq!(
        out.diff_values,
        vec![16.0, 48.0],
        "矿工可见难度序列: {:?}",
        out.diff_values
    );
    assert!(
        !out.diff_values.contains(&32.0),
        "fee 域 set_difficulty(32) 绝不转发矿工"
    );
    assert_eq!(out.acked + out.rejected, 200);
    // ②暂停期冻结：unbanked_paused 有入账；恢复后才开始路由
    assert!(
        c.unbanked_paused > 0,
        "d_fee>d_miner 期间的接受份额计入少收"
    );
    assert!(c.routed_user >= 1, "恢复后恢复路由: {}", c.routed_user);
    // ⑤守恒式精确（bps·A == routed·10000 + acc + unbanked）
    assert_eq!(
        500 * c.acc_events,
        c.routed_user * 10000 + acc_u + c.unbanked_paused + c.unbanked_capped,
        "守恒（A={} routed={} acc={acc_u} paused={} capped={}）",
        c.acc_events,
        c.routed_user,
        c.unbanked_paused,
        c.unbanked_capped
    );
    // ③审计成对：进入 + 退出各一条
    app.app
        .wait_for_audit_count("fee_channel_diff_mismatch", 2)
        .await;
    assert_eq!(app.app.audit_count("fee_channel_diff_mismatch").await, 2);
    // 恢复后池端出现 fee submit
    let sb = pool.submits.lock().unwrap();
    assert!(sb.iter().any(|(u, _, _)| u.starts_with("0xChannelWallet1")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fee_extranonce_swallowed_and_paused() {
    let policy = PoolPolicy {
        fee_suffix: ".nb".into(),
        push_fee_extranonce: true, // fee ack 后仅推 set_extranonce（无 sd/notify）
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w2", "s2", "0xChannelWallet2", 1000, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s2", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerB", "rig1")
        .with_shares(shares(150))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;

    // ④矿工零感知：fee extranonce 被吞（矿机侧一条都没有）；难度只见自己的 16
    assert_eq!(out.set_extranonces, 0, "fee 域 set_extranonce 绝不转发矿工");
    assert_eq!(out.diff_values, vec![16.0]);
    assert_eq!(out.acked + out.rejected, 150);
    let c = counters(&access, "s2");
    let (acc_u, _) = accs(&access, "s2");
    // 暂停贯穿全程（无新 notify ⇒ 不恢复；恢复语义 unit 测试已钉）：
    // 零路由 + 记账全走 unbanked_paused + acc 冻结为 0
    assert_eq!(c.routed_user, 0, "extranonce 暂停期零路由");
    // 冻结在池帧到达时点生效——此前≤2 条可入账（<10000 不构成路由资格）；
    // 守恒式对任意交织精确成立（真正的不变量断言）：
    assert!(acc_u < 10000, "冻结前残值不构成路由资格: {acc_u}");
    assert_eq!(
        1000 * c.acc_events,
        acc_u + c.unbanked_paused + c.unbanked_capped,
        "守恒（A={} acc={acc_u}）",
        c.acc_events
    );
    assert!(c.unbanked_paused > 0);
    app.app
        .wait_for_audit_count("fee_channel_diff_mismatch", 1)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hung_fee_authorize_does_not_block_miner() {
    let policy = PoolPolicy {
        fee_suffix: ".nb".into(),
        hang_fee_authorize: true, // fee ack 永不回
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w3", "s3", "0xChannelWallet3", 500, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s3", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerC", "rig1")
        .with_shares(shares(100))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;

    // ⑤矿工完全不受影响（INV-4 同族：fee 通道异常零转发生效）
    assert!(out.authorized);
    assert_eq!(out.acked, 100, "全部正常回执: {out:?}");
    assert_eq!(out.no_receipt, 0);
    let c = counters(&access, "s3");
    let (acc_u, _) = accs(&access, "s3");
    // fee_authorized=false ⇒ 零路由；记账照常（通道未暂停，只是不可用）；
    // 100×500=50000 > ACC_USER_MAX=11999 ⇒ 截断封顶（少收方向，如实入账）
    assert_eq!(c.routed_user, 0);
    assert_eq!(acc_u, 11999, "封顶值如实可达");
    assert_eq!(500 * c.acc_events, acc_u + c.unbanked_capped);
    // 从未进入暂停（授权悬挂≠难度失配）⇒ 零 mismatch 审计
    assert_eq!(app.app.audit_count("fee_channel_diff_mismatch").await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_fee_authorize_miner_unaffected() {
    let policy = PoolPolicy {
        reject_users: vec!["0xChannelWallet4.nb".to_string()],
        reject_users_auth_only: true,
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w4", "s4", "0xChannelWallet4", 900, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s4", pool.addr_str(), None, 0, 0, 0))
        .await;

    let out = MockMiner::new(addr.to_string(), "0xMinerD", "rig1")
        .with_shares(shares(80))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert_eq!(out.acked, 80, "fee 被拒 ⇒ 矿工路径零影响: {out:?}");
    assert_eq!(out.no_receipt, 0);
    let c = counters(&access, "s4");
    assert_eq!(c.routed_user, 0, "fee 账号被池拒 ⇒ 本会话零路由（宁少收）");
    assert_eq!(app.app.audit_count("fee_channel_diff_mismatch").await, 0);
    // 池端 authorize 记录含被拒的 fee 账号（发起过=会话粒度二次授权的事实面）
    let au = pool.auth_users.lock().unwrap().clone();
    assert!(au.contains(&"0xChannelWallet4.nb".to_string()), "{au:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn window_closes_on_first_frame_later_diff_goes_to_miner() {
    // 注 5 归属规则的「窗口=首个帧」面：fee ack 后池先推 d_fee=32（吞），
    // 之后的普通 retarget 帧（窗口已关）必须归矿工域并照常中继（计数+1）。
    let policy = PoolPolicy {
        fee_suffix: ".nb".into(),
        fee_difficulty: Some(32.0),
        retarget_after_submits: Some((20, 48.0)),
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w5", "s5", "0xChannelWallet5", 500, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s5", pool.addr_str(), None, 0, 0, 0))
        .await;
    let out = MockMiner::new(addr.to_string(), "0xMinerE", "rig1")
        .with_shares(shares(60))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    // 矿工可见：miner-auth 的 sd(16) + retarget 的 sd(48)；fee 的 sd(32) 被吞
    assert_eq!(
        out.diff_values,
        vec![16.0, 48.0],
        "窗口关闭后的帧必须中继: {:?}",
        out.diff_values
    );
    let c = counters(&access, "s5");
    // d_miner=48 ≥ d_fee=32 ⇒ 恢复路由
    assert!(c.routed_user >= 1, "retarget 后恢复: {}", c.routed_user);
}
