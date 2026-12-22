//! T5（费率算术·整数 bps）——规格 §10-T5「0.1% 边界算术」经**真实代理路径**：
//!
//! - 独立重放 §3.3 伪码（测试侧第二实现，与 accumulator.rs 无共享代码）预测
//!   路由条数，实测与预测差 ≤1（会话建立前的热身窗口，方向=少收）；
//! - 守恒式（整数）逐条会话精确成立：
//!   `bps·A + debt_injected == routed·10000 + acc + unbanked{paused|capped}`；
//! - 两级记账独立累加：user 档与 dev 档各自守恒、各自出账（用户费优先=
//!   两 acc 独立判 10000，互不借用）；
//! - INV-3 装配期钳制：attach 时 effective_dev = min(dev, 2000 − user)，
//!   user=2000 ⇒ dev 恒 0；
//! - 全程整数：测试内**零浮点**参与算术（难度 16.0 仅 stratum 方言）。
//!
//! 全程 127.0.0.1 mock 池（零外联）。

#![cfg(feature = "v2")]

mod common;

use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp};
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

const BPS_BASE: u64 = 10_000;

/// §3.3 伪码独立重放（第二实现，与 accumulator.rs 零共享代码）。
/// 真实路径在 1ms 间隔下呈「accept_i → submit_{i+1}」严格交替：每轮先入账
/// （acc += bps），再做下一次提交的路由判定（acc ≥ 10000 ⇒ 出账 10000）。
/// 返回 (routed, acc_end)；bps·A = routed·10000 + acc（无暂停/封顶场景）。
fn simulate(bps: u64, a: u64) -> (u64, u64) {
    let mut acc = 0u64;
    let mut routed = 0u64;
    for _ in 0..a {
        acc += bps;
        if acc >= BPS_BASE {
            acc -= BPS_BASE;
            routed += 1;
        }
    }
    (routed, acc)
}

/// 守恒式检查（单档）。
fn conservation(
    tag: &str,
    bps: u64,
    acc_events: u64,
    routed: u64,
    acc: u64,
    debt: u64,
    unbanked: u64,
) {
    assert_eq!(
        bps * acc_events + debt,
        routed * BPS_BASE + acc + unbanked,
        "{tag}: 守恒式（整数）必须精确成立"
    );
}

fn set_dev(access: &nexbea::fee::FeeAccess, bps: u16, wallet: &str) {
    let now = access.now_ms();
    access.states.update("ETC", |st| {
        st.state = FeeState::Active;
        st.fee_bps = bps;
        st.wallet = wallet.into();
        st.worker_suffix = ".nb".into();
        st.version = 9;
        st.fetched_at_ms = now;
        st.grace_deadline_ms = Some(now + 3_600_000);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_bps_10_boundary_0p1_percent() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w1", "s1", "0xBoundaryWallet", 10, 1))
        .await;
    let (_id, addr) = app
        .start_port(server_row("s1", pool.addr_str(), None, 0, 0, 0))
        .await;
    const N: usize = 2000;
    let out = MockMiner::new(addr.to_string(), "0xMiner10", "rig1")
        .with_shares((0..N).map(|i| Share::valid(&format!("b{i:08x}"))).collect())
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert_eq!(out.acked + out.rejected, N);
    let entry = &access.store.entries_of_server("s1")[0];
    let (c, accs) = {
        let r = entry.lock().unwrap();
        (r.counters(), r.accs())
    };
    // 精确守恒（整数）
    conservation(
        "10bps",
        10,
        c.acc_events,
        c.routed_user,
        accs.0,
        0,
        c.unbanked_paused + c.unbanked_capped,
    );
    // 与独立重放对照：会话热身≤数条未路由 ⇒ 实测 ∈ [sim-1, sim]
    let (sim_routed, _) = simulate(10, c.acc_events);
    assert!(
        c.routed_user <= sim_routed && sim_routed - c.routed_user <= 1,
        "0.1% 边界：实测 routed={} vs 重放 sim={}（A={}）",
        c.routed_user,
        sim_routed,
        c.acc_events
    );
    // 0.1% 的可达性（2000 条份额=0.2 单位/条 ⇒ A=2000 时 sim=2）
    assert!(c.routed_user >= 1, "0.1% 费率必须可达（不是恒零）");
    // 池侧对账：fee username 出现次数 == routed_user（被路由份额换身份提交）
    let sb = pool.submits.lock().unwrap();
    let fee_cnt = sb
        .iter()
        .filter(|(u, _, _)| u.starts_with("0xBoundaryWallet"))
        .count() as u64;
    assert_eq!(fee_cnt, c.routed_user);
    let ps = pool.stats.snap();
    assert_eq!(ps.accepted + ps.rejected, N as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_two_level_user_and_dev_independent() {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w2", "s2", "0xUserLevelWallet", 500, 1))
        .await;
    set_dev(&access, 900, "0xDevLevelWallet");
    let (_id, addr) = app
        .start_port(server_row("s2", pool.addr_str(), None, 0, 0, 0))
        .await;
    const N: usize = 400;
    let out = MockMiner::new(addr.to_string(), "0xMiner2L", "rig1")
        .with_shares((0..N).map(|i| Share::valid(&format!("t{i:08x}"))).collect())
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert_eq!(out.acked + out.rejected, N);
    let entry = &access.store.entries_of_server("s2")[0];
    let (c, accs) = {
        let r = entry.lock().unwrap();
        (r.counters(), r.accs())
    };
    // 两档各自守恒（debt=0：全程 Active 无补缴注入）
    conservation(
        "user档",
        500,
        c.acc_events,
        c.routed_user,
        accs.0,
        0,
        c.unbanked_paused + c.unbanked_capped,
    );
    conservation(
        "dev档",
        900,
        c.acc_events,
        c.routed_dev,
        accs.1,
        c.debt_injected,
        0,
    );
    // dev 档经 INV-3 钳制：effective_dev = min(900, 2000−500) = 900（未触发上限）
    assert_eq!(
        {
            let r = entry.lock().unwrap();
            r.rates()
        },
        (500, 900)
    );
    let (su, _) = simulate(500, c.acc_events);
    let (sd, _) = simulate(900, c.acc_events);
    assert!(
        su - c.routed_user <= 1 && c.routed_dev <= sd && sd - c.routed_dev <= 1,
        "两档重放对照: routed_u={} sim_u={su} routed_d={} sim_d={sd}",
        c.routed_user,
        c.routed_dev
    );
    // 池端两身份都在（用户费钱包 + 平台费钱包）
    let sb = pool.submits.lock().unwrap();
    assert!(sb
        .iter()
        .any(|(u, _, _)| u.starts_with("0xUserLevelWallet")));
    assert!(sb.iter().any(|(u, _, _)| u.starts_with("0xDevLevelWallet")));
    // 出账互不借用：routed ≈ floor(bps·A/10000)（两档独立上界）
    assert!(c.routed_user <= 500 * c.acc_events / BPS_BASE);
    assert!(c.routed_dev <= 900 * c.acc_events / BPS_BASE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_inv3_clamp_at_attach() {
    let (app, access) = {
        let pool = MockPool::start(PoolPolicy::default()).await;
        let (app, access) =
            ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
        app.app
            .seed_wallet(&wallet_row("w3", "s3", "0xMaxUserWallet", 2000, 1))
            .await;
        app.app
            .seed_wallet(&wallet_row("w4", "s4", "0xFifteenWallet", 1500, 1))
            .await;
        set_dev(&access, 900, "0xDevClamp");
        let _ = pool;
        (app, access)
    };
    // servers 行必须存在：server_coin(sX)=ETC ⇒ dev 参数按币种生效
    // （无行 ⇒ coin=UNKNOWN ⇒ dev 恒 0——这是「宁少收」兜底，测试要显式建行）
    for (idx, sid) in ["s3", "s4"].iter().enumerate() {
        let mut row = common::server_row(sid, "127.0.0.1:9".into(), None, 0, 0, 0);
        row.port = 19001 + idx as i32; // servers.port UNIQUE；dummy 直连 attach 不实际监听
        app.app
            .state
            .db
            .send(move |conn| nexbea::db::query::servers::insert_server(conn, &row))
            .await
            .unwrap();
    }
    // user=2000 ⇒ dev 生效恒 0（INV-3：(user+dev)≤2000）
    let a = access.attach("s3", "0xMiner3.rig1").await.expect("attach");
    assert_eq!((a.user_bps, a.dev_bps), (2000, 0), "2000 顶格 ⇒ 开发费零");
    assert!(
        a.dev_fee_username.is_none(),
        "无 dev 身份 ⇒ 不会发出 dev authorize"
    );
    // user=1500 ⇒ dev=min(900,500)=500（截断只降不升）
    let b = access.attach("s4", "0xMiner4.rig1").await.expect("attach");
    assert_eq!((b.user_bps, b.dev_bps), (1500, 500));
    assert!(b.dev_fee_username.as_deref() == Some("0xDevClamp.nb"));
    // 两 entry 独立（store 键=server+worker）
    assert_eq!(access.store.entries_of_server("s3").len(), 1);
    assert_eq!(access.store.entries_of_server("s4").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_flush_persists_accs_integer_roundtrip() {
    // 累加条目 → flush_tick → fee_accum 行（整数域）→ 断言等值。
    let (app, access) = {
        let pool = MockPool::start(PoolPolicy::default()).await;
        let (app, access) =
            ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
        app.app
            .seed_wallet(&wallet_row("w5", "s5", "0xFlushWallet", 1000, 1))
            .await;
        set_dev(&access, 10, "0xFlushDev");
        let _ = pool;
        (app, access)
    };
    let row = common::server_row("s5", "127.0.0.1:9".into(), None, 0, 0, 0);
    app.app
        .state
        .db
        .send(move |conn| nexbea::db::query::servers::insert_server(conn, &row))
        .await
        .unwrap();
    let a = access.attach("s5", "0xMiner5.rig1").await.expect("attach");
    for _ in 0..37 {
        access.on_miner_share_accepted(&a.entry, false);
    }
    access.flush_tick().await;
    let row = app
        .app
        .state
        .db
        .send(|conn| nexbea::db::query::fee::load_accum(conn))
        .await
        .unwrap();
    assert_eq!(row.len(), 1);
    let (acc_u, acc_d) = a.entry.lock().unwrap().accs();
    assert_eq!(row[0].acc_user as u64, acc_u);
    assert_eq!(row[0].acc_dev as u64, acc_d);
    // 手算整数（无浮点）：37×1000=37000 ⇒ routed 3 轮后 acc=37000-30000? ——
    // on_miner_share_accepted 只入账不路由（路由发生在 submit）：
    // acc_user = min(37000, 11999) = 11999, capped = 37000-11999 = 25001
    assert_eq!(acc_u, 11999, "封顶=值域上界（非四舍五入）");
    assert_eq!(acc_d, 370, "37×10=370（0.1% 粒度=整数单位）");
    let c = a.entry.lock().unwrap().counters();
    assert_eq!(c.unbanked_capped, 25001);
}
