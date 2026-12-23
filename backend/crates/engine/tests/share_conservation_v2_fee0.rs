//! T4（份额守恒·v2 fee=0 面）——规格 §10-T4：
//!
//! **v2 构建 + 抽水全关**（无费率行 / fee_bps=0 / enabled=0 三种「零抽水」形态）
//! 下：
//! - 守恒矩阵与 v1 完全同律：`pool.accepted + pool.rejected == miner.submitted`，
//!   `acked + rejected + no_receipt == submitted` 且 `no_receipt == 0`；
//! - 池端 authorize 集合 == 矿工钱包集合（**零隐藏账号**——INV-1 attach 短路
//!   使 `ShareRouter` 连构造都不发生：`SHARE_ROUTER_CTOR_COUNT` 全程 0，
//!   本测试二进制内不存在任何生效费率行 ⇒ 断言绝对值）；
//! - fee 运行时（含拉取配置面）**在场**但零触发=发行默认姿势的守恒自证。
//!
//! 夹具 port-config 8 端口矩阵（protocol=3 行按 §6.2-V5 不启动）；每端口
//! 40 矿机（各自 127.x 源 IP）× 50 shares（含 5% 无效 nonce）。全程本地。

#![cfg(feature = "v2")]

mod common;

use std::net::IpAddr;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp};
use nexbea::fee::accumulator::ctor_count;
use nexbea::fee::FeeRuntimeConfig;

/// 127.a.b.c 源地址（避开 127.0.0.1；纯循环网段，同 v1 T3 口径）。
fn loopback_ip(i: usize) -> IpAddr {
    let n = i as u32 + 0x00010000;
    IpAddr::from([
        127u8,
        ((n >> 16) & 0xff) as u8,
        ((n >> 8) & 0xff) as u8,
        (n & 0xff) as u8,
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn t4_v2_fee0_matrix_conservation_and_zero_ctor() {
    let fixture = nexbea::config::legacy::load_port_config(&common::fixtures_dir())
        .unwrap()
        .expect("夹具 port-config");
    let rows: Vec<_> = fixture.iter().filter(|s| s.protocol != 3).collect();
    assert_eq!(rows.len(), 7, "夹具 8 行含 1 行 protocol=3");

    // fee 运行时在场（配了平台地址+pin 的完整形态），但**不 spawn loop**、
    // 无任何生效费率行 ⇒ INV-1 attach 短路：零构造、零改派。
    let (app, _access) = ProxyTestApp::with_proxy_and_fee(
        false,
        false,
        FeeRuntimeConfig {
            platform_base_url: Some("http://127.0.0.1:1".into()), // 不可达也不拉（无 loop）
            poll_interval_ms: 3_600_000,
            grace_ms: 604_800_000,
            pinned_pubkeys: vec![],
            report_token: None,
        },
    )
    .await;
    assert_eq!(ctor_count(), 0, "二进制起步=零路由条目（本文件无生效行）");

    let mut pools = Vec::new();
    let mut addrs = Vec::new();
    for (pi, r) in rows.iter().enumerate() {
        let pool = MockPool::start_named(
            &format!("p{pi}"),
            PoolPolicy {
                // 拦截关=透传：无效份额由池拒（v1 T3 同口径）
                reject_nonces: vec!["00000000".into()],
                ..Default::default()
            },
        )
        .await;
        let mut row = server_row(&format!("s{pi}"), pool.addr_str(), None, r.protocol, 0, 0);
        row.port = 19100 + pi as i32; // servers.port UNIQUE（实际监听仍绑 :0 临时口）
        let (_, addr) = app.start_port(row).await;
        pools.push(pool);
        addrs.push(addr);
    }

    const MINERS: usize = 40;
    const SHARES: usize = 50;
    let mut handles = Vec::new();
    for (pi, addr) in addrs.iter().enumerate() {
        for mi in 0..MINERS {
            let mut m = MockMiner::new(addr.to_string(), format!("0xT4W{pi:02}{mi:03}"), "r1");
            m.bind_ip = Some(loopback_ip(pi * MINERS + mi));
            m.shares = (0..SHARES)
                .map(|k| {
                    if k % 20 == 19 {
                        Share::zero_nonce() // 5% 无效（透传=池拒）
                    } else {
                        Share::valid(&format!("n{pi}{mi}{k:06x}"))
                    }
                })
                .collect();
            handles.push(tokio::spawn(async move { m.run().await }));
        }
    }
    let mut submitted = 0usize;
    let mut acked = 0usize;
    let mut rejected = 0usize;
    let mut no_receipt = 0usize;
    for h in handles {
        let r = h.await.unwrap();
        submitted += r.submitted;
        acked += r.acked;
        rejected += r.rejected;
        no_receipt += r.no_receipt;
    }
    let total = (rows.len() * MINERS * SHARES) as u64;
    assert_eq!(submitted as u64, total, "全部提交");
    assert_eq!(acked + rejected + no_receipt, submitted, "回执完备");
    assert_eq!(no_receipt, 0, "零静默吞帧");
    let mut accepted = 0u64;
    let mut denied = 0u64;
    for pool in &pools {
        let s = pool.stats.snap();
        accepted += s.accepted;
        denied += s.rejected;
    }
    assert_eq!(accepted + denied, total, "池侧守恒（拦截关=透传全量）");
    assert_eq!(
        denied,
        (rows.len() * MINERS * (SHARES / 20)) as u64,
        "每 50 条含 2 条无效（k%20==19）⇒ 全部由池拒（透传）"
    );

    // 零改派铁证：池端 authorize username == 矿工 username 集合（无 fee 账号）
    let mut pool_users: Vec<String> = Vec::new();
    for pool in &pools {
        pool_users.extend(pool.auth_users.lock().unwrap().iter().cloned());
    }
    assert_eq!(pool_users.len(), rows.len() * MINERS);
    assert!(
        pool_users.iter().all(|u| u.starts_with("0xT4W")),
        "池端只出现矿工账号: {:?}",
        pool_users.iter().find(|u| !u.starts_with("0xT4W"))
    );
    assert_eq!(
        ctor_count(),
        0,
        "fee=0 全程零 ShareRouter 构造（INV-1 短路自证）"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t4_zero_rate_and_disabled_rows_never_route() {
    // 三种零抽水形态同端口共存：disabled 行 + fee_bps=0 启用行 ⇒ INV-1 无生效行
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row("w-off", "s9", "0xOffWallet", 1500, 0))
        .await;
    app.app
        .seed_wallet(&wallet_row("w-zero", "s9", "0xZeroWallet", 0, 1))
        .await;
    // dev 配置在场（Active 10bps）——无用户抽水 ⇒ 开发费同样零触发（INV-1）
    let now = access.now_ms();
    access.states.update("ETC", |st| {
        st.state = nexbea::models::fee::FeeState::Active;
        st.fee_bps = 10;
        st.wallet = "0xDev".into();
        st.worker_suffix = ".nb".into();
        st.version = 3;
        st.fetched_at_ms = now;
        st.grace_deadline_ms = Some(now + 3_600_000);
    });
    let (_id, addr) = app
        .start_port(server_row("s9", pool.addr_str(), None, 0, 0, 0))
        .await;
    let out = MockMiner::new(addr.to_string(), "0xMinerZ", "rig1")
        .with_shares(
            (0..100)
                .map(|k| Share::valid(&format!("zk{k:06x}")))
                .collect(),
        )
        .run()
        .await;
    assert_eq!(out.acked, 100);
    let snap = pool.stats.snap();
    assert_eq!(snap.accepted, 100);
    let au = pool.auth_users.lock().unwrap().clone();
    assert_eq!(au, vec!["0xMinerZ.rig1".to_string()], "零隐藏账号");
    assert!(access.store.entries_of_server("s9").is_empty());
    // 面板披露如实展示「未触发」而非隐藏区块（§3.6）
    let uid = app.app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.app.admin_row("root").await;
    let tok = app.app.token_for(&uid, &user.username, user.token_epoch);
    let d = app
        .app
        .get_authorized("/api/nexbea/fee/disclosure", &tok, "127.0.0.9")
        .await;
    assert_eq!(d.status, 200);
    // dev 区块在未触发端口的呈现由 disclosure 单测钉；此处端口零计数即可
    let ports = d.json()["ports"].as_array().unwrap().clone();
    let me = ports.iter().find(|p| p["server_id"] == "s9").unwrap();
    assert_eq!(me["routed_user"], 0);
    assert_eq!(me["dev_fee"]["triggered"], false);
    assert!(me["dev_fee"]["not_triggered_reason"].as_str().is_some());
}
