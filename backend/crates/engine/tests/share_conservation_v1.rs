//! T3（份额守恒·核心）+ M2.3 性质测试。规格 §10-T3 口径：
//!
//! 以夹具 `port-config.json`（8 端口）为矩阵生成 mock 池×7 —— 1688 行
//! `protocol=3` 按 §6.2-V5 运行期裁决**不启动**（本测试断言其缺席 + error 文案）——
//! 各 200 假矿机（各自 127.x 源 IP=真实矿场形态，§7.5 每 IP 闸默认值无需放宽）
//! × 50 shares（含 5% 构造无效份额=全零 nonce）。
//!
//! 断言：
//! - **字面守恒等式（拦截开关关=v1 默认）**：`pool.accepted + pool.rejected == miner.submitted`；
//! - 回执完备：`acked + rejected + no_receipt == submitted` 且 `no_receipt == 0`
//!   （无静默吞帧——最高验收标准的操作化）；
//! - mock 池收到的 authorize username 集合 == 矿机钱包集合（**零额外账号连接**，
//!   v1 红线=无任何隐藏钱包面）；
//! - 本地拦截开启时（第二测试）：`pool.accepted + pool.rejected + local_rejected ==
//!   miner.submitted`，且本地拦截数 == 面板 `fail` 增量（i_s）+ diagnostics 单列，
//!   矿工侧都有标准 reject 回执；
//! - proptest：随机混排（有效/无效/断线重连）下等式恒成立（夜间 10^3 经
//!   PROPTEST_CASES 提量；默认 64 保 CI 时长）。
//!
//! 全程仅连 127.0.0.0/8 的 mock 池；夹具里的真实矿池地址**只作行模板**，
//! pool_address 一律替换为本地 mock（零外联硬约束）。

mod common;

use std::net::IpAddr;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, ProxyTestApp};
use nexbea::models::server::PROTOCOL3_ERROR;
use proptest::prelude::*;

const MINERS_PER_PORT: usize = 200;
const SHARES_PER_MINER: usize = 40;
/// 每 20 条构造 1 条无效（全零 nonce）=5%。
const INVALID_EVERY: usize = 20;

/// 127.a.b.c 源地址（避开 127.0.0.1=代理/池监听地址所在；纯循环网段）。
fn loopback_ip(i: usize) -> IpAddr {
    let n = i as u32 + 0x00010000; // 127.1.0.0 起
    std::net::Ipv4Addr::new(
        127,
        ((n >> 16) & 0xff) as u8,
        ((n >> 8) & 0xff) as u8,
        (n & 0xff) as u8,
    )
    .into()
}

/// 同二进制重型测试串行闸：t3_matrix=1400 并发连接的自 DDoS，会把并跑的
/// prop/t3_local 饿到矿机回执窗口/首连预算的假阳性（实测：预算修复后
/// t3_matrix 30 连击 0 败，残余失败全为陪跑受害者）。串行化=每个重测试
/// 独占全机资源；纯调度改动，**不改任何守恒断言**。
static SERIAL_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial_gate() -> tokio::sync::MutexGuard<'static, ()> {
    // tokio::sync::Mutex 无 poisoning：前置测试失败不级联。
    SERIAL_GATE.lock().await
}

/// 读夹具 8 端口行（协议/限额等真实方言字段），断言 1688=protocol=3。
fn fixture_ports() -> Vec<nexbea::config::legacy::LegacyServer> {
    let path = common::fixtures_dir().join("port-config.json");
    let text = std::fs::read_to_string(&path).expect("夹具 port-config.json");
    let rows: Vec<nexbea::config::legacy::LegacyServer> =
        serde_json::from_str(&text).expect("夹具解析");
    assert_eq!(rows.len(), 8, "夹具=8 端口");
    let t3: Vec<_> = rows.iter().filter(|r| r.protocol == 3).collect();
    assert_eq!(t3.len(), 1);
    assert_eq!(t3[0].port, 1688, "protocol=3 唯一行=1688（§6.2-V5 判据）");
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
async fn t3_matrix_v1_seven_ports_conservation() {
    let _serial = serial_gate().await;
    let rows = fixture_ports();
    let app = ProxyTestApp::with_proxy(false, false).await; // 开关关=v1 默认

    // 每端口：mock 池 + servers 行（模板=夹具行；pool_address 换成 127 本地 mock）
    let mut handles = Vec::new();
    let mut startable = 0;
    for r in &rows {
        if r.protocol == 3 {
            // §6.2-V5：1688 不启动。装配层双保险（start_running_ports 跳过）+
            // start 路由拒绝 + error 文案，见 t3_protocol3_not_started。
            continue;
        }
        startable += 1;
        let pool = MockPool::start(PoolPolicy {
            reject_nonces: vec!["00000000".into()],
            ..Default::default()
        })
        .await;
        let row = nexbea::models::server::ServerRow {
            id: format!("fx-{}", r.id),
            port: 46000 + handles.len() as i32, // UNIQUE(port) 行标识；监听=临时口
            name: r.name.clone(),
            currency: r.currency.clone(),
            category: r.category.clone(),
            protocol: 0, // 矿机侧本测试统一 tcp（TLS 面由 e2e_mock_pool 覆盖）
            limit_connections: r.limit_connections.max(256),
            pool_address: Some(pool.addr_str()),
            pool_address2: None,
            connect_mode: 0,
            connect_mode2: 0,
            mode: r.mode,
            status: 2,
            error: None,
            nc: 0,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let (sid, addr) = app.start_port(row).await;
        handles.push((sid, addr, pool));
    }
    assert_eq!(startable, 7, "夹具 8 端 − 1 隧道 = 7 个可启动端口");

    // 每端口 200 矿机并发（各自 127.x 源 IP）× 50 shares。
    let mut join = tokio::task::JoinSet::new();
    for (pi, (sid, addr, _pool)) in handles.iter().enumerate() {
        // 全网格门：本端口 200 条上游连接在池侧全部 authorize 后才放行出账
        // ——peak_conns==200 从此是确定性事实（release 调度不再制造假阳性）。
        let mesh_stats = _pool.stats.clone();
        for mi in 0..MINERS_PER_PORT {
            let addr_s = addr.to_string();
            let wallet = format!("0xPX{pi:02}M{mi:03}");
            let device = format!("rig{mi}");
            let sid = sid.clone();
            let mesh_stats = mesh_stats.clone();
            join.spawn(async move {
                let mut miner = MockMiner::new(addr_s, wallet.clone(), device);
                miner.bind_ip = Some(loopback_ip(pi * MINERS_PER_PORT + mi));
                miner.ack_timeout = std::time::Duration::from_secs(30);
                miner.mesh_target = MINERS_PER_PORT;
                miner.mesh_pool = Some(mesh_stats);
                miner.shares = (0..SHARES_PER_MINER)
                    .map(|i| {
                        if i % INVALID_EVERY == 0 {
                            Share::zero_nonce()
                        } else {
                            Share::valid(&format!("n{i:04}{mi:02}"))
                        }
                    })
                    .collect();
                let r = miner.run().await;
                (sid, wallet, r)
            });
        }
    }
    // 聚合含取证字段：no_sub=subscribe 无成功回执的会话数、allpools=收到
    // 「all pools unavailable」广播的会话数（守恒破缺时定位退出路径用）。
    #[derive(Clone, Copy, Default, Debug)]
    struct PortAgg {
        submitted: usize,
        acked: usize,
        rejected: usize,
        no_receipt: usize,
        no_sub: usize,
        allpools: usize,
    }
    let mut per_port: std::collections::HashMap<String, PortAgg> = Default::default();
    let mut n_done = 0;
    while let Some(res) = join.join_next().await {
        let (sid, wallet, r) = res.expect("miner task panic");
        let _ = &wallet; // username 集合断言以池侧实收为准（下方 ④）
        let e = per_port.entry(sid).or_default();
        e.submitted += r.submitted;
        e.acked += r.acked;
        e.rejected += r.rejected;
        e.no_receipt += r.no_receipt;
        e.no_sub += (!r.subscribed) as usize;
        e.allpools += r.saw_all_pools_unavailable as usize;
        n_done += 1;
    }
    assert_eq!(n_done, 7 * MINERS_PER_PORT);

    for (idx, (sid, _addr, pool)) in handles.iter().enumerate() {
        let _ = idx;
        let agg = *per_port.get(sid).expect("port results");
        let (submitted, acked, rejected, no_receipt) =
            (agg.submitted, agg.acked, agg.rejected, agg.no_receipt);
        let snap = pool.stats.snap();
        // 失败取证（非断言）：任何等式将破时先 dump 守卫计数器与池/闸状态，
        // 让 CI 日志自证「份额从哪条退出路径消失」。
        let dump = |tag: &str| {
            let g = app.app.state.stats.0.guards();
            use std::sync::atomic::Ordering as O;
            eprintln!(
                "[forensics {tag}] {sid}: agg={agg:?} pool(acc={} rej={} auth={} live={} peak={}) \
                 gate_live={:?} | guards: hs_dropped={} flood_ban={} softban={} conn_gate={} \
                 accept_thr={} authz_bad={} up_conn_fail={} up_rej={} up_closed={}",
                snap.accepted,
                snap.rejected,
                snap.authorizes,
                snap.live_conns,
                snap.peak_conns,
                app.supervisor.live_gate_conns(sid),
                g.handshake_dropped.load(O::Relaxed),
                g.handshake_flood_ban.load(O::Relaxed),
                g.softban.load(O::Relaxed),
                g.conn_gate_denied.load(O::Relaxed),
                g.accept_throttled.load(O::Relaxed),
                g.authorize_invalid.load(O::Relaxed),
                g.up_connect_fail.load(O::Relaxed),
                g.up_rejected.load(O::Relaxed),
                g.up_closed.load(O::Relaxed),
            );
        };
        if (snap.accepted + snap.rejected) as usize != submitted || no_receipt != 0 {
            dump("conservation-break");
        }
        // ① 字面守恒等式（v1 默认开关关：全部份额透传到池）
        assert_eq!(
            (snap.accepted + snap.rejected) as usize,
            submitted,
            "[{sid}] pool.accepted + pool.rejected == miner.submitted"
        );
        // ② 回执完备（无静默）
        assert_eq!(acked + rejected + no_receipt, submitted, "[{sid}] 回执完备");
        assert_eq!(no_receipt, 0, "[{sid}] 零吞帧");
        // ③ 数值 sanity：5% 无效由池拒
        let expect_total = MINERS_PER_PORT * SHARES_PER_MINER;
        assert_eq!(submitted, expect_total, "[{sid}] 提交总量");
        assert_eq!(
            snap.rejected as usize,
            expect_total / INVALID_EVERY,
            "[{sid}] 池拒=无效份额数"
        );
        assert_eq!(
            snap.authorizes as usize, MINERS_PER_PORT,
            "[{sid}] 每矿机一次 authorize（1:1 上游）"
        );
        assert_eq!(
            snap.peak_conns as usize, MINERS_PER_PORT,
            "[{sid}] 1:1 上游连接峰值=下游会话数"
        );
        // ④ 池收到的 username 集合 == 矿机钱包集合（零额外账号；无 *.nb* 痕迹）
        let users = pool.auth_users.lock().unwrap().clone();
        assert_eq!(users.len(), MINERS_PER_PORT, "[{sid}] username 集合大小");
        for u in &users {
            assert!(u.starts_with("0xPX"), "[{sid}] 陌生 username: {u}");
            assert!(!u.contains(".nb"), "[{sid}] v1 路由痕迹: {u}");
        }
        // ⑤ 全程无 fee 痕迹（面板路由字段恒 0）
        for w in app.app.state.stats.0.workers_of(sid) {
            assert_eq!(w.nexbea_routed_user, 0);
            assert_eq!(w.nexbea_dev_fee_bps, 0);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn t3_local_intercept_fail_i_s_visible() {
    // 开关开（本地拦截=可选强化，蓝本 §6.3「可配置+明示」）：无效份额不透传，
    // 本地标准 reject + 计数；矿工侧都有回执；扩展守恒等式成立。
    let _serial = serial_gate().await;
    let _rows = fixture_ports();
    let app = ProxyTestApp::with_proxy(true, false).await; // reject on
    let pool = MockPool::start(PoolPolicy {
        reject_nonces: vec!["00000000".into()],
        ..Default::default()
    })
    .await;
    let (sid, addr) = app
        .start_port(server_row("srv-i-s", pool.addr_str(), None, 0, 0, 0))
        .await;

    let miners = 30usize;
    let mut join = tokio::task::JoinSet::new();
    for mi in 0..miners {
        let addr_s = addr.to_string();
        join.spawn(async move {
            let mut miner = MockMiner::new(addr_s, format!("0xI{mi:03}"), format!("r{mi}"));
            miner.bind_ip = Some(loopback_ip(5000 + mi));
            miner.ack_timeout = std::time::Duration::from_secs(20);
            miner.shares = (0..SHARES_PER_MINER)
                .map(|i| {
                    if i % INVALID_EVERY == 0 {
                        Share::zero_nonce()
                    } else {
                        Share::valid(&format!("q{i:04}"))
                    }
                })
                .collect();
            miner.run().await
        });
    }
    let (mut sub, mut acked, mut miner_rejected, mut no_rec, mut local) = (0, 0, 0, 0, 0);
    while let Some(r) = join.join_next().await {
        let r = r.unwrap();
        sub += r.submitted;
        acked += r.acked;
        miner_rejected += r.rejected;
        no_rec += r.no_receipt;
        local += r.local_rejected;
    }
    let snap = pool.stats.snap();
    let expect_local = sub / INVALID_EVERY;
    // 扩展守恒：池端 + 本地拦截 = 提交总量
    assert_eq!(
        (snap.accepted + snap.rejected) as usize + local,
        sub,
        "pool.accepted + pool.rejected + local_rejected == miner.submitted"
    );
    assert_eq!(local, expect_local, "本地拦截=无效份额数");
    assert_eq!(no_rec, 0, "拦截也全部有回执（无静默）");
    // 矿工视角：本地拦截的回执以标准 reject 形态出现（error 非空）
    assert_eq!(
        miner_rejected, expect_local,
        "矿工侧 reject 回执数=本地拦截数"
    );
    assert_eq!(acked, sub - expect_local, "有效份额全在池端接受");
    // 无效份额不出上游（上游处罚面收敛=本开关的存在意义）
    assert_eq!(snap.rejected, 0, "开关开 ⇒ 池端零无效");
    // i_s：面板 worker.fail 合计 == 本地拦截数；diagnostics 单列对账
    let fail_sum: i64 = app
        .app
        .state
        .stats
        .0
        .workers_of(&sid)
        .iter()
        .map(|w| w.fail)
        .sum();
    assert_eq!(fail_sum as usize, expect_local, "i_s 面板口径=本地拦截");
    let diag = app.app.state.stats.0.port_diagnostics(&sid);
    assert_eq!(
        diag["share_local_rejected"].as_u64().unwrap() as usize,
        expect_local
    );
    assert_eq!(diag["share_accepted"].as_u64().unwrap() as usize, acked);
}

#[tokio::test(flavor = "multi_thread")]
async fn t3_protocol3_not_started() {
    // §6.2-V5 运行期裁决：夹具加载后 1688 端口不启动 + error 文案 + 审计恰一条。
    let _serial = serial_gate().await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let rows = fixture_ports();
    let tunnel = rows.iter().find(|r| r.protocol == 3).unwrap();
    let db = app.app.state.db.clone();
    let t = tunnel.clone();
    db.send(move |conn| {
        let row = nexbea::models::server::ServerRow {
            id: t.id.clone(),
            port: t.port,
            name: t.name.clone(),
            currency: t.currency.clone(),
            category: t.category.clone(),
            protocol: 3,
            limit_connections: t.limit_connections.max(1),
            pool_address: t.pool_address.clone(),
            pool_address2: t.pool_address2.clone(),
            connect_mode: t.connect_mode,
            connect_mode2: t.connect_mode2,
            mode: t.mode,
            status: 2, // 模拟未裁决库=直接标运行
            error: None,
            nc: t.nc,
            created_at: String::new(),
            updated_at: String::new(),
        };
        nexbea::db::query::servers::insert_server(conn, &row)
    })
    .await
    .unwrap();
    // 装配层：status=2 + protocol=3 ⇒ 跳过启动（双保险，绝不开 1688 隧道口）
    nexbea::app::start_running_ports(&db, &app.supervisor).await;
    assert!(
        !app.supervisor.is_running(&tunnel.id),
        "protocol=3 绝不监听"
    );

    // 面板 start 路由：拒绝 + PROTOCOL3_ERROR 文案 + port_unsupported_protocol 审计。
    let uid = app.app.seed_admin("root", "Passw0rd!x").await;
    let tok = app.app.token_for(&uid, "root", 0);
    let resp = app
        .app
        .post(&format!("/api/port/{}/start", tunnel.id), "", "127.0.0.1")
        .await;
    // start 路由要求 JWT；未带 token ⇒ 401 —— 走带 token 通道：
    assert_eq!(resp.status, 401, "写路由必须鉴权");
    let resp = app
        .app
        .call(
            axum::http::Method::POST,
            &format!("/api/port/{}/start", tunnel.id),
            "",
            Some(&tok),
            "127.0.0.1",
        )
        .await;
    assert_eq!(resp.status, 400);
    assert!(
        resp.body_str().contains(PROTOCOL3_ERROR),
        "文案={}",
        resp.body_str()
    );
    app.app.flush_db().await;
    app.app
        .wait_for_audit_count("port_unsupported_protocol", 1)
        .await;
    assert_eq!(
        app.app.audit_count("port_unsupported_protocol").await,
        1,
        "恰一条"
    );
}

// —————————————————————————— 性质测试（proptest） ——————————————————————————

fn proptest_cases() -> u32 {
    // 默认 48 保 CI 时长；夜间 10^3（规格 §10 M2.3）经 PROPTEST_CASES=1000 提量。
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(48)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(proptest_cases()))]
    /// 随机混排（有效/无效份额比例、连接数、断线重连）下 v1 守恒等式恒成立：
    /// `pool.accepted + pool.rejected == miner.submitted`（开关关）且零吞帧。
    #[test]
    fn prop_conservation_random_mix(
        miners in 1usize..4,
        shares in 5usize..25,
        invalid_mod in 3usize..10,
        relogin in 0usize..2,
    ) {
        let _ = ();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let _serial = serial_gate().await; // 每 case 互斥于其他重测试（同上闸说明）
            let app = ProxyTestApp::with_proxy(false, false).await;
            let mut pol = PoolPolicy::default();
            pol.reject_nonces.push("00000000".into());
            let pool = MockPool::start(pol).await;
            let (_sid, addr) = app
                .start_port(server_row("srv-prop", pool.addr_str(), None, 0, 0, 0))
                .await;
            let mut join = tokio::task::JoinSet::new();
            for mi in 0..miners {
                let a = addr.to_string();
                join.spawn(async move {
                    let mut total = (0usize, 0usize, 0usize, 0usize, 0usize);
                    for sess in 0..=relogin {
                        let mut m = MockMiner::new(a.clone(), format!("0xP{mi}"), "p");
                        m.bind_ip = Some(loopback_ip(9000 + mi * 4 + sess));
                        m.ack_timeout = std::time::Duration::from_secs(10);
                        m.shares = (0..shares).map(|i| if i % invalid_mod == 0 {
                            Share::zero_nonce()
                        } else {
                            Share::valid(&format!("n{i:03}{sess}"))
                        }).collect();
                        let r = m.run().await;
                        total.0 += r.submitted;
                        total.1 += r.acked + r.rejected;
                        total.2 += r.no_receipt;
                        total.3 += r.saw_all_pools_unavailable as usize;
                        total.4 += (!r.subscribed) as usize;
                    }
                    total
                });
            }
            let (mut sub, mut receipts, mut swallowed, mut allpools, mut no_sub) =
                (0usize, 0usize, 0usize, 0usize, 0usize);
            while let Some(r) = join.join_next().await {
                let (s, rc, nr, ap, ns) = r.unwrap();
                sub += s;
                receipts += rc;
                swallowed += nr;
                allpools += ap;
                no_sub += ns;
            }
            let snap = pool.stats.snap();
            prop_assert_eq!(receipts + swallowed, sub, "每条 submit 恰好一条回执");
            prop_assert_eq!(swallowed, 0,
                "零吞帧（取证 allpools={} no_sub={} pool_acc={} pool_rej={}）",
                allpools, no_sub, snap.accepted, snap.rejected);
            prop_assert_eq!((snap.accepted + snap.rejected) as usize, sub,
                "pool.accepted + pool.rejected == miner.submitted");
            Ok(())
        })?;
    }
}
