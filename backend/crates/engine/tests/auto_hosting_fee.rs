//! M4.4 托管服务费 + 监听器隔离（§5.3/§5.5）：
//!
//! - `fee_bps=30` 监听器 ⇒ 与 §3.3 **同一**累加器机制（键=`auto:{id}`×worker_key
//!   转发串；守恒式 `30·A == routed·10000 + acc` 精确成立）；被路由份额以
//!   `fee_wallet + ".nb"` 身份提交到**同池同连接**；回执如实；
//! - **不叠加开发费**（平台自身 states 表把 ETC 开发费调到 100bps，auto 会话
//!   仍恒 (30,0)、池端零 dev 账号 authorize）；
//! - `fee_bps=0` ⇒ ShareRouter 永不构造（ctor 计数增量=0）+ 零台账；
//! - 台账：会话收尾 auto_local 行（device=`auto:L1:{worker}`）；
//! - `/fee/verify` 托管分支（D13-E2）：按监听器端口 + 矿工自身
//!   `(wallet,worker)` 整串精确命中（F4 修复后与端口面同一语义）；
//! - 多监听器互不串扰：币种/累加器/池各归各；跨币后缀无路由 ⇒ 如实拒。
//!
//! 全程 127.0.0.1（零外联）。

#![cfg(feature = "platform")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::TestApp;
use nexbea::auto::{AutoRuntime, AutoTuning};
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

const FEE_WALLET: &str = "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE";
const DEV_STACK_WALLET: &str = "0x1111111111111111111111111111111111111111";

/// 本文件内**全量串行**：`SHARE_ROUTER_CTOR_COUNT` 是进程级全局计数，
/// 「ctor 增量==1 / ==0」这类窗口断言与同二进制并行兄弟用例的会话装配天然
/// 冲突（cargo test 默认并发 ⇒ 别的测试在窗口内构造路由器=必然污染）。
/// 串行把窗口语义变严密；三用例合计 ~4s，代价可接受。
static CTOR_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn auto_app() -> (TestApp, Arc<AutoRuntime>, Arc<nexbea::fee::FeeAccess>) {
    let mut app = TestApp::new().await;
    let access = app.attach_fee(FeeRuntimeConfig::default()).await;
    app.attach_platform(None).await;
    let auto = app.attach_auto(AutoTuning {
        no_notify_secs: 3600,
        ..Default::default()
    });
    auto.refresh_coins().await;
    (app, auto, access)
}

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

async fn ledger_rows(app: &TestApp, device: &str) -> Vec<(i64, i64, String, String)> {
    let dev = device.to_string();
    app.flush_db().await;
    for _ in 0..200 {
        let rows = app
            .state
            .db
            .send({
                let dev = dev.clone();
                move |conn| {
                    let mut stmt = conn.prepare(
                        "SELECT routed_shares, accepted_shares, fee_wallet, source FROM fee_ledger WHERE device_id=?1",
                    )?;
                    let out: rusqlite::Result<Vec<(i64, i64, String, String)>> = stmt
                        .query_map(rusqlite::params![dev], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })?
                        .collect();
                    Ok(out?)
                }
            })
            .await
            .unwrap();
        if !rows.is_empty() {
            return rows;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("等待 auto_local 台账超时");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hosting_fee_30bps_conserves_and_never_stacks_dev() {
    let _serial = CTOR_SERIAL.lock().await;
    let policy = PoolPolicy {
        fee_suffix: ".nb".into(),
        ..Default::default()
    };
    let pool = MockPool::start(policy).await;
    let (app, auto, access) = auto_app().await;

    // 平台自身「客户端态」把 ETC 开发费拉到 100bps —— auto 必须无动于衷
    access.states.update("ETC", |s| {
        s.state = FeeState::Active;
        s.fee_bps = 100;
        s.wallet = DEV_STACK_WALLET.into();
        s.worker_suffix = ".nb".into();
    });

    app.seed_listener(
        "lh1",
        "127.0.0.1:22041",
        "tcp",
        30,
        Some(FEE_WALLET),
        Some("ETC"),
    )
    .await;
    app.seed_route("lh1", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("lh1").await.unwrap().to_string();

    let ctor0 = nexbea::fee::accumulator::ctor_count();
    let out = MockMiner::new(addr.clone(), "0xM1", "rig")
        .with_shares(shares(500))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert!(out.authorized);
    assert_eq!(out.acked, 500, "全部矿工份额照常接受: {out:?}");

    // ctor 增量=1（fee_bps>0 ⇒ 恰好一个 ShareRouter；无 dev 第二条目）
    assert_eq!(nexbea::fee::accumulator::ctor_count(), ctor0 + 1);
    let entries = access.store.entries_of_server("auto:lh1");
    assert_eq!(entries.len(), 1);
    let (u, d) = entries[0].lock().unwrap().rates();
    assert_eq!((u, d), (30, 0), "托管档=30/0；平台态 dev=100 绝不叠加");

    // 守恒式（精确）：30·A == routed·10000 + acc
    let c = entries[0].lock().unwrap().counters();
    let (acc_u, acc_d) = entries[0].lock().unwrap().accs();
    let a = c.acc_events;
    assert_eq!(
        30i64 * a as i64,
        c.routed_user as i64 * 10000
            + acc_u as i64
            + c.unbanked_paused as i64
            + c.unbanked_capped as i64
            - c.debt_injected as i64,
        "守恒: A={a} routed={} acc_u={}",
        c.routed_user,
        acc_u
    );
    assert_eq!(acc_d, 0, "无 dev 域记账");
    assert_eq!(c.routed_dev, 0);

    // 池端视角：authorize 只有「矿工转发串 + fee 钱包.nb」两条；
    // 无任何 dev 钱包账号（0x1111…）出现
    let users = pool.auth_users.lock().unwrap().clone();
    assert!(users.contains(&"0xM1.rig".to_string()), "{users:?}");
    assert!(users.contains(&format!("{FEE_WALLET}.nb")), "{users:?}");
    assert!(
        !users.iter().any(|u| u.starts_with("0x1111")),
        "dev 账号绝不出现: {users:?}"
    );
    assert_eq!(users.len(), 2);
    // 被路由份额以 fee 身份提交（submit username 计数=池实收对账）
    let submits = pool.submits.lock().unwrap().clone();
    let routed_seen = submits
        .iter()
        .filter(|(u, _, _)| u.ends_with(".nb"))
        .count() as u64;
    assert_eq!(
        routed_seen, c.routed_user,
        "池端 fee 身份 submit=routed_user"
    );
    let miner_seen = submits.iter().filter(|(u, _, _)| u == "0xM1.rig").count() as u64;
    // §3.2：被路由份额的 accepted **不进 A** ⇒ 池端矿工名 submit 恒 = A；
    // 两身份之和=矿工提交总量
    assert_eq!(miner_seen, a, "矿工身份 submit=A（路由份额不入 A）");
    assert_eq!(
        miner_seen + c.routed_user,
        out.submitted as u64,
        "两身份之和=总提交"
    );

    // 台账 auto_local 一条（会话窗口；device=auto:lh1:{worker}）
    let rows = ledger_rows(&app, "auto:lh1:0xM1.rig").await;
    assert_eq!(rows.len(), 1);
    let (routed, accepted, wallet, source) = &rows[0];
    assert_eq!(source.as_str(), "auto_local");
    assert_eq!(wallet.as_str(), FEE_WALLET);
    assert_eq!(*routed, c.routed_user as i64);
    assert_eq!(*accepted, c.accepted_user as i64);

    // /fee/verify 托管分支（公开免 JWT；端口=监听器 bind）。
    // F4（安全审查）修复后语义=与端口面同一精确匹配：矿工用**自己的**
    // (wallet, worker) 查询——0xM1 + rig（store 键 auto:{id}×"0xM1.rig" 经
    // split_username 剥段比对），**不再**要求钱包=监听器 fee 钱包。
    let r = app
        .get("/fee/verify?port=22041&wallet=0xM1&worker=rig", "127.0.0.9")
        .await;
    assert_eq!(r.status, 200, "托管自证: {}", r.body_str());
    let j = r.json();
    assert_eq!(j["channel"], "auto_hosting");
    assert_eq!(j["triggered"], true);
    assert_eq!(j["user_fee_bps_active"], 30);
    assert_eq!(j["routed_user"], c.routed_user as i64);
    assert_eq!(j["accepted_user"], c.accepted_user as i64);
    assert_eq!(j["dev_effective_bps"], 0, "托管通道无开发费（明示方言）");
    // 修复前的错误查询形态（钱包=fee 钱包+工人段=转发全串）⇒ 现在 404
    let old_shape = app
        .get(
            &format!("/fee/verify?port=22041&wallet={FEE_WALLET}&worker=0xM1.rig"),
            "127.0.0.9",
        )
        .await;
    assert_eq!(old_shape.status, 404, "旧误配语义已废除");
    // 钱包不匹配 ⇒ 404 同构（存在性零泄露）
    let r2 = app
        .get(
            "/fee/verify?port=22041&wallet=0xBogus&worker=rig",
            "127.0.0.9",
        )
        .await;
    assert_eq!(r2.status, 404);
    // 工人段部分前缀不得命中（整串匹配）
    let r3 = app
        .get("/fee/verify?port=22041&wallet=0xM1&worker=ri", "127.0.0.9")
        .await;
    assert_eq!(r3.status, 404);

    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_fee_listener_never_constructs_router() {
    let _serial = CTOR_SERIAL.lock().await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, auto, access) = auto_app().await;
    app.seed_listener("lh0", "127.0.0.1:22042", "tcp", 0, None, Some("ETC"))
        .await;
    app.seed_route("lh0", "ETC", &pool.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let addr = auto.start("lh0").await.unwrap().to_string();

    let ctor0 = nexbea::fee::accumulator::ctor_count();
    let out = MockMiner::new(addr, "0xZero", "rig")
        .with_shares(shares(80))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert_eq!(out.acked, 80);
    tokio::time::sleep(Duration::from_millis(80)).await; // 让收尾写全部落盘
    assert_eq!(
        nexbea::fee::accumulator::ctor_count(),
        ctor0,
        "fee_bps=0 ⇒ ShareRouter 永不构造（§5.1）"
    );
    assert!(access.store.entries_of_server("auto:lh0").is_empty());
    let submits = pool.submits.lock().unwrap().clone();
    assert!(
        submits.iter().all(|(u, _, _)| u == "0xZero.rig"),
        "纯转发零改写: {submits:?}"
    );
    assert_eq!(submits.len(), 80);
    // 台账零行
    let dev = "auto:lh0:0xZero.rig".to_string();
    let n = app
        .state
        .db
        .send(move |conn| {
            Ok::<i64, anyhow::Error>(conn.query_row(
                "SELECT COUNT(*) FROM fee_ledger WHERE device_id=?1",
                rusqlite::params![dev],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(n, 0);
    auto.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_listeners_isolate_coins_and_accounts() {
    let _serial = CTOR_SERIAL.lock().await;
    let p_etc = MockPool::start(PoolPolicy {
        fee_suffix: ".nb".into(),
        ..Default::default()
    })
    .await;
    let p_kas = MockPool::start(PoolPolicy::default()).await;
    let (app, auto, access) = auto_app().await;

    app.seed_listener("ia", "127.0.0.1:22043", "tcp", 30, Some(FEE_WALLET), None)
        .await;
    app.seed_route("ia", "ETC", &p_etc.addr_str(), 0, 0, 100)
        .await;
    app.seed_listener("ib", "127.0.0.1:22044", "tcp", 0, None, None)
        .await;
    app.seed_route("ib", "KAS", &p_kas.addr_str(), 0, 0, 100)
        .await;
    auto.refresh_coins().await;
    let a_addr = auto.start("ia").await.unwrap().to_string();
    let b_addr = auto.start("ib").await.unwrap().to_string();

    let m1 = MockMiner::new(a_addr.clone(), "0xSplit", "ea.ETC")
        .with_shares(shares(120))
        .with_gap(Duration::from_millis(1));
    let m2 = MockMiner::new(b_addr.clone(), "0xSplit", "ka.KAS")
        .with_shares(shares(120))
        .with_gap(Duration::from_millis(1));
    let (oa, ob) = tokio::join!(m1.run(), m2.run());
    // 两条会话各走各的池（后缀定币 ⇒ 转发的 authorize 都是 "0xSplit.xx"）
    let ua = p_etc.auth_users.lock().unwrap().clone();
    let ub = p_kas.auth_users.lock().unwrap().clone();
    // ia 挂托管费 ⇒ 矿工名 + fee 钱包账号两条；ib 免费 ⇒ 仅矿工名
    assert_eq!(
        ua,
        vec!["0xSplit.ea".to_string(), format!("{FEE_WALLET}.nb")],
        "ETC 池只见 ia 会话（后缀已剥）: {ua:?}"
    );
    assert_eq!(
        ub,
        vec!["0xSplit.ka".to_string()],
        "KAS 池只见 ib 会话（后缀已剥）: {ub:?}"
    );
    assert_eq!(oa.acked, 120);
    assert_eq!(ob.acked, 120);

    // 累加器互不串扰：ia（fee 30）有恰一条目；ib（fee 0）零条目
    assert_eq!(access.store.entries_of_server("auto:ia").len(), 1);
    assert!(access.store.entries_of_server("auto:ib").is_empty());
    let e = access.store.get("auto:ia", "0xSplit.ea").unwrap();
    let c = e.lock().unwrap().counters();
    let (acc_u, _) = e.lock().unwrap().accs();
    assert_eq!(
        30i64 * c.acc_events as i64,
        c.routed_user as i64 * 10000
            + acc_u as i64
            + c.unbanked_paused as i64
            + c.unbanked_capped as i64
    );
    let (id_coin, id_wallet) = e.lock().unwrap().identity();
    assert_eq!(id_coin.as_ref(), "ETC", "条目身份=会话币种");
    assert_eq!(id_wallet.as_ref(), FEE_WALLET);

    // 跨币无路由 ⇒ 如实拒（ia 上没有 KAS 路由）
    let out2 = MockMiner::new(a_addr, "0xSplit", "kas.KAS").run().await;
    assert!(!out2.authorized, "ia 监听器无 KAS 路由 ⇒ authorize 如实拒");

    auto.stop_all().await;
}
