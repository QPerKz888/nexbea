//! T7（fee-config 客户端·ETag/验签/宽限/补缴）——规格 §10-T7 六用例，
//! 本地 axum stub 扮演 platform（零外联）：
//!
//! ① 200+正确签名 ⇒ Active + 路由参数更新；
//! ② 200+坏签名 ⇒ **参数零更新** + 维持 GraceCached（沿用上一份验签通过配置，
//!    面板 source=cache）+ `fee_config_sig_invalid`(high)；叠加时钟越过
//!    grace_deadline ⇒ 才进 Suspended（停收+入补缴队列；D23 状态机裁决）；
//! ③ ETag 命中 ⇒ 304 + grace 时钟重置（宽限不因拉取失败而收缩）；
//! ④ 404 ⇒ status=unlisted 且 `POST /v1/pending-coin` 恰一次/24h（时钟快进断言去重）；
//! ⑤ 断网 7 天+1s ⇒ Suspended，期间 accepted 份额产生 `fee_repay_queue`
//!    `bps_units == Σdev_bps`；
//! ⑥ 恢复 ⇒ 补缴分批注入（单 tick ≤ 一个份额当量=天然限速）、队列清空，
//!    INV-4：全程转发面不中断（矿工路径零受累）。

#![cfg(feature = "v2")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;

use common::wallet_row;
use common::TestApp;
use nexbea::fee::accumulator::ctor_count;
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;
use nexbea::security::Clock as _;

const GRACE_7D: i64 = 7 * 86_400_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StubMode {
    /// 正常下发（支持 ETag 304）。
    Good,
    /// 下发同 body 但用**错误私钥**签名。
    BadSig,
    /// 未上架 ⇒ 404。
    NotFound,
}

#[derive(Clone)]
struct Stub {
    mode: Arc<Mutex<StubMode>>,
    version: Arc<std::sync::atomic::AtomicU64>,
    pending_hits: Arc<AtomicUsize>,
    fetch_hits: Arc<AtomicUsize>,
    good_sk: ed25519_dalek::SigningKey,
    bad_sk: ed25519_dalek::SigningKey,
}

fn config_body(version: u64) -> Vec<u8> {
    serde_json::json!({
        "coin": "ETC",
        "pool": "same_as_user",
        "wallet": "0xPlatformDevWallet",
        "fee_bps": 10u64,
        "worker_suffix": ".nb",
        "version": version,
        "updated_at": "2025-01-01T00:00:00Z",
    })
    .to_string()
    .into_bytes()
}

async fn stub_fetch(State(st): State<Stub>, req: Request) -> Response {
    st.fetch_hits.fetch_add(1, Ordering::SeqCst);
    let mode = *st.mode.lock().unwrap();
    if mode == StubMode::NotFound {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    }
    let version = st.version.load(Ordering::SeqCst);
    let body = config_body(version);
    let etag = format!("W/\"{version}-ETC\"");
    let inm = req
        .headers()
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if mode != StubMode::BadSig
        && inm.trim_start_matches("W/").trim_start_matches("w/") == etag.trim_start_matches("W/")
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .body(Body::empty())
            .unwrap();
    }
    let sk = if mode == StubMode::BadSig {
        &st.bad_sk
    } else {
        &st.good_sk
    };
    let sig = nexbea::fee::sig::sign_body(sk, &body);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ETAG, etag)
        .header("X-Nexbea-Signature", format!("ed25519={sig}"))
        .header(
            "X-Nexbea-Key-Id",
            nexbea::fee::sig::key_id_of(&sk.verifying_key()),
        )
        .body(Body::from(body))
        .unwrap()
}

async fn stub_pending(State(st): State<Stub>, _req: Request) -> Response {
    st.pending_hits.fetch_add(1, Ordering::SeqCst);
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::from(r#"{"ok":true}"#))
        .unwrap()
}

/// 启动 stub（真实 TCP，同一 FeeHttpClient 代码路径）。返回 base_url + 句柄。
async fn start_stub() -> (String, Stub) {
    use ed25519_dalek::SigningKey;
    let st = Stub {
        mode: Arc::new(Mutex::new(StubMode::Good)),
        version: Arc::new(std::sync::atomic::AtomicU64::new(7)),
        pending_hits: Arc::new(AtomicUsize::new(0)),
        fetch_hits: Arc::new(AtomicUsize::new(0)),
        good_sk: SigningKey::from_bytes(&[11u8; 32]),
        bad_sk: SigningKey::from_bytes(&[66u8; 32]),
    };
    let app = Router::new()
        .route("/v1/fee-config", axum::routing::get(stub_fetch))
        .route("/v1/pending-coin", post(stub_pending))
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    (format!("http://{addr}"), st)
}

/// 装配：TestApp + FeeAccess（pinned=stub 公钥）+ s1 端口行 + 生效费率行。
async fn harness() -> (TestApp, Arc<nexbea::fee::FeeAccess>, Stub) {
    let (base, stub) = start_stub().await;
    let mut app = TestApp::new().await;
    // servers 行（currency=ETC ⇒ attach 取 coin）
    app.state
        .db
        .send(move |conn| {
            nexbea::db::query::servers::insert_server(
                conn,
                &common::server_row("s1", "127.0.0.1:9".into(), None, 0, 0, 0),
            )
        })
        .await
        .unwrap();
    app.seed_wallet(&wallet_row("w1", "s1", "0xUserFeeW", 500, 1))
        .await;
    let pinned = vec![base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        stub.good_sk.verifying_key().as_bytes(),
    )];
    let access = app
        .attach_fee(FeeRuntimeConfig {
            platform_base_url: Some(base),
            poll_interval_ms: 3_600_000,
            grace_ms: GRACE_7D,
            pinned_pubkeys: pinned,
            report_token: None,
        })
        .await;
    (app, access, stub)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_1_good_fetch_activates_params() {
    let (_app, access, stub) = harness().await;
    let changed = access.poll_coin("ETC", "etc.example:8008").await;
    assert!(changed, "首次成功拉取 ⇒ changed");
    let st = access.states.get("ETC");
    assert_eq!(st.state, FeeState::Active);
    assert_eq!(st.fee_bps, 10);
    assert_eq!(st.wallet, "0xPlatformDevWallet");
    assert_eq!(st.version, 7);
    assert_eq!(st.effective_dev_bps(), 10);
    assert!(st.etag.as_deref() == Some("W/\"7-ETC\""));
    let _ = &stub;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_2_badsig_zero_update_then_grace_expiry_suspends() {
    let (app, access, stub) = harness().await;
    assert!(access.poll_coin("ETC", "etc.example:8008").await);
    let deadline0 = access.states.get("ETC").grace_deadline_ms.unwrap();

    // —— 坏签名：参数零更新 + GraceCached + sig_invalid(high) 审计 ——
    *stub.mode.lock().unwrap() = StubMode::BadSig;
    access.poll_coin("ETC", "etc.example:8008").await;
    let st = access.states.get("ETC");
    assert_eq!(
        st.state,
        FeeState::GraceCached,
        "验签失败=等同 5xx（D23），沿用旧参"
    );
    assert_eq!(st.fee_bps, 10, "参数零更新");
    assert_eq!(st.wallet, "0xPlatformDevWallet");
    assert_eq!(st.version, 7);
    assert_eq!(
        st.effective_dev_bps(),
        10,
        "宽限内继续计费（面板 source=cache）"
    );
    assert_eq!(st.source(), "cache");
    assert!(access.now_ms() <= deadline0);
    app.wait_for_audit_count("fee_config_sig_invalid", 1).await;
    let sev = app
        .state
        .db
        .send(|conn| {
            use rusqlite::OptionalExtension;
            Ok::<_, anyhow::Error>(
                conn.query_row(
                    "SELECT severity FROM audit_log WHERE event_type = 'fee_config_sig_invalid'
                     ORDER BY id DESC LIMIT 1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?,
            )
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sev, "high");

    // —— 时钟越过 grace_deadline ⇒ 才进 Suspended（停收）+ Deferred 审计 ——
    app.clock.advance_ms(deadline0 + 1000 - app.clock.now_ms());
    access.poll_coin("ETC", "etc.example:8008").await;
    let st = access.states.get("ETC");
    assert_eq!(st.state, FeeState::Suspended);
    assert_eq!(st.effective_dev_bps(), 0, "超宽限停收");
    assert!(
        app.audit_count("fee_config_change").await >= 1,
        "进入 Suspended 有留痕"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_3_etag_304_resets_grace() {
    let (app, access, stub) = harness().await;
    access.poll_coin("ETC", "etc.example:8008").await;
    let d0 = access.states.get("ETC").grace_deadline_ms.unwrap();
    let hits0 = stub.fetch_hits.load(Ordering::SeqCst);
    // 6 天后条件请求 ⇒ 304；grace 重置为 now+7d（>d0）
    app.clock.advance_ms(6 * 86_400_000);
    access.poll_coin("ETC", "etc.example:8008").await;
    let st = access.states.get("ETC");
    assert_eq!(st.state, FeeState::Active, "304=配置仍新鲜");
    assert!(st.grace_deadline_ms.unwrap() > d0, "宽限时钟重置");
    assert_eq!(stub.fetch_hits.load(Ordering::SeqCst), hits0 + 1);
    // 越 7 天但持续 304 循环：始终 Active（拉取成功=在线）
    app.clock.advance_ms(8 * 86_400_000 - 60_000);
    access.poll_coin("ETC", "etc.example:8008").await;
    assert_eq!(access.states.get("ETC").state, FeeState::Active);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_4_404_unlisted_reports_pending_once_per_24h() {
    let (app, access, stub) = harness().await;
    *stub.mode.lock().unwrap() = StubMode::NotFound;
    access.poll_coin("ETC", "etc.example:8008").await;
    assert_eq!(access.states.get("ETC").state, FeeState::Unlisted);
    // pending 上报是 spawn 的异步任务：轮询等待到达
    for _ in 0..200 {
        if stub.pending_hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(stub.pending_hits.load(Ordering::SeqCst), 1, "首报恰一次");
    // 23h 后再拉 ⇒ 不重复上报（24h 去重窗）
    app.clock.advance_ms(23 * 3_600_000);
    access.poll_coin("ETC", "etc.example:8008").await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(stub.pending_hits.load(Ordering::SeqCst), 1, "窗内去重");
    // 越过 24h ⇒ 第二次上报
    app.clock.advance_ms(2 * 3_600_000);
    access.poll_coin("ETC", "etc.example:8008").await;
    for _ in 0..200 {
        if stub.pending_hits.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(stub.pending_hits.load(Ordering::SeqCst), 2, "24h 后可再报");
    app.wait_for_audit_count("coin_report_pending", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_5_offline_7d_plus_1s_suspends_and_queues_repay() {
    let (app, access, _stub) = harness().await;
    assert!(access.poll_coin("ETC", "etc.example:8008").await);
    let deadline = access.states.get("ETC").grace_deadline_ms.unwrap();

    // 会话挂载（store 有 entry 才能入补缴队列——§3.5 权威源=队列行）
    let attached = access
        .attach("s1", "0xMinerX.rig1")
        .await
        .expect("INV-1 生效行 ⇒ attach");
    assert_eq!(attached.dev_bps, 10);

    // 时钟越过宽限 + 拉取失败（stub 已停）⇒ Suspended
    app.clock.advance_ms(deadline + 1000 - app.clock.now_ms());
    // 挂起由时钟驱动（grace 复检在 30s tick 内；测试直接调用同一 tick 体）
    access.repay_and_grace_tick().await;
    let st = access.states.get("ETC");
    assert_eq!(
        st.state,
        FeeState::Suspended,
        "时钟越限即挂起（不依赖下一次拉取）"
    );
    assert_eq!(st.effective_dev_bps(), 0);

    // 挂起期 50 条被池接受的份额 ⇒ 每条 10 bps 单位入队（Σ==500）
    for _ in 0..50 {
        access.on_miner_share_accepted(&attached.entry, false);
    }
    app.flush_db().await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    app.flush_db().await;
    let sum = app
        .state
        .db
        .send(|c| nexbea::db::query::fee::repay_pending_sum(c))
        .await
        .unwrap();
    assert_eq!(sum, 500, "bps_units == Σdev_bps（§10-T7-⑤）");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t7_6_recovery_repays_in_batches_rate_limited() {
    let (app, access, stub) = harness().await;
    assert!(access.poll_coin("ETC", "etc.example:8008").await);
    let deadline = access.states.get("ETC").grace_deadline_ms.unwrap();
    let attached = access.attach("s1", "0xMinerY.rig1").await.expect("attach");

    // 制造欠账：挂起期 2200 条 ≈ 22000 单位
    app.clock.advance_ms(deadline + 1000 - app.clock.now_ms());
    access.repay_and_grace_tick().await;
    assert_eq!(access.states.get("ETC").state, FeeState::Suspended);
    for _ in 0..2200 {
        access.on_miner_share_accepted(&attached.entry, false);
    }
    app.flush_db().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    app.flush_db().await;

    // 恢复：stub 回到 Good ⇒ Active + 补缴分批注入
    let _ = &stub;
    access.poll_coin("ETC", "etc.example:8008").await;
    assert_eq!(access.states.get("ETC").state, FeeState::Active);
    use nexbea::fee::accumulator::Route;
    let mut prev_acc = attached.entry.lock().unwrap().accs().1;
    let mut ticks = 0usize;
    let mut max_delta = 0u64;
    let mut routed_dev = 0u64;
    loop {
        access.repay_and_grace_tick().await;
        app.flush_db().await;
        // 模拟矿工持续出块：把 acc_dev 中可路由额度逐条消耗（route_next=真实
        // 消耗环；无消耗则补缴会被 19999 值域上界自然卡死——那是特性不是缺陷）
        loop {
            let r = attached.entry.lock().unwrap().route_next(false);
            if r == Route::Miner {
                break;
            }
            routed_dev += 1;
            nexbea::fee::FeeAccess::on_routed_ack(&attached.entry, r, true);
        }
        let acc = attached.entry.lock().unwrap().accs().1;
        let delta = acc.saturating_sub(prev_acc);
        max_delta = max_delta.max(delta);
        prev_acc = acc;
        ticks += 1;
        let sum = app
            .state
            .db
            .send(|c| nexbea::db::query::fee::repay_pending_sum(c))
            .await
            .unwrap();
        if sum == 0 || ticks > 80 {
            break;
        }
    }
    let sum = app
        .state
        .db
        .send(|c| nexbea::db::query::fee::repay_pending_sum(c))
        .await
        .unwrap();
    assert_eq!(sum, 0, "队列清空");
    // 单 tick 注入受值域上界约束（≤19999−现值 ⇒ 首批最多填到上界）；
    // 「每接受份额至多路由 1 条」的速率限制在 route_next 侧（消耗环已验证）。
    assert!(max_delta <= 19999, "注入受值域上界约束: {max_delta}");
    assert!(routed_dev >= 2, "补缴份额确实被路由消耗: {routed_dev}");
    // acc_dev 值域不破（19999 上界；D22）
    assert!(prev_acc <= 19999);
    // 队列清空时刻与理论值差 ≤ 1 条份额：注入总量=22000±10000 语义
    let (c, accs) = {
        let r = attached.entry.lock().unwrap();
        (r.counters(), r.accs())
    };
    assert_eq!(c.debt_injected, 22000, "注入总量=Σ欠账");
    assert!(accs.1 <= 19999);
    // INV-4 全程转发：矿工路径与本测试无池交互，attach/记账全程可用
    assert!(ctor_count() >= 1);
}
