//! M4.3 跨轨 e2e（规格 §11-M4 点名两用例，单进程「平台签 → v2 验」闭环）：
//!
//! ① 面板 Tab 改动 → version+1 → v2 客户端 ETag 热生效：
//!    平台公开面 `/v1/*` 经**真实 TCP** 提供服务（与 v2 拉取客户端的私有
//!    HTTP 实现走完整栈）；运营改动经管理面（同一 AppState：ArcSwap+DB 共享，
//!    oneshot 即改即生效）——上架 ⇒ poll ⇒ Active+签名验签通过；无改动 ⇒
//!    304 ⇒ 零变更；改费率 ⇒ 下一次 poll ETag 失配 ⇒ 新参数热生效（无重启）。
//!
//! ② 未上架 404 → pending 上报 → 上架后自动生效：
//!    poll 未上架币 ⇒ Unlisted + `POST /v1/pending-coin` 到平台聚合表；
//!    24h 去重窗内重 poll 不重复上报；运营按 pending 行「加为币种」⇒
//!    下一次 poll 直接 Active（托管档 fee_bps=30 示例）。
//!
//! 全程 127.0.0.1（零外联）。

#![cfg(feature = "platform")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::TestApp;
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

const SEED: [u8; 32] = [3u8; 32];
const ETC_WALLET: &str = "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE";
const PRL_WALLET: &str = "0x1111111111111111111111111111111111111111";

fn seed_b64() -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SEED)
}
fn confirm(wallet: &str) -> String {
    format!("我确认将开发费钱包改为 {wallet}")
}
fn entry(enabled: bool, fee_bps: u64, wallet: &str) -> serde_json::Value {
    serde_json::json!({
        "enabled": enabled, "fee_bps": fee_bps, "pool_match": "same_as_user",
        "explicit_pools": [], "wallet": wallet, "worker_suffix": ".nb", "category": "evm",
    })
}

/// 装配：平台运行态 + v2 fee 客户端（pin 平台公钥）+ 公开面真实 TCP 服务。
async fn stack() -> (TestApp, String, Arc<nexbea::fee::FeeAccess>) {
    let mut app = TestApp::new().await;
    let rt = app.attach_platform(Some(&seed_b64())).await;
    // 只把公开 `/v1/*` 挂到真实端口（v2 客户端的访问面）；管理面走同进程
    // oneshot——AppState 同源（ArcSwap + 单写者 DB），改动即时可见。
    let public = axum::Router::new()
        .merge(nexbea::platform::api::public_routes())
        .with_state(app.state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            public.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .ok();
    });
    // 等就绪（connect 探测；拒绝则短睡重试，最多 ~2s）
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let base = format!("http://{addr}");
    let access = app
        .attach_fee(FeeRuntimeConfig {
            platform_base_url: Some(base),
            poll_interval_ms: 600_000,
            grace_ms: 7 * 86_400_000,
            pinned_pubkeys: vec![rt.signing.pubkey_b64.clone()],
            report_token: None,
        })
        .await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    (app, tok, access)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tab_change_bumps_version_and_v2_client_hot_reloads() {
    let (app, tok, fee) = stack().await;

    // 冷启：未上架 ⇒ Unlisted（先走一遍 ② 的入口态，随后上架转正）
    fee.poll_coin("ETC", "etc.example:8008").await;
    assert_eq!(fee.states.get("ETC").state, FeeState::Unlisted);

    // —— Tab 区块②/③：示例占位 ETC（enabled=false）编辑转正（10 bps）⇒ v2 ——
    let body = serde_json::json!({
        "entry": entry(true, 10, ETC_WALLET), "confirm_text": confirm(ETC_WALLET),
    })
    .to_string();
    let r = app
        .put_authorized("/api/nexbea/platform/coin/ETC", &body, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "上架: {}", r.body_str());
    assert_eq!(r.json()["version"].as_u64().unwrap(), 2);

    // —— v2 客户端 poll：ETag 从无到有 ⇒ 200+验签通过 ⇒ Active ——
    assert!(fee.poll_coin("ETC", "etc.example:8008").await);
    let st = fee.states.get("ETC");
    assert_eq!(st.state, FeeState::Active);
    assert_eq!(st.fee_bps, 10);
    assert_eq!(st.version, 2);
    assert_eq!(st.source(), "live");
    assert_eq!(st.effective_dev_bps(), 10);

    // —— 再 poll：If-None-Match 命中 ⇒ 304 ⇒ changed=false（参数不动）——
    assert!(!fee.poll_coin("ETC", "etc.example:8008").await);

    // —— Tab 区块③ 改费率 10→25（费率确认句）⇒ version 3 ——
    let edit = serde_json::json!({
        "entry": entry(true, 25, ETC_WALLET),
        "confirm_text": "我确认将 ETC 费率改为 25bps",
    })
    .to_string();
    let r2 = app
        .put_authorized("/api/nexbea/platform/coin/ETC", &edit, &tok, "127.0.0.2")
        .await;
    assert_eq!(r2.status, 200, "编辑: {}", r2.body_str());
    assert_eq!(r2.json()["version"].as_u64().unwrap(), 3);

    // —— 下一次 poll：ETag 失配 ⇒ 新参数热生效（同一 FeeAccess，无重启）——
    assert!(fee.poll_coin("ETC", "etc.example:8008").await);
    let st2 = fee.states.get("ETC");
    assert_eq!(st2.fee_bps, 25);
    assert_eq!(st2.version, 3);
    assert_eq!(st2.effective_dev_bps(), 25);

    // —— 停发 ⇒ 404 ⇒ Unlisted（改派即时熄灭）——
    app.post_authorized(
        "/api/nexbea/platform/coin/ETC/disable",
        "{}",
        &tok,
        "127.0.0.2",
    )
    .await;
    assert!(fee.poll_coin("ETC", "etc.example:8008").await);
    assert_eq!(fee.states.get("ETC").state, FeeState::Unlisted);
    assert_eq!(fee.states.get("ETC").effective_dev_bps(), 0, "下架即零计费");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlisted_404_pending_report_listed_auto_effect() {
    let (app, tok, fee) = stack().await;

    // ① poll 未上架 ⇒ Unlisted + 客户端自动上报 pending
    assert!(fee.poll_coin("PRL", "prl-hk.kryptex.network").await);
    assert_eq!(fee.states.get("PRL").state, FeeState::Unlisted);
    // 上报是异步任务：轮询平台聚合表直到可见
    let mut hits = 0i64;
    for _ in 0..200 {
        app.flush_db().await;
        let l = app
            .get_authorized("/api/nexbea/platform/pending-coins", &tok, "127.0.0.2")
            .await
            .json();
        if let Some(p) = l["pending_coins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["coin"] == "PRL")
        {
            hits = p["hits"].as_i64().unwrap();
            if hits >= 1 {
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(hits >= 1, "404 ⇒ 平台聚合表出现 PRL 上报行");

    // ② 24h 去重窗内重 poll ⇒ 不重复上报（hits 不涨）
    fee.poll_coin("PRL", "prl-hk.kryptex.network").await;
    fee.poll_coin("PRL", "prl-hk.kryptex.network").await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let l2 = app
        .get_authorized("/api/nexbea/platform/pending-coins", &tok, "127.0.0.2")
        .await
        .json();
    let hits2 = l2["pending_coins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["coin"] == "PRL")
        .unwrap()["hits"]
        .as_i64()
        .unwrap();
    assert_eq!(hits2, hits, "客户端 24h/币去重（窗内 hits 不涨）");

    // ③ 运营「一键加为币种」（Tab 区块④：预填表单同构请求；托管档 30bps）
    let add = serde_json::json!({
        "coin": "PRL", "entry": entry(true, 30, PRL_WALLET), "confirm_text": confirm(PRL_WALLET),
    })
    .to_string();
    let r = app
        .post_authorized("/api/nexbea/platform/coin", &add, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "按 pending 加币: {}", r.body_str());

    // ④ 下一次 poll ⇒ 自动生效（Active + 30 bps）
    assert!(fee.poll_coin("PRL", "prl-hk.kryptex.network").await);
    let st = fee.states.get("PRL");
    assert_eq!(st.state, FeeState::Active);
    assert_eq!(st.fee_bps, 30);
    assert_eq!(st.wallet, PRL_WALLET);
    assert_eq!(st.worker_suffix, ".nb");
    // 客户端侧的 coin_report_pending 审计也在（engine 面留痕）
    app.wait_for_audit_count("coin_report_pending", 1).await;
}
