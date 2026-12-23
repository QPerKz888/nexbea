//! T10 自证清白（§10/§3.2 INV-1，platform 轨道）：
//!
//! platform 实例（真实「平台签→本进程 v2 客户端验签」**在线**的合法 fee-config，
//! ETC 开发费 10bps Active）+ **全部本地端口 wallets.fee_bps=0** ⇒ 跑 T3 形态
//! 流量后四条全零：
//! ① mock 池 observed authorize 集合无平台钱包（也无任何 `.nb` 隐藏身份）；
//! ② `fee_ledger` COUNT==0；
//! ③ `SHARE_ROUTER_CTOR_COUNT==0`（进程绝对值——本测试二进制唯一用例，无
//!    并行污染面）；
//! ④ 面板披露 `/api/nexbea/fee/disclosure` 各端口 dev_fee `triggered=false`
//!   （UI 文案「未触发」对应的机器位）且 routed_dev==0。
//!
//! 语义=「自身抽水=0 时绝不产生任何份额改派」：**即使**开发费配置在线且币种
//! Active，INV-1（`active_user_fee_bps>0` 才启动）也在**端口装配时**短路——
//! 不建条目、不建 fee authorize、不写台账、不构造 ShareRouter。
//!
//! 全程 127.0.0.1 mock 池（零外联）。

#![cfg(feature = "platform")]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp, TestApp};
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

const SEED: [u8; 32] = [9u8; 32];
const PRL_WALLET: &str = "0x1111111111111111111111111111111111111111";

fn seed_b64() -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, SEED)
}
fn confirm(wallet: &str) -> String {
    format!("我确认将开发费钱包改为 {wallet}")
}
fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t10_platform_with_zero_user_fee_produces_zero_rerouting() {
    // —— 平台面装配（签名钥 seed=9）+ 公开 /v1 真实 TCP ——
    let mut app = TestApp::new().await;
    app.state.run_mode = "platform";
    let rt = app.attach_platform(Some(&seed_b64())).await;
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
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // —— v2 fee 客户端（pin 平台公钥；不 spawn loop，手动 poll=确定性）——
    let access = app
        .attach_fee(FeeRuntimeConfig {
            platform_base_url: Some(format!("http://{addr}")),
            poll_interval_ms: 600_000,
            grace_ms: 7 * 86_400_000,
            pinned_pubkeys: vec![rt.signing.pubkey_b64.clone()],
            report_token: None,
        })
        .await;

    // —— 代理平面（复用同一 fee 句柄）——
    let tls_client = nexbea::proxy::connection::pool_client_config(None).unwrap();
    let deps = Arc::new(nexbea::proxy::ProxyDeps {
        db: app.state.db.clone(),
        audit: app.state.audit.clone(),
        stats: app.state.stats.clone(),
        tls_client,
        // 参数组对齐 ProxyTestApp::with_proxy_and_fee（TestClock 冻结 ⇒ 限速
        // 阈值必须放大，否则令牌桶把后续流量全数拒掉=假阴性）
        cfg: Arc::new(nexbea::config::proxy_toml::ProxySection {
            bind: "127.0.0.1".into(),
            reject_invalid_shares: false,
            low_diff_check: false,
            handshake_timeout_secs: 3,
            subscribe_per_min: 3,
            per_ip_conns: 64,
            accept_per_sec: 1000,
            accept_burst: 2000,
            tls_ca_pem: None,
            softban_window_ms: 600_000,
            authorize_invalid_ban_ms: 900_000,
            flood_ban_secs: 600_000,
        }),
        fee: Some(access.clone()),
        notify: nexbea::notify::NotifyHandle::disabled(),
    });
    let sup = nexbea::proxy::server::ProxySupervisor::new(deps);
    app.state.proxy = Some(sup.clone());
    app.router = nexbea::web::router::build(app.state.clone());
    let app = ProxyTestApp {
        app,
        supervisor: sup,
    };

    // —— 平台上架 ETC 开发费 10bps（合法签名链）⇒ 客户端验签 Active ——
    let uid = app.app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.app.admin_row("root").await;
    let tok = app.app.token_for(&uid, &user.username, user.token_epoch);
    let body = serde_json::json!({
        "entry": {
            "enabled": true, "fee_bps": 10, "pool_match": "same_as_user",
            "explicit_pools": [], "wallet": PRL_WALLET,
            "worker_suffix": ".nb", "category": "evm",
        },
        "confirm_text": confirm(PRL_WALLET),
    })
    .to_string();
    let r = app
        .app
        .put_authorized("/api/nexbea/platform/coin/ETC", &body, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "上架: {}", r.body_str());
    assert!(
        access.poll_coin("ETC", "etc.example:8008").await,
        "首次拉取应变更（验签通过）"
    );
    let st = access.states.get("ETC");
    assert_eq!(st.state, FeeState::Active, "开发费配置在线且 Active");
    assert_eq!(st.fee_bps, 10);

    // —— 本地端口：唯一钱包 fee_bps=0（无任何生效费率行）——
    let pool = MockPool::start(PoolPolicy::default()).await;
    app.app
        .seed_wallet(&wallet_row("w0", "sp1", "0xMinerMain", 0, 1))
        .await;
    let (_id, laddr) = app
        .start_port(server_row("sp1", pool.addr_str(), None, 0, 0, 0))
        .await;

    let ctor0 = nexbea::fee::accumulator::ctor_count();
    let out = MockMiner::new(laddr.to_string(), "0xMinerMain", "rig")
        .with_shares(shares(200))
        .with_gap(Duration::from_millis(1))
        .run()
        .await;
    assert!(out.authorized, "会话照常建立: {out:?}");
    assert_eq!(out.acked, 200, "T3 形态流量：份额全部被接受");
    tokio::time::sleep(Duration::from_millis(150)).await; // 收尾写全落盘

    // —— 四条全零 ——
    // ① 池端身份：只有矿工本人 authorize/submit；无平台钱包、无 .nb 隐藏身份
    let users = pool.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec!["0xMinerMain.rig".to_string()], "authorize 集合");
    let submits = pool.submits.lock().unwrap().clone();
    assert_eq!(submits.len(), 200, "池端实收=矿工提交量（零分流）");
    assert!(
        submits.iter().all(|(u, _, _)| u == "0xMinerMain.rig"),
        "submit 身份全为矿工本人"
    );
    assert!(!users
        .iter()
        .any(|u| u.contains(PRL_WALLET) || u.ends_with(".nb")));

    // ② 台账零行
    let ledger: i64 = app
        .app
        .state
        .db
        .send(|conn| {
            Ok(conn.query_row("SELECT COUNT(*) FROM fee_ledger", [], |r| {
                r.get::<_, i64>(0)
            })?)
        })
        .await
        .unwrap();
    assert_eq!(ledger, 0, "INV-1 短路 ⇒ fee_ledger 零写入");

    // ③ ShareRouter 零构造（进程绝对值；本二进制唯一用例=无并行污染）
    assert_eq!(
        nexbea::fee::accumulator::ctor_count(),
        ctor0,
        "fee=0 ⇒ 连记账都不发生（ctor 零增量）"
    );
    assert!(
        access.store.entries_of_server("sp1").is_empty(),
        "store 零条目"
    );

    // ④ 面板披露：dev_fee 未触发（币种虽 Active，端口不触发=明示「未触发」）
    let r = app
        .app
        .get_authorized("/api/nexbea/fee/disclosure", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "{}", r.body_str());
    let j = r.json();
    let ports = j["ports"].as_array().unwrap();
    assert_eq!(ports.len(), 1, "披露含本实例端口行（面板可见性）");
    let p = &ports[0];
    assert_eq!(p["server_id"], "sp1");
    assert_eq!(p["routed_user"], 0);
    assert_eq!(p["routed_dev"], 0);
    assert_eq!(p["dev_fee"]["triggered"], false, "§3.6 明示=未触发");
    assert_eq!(p["dev_fee"]["active"], false);
    assert!(
        p["dev_fee"]["not_triggered_reason"]
            .as_str()
            .unwrap()
            .contains("未触发"),
        "面板文案位必须显式说明 INV-1 未触发"
    );
    // 币种区如实展示配置在线（active），但端口未触发——两口径分列不混淆
    let coin = &j["coins"].as_array().unwrap()[0];
    assert_eq!(coin["coin"], "ETC");
    assert_eq!(coin["state"], "active", "配置面在线（与端口触发态分列）");
}
