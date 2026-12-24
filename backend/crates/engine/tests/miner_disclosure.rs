//! T19（矿工自证 + 面板披露）——§8.3 `/fee/verify` 与 §3.6 披露面：
//!
//! - ① `/fee/verify?port&wallet&worker` 公开（免 JWT）命中 ⇒ 真实计数
//!   （routed/accepted/rejected + 生效费率 + dev 状态）；
//! - ② 未知 (wallet,worker) ⇒ 200 诚实空态（全零），与「有端口无流量」同构，
//!   不泄露存在性；
//! - ③ 缺参/非数字 port/未知 port ⇒ **同构 404**（`Not Found Resource` 字节相等，
//!   防存在性枚举）；
//! - ④ 限流 6/min/IP（独立桶）⇒ 429+Retry-After；时钟过窗恢复；
//! - ⑤ 查询**零审计**（Logging_CS:188：矿工查询只进计数，不进 audit_log）；
//! - ⑥ 面板披露全链：掩码钱包/dev 触发态/版本/来源/补缴态/台账接口/pause 审计。
//!
//! 全程 127.0.0.1 mock 池（零外联）。

#![cfg(feature = "v2")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::mock_miner::{MockMiner, Share};
use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, wallet_row, ProxyTestApp, TestApp};
use nexbea::fee::FeeRuntimeConfig;
use nexbea::models::fee::FeeState;

fn shares(n: usize) -> Vec<Share> {
    (0..n)
        .map(|i| Share::valid(&format!("nonce{i:08x}")))
        .collect()
}

/// 装配：一条真实代理会话（user 5% + dev 9% 都激活，产生可披露的计数）。
/// 监听实际端口回填 `servers.port`（verify/披露以面板端口为键）。
async fn session_setup(sid: &str) -> (ProxyTestApp, Arc<nexbea::fee::FeeAccess>, u16) {
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (app, access) =
        ProxyTestApp::with_proxy_and_fee(false, false, FeeRuntimeConfig::default()).await;
    app.app
        .seed_wallet(&wallet_row(
            "w1",
            sid,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE",
            500,
            1,
        ))
        .await;
    let now = access.now_ms();
    access.states.update("ETC", |st| {
        st.state = FeeState::Active;
        st.fee_bps = 900;
        st.wallet = "0xPlatformDevWalletAbcd".into();
        st.worker_suffix = ".nb".into();
        st.version = 42;
        st.fetched_at_ms = now;
        st.grace_deadline_ms = Some(now + 3_600_000);
    });
    let (_id, addr) = app
        .start_port(server_row(sid, pool.addr_str(), None, 0, 0, 0))
        .await;
    // 出账前等 fee 通道挂载完成（池 ack→fee_attach 是异步链路；release 高速
    // 连发下全部 submit 可能先于挂载出账 ⇒ routed_* 恒 0 的测试假阳性。产品侧
    // 「未挂载零改派」是 fail-safe，非缺陷。2026-12-24 chain2 实测驱动）。
    let mut miner = MockMiner::new(addr.to_string(), "0xMinerG", "rig1")
        .with_shares(shares(120))
        .with_gap(Duration::from_millis(1));
    {
        let acc = access.clone();
        let sid_s = sid.to_string();
        miner.pre_submit_probe = Some(std::sync::Arc::new(move || {
            !acc.store.entries_of_server(&sid_s).is_empty()
        }));
    }
    let out = miner.run().await;
    assert_eq!(out.acked + out.rejected, 120, "会话健康: {out:?}");
    let port = addr.port() as i64;
    let sid2 = sid.to_string();
    app.app
        .state
        .db
        .send(move |conn| {
            conn.execute(
                "UPDATE servers SET port = ?1 WHERE id = ?2",
                rusqlite::params![port, sid2],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    (app, access, addr.port())
}

async fn audit_total_async(app: &TestApp) -> i64 {
    app.flush_db().await;
    app.state
        .db
        .send(|conn| {
            Ok::<_, anyhow::Error>(
                conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?,
            )
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_hit_zero_audit_and_honest_counters() {
    let (app, access, port) = session_setup("s1").await;
    let entry = &access.store.entries_of_server("s1")[0];
    let c = entry.lock().unwrap().counters();
    assert!(
        c.routed_user > 0 && c.routed_dev > 0,
        "会话已产生两档路由: {c:?}"
    );

    let before = audit_total_async(&app.app).await;
    let resp = app
        .app
        .get(
            &format!("/fee/verify?port={port}&wallet=0xMinerG&worker=rig1"),
            "127.0.0.53",
        )
        .await;
    assert_eq!(resp.status, 200, "verify: {}", resp.body_str());
    let j = resp.json();
    assert_eq!(j["triggered"], true);
    assert_eq!(j["routed_user"].as_u64().unwrap(), c.routed_user);
    assert_eq!(j["routed_dev"].as_u64().unwrap(), c.routed_dev);
    assert_eq!(j["user_fee_bps_active"].as_i64().unwrap(), 500);
    assert_eq!(j["dev_state"], "active");
    assert_eq!(j["dev_effective_bps"].as_i64().unwrap(), 900);
    assert_eq!(j["window_hours"], 24);
    // ⑤ 零审计：查询前后 audit_log 总行数不变；只进计数
    assert_eq!(
        audit_total_async(&app.app).await,
        before,
        "矿工查询绝不进审计"
    );
    assert!(access.verify_hits() >= 1);

    // ② 未知 (wallet,worker) ⇒ 200 全零同构体（不泄露存在性）
    let miss = app
        .app
        .get(
            &format!("/fee/verify?port={port}&wallet=0xNoSuch&worker=nope"),
            "127.0.0.53",
        )
        .await;
    assert_eq!(miss.status, 200);
    let mj = miss.json();
    assert_eq!(mj["routed_user"], 0);
    assert_eq!(mj["accepted_dev"], 0);
    assert_eq!(
        mj["triggered"], true,
        "端口有生效费率 ⇒ triggered=true（费率存在是事实）"
    );

    // ③ 同构 404：缺参 vs 未知端口 vs 非数字 port ⇒ 字节级一致
    let a = app
        .app
        .get("/fee/verify?port=1&wallet=x", "127.0.0.53")
        .await;
    let b = app
        .app
        .get("/fee/verify?port=59999&wallet=x&worker=y", "127.0.0.53")
        .await;
    let d = app
        .app
        .get("/fee/verify?port=abc&wallet=x&worker=y", "127.0.0.53")
        .await;
    for r in [&a, &b, &d] {
        assert_eq!(r.status, 404);
        assert_eq!(r.body_str(), a.body_str(), "同构 404 字节必须一致");
    }
    assert_eq!(a.json()["message"], "Not Found Resource");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_rate_limit_six_per_minute_independent() {
    let (app, _access, port) = session_setup("s2").await;
    let url = format!("/fee/verify?port={port}&wallet=0xMinerG&worker=rig1");
    let mut codes = Vec::new();
    for _ in 0..7 {
        let r = app.app.get(&url, "127.0.0.77").await;
        codes.push(r.status);
    }
    let allowed = codes.iter().filter(|s| **s == 200).count();
    assert_eq!(allowed, 6, "6/min/IP：{codes:?}");
    let denied = app.app.get(&url, "127.0.0.77").await;
    assert_eq!(denied.status, 429);
    assert!(denied.retry_after().is_some(), "429 带 Retry-After");
    // 过窗恢复（verify_gate 挂 TestClock）
    app.app.clock.advance_ms(61_000);
    assert_eq!(app.app.get(&url, "127.0.0.77").await.status, 200);
    // 其它 IP 独立桶不受影响
    assert_eq!(app.app.get(&url, "127.0.0.78").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disclosure_endpoints_full_chain() {
    let (app, access, port) = session_setup("s3").await;
    // 台账 tick 生成 engine_report 行（面板台账接口数据源）
    access.ledger_and_report_tick().await;
    app.app.flush_db().await;

    let uid = app.app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.app.admin_row("root").await;
    let tok = app.app.token_for(&uid, &user.username, user.token_epoch);

    let d = app
        .app
        .get_authorized("/api/nexbea/fee/disclosure", &tok, "127.0.0.9")
        .await;
    assert_eq!(d.status, 200, "disclosure: {}", d.body_str());
    let j = d.json();
    let bf = j["build_feature"].as_str().unwrap();
    assert!(bf == "v2" || bf == "platform", "披露自报轨道: {bf}");
    // 端口区块：掩码钱包（0x63d8…01FE 形态）+ 完整值同屏（明示义务）+ 计数
    let p = &j["ports"].as_array().unwrap()[0];
    assert_eq!(p["server_id"], "s3");
    assert_eq!(p["port"].as_i64().unwrap(), port as i64);
    let masked = p["fee_wallet"]["masked"].as_str().unwrap();
    assert!(masked.contains('…'), "掩码形态: {masked}");
    assert_eq!(
        p["fee_wallet"]["full"].as_str().unwrap(),
        "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE"
    );
    assert!(p["routed_user"].as_u64().unwrap() > 0);
    assert!(p["routed_dev"].as_u64().unwrap() > 0);
    // dev 区块（§3.6：费率与去向面板明示）
    let dev = &p["dev_fee"];
    assert_eq!(dev["active"], true);
    assert_eq!(dev["triggered"], true);
    assert_eq!(dev["effective_bps"].as_i64().unwrap(), 900);
    assert_eq!(dev["requested_bps"].as_i64().unwrap(), 900);
    assert_eq!(dev["clamped"], false);
    assert_eq!(dev["state"], "active");
    assert_eq!(dev["source"], "live");
    assert_eq!(dev["version"].as_i64().unwrap(), 42);
    assert!(dev["grace_remaining_ms"].as_i64().unwrap() > 0);
    assert!(dev["platform_wallet"]["masked"]
        .as_str()
        .unwrap()
        .contains('…'));
    assert_eq!(dev["worker_suffix"], ".nb");
    // 币种区块
    let coin = &j["coins"].as_array().unwrap()[0];
    assert_eq!(coin["coin"], "ETC");
    assert_eq!(coin["state"], "active");

    // 配置态接口（verify_hits 计数透出）
    let cfg = app
        .app
        .get_authorized("/api/nexbea/fee/config", &tok, "127.0.0.9")
        .await;
    assert_eq!(cfg.status, 200);
    assert_eq!(cfg.json()["coins"][0]["fee_bps"].as_i64().unwrap(), 900);
    assert_eq!(cfg.json()["has_platform"], false, "未配 base_url");

    // 台账接口（分页壳 + 行；source=engine_report 如实标注）
    let led = app
        .app
        .get_authorized(
            "/api/nexbea/fee/ledger?page=1&per_page=10",
            &tok,
            "127.0.0.9",
        )
        .await;
    assert_eq!(led.status, 200);
    assert!(led.json()["total"].as_i64().unwrap() >= 1, "台账已落库");
    assert_eq!(led.json()["items"][0]["source"], "engine_report");

    // 补缴状态接口
    let rep = app
        .app
        .get_authorized("/api/nexbea/fee/repay", &tok, "127.0.0.9")
        .await;
    assert_eq!(rep.status, 200);
    assert_eq!(rep.json()["pending_units"].as_i64().unwrap(), 0);

    // pause/resume 写接口（审计可见=硬约束⑤）
    let pause = app
        .app
        .post_authorized("/api/nexbea/fee/repay/pause", "{}", &tok, "127.0.0.9")
        .await;
    assert_eq!(pause.status, 200, "pause: {}", pause.body_str());
    assert_eq!(pause.json()["manual_dev_pause"], true);
    let st = app
        .app
        .get_authorized("/api/nexbea/fee/repay", &tok, "127.0.0.9")
        .await;
    assert_eq!(st.json()["manual_pause"], true);
    let resume = app
        .app
        .post_authorized("/api/nexbea/fee/repay/resume", "{}", &tok, "127.0.0.9")
        .await;
    assert_eq!(resume.status, 200);
    app.app.wait_for_audit_count("fee_config_change", 2).await;
}
