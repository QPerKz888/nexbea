//! T8 `tests/brute_lockout.rs`（规格 §10-T8；M1.5 验收=T8 子集）：
//! tower oneshot 打真实 Router（注入 TestClock + ManualRateGate）。
//!
//! 覆盖：①同构 401 字节相等；②第 5 败 ⇒423+Retry-After、期内无差异；③二次锁 ∈30min 档；
//! ④三档 60min、第四次及以后自动封顶仍 60min 级且 locked_until_ms 恒非 NULL、
//!   lockout_capped 审计出现（自动不可达永久锁）；永久锁仅显式例程可达且可解；
//! ⑤per-IP 桶溢出 ⇒429；⑥连败 2 后无 captcha 登录与凭据错误同构 401 且
//!   outcome=captcha_missing；⑧换 IP 轮换仍被账号维度验证码门拦（同构 401）；
//! ⑨同源 IP 15min 第 5 败 ⇒ bans(login_burst) 出现且到期自动失效；
//! ⑩全局失败速率 ≥60/min ⇒ 全局验证码激活 + 审计、速率回落解除；
//! ⑪login_allow_cidrs 白名单外登录 403 且不消耗口令校验、已认证路由不受影响。
//! （⑦TOTP 连错 3 依赖 M4 TOTP 实装，不在 M1 子集，见阶段报告。）

mod common;

use common::TestApp;
use nexbea::security::Clock as _;
use serde_json::json;

const BAD: &str = r#"{"username":"admin","password":"WRONGPASS1"}"#;

fn login_body(user: &str, pass: &str, captcha: Option<(&str, &str)>) -> String {
    let mut m = json!({ "username": user, "password": pass });
    if let Some((id, text)) = captcha {
        m["captcha_id"] = json!(id);
        m["captcha_text"] = json!(text);
    }
    m.to_string()
}

// ————————————————————————— ① 反枚举：同构 401 —————————————————————————

#[tokio::test]
async fn t8_01_unknown_user_and_wrong_password_are_isomorphic_401() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;

    let r_unknown = app
        .post(
            "/api/_/login",
            &login_body("nobody", "whatever123", None),
            "10.0.0.1",
        )
        .await;
    let r_wrong = app
        .post(
            "/api/_/login",
            &login_body("admin", "wrongpass999", None),
            "10.0.0.2",
        )
        .await;

    assert_eq!(r_unknown.status, 401);
    assert_eq!(r_wrong.status, 401);
    // 字节级相等（§7.4 杜绝状态码/文案探测）
    assert_eq!(r_unknown.body, r_wrong.body);
    assert_eq!(&r_unknown.body, br#"{"message":"invalid credentials"}"#);
    let outcomes: Vec<String> = app
        .attempts()
        .await
        .into_iter()
        .map(|(_, _, _, o)| o)
        .collect();
    assert!(
        outcomes.contains(&"unknown_user".to_string())
            && outcomes.contains(&"password_fail".to_string())
    );
}

// —————————————————— ②③④ 锁定升档 + 封顶（核心钉死项） ——————————————————

/// 制造 k 次失败（第 3 次起自动补验证码），返回各响应状态。
async fn fail_k(app: &TestApp, ip: &str, k: usize) -> Vec<u16> {
    let mut out = Vec::new();
    for i in 0..k {
        let body = if i >= 2 {
            let (id, answer) = app.issue_captcha();
            login_body("admin", "WRONGPASS1", Some((&id, &answer)))
        } else {
            BAD.to_string()
        };
        let r = app.post("/api/_/login", &body, ip).await;
        out.push(r.status);
    }
    out
}

#[tokio::test]
async fn t8_02_to_04_lock_escalation_capped_never_permanent() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;

    // —— 第 1 轮：5 败 → 423，Retry-After ≈15min ——
    let statuses = fail_k(&app, "10.0.1.1", 5).await;
    assert_eq!(&statuses[..4], &[401, 401, 401, 401], "前 4 败同构 401");
    assert_eq!(statuses[4], 423, "第 5 败 ⇒ 423（T8-②）");
    // 锁定期内继续尝试：423 且响应体不含差异信息（恒 "account locked"）
    let locked_resp = app.post("/api/_/login", BAD, "10.0.1.2").await;
    assert_eq!(locked_resp.status, 423);
    assert!(locked_resp.retry_after().unwrap_or(0) >= 1);
    let ra1 = locked_resp.retry_after().unwrap();
    assert!((840..=905).contains(&ra1), "首轮锁 ≈900s，实际 {ra1}");

    // —— 第 2 轮：到期解锁后再 5 败 ⇒ 30min 档 ——
    app.clock.advance_ms(15 * 60 * 1000 + 5_000);
    let statuses = fail_k(&app, "10.0.2.1", 5).await;
    assert_eq!(statuses[4], 423);
    let ra2 = app
        .post("/api/_/login", BAD, "10.0.2.2")
        .await
        .retry_after()
        .unwrap();
    assert!(
        ra2 > 1800 - 5 && ra2 <= 1800 + 5,
        "二次锁 30min 档，实际 {ra2}"
    );

    // —— 第 3 轮 ⇒ 60min 档 ——
    app.clock.advance_ms(30 * 60 * 1000 + 5_000);
    let statuses = fail_k(&app, "10.0.3.1", 5).await;
    assert_eq!(statuses[4], 423);
    let ra3 = app
        .post("/api/_/login", BAD, "10.0.3.2")
        .await
        .retry_after()
        .unwrap();
    assert!(
        ra3 > 3600 - 5 && ra3 <= 3600 + 5,
        "三次锁 60min 档，实际 {ra3}"
    );

    // —— 第 4~6 轮（快进跑满 3 个锁定周期）：仍 60min 级 + lockout_capped 审计；
    //    locked_until_ms 恒非 NULL 且非永久哨兵（自动路径不可达永久锁）——
    for round in 4..=6 {
        app.clock.advance_ms(60 * 60 * 1000 + 60_000);
        let statuses = fail_k(&app, &format!("10.0.{round}.1"), 5).await;
        assert_eq!(statuses[4], 423, "第 {round} 轮第 5 败仍 423");
        let ra = app
            .post("/api/_/login", BAD, &format!("10.0.{round}.2"))
            .await
            .retry_after()
            .unwrap();
        assert!(
            ra > 3600 - 5 && ra <= 3600 + 5,
            "第 {round} 轮封顶 60min，实际 {ra}"
        );
        let u = app.admin_row("admin").await;
        assert!(
            u.locked_until_ms.is_some() && u.locked_until_ms.unwrap() > 0,
            "T8-④：自动路径 locked_until_ms 恒为有限到期值，实际 {:?}",
            u.locked_until_ms
        );
        assert_ne!(u.locked_until_ms, Some(i64::MIN));
        assert!(u.lock_generation >= round, "generation 继续累加供展示");
    }
    app.wait_for_audit_count("lockout_capped", 1).await; // high 审计出现（1h 去重）
}

#[tokio::test]
async fn t8_04b_permanent_lock_only_via_explicit_routine_and_recoverable() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;

    // 显式例程（模拟 CLI/面板口令路径）
    app.state
        .db
        .send({
            let uid = uid.clone();
            move |conn| nexbea::db::query::users::set_permanent_lock(conn, &uid)
        })
        .await
        .unwrap();
    app.flush_db().await;

    // 正确口令也被永久锁挡下（423）
    let r = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.9.9.9",
        )
        .await;
    assert_eq!(r.status, 423);

    // 解锁例程可解（reset-password/clear_lock 路径）
    app.state
        .db
        .send(move |conn| nexbea::db::query::users::clear_lock(conn, &uid))
        .await
        .unwrap();
    app.flush_db().await;
    let r2 = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.9.9.9",
        )
        .await;
    assert_eq!(r2.status, 200, "解锁后可登录");
}

// —————————————————————————— ⑤ 每 IP 令牌桶 429 ——————————————————————————

#[tokio::test]
async fn t8_05_ip_bucket_overflow_429() {
    let app = TestApp::new().await;
    // governor 参数经 trait 注入 ManualRateGate：burst=6 同参数常量
    let mut statuses = Vec::new();
    for _ in 0..17 {
        // 未知用户：不触发账号验证码门，IP 验证码门从第 3 个起把 401 变成 captcha_missing 401——
        // 桶先于验证码判定，故第 7 个起即 429。
        let r = app
            .post(
                "/api/_/login",
                &login_body("ghost", "whatever123", None),
                "10.5.0.1",
            )
            .await;
        statuses.push(r.status);
    }
    // 注意与 §7.2-② 软封的叠加：同一 IP 第 5 败即产生 login_burst，第 6 个请求被
    // 软封分支拒为 403（仍先于/后于桶判定按 handler 顺序：桶→软封→…）。
    // 本测试钉的是桶语义本身：burst=6 消耗完后（第 7 个）必须 429。
    assert_eq!(
        &statuses[..5],
        &[401u16, 401, 401, 401, 401][..],
        "前 5 个在 burst 内（401 形态）"
    );
    assert!(
        matches!(statuses[5], 401 | 403),
        "第 6 个 401/403（burst 尾格或软封），实际 {}",
        statuses[5]
    );
    assert_eq!(
        statuses[6], 429,
        "第 7 个瞬时请求必须 429（burst=6 用尽；17 个必然更甚）"
    );
    assert_eq!(statuses[16], 429);
    // 429 响应带 Retry-After（§7.4 防脚本海）
    // （第 17 个响应已丢；重发确认头部）
    let again = app
        .post(
            "/api/_/login",
            &login_body("ghost", "whatever123", None),
            "10.5.0.1",
        )
        .await;
    assert_eq!(again.status, 429);
    assert!(again.retry_after().unwrap_or(0) >= 1);
}

// —————————————————— ⑥⑧ 验证码双键（账号 × IP），换 IP 绕不过 ——————————————————

#[tokio::test]
async fn t8_06_captcha_missing_isomorphic_and_outcome_recorded() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;
    // 2 次连败（凭据错误）
    fail_k(&app, "10.6.0.1", 2).await;
    // 第 3 次：不带 captcha、且口令**正确** → 仍 401 且与凭据错误同构
    let r = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.6.0.2",
        )
        .await;
    assert_eq!(r.status, 401);
    assert_eq!(&r.body, br#"{"message":"invalid credentials"}"#);
    app.wait_for_attempts(3).await;
    let outcomes: Vec<String> = app
        .attempts()
        .await
        .into_iter()
        .map(|(_, _, _, o)| o)
        .collect();
    assert!(
        outcomes.iter().any(|o| o == "captcha_missing"),
        "attempt 记录 captcha_missing，实际 {outcomes:?}"
    );
    // 带正确 captcha 的正确口令 → 200
    let (id, answer) = app.issue_captcha();
    let ok = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", Some((&id, &answer))),
            "10.6.0.2",
        )
        .await;
    assert_eq!(ok.status, 200);
    assert!(ok.json().get("token").is_some());
    assert_eq!(ok.json()["renew_hint"], "X-Access-Token");
}

#[tokio::test]
async fn t8_08_ip_rotation_cannot_bypass_account_captcha_gate() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;
    // 同一 username、每次不同源 IP 连败 2（凭据错误）
    app.post(
        "/api/_/login",
        &login_body("admin", "WRONGPASS1", None),
        "10.8.0.1",
    )
    .await;
    app.post(
        "/api/_/login",
        &login_body("admin", "WRONGPASS1", None),
        "10.8.1.1",
    )
    .await;
    // 任意**新** IP、正确口令、无 captcha → 仍被账号维度验证码门要求（同构 401）
    let r = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "172.16.5.5",
        )
        .await;
    assert_eq!(r.status, 401);
    assert_eq!(&r.body, br#"{"message":"invalid credentials"}"#);
    app.wait_for_attempts(3).await;
    let has_missing = app
        .attempts()
        .await
        .iter()
        .any(|(_, _, ip, o)| o == "captcha_missing" && ip == "172.16.5.5");
    assert!(has_missing, "(user,ip) 组合计数被绕过的回归钉死（T8-⑧）");
    // 带 captcha → 放行
    let (id, answer) = app.issue_captcha();
    let ok = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", Some((&id, &answer))),
            "172.16.5.6",
        )
        .await;
    assert_eq!(ok.status, 200);
}

// —————————————————————————— ⑨ login_burst 软封 ———————————— ——————————————————

#[tokio::test]
async fn t8_09_same_ip_five_fails_softban_and_auto_expiry() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;
    // 5 次失败（无 captcha 的 captcha_missing 也是窗口内失败）
    for _ in 0..5 {
        app.post(
            "/api/_/login",
            &login_body("admin", "WRONGPASS1", None),
            "10.7.0.1",
        )
        .await;
    }
    app.wait_for_attempts(5).await;
    // bans 表出现 kind=auto reason=login_burst 行（active）
    let ban = app
        .state
        .db
        .send(|conn| {
            Ok::<Option<(String, String, i64)>, anyhow::Error>(
                conn.query_row(
                    "SELECT kind, reason, active FROM bans WHERE ip='10.7.0.1' AND active=1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .ok(),
            )
        })
        .await
        .unwrap();
    assert_eq!(ban.as_ref().map(|b| b.0.as_str()), Some("auto"));
    assert_eq!(ban.as_ref().map(|b| b.1.as_str()), Some("login_burst"));

    // 到期前不放行
    let r = app
        .post(
            "/api/_/login",
            &login_body("admin", "WRONGPASS1", None),
            "10.7.0.1",
        )
        .await;
    assert_eq!(r.status, 403, "软封期间命中 bans");
    app.clock.advance_ms(15 * 60 * 1000 + 1_000);
    // 到期后自动失效（按查询时刻判定；GC 置 active=0 属 M2.5 调度）
    let r2 = app
        .post(
            "/api/_/login",
            &login_body("admin", "WRONGPASS1", None),
            "10.7.0.1",
        )
        .await;
    assert_ne!(r2.status, 403, "到期后不再软封");
}

// —————————————————————————— ⑩ 全局验证码升级门 ——————————————————————————

#[tokio::test]
async fn t8_10_global_captcha_engage_and_release() {
    let app = TestApp::new().await;
    app.seed_admin("admin", "rightpass123").await;
    // 30 个源 IP × 2 次凭据失败 = 60 失败/分钟 → 全员验证码（≥60/min）
    for i in 0..30 {
        let ip = format!("192.168.{i}.9");
        for _ in 0..2 {
            let r = app
                .post(
                    "/api/_/login",
                    &login_body("ghost", "whatever123", None),
                    &ip,
                )
                .await;
            assert_eq!(r.status, 401);
        }
    }
    app.wait_for_audit_count("login_global_captcha_engaged", 1)
        .await;
    // 任意新 IP、无 captcha 也被要求（同构 401）
    let r = app
        .post(
            "/api/_/login",
            &login_body("ghost", "whatever123", None),
            "8.8.8.8",
        )
        .await;
    assert_eq!(r.status, 401);
    // 速率回落（快进 1 分钟窗排空）→ 解除
    app.clock.advance_ms(61_000);
    let _ = app
        .post(
            "/api/_/login",
            &login_body("ghost", "whatever123", None),
            "8.8.4.4",
        )
        .await;
    app.wait_for_audit_count("login_global_captcha_disengaged", 1)
        .await;
}

// —————————————————————————— ⑪ 登录来源白名单 ——————————————————————————

#[tokio::test]
async fn t8_11_login_allow_cidrs_gate() {
    let app = TestApp::with_cidrs(&["127.0.0.0/8"]).await;
    let uid = app.seed_admin("admin", "rightpass123").await;

    // 白名单外：403 login_denied，且不消耗口令校验（login_attempts 零写入 = 未到凭据路径）
    let r = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.1.2.3",
        )
        .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.body_str(), r#"{"message":"login denied"}"#);
    app.wait_for_audit_count("login_denied_by_allowlist", 1)
        .await;
    assert!(
        app.attempts().await.is_empty(),
        "白名单拦截不产生 login_attempts（Argon2 未被调用）"
    );

    // captcha 面同样受限
    let rc = app
        .call(
            axum::http::Method::GET,
            "/api/_/captcha",
            "",
            None,
            "10.1.2.3",
        )
        .await;
    assert_eq!(rc.status, 403);

    // 白名单内正常登录
    let ok = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "127.0.0.1",
        )
        .await;
    assert_eq!(ok.status, 200);

    // 已认证路由不受白名单影响（外网来源带合法 token → 200）
    let token = app.token_for(&uid, "admin", 0);
    let ports = app.get_authorized("/api/ports", &token, "10.1.2.3").await;
    assert_eq!(ports.status, 200);
}

// ———————————————————— 会话生命周期（§7.3 吊销/强制改密面） ————————————————————

#[tokio::test]
async fn session_logout_revokes_epoch_and_first_boot_password_gate() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;

    // 登出吊销
    let token = app.token_for(&uid, "admin", 0);
    assert_eq!(
        app.get_authorized("/api/ports", &token, "127.0.0.1")
            .await
            .status,
        200
    );
    let out = app
        .call(
            axum::http::Method::POST,
            "/api/_/logout",
            "",
            Some(&token),
            "127.0.0.1",
        )
        .await;
    assert_eq!(out.status, 200);
    // 旧 token（ep 已过期）→ 401
    assert_eq!(
        app.get_authorized("/api/ports", &token, "127.0.0.1")
            .await
            .status,
        401
    );
    app.wait_for_audit_count("jwt_revoked", 1).await;

    // must_change_password 门：直接建首启形态账号（insert_admin 默认 must_change=1）
    let hash = nexbea::security::argon::hash_password("firstbootpw").unwrap();
    let _uid2 = app
        .state
        .db
        .send(move |conn| {
            let id = uuid::Uuid::now_v7().to_string();
            nexbea::db::query::users::insert_admin(conn, &id, "firstboot", &hash)?;
            Ok(id)
        })
        .await
        .unwrap();
    let r = app
        .post(
            "/api/_/login",
            &login_body("firstboot", "firstbootpw", None),
            "127.0.0.1",
        )
        .await;
    assert_eq!(r.status, 200);
    let t2 = r.json()["token"].as_str().unwrap().to_string();
    // 除改密/登出外一律 403 password_change_required（§7.1）
    let blocked = app.get_authorized("/api/ports", &t2, "127.0.0.1").await;
    assert_eq!(blocked.status, 403);
    assert_eq!(
        blocked.body_str(),
        r#"{"message":"password_change_required"}"#
    );
    // 改密成功：旧 token 失效（epoch+1），新口令可登录
    let cp = app
        .call(
            axum::http::Method::POST,
            "/api/_/changepassword",
            &json!({ "old_password": "firstbootpw", "new_password": "brandnewpass1" }).to_string(),
            Some(&t2),
            "127.0.0.1",
        )
        .await;
    assert_eq!(cp.status, 200);
    assert_eq!(
        app.get_authorized("/api/ports", &t2, "127.0.0.1")
            .await
            .status,
        401
    );
    let r3 = app
        .post(
            "/api/_/login",
            &login_body("firstboot", "brandnewpass1", None),
            "127.0.0.1",
        )
        .await;
    assert_eq!(r3.status, 200);
    let t3 = r3.json()["token"].as_str().unwrap().to_string();
    assert_eq!(
        app.get_authorized("/api/ports", &t3, "127.0.0.1")
            .await
            .status,
        200
    );
    app.wait_for_audit_count("password_changed", 1).await;
    app.wait_for_audit_count("login_success", 2).await;
}

#[tokio::test]
async fn jwt_renewal_header_when_near_expiry() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;
    // 手工签一个剩余 <5min 的 token（剩余阈值触发 X-Access-Token，§7.3）
    // 签发时刻 = 现在减去「已流逝的大部分 TTL」⇒ 剩余 60s < 5min 阈值
    let near_expiry_now = app.clock.now_ms() - (nexbea::security::jwt::ACCESS_TTL_SECS - 60) * 1000;
    let token = app
        .state
        .jwt
        .issue(&uid, "admin", "admin", 0, near_expiry_now)
        .unwrap();
    app.state
        .idle_sessions
        .lock()
        .unwrap()
        .insert(uid.clone(), app.clock.now_ms());
    let r = app.get_authorized("/api/ports", &token, "127.0.0.1").await;
    assert_eq!(r.status, 200);
    assert!(r.has_header("x-access-token"), "续期头必须出现");
}

// —————— 安全审查③：§8.3 lockout 面板双入口（查询/清除/推进；须当前口令） ——————

#[tokio::test]
async fn t8_12_panel_lockout_query_clear_and_permanent_via_password() {
    let app = TestApp::new().await;
    let uid = app.seed_admin("admin", "rightpass123").await;
    // 制造首轮锁（5 败 ⇒ 423）
    let statuses = fail_k(&app, "10.0.9.1", 5).await;
    assert_eq!(statuses[4], 423, "预置：账号已自动锁");

    let token = app.token_for(&uid, "admin", 0);

    // ① 锁定查询：locked=true、permanent=false、remaining>0
    let q = app
        .get_authorized("/api/nexbea/security/lockout/admin", &token, "127.0.0.1")
        .await;
    assert_eq!(q.status, 200, "lockout 查询端点必须存在（§8.3）");
    let jq = q.json();
    assert_eq!(jq["locked"], json!(true));
    assert_eq!(jq["permanent"], json!(false));
    assert!(jq["remaining_secs"].as_i64().unwrap_or(0) >= 1, "{jq}");
    // 大小写不敏感（find_by_username 语义）
    assert_eq!(
        app.get_authorized("/api/nexbea/security/lockout/ADMIN", &token, "127.0.0.1")
            .await
            .status,
        200
    );

    // ② 清除缺口令 ⇒ 401，锁仍在
    let nocli = app
        .post_authorized(
            "/api/nexbea/security/lockout/clear",
            &json!({"username": "admin"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(nocli.status, 401, "解锁必须当前口令复核");
    assert_eq!(
        app.admin_row("admin").await.locked_until_ms.map(|_| true),
        Some(true)
    );

    // ③ 错误口令 ⇒ 401
    let wrong = app
        .post_authorized(
            "/api/nexbea/security/lockout/clear",
            &json!({"username": "admin", "password": "notmine123"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(wrong.status, 401);

    // ④ 正确口令 ⇒ 解锁 + 之后可登录 + 审计出现
    let ok = app
        .post_authorized(
            "/api/nexbea/security/lockout/clear",
            &json!({"username": "admin", "password": "rightpass123"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(ok.status, 200, "面板口令解锁=§7.2/D17 双入口之一");
    let u = app.admin_row("admin").await;
    assert_eq!(u.locked_until_ms, None, "clear_lock 后无锁");
    assert_eq!(u.failed_count, 0);
    let jq2 = app
        .get_authorized("/api/nexbea/security/lockout/admin", &token, "127.0.0.1")
        .await
        .json();
    assert_eq!(jq2["locked"], json!(false));
    app.flush_db().await;
    assert!(app.audit_count("config_refresh").await >= 1, "解锁必须审计");
    // 解锁后正确口令可直接登录（证明锁真的清掉）
    let login = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.0.9.9",
        )
        .await;
    assert_eq!(login.status, 200, "解锁后可登录");

    // ⑤ 面板「锁定至重置」(permanent) 也走口令复核：缺口令 401
    let lock_nocli = app
        .post_authorized(
            "/api/nexbea/security/lockout/lock",
            &json!({"username": "admin"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(lock_nocli.status, 401);
    // 带口令 ⇒ 永久锁（permanent=true），且此后自动登录恒 423
    let lock_ok = app
        .post_authorized(
            "/api/nexbea/security/lockout/lock",
            &json!({"username": "admin", "password": "rightpass123"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(lock_ok.status, 200);
    let jq3 = app
        .get_authorized("/api/nexbea/security/lockout/admin", &token, "127.0.0.1")
        .await
        .json();
    assert_eq!(jq3["permanent"], json!(true), "面板锁定至重置=permanent");
    let locked_login = app
        .post(
            "/api/_/login",
            &login_body("admin", "rightpass123", None),
            "10.0.9.10",
        )
        .await;
    assert_eq!(
        locked_login.status, 423,
        "永久锁内即便口令正确也拒（须解锁）"
    );
    // 面板口令解锁 permanent 锁（自助恢复路径）
    let clear2 = app
        .post_authorized(
            "/api/nexbea/security/lockout/clear",
            &json!({"username": "admin", "password": "rightpass123"}).to_string(),
            &token,
            "127.0.0.1",
        )
        .await;
    assert_eq!(clear2.status, 200);
    assert_eq!(app.admin_row("admin").await.locked_until_ms, None);
}
