//! TOTP 生命周期 + 登录二次因子（§7.2 参数表 #9/#10；T8-⑦ 的完整面）。
//!
//! - setup ⇒ secret 一屏（base32+otpauth）+ 待启用态；enable 校验当前码 ⇒ 启用；
//! - 启用后：登录必须带码；缺码/错码 ⇒ **与口令失败同构 401**（body 字节相等，
//!   不泄露二次因子存在性），login_attempts outcome=totp_fail；
//! - 连错 3 ⇒ 423 + Retry-After≈10min（参数表 #10），锁定期内尝试一致 423，
//!   期满动态码登录恢复；
//! - 恢复码：SHA-256 入库、单次消费（recovery_used 痕迹）；reissue 作废旧组；
//! - disable 口令复核（错口令 401）；拆除后无码登录恢复；
//! - setup 重跑（已启用）⇒ 409。
//!
//! 全构建特性（v1/v2/platform 同跑）。IP 维度注意：TOTP 失败同样推进 IP 爆破
//! 位（防御面等价），测试用递增源 IP 避开 captcha 门干扰（该门由 T8 专测）。

mod common;

use base64::Engine as _;
use common::TestApp;
use nexbea::security::totp::TotpVault;
use nexbea::security::Clock as _;
use totp_rs::Secret;

async fn stack() -> (TestApp, String) {
    let app = TestApp::new().await;
    let uid = app.seed_admin("root", "Sup3rSecret!pw").await;
    let user = app.admin_row("root").await;
    let tok = app.token_for(&uid, &user.username, user.token_epoch);
    (app, tok)
}

/// TestStack 的测试 master_key（= [5u8;32]，app.rs TestStack 装配同源）。
fn test_vault() -> TotpVault {
    TotpVault::from_b64(&base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        [5u8; 32],
    ))
    .unwrap()
}

fn code_for(b32: &str, now_ms: i64) -> String {
    let v = test_vault();
    let secret = Secret::try_from_base32(b32).unwrap();
    v.code(&secret, (now_ms.max(0) / 1000) as u64).unwrap()
}

async fn login(app: &TestApp, ip: &str, code: Option<&str>, pw: Option<&str>) -> common::Resp {
    login_cap(app, ip, code, pw, None).await
}

async fn login_cap(
    app: &TestApp,
    ip: &str,
    code: Option<&str>,
    pw: Option<&str>,
    cap: Option<(&str, &str)>,
) -> common::Resp {
    let mut j = serde_json::json!({
        "username": "root",
        "password": pw.unwrap_or("Sup3rSecret!pw"),
        "totp_code": code,
    });
    if let Some((id, text)) = cap {
        j["captcha_id"] = serde_json::json!(id);
        j["captcha_text"] = serde_json::json!(text);
    }
    app.post("/api/_/login", &j.to_string(), ip).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn totp_lifecycle_login_gate_streak_lock_and_recovery() {
    let (app, tok) = stack().await;
    let now = app.clock.now_ms();

    // —— setup：secret 一屏 + 待启用 ——
    let r = app
        .post_authorized("/api/nexbea/security/totp/setup", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "setup: {}", r.body_str());
    let b32 = r.json()["secret_base32"].as_str().unwrap().to_string();
    assert!(r.json()["otpauth_url"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/"));

    // 未启用 ⇒ 无码登录仍畅通（enabled=0 整段跳过）
    assert_eq!(login(&app, "127.0.0.3", None, None).await.status, 200);

    // —— enable：错码 400，当前码 200 ——
    let bad = serde_json::json!({"code": "123456"}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/totp/enable", &bad, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 400, "错码不得启用");
    let good = serde_json::json!({"code": code_for(&b32, app.clock.now_ms())}).to_string();
    let r = app
        .post_authorized("/api/nexbea/security/totp/enable", &good, &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200, "enable: {}", r.body_str());
    app.wait_for_audit_count("totp_enable", 1).await;

    // 已启用 ⇒ setup 重跑 409
    let r = app
        .post_authorized("/api/nexbea/security/totp/setup", "{}", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 409);

    // —— 登录门：缺码/错码 = 口令失败同构 401 ——
    let pw_fail = login(&app, "127.0.0.10", Some("000000"), Some("wrong-pw")).await;
    assert_eq!(pw_fail.status, 401);
    let no_code = login(&app, "127.0.0.11", None, None).await;
    assert_eq!(no_code.status, 401, "启用后缺码=401");
    assert_eq!(
        no_code.body, pw_fail.body,
        "§7.2 同构：401 body 字节相等（不泄露二次因子存在性）"
    );
    let wrong = login(&app, "127.0.0.12", Some("000000"), None).await;
    assert_eq!(wrong.status, 401);
    assert_eq!(wrong.body, pw_fail.body);

    // —— 连错 3 ⇒ 10min 锁（#10）——第 1 次(缺码)+第 2 次(错码) 已计 2
    let r = login(&app, "127.0.0.13", Some("000001"), None).await;
    assert_eq!(r.status, 423, "第 3 连错 ⇒ 锁定: {}", r.body_str());
    let ra = r
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .map(|(_, v)| v.parse::<i64>().unwrap_or_default())
        .unwrap_or_default();
    assert!(ra > 550 && ra <= 600, "10min 锁 Retry-After={ra}");
    // 锁定期内：换 IP 也一律 423（同口令锁定方言）
    assert_eq!(
        login(&app, "127.0.0.14", Some(&code_for(&b32, now)), None)
            .await
            .status,
        423
    );
    let fails = app.audit_count("totp_fail").await;
    assert!(fails >= 3, "每次 TOTP 失败一条 totp_fail 审计: {fails}");

    // —— 期满恢复：正确码登录 200；±1 窗内旧码可用（同 step）——
    // （TOTP 锁定经 on_failure 计过 1 次密码失败 ⇒ failed_count=2 触发验证码
    // 门=T8 既有防爆破语义；带码登录成功即销毁全部计数位）
    app.clock.advance_ms(601_000);
    let code = code_for(&b32, app.clock.now_ms());
    let (cid, ctext) = app.issue_captcha();
    let r = login_cap(&app, "127.0.0.20", Some(&code), None, Some((&cid, &ctext))).await;
    assert_eq!(r.status, 200, "解锁+正确码: {}", r.body_str());
    assert!(r.json().get("token").is_some());
    // 同一 step 内重放登录（多设备场景）——库不禁止（RFC 单次消费=调用方策略，
    // 规格未要求 step 记忆），如实记录现状行为。
    assert_eq!(
        login(&app, "127.0.0.21", Some(&code), None).await.status,
        200
    );

    // —— 恢复码：3 步之后动态码失效 ⇒ recovery_used 登录；单次消费 ——
    app.clock.advance_ms(120_000);
    let r = app
        .get_authorized("/api/nexbea/security/totp/recovery", &tok, "127.0.0.2")
        .await;
    assert_eq!(r.status, 200);
    let codes: Vec<String> = r.json()["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(codes.len(), 10);
    let r = login(&app, "127.0.0.22", Some(&codes[0]), None).await;
    assert_eq!(r.status, 200, "恢复码登录: {}", r.body_str());
    // 单次消费：重放同一恢复码 ⇒ 同构 401
    let r = login(&app, "127.0.0.23", Some(&codes[0]), None).await;
    assert_eq!(r.status, 401, "恢复码必须单次消费");
    // 痕迹表口径：recovery_used 与 totp_fail 分账
    let attempts = app.attempts().await;
    assert!(
        attempts
            .iter()
            .any(|(_, u, _, o)| u == "root" && o == "recovery_used"),
        "login_attempts 应有 recovery_used: {attempts:?}"
    );
    // 重发作废旧组：拿新组后旧 codes[1] 必失效
    let r = app
        .get_authorized("/api/nexbea/security/totp/recovery", &tok, "127.0.0.2")
        .await;
    let codes2: Vec<String> = r.json()["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_ne!(codes2[1], codes[1]);
    let r = login(&app, "127.0.0.24", Some(&codes[1]), None).await;
    assert_eq!(r.status, 401, "reissue 后旧码作废");
    let r = login(&app, "127.0.0.25", Some(&codes2[1]), None).await;
    assert_eq!(r.status, 200);

    // —— disable：错口令 401；对口令 200；之后无码登录恢复 ——
    let wrong = serde_json::json!({"password": "nope"}).to_string();
    let r = app
        .post_authorized(
            "/api/nexbea/security/totp/disable",
            &wrong,
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 401, "disable 必须口令复核");
    let right = serde_json::json!({"password": "Sup3rSecret!pw"}).to_string();
    let r = app
        .post_authorized(
            "/api/nexbea/security/totp/disable",
            &right,
            &tok,
            "127.0.0.2",
        )
        .await;
    assert_eq!(r.status, 200, "disable: {}", r.body_str());
    app.wait_for_audit_count("totp_disable", 1).await;
    assert_eq!(
        login(&app, "127.0.0.26", None, None).await.status,
        200,
        "拆除后无码登录恢复"
    );
}

/// 生命周期端点在未配置 master_key 时的诚实 503（TestStack 默认已配 vault；
/// 用直连 router 无法拆 vault ⇒ 以「无 vault ⇒ 503」的单元断言替代 +
/// 装配面核对：AppState.totp_vault 类型面）。
#[test]
fn vault_rejects_bad_master_key_shapes() {
    // 非 base64 / 长度≠32 ⇒ None（app.rs 装配 warn 后 TOTP 端点 503）
    assert!(TotpVault::from_b64("not base64!!").is_err());
    assert!(
        TotpVault::from_b64(&base64::engine::general_purpose::STANDARD.encode([1u8; 16])).is_err()
    );
    assert!(
        TotpVault::from_b64(&base64::engine::general_purpose::STANDARD.encode([1u8; 32])).is_ok()
    );
}
