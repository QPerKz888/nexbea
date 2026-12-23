//! 认证面（§7.2–§7.4）：`POST /api/_/login`、`GET /api/_/captcha`、JWT 验证中间件、
//! logout / changepassword。
//!
//! 反枚举与状态码裁决（§7.4 / D2）：
//! - 用户名错 / 密码错 / captcha 缺失或错（未锁定时）⇒ **同构 401**，body 字节相等；
//! - 每 IP 桶溢出 ⇒ 429 + Retry-After；账号锁定 ⇒ 423 + Retry-After（两分支 body
//!   均为纯文本 message，不含「因何」细节）。

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{AuditEvent, EventType, ResultKind};
use crate::db::query::{login as qlogin, users as qusers};
use crate::security::argon;
use crate::security::bans;
use crate::security::jwt::RENEW_HEADER;
use crate::security::lockout::{self, GlobalGateEvent, LockoutParams};
use crate::web::error::{ApiError, ApiResult};
use crate::web::state::AppState;

/// §7.4 同构 401 的固定字节体（三条路径共用同一常量，杜绝任何字节差异）。
pub const INVALID_CREDENTIALS_BODY: &[u8] = br#"{"message":"invalid credentials"}"#;

/// §7.2 验证码门双键阈值（参数表 #7）。
pub const CAPTCHA_STREAK_THRESHOLD: i64 = 2;

pub fn invalid_credentials_response() -> Response {
    let mut resp = Response::new(Body::from(INVALID_CREDENTIALS_BODY));
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// 已认证主体（挂到 request extensions；handler 用 `Extension<AuthedUser>` 取）。
#[derive(Debug, Clone)]
pub struct AuthedUser {
    pub uid: String,
    pub username: String,
    pub role: String,
    pub epoch: i64,
}

/// 续期槽（§7.3：剩余 <5min 且空闲/绝对均有效 ⇒ `X-Access-Token`）。
#[derive(Default, Clone)]
pub struct RenewSlot(pub std::sync::Arc<std::sync::Mutex<Option<String>>>);

// ——————————————————————————————— 请求源解析 ———————————————————————————————

fn peer_addr(req: &Request) -> Option<SocketAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
}

fn peer_ip_str(req: &Request) -> String {
    peer_addr(req)
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn user_agent(req: &Request) -> Option<String> {
    req.headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

// ——————————————————————————————— POST /api/_/login ———————————————————————————————

#[derive(Debug, Deserialize)]
pub struct LoginReq {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub captcha_id: Option<String>,
    #[serde(default)]
    pub captcha_text: Option<String>,
    #[serde(default)]
    pub totp_code: Option<String>,
}

pub async fn login(State(st): State<AppState>, req: Request) -> ApiResult<Response> {
    let interaction_id = uuid::Uuid::now_v7().to_string();
    let now = st.now_ms();
    let peer = peer_addr(&req);
    let ip = peer_ip_str(&req);
    let ip_addr: Option<IpAddr> = peer.map(|a| a.ip());
    let ua = user_agent(&req);

    // —— §7.2-④ 登录来源白名单（先于一切状态处理；不消耗口令校验，Argon2 计时不暴露）——
    if !st.login_allow_cidrs.is_empty() {
        let allowed = ip_addr.is_some_and(|ip| {
            st.login_allow_cidrs
                .iter()
                .any(|n| ipnet::IpNet::contains(n, &ip))
        });
        if !allowed {
            let mut emit = true;
            {
                let mut dedup = st.allowlist_audit_dedup.lock().unwrap();
                if let Some(last) = dedup.get(&ip) {
                    if now - last < 10 * 60 * 1000 {
                        emit = false; // 去重聚合（10min/源）
                    }
                }
                if emit {
                    dedup.insert(ip.clone(), now);
                }
            }
            if emit {
                let mut e = AuditEvent::new(
                    now,
                    interaction_id.clone(),
                    EventType::LoginDeniedByAllowlist,
                    ResultKind::Denied,
                );
                e.source_ip = Some(ip.clone());
                e.user_agent = ua.clone();
                e.reason = Some("not_in_login_allow_cidrs".into());
                e.http_status = Some(403);
                st.audit.emit(e).await;
            }
            return Err(ApiError::forbidden("login denied"));
        }
    }

    // —— 参数表 #5 每 IP 令牌桶（governor；先于 Argon2 防算力海）——
    if let Err(deny) = st.login_gate.check(&ip) {
        let mut e = AuditEvent::new(
            now,
            interaction_id.clone(),
            EventType::LoginFail,
            ResultKind::Denied,
        );
        e.source_ip = Some(ip.clone());
        e.user_agent = ua.clone();
        e.reason = Some("bucket_denied".into());
        e.http_status = Some(429);
        st.audit.emit(e).await;
        return Err(ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            deny.retry_after_secs,
        ));
    }

    // —— §7.2-② 同源 IP login_burst 软封命中 → 拒 ——
    let softbanned = st
        .db
        .send({
            let ip = ip.clone();
            move |conn| bans::login_burst_active(conn, &ip, now)
        })
        .await
        .map_err(ApiError::internal)?;
    if softbanned {
        qlogin_row(
            &st,
            &interaction_id,
            "",
            &ip,
            qlogin::Outcome::BucketDenied,
            false,
            ua.clone(),
        )
        .await?;
        return Err(ApiError::forbidden("too many failed logins"));
    }

    // —— 请求体 ——
    let bytes = axum::body::to_bytes(req.into_body(), 64 * 1024)
        .await
        .map_err(|_| ApiError::bad("invalid request"))?;
    let body: LoginReq =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad("invalid request"))?;

    // —— 全局验证码升级门评估（§7.2-③；解除可能发生在无新失败时）——
    evaluate_global_gate(&st, now).await?;

    // —— 账号态：锁定期内不回显差异（423）；验证码双键判定 ——
    let user = st
        .db
        .send({
            let uname = body.username.clone();
            move |conn| qusers::find_by_username(conn, &uname)
        })
        .await
        .map_err(ApiError::internal)?;

    let mut user_state = user
        .as_ref()
        .map(|u| lockout::UserLockState {
            failed_count: u.failed_count,
            window_started_at_ms: u.window_started_at_ms,
            lock_generation: u.lock_generation,
            locked_until_ms: u.locked_until_ms,
        })
        .unwrap_or_default();

    if user
        .as_ref()
        .is_some_and(|_| lockout::is_locked(&user_state, now))
    {
        let secs = lockout::retry_after_secs(&user_state, now).max(1) as u64;
        qlogin_row(
            &st,
            &interaction_id,
            &body.username,
            &ip,
            qlogin::Outcome::Locked,
            false,
            ua.clone(),
        )
        .await?;
        // 锁定期内的尝试不新增 login_fail 审计流水（防日志灌爆；痕迹在 login_attempts 表）。
        return Err(ApiError::with_retry(
            StatusCode::LOCKED,
            "account locked",
            secs,
        ));
    }

    let ip_streak = st
        .db
        .send({
            let ip = ip.clone();
            move |conn| qlogin::ip_streak(conn, &ip)
        })
        .await
        .map_err(ApiError::internal)?;
    let global_engaged = st.global_captcha.lock().unwrap().is_engaged();
    let captcha_required = global_engaged
        || user_state.failed_count >= CAPTCHA_STREAK_THRESHOLD
        || ip_streak >= CAPTCHA_STREAK_THRESHOLD;

    // —— 验证码门（参数表 #7/#8；单次消费）——
    if captcha_required {
        let pass = match (body.captcha_id.as_deref(), body.captcha_text.as_deref()) {
            (Some(id), Some(text)) => st.captcha.verify(id, text),
            _ => false,
        };
        if !pass {
            let outcome = if body.captcha_id.is_none() || body.captcha_text.is_none() {
                qlogin::Outcome::CaptchaMissing
            } else {
                qlogin::Outcome::CaptchaFail
            };
            // 验证码缺失/错误：IP 位推进（换 IP 无效——账号位独立成立，T8-⑧）
            bump_ip_streak(&st, &ip, now).await?;
            qlogin_row(
                &st,
                &interaction_id,
                &body.username,
                &ip,
                outcome,
                true,
                ua.clone(),
            )
            .await?;
            let mut e = AuditEvent::new(
                now,
                interaction_id.clone(),
                EventType::LoginFail,
                ResultKind::Fail,
            );
            e.source_ip = Some(ip.clone());
            e.user_agent = ua.clone();
            e.reason = Some(
                match outcome {
                    qlogin::Outcome::CaptchaMissing => "captcha_missing",
                    _ => "captcha_fail",
                }
                .into(),
            );
            e.http_status = Some(401);
            st.audit.emit(e).await;
            // §7.2-② 窗口失败含验证码失败（outcome 集合口径），burst 判定同点执行
            apply_login_burst(&st, &interaction_id, &ip, now).await?;
            return Ok(invalid_credentials_response());
        }
    }

    // —— 凭据校验（未知用户走 dummy 等价工作，计时不泄露存在性）——
    let cred_ok = match &user {
        Some(u) => argon::verify_password(&u.password_hash, &body.password),
        None => {
            argon::dummy_verify(&body.password);
            false
        }
    };

    if !cred_ok {
        let outcome = if user.is_none() {
            qlogin::Outcome::UnknownUser
        } else {
            qlogin::Outcome::PasswordFail
        };
        bump_ip_streak(&st, &ip, now).await?;
        qlogin_row(
            &st,
            &interaction_id,
            &body.username,
            &ip,
            outcome,
            captcha_required,
            ua.clone(),
        )
        .await?;
        // 全局失败速率滑窗推进（§7.2-③；未知用户/密码错/验证码错同池计数——
        // 面板级速率是防御对象，与账号存在性无关）
        note_failure_global(&st, now).await?;

        apply_login_burst(&st, &interaction_id, &ip, now).await?;

        // 账号侧锁定状态机（仅对存在用户推进；未知用户不建账号态）
        if let Some(u) = &user {
            let p = LockoutParams::default();
            let t = lockout::on_failure(&user_state, now, &p);
            user_state = t.state.clone();
            let ws = qusers::LockStateWrite {
                failed_count: user_state.failed_count,
                window_started_at_ms: user_state.window_started_at_ms,
                lock_generation: user_state.lock_generation,
                locked_until_ms: user_state.locked_until_ms,
            };
            let uid = u.id.clone();
            st.db
                .send(move |conn| qusers::write_lock_state(conn, &uid, &ws))
                .await
                .map_err(ApiError::internal)?;

            // 验证码升级提示（参数表 #7/#8）：账号侧连败**恰好跨过**阈值当刻
            // 发一次（后续失败 failed_count>阈值不再重复）——§7.6 事件全集
            // 的 captcha_required 产线路径（面板爆破痕迹页消费）。
            if user_state.failed_count == CAPTCHA_STREAK_THRESHOLD {
                let mut ce = AuditEvent::new(
                    now,
                    interaction_id.clone(),
                    EventType::CaptchaRequired,
                    ResultKind::Deferred,
                );
                ce.actor_id = Some(u.id.clone());
                ce.actor_name = Some(u.username.clone());
                ce.source_ip = Some(ip.clone());
                ce.user_agent = ua.clone();
                ce.reason = Some("account_streak_threshold".into());
                st.audit.emit(ce).await;
            }

            if let Some(entered) = &t.entered_lock {
                let mut e = AuditEvent::new(
                    now,
                    interaction_id.clone(),
                    EventType::LockoutCreated,
                    ResultKind::Fail,
                );
                e.actor_id = Some(u.id.clone());
                e.actor_name = Some(u.username.clone());
                e.source_ip = Some(ip.clone());
                e.user_agent = ua.clone();
                e.diff_after = Some(
                    serde_json::json!({
                        "generation": entered.generation, "until": entered.until_ms, "via": "auto"
                    })
                    .to_string(),
                );
                e.http_status = Some(423);
                st.audit.emit(e).await;
                if entered.capped {
                    emit_lockout_capped_dedup(&st, now, u).await?;
                }
                // 本次失败即进锁 → 423（T8-②）
                emit_login_fail(
                    &st,
                    &interaction_id,
                    &ip,
                    &ua,
                    "password_fail",
                    423,
                    Some(u),
                )
                .await;
                let secs = ((entered.until_ms - now) / 1000).max(1) as u64;
                return Err(ApiError::with_retry(
                    StatusCode::LOCKED,
                    "account locked",
                    secs,
                ));
            }
        }
        emit_login_fail(
            &st,
            &interaction_id,
            &ip,
            &ua,
            match outcome {
                qlogin::Outcome::UnknownUser => "unknown_user",
                _ => "password_fail",
            },
            401,
            user.as_ref(),
        )
        .await;
        return Ok(invalid_credentials_response());
    }

    // —— 成功路径 ——
    let u = user.clone().expect("cred_ok ⇒ 用户存在");

    // —— TOTP 二次因子（§7.2 参数表 #9/#10；totp_enabled=0 ⇒ 整段跳过=
    // M1–M3 登录路径字节等价）。失败的面防御动作与密码失败**同构**
    // （IP 位/全局滑窗/burst/同构 401），仅痕迹表 outcome=totp_fail 分账。——
    let mut used_recovery = false;
    let tr = st
        .db
        .send({
            let uid = u.id.clone();
            move |conn| qusers::totp_row(conn, &uid)
        })
        .await
        .map_err(ApiError::internal)?;
    if tr.as_ref().is_some_and(|t| t.enabled == 1) {
        let t = tr.clone().unwrap();
        let input = body
            .totp_code
            .as_deref()
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        // ① 恢复码（SHA-256 表、单次消费）
        if !input.is_empty() {
            if let Some(newset) =
                crate::security::totp::take_recovery_code(t.recovery.as_deref(), &input)
            {
                let uid = u.id.clone();
                let keep = newset.unwrap_or_default();
                st.db
                    .send(move |conn| qusers::set_recovery_codes(conn, &uid, &keep))
                    .await
                    .map_err(ApiError::internal)?;
                used_recovery = true;
            }
        }
        // ② 动态码（±1 窗；时间源=注入 Clock ⇒ 测试可用虚拟时钟钉死窗口）
        if !used_recovery {
            let ok = match (&st.totp_vault, t.secret_enc.as_deref()) {
                (Some(v), Some(enc)) => v
                    .decrypt_secret(enc)
                    .map(|s| v.verify(&s, &input, (now.max(0) / 1000) as u64))
                    .unwrap_or(false),
                _ => false,
            };
            if ok && !input.is_empty() {
                if t.failed_streak != 0 {
                    let uid = u.id.clone();
                    st.db
                        .send(move |conn| qusers::set_totp_streak(conn, &uid, 0))
                        .await
                        .map_err(ApiError::internal)?;
                }
            } else {
                let ns = t.failed_streak + 1;
                let uid = u.id.clone();
                st.db
                    .send(move |conn| qusers::set_totp_streak(conn, &uid, ns))
                    .await
                    .map_err(ApiError::internal)?;
                bump_ip_streak(&st, &ip, now).await?;
                qlogin_row(
                    &st,
                    &interaction_id,
                    &u.username,
                    &ip,
                    qlogin::Outcome::TotpFail,
                    captcha_required,
                    ua.clone(),
                )
                .await?;
                note_failure_global(&st, now).await?;
                apply_login_burst(&st, &interaction_id, &ip, now).await?;
                let mut e = AuditEvent::new(
                    now,
                    interaction_id.clone(),
                    EventType::TotpFail,
                    ResultKind::Fail,
                );
                e.actor_id = Some(u.id.clone());
                e.actor_name = Some(u.username.clone());
                e.source_ip = Some(ip.clone());
                e.user_agent = ua.clone();
                e.reason = Some(if input.is_empty() {
                    "totp_missing".into()
                } else {
                    "totp_fail".into()
                });
                e.http_status = Some(if ns >= crate::security::totp::TOTP_FAIL_STREAK_LIMIT {
                    423
                } else {
                    401
                });
                st.audit.emit(e).await;
                // 参数表 #10：连错 3 ⇒ 计 1 次密码失败 + 锁 10min（密码态
                // 机同步推一格；已有更长自动锁取更长窗——永不缩短锁定）。
                if ns >= crate::security::totp::TOTP_FAIL_STREAK_LIMIT {
                    let uid = u.id.clone();
                    st.db
                        .send(move |conn| qusers::set_totp_streak(conn, &uid, 0))
                        .await
                        .map_err(ApiError::internal)?;
                    let p = LockoutParams::default();
                    let t2 = lockout::on_failure(&user_state, now, &p);
                    let mut ls = t2.state.clone();
                    ls.locked_until_ms = Some(
                        (now + crate::security::totp::TOTP_FAIL_LOCK_MS)
                            .max(ls.locked_until_ms.unwrap_or(0)),
                    );
                    if ls.locked_until_ms.is_some() && !lockout::is_locked(&t2.state, now) {
                        ls.lock_generation += 1;
                    }
                    let ws = qusers::LockStateWrite {
                        failed_count: ls.failed_count,
                        window_started_at_ms: ls.window_started_at_ms,
                        lock_generation: ls.lock_generation,
                        locked_until_ms: ls.locked_until_ms,
                    };
                    let uid = u.id.clone();
                    st.db
                        .send(move |conn| qusers::write_lock_state(conn, &uid, &ws))
                        .await
                        .map_err(ApiError::internal)?;
                    let mut le = AuditEvent::new(
                        now,
                        interaction_id.clone(),
                        EventType::LockoutCreated,
                        ResultKind::Fail,
                    );
                    le.actor_id = Some(u.id.clone());
                    le.actor_name = Some(u.username.clone());
                    le.source_ip = Some(ip.clone());
                    le.user_agent = ua.clone();
                    le.diff_after = Some(
                        serde_json::json!({
                            "generation": ls.lock_generation,
                            "until": ls.locked_until_ms,
                            "via": "totp_streak"
                        })
                        .to_string(),
                    );
                    le.http_status = Some(423);
                    st.audit.emit(le).await;
                    emit_login_fail(&st, &interaction_id, &ip, &ua, "totp_fail", 423, Some(&u))
                        .await;
                    let secs =
                        ((ls.locked_until_ms.unwrap_or(now + 600_000) - now) / 1000).max(1) as u64;
                    return Err(ApiError::with_retry(
                        StatusCode::LOCKED,
                        "account locked",
                        secs,
                    ));
                }
                emit_login_fail(&st, &interaction_id, &ip, &ua, "totp_fail", 401, Some(&u)).await;
                return Ok(invalid_credentials_response());
            }
        }
    }

    let token = st
        .jwt
        .issue(&u.id, &u.username, &u.role, u.token_epoch, now)
        .map_err(ApiError::internal)?;

    let uid = u.id.clone();
    st.db
        .send(move |conn| {
            qusers::reset_login_counters(conn, &uid)?;
            Ok(())
        })
        .await
        .map_err(ApiError::internal)?;
    // 账号位+IP 位销毁（§7.2-①）
    let ip2 = ip.clone();
    st.db
        .send(move |conn| qlogin::clear_ip_bucket(conn, &ip2))
        .await
        .map_err(ApiError::internal)?;
    st.idle_sessions.lock().unwrap().insert(u.id.clone(), now);
    qlogin_row(
        &st,
        &interaction_id,
        &u.username,
        &ip,
        if used_recovery {
            qlogin::Outcome::RecoveryUsed
        } else {
            qlogin::Outcome::Success
        },
        captcha_required,
        ua.clone(),
    )
    .await?;

    let mut e = AuditEvent::new(
        now,
        interaction_id.clone(),
        EventType::LoginSuccess,
        ResultKind::Success,
    );
    e.actor_id = Some(u.id.clone());
    e.actor_name = Some(u.username.clone());
    e.source_ip = Some(ip.clone());
    e.user_agent = ua.clone();
    if used_recovery {
        e.reason = Some("recovery_used".into());
    }
    e.http_status = Some(200);
    st.audit.emit(e).await;

    // 登录成功不改变全局门（解除仅由速率衰减驱动，§7.2-③）。
    Ok(Json(json!({ "token": token, "renew_hint": RENEW_HEADER })).into_response())
}

async fn emit_login_fail(
    st: &AppState,
    interaction_id: &str,
    ip: &str,
    ua: &Option<String>,
    reason: &str,
    status: i32,
    user: Option<&crate::models::user::NexUser>,
) {
    let mut e = AuditEvent::new(
        st.now_ms(),
        interaction_id.to_string(),
        EventType::LoginFail,
        ResultKind::Fail,
    );
    e.source_ip = Some(ip.to_string());
    e.user_agent = ua.clone();
    e.reason = Some(reason.to_string());
    e.http_status = Some(status);
    if let Some(u) = user {
        e.actor_id = Some(u.id.clone());
        e.actor_name = Some(u.username.clone());
    }
    st.audit.emit(e).await;
}

async fn emit_lockout_capped_dedup(
    st: &AppState,
    now: i64,
    u: &crate::models::user::NexUser,
) -> ApiResult<()> {
    let mut emit = true;
    {
        let mut dedup = st.lockout_capped_dedup.lock().unwrap();
        if let Some(last) = dedup.get(&u.id) {
            if now - last < 3_600_000 {
                emit = false; // 每小时至多一条（§7.2）
            }
        }
        if emit {
            dedup.insert(u.id.clone(), now);
        }
    }
    if emit {
        let mut e = AuditEvent::new(
            now,
            uuid::Uuid::now_v7().to_string(),
            EventType::LockoutCapped,
            ResultKind::Fail,
        );
        e.actor_id = Some(u.id.clone());
        e.actor_name = Some(u.username.clone());
        e.diff_after = Some(json!({ "generation": u.lock_generation, "capped": true }).to_string());
        st.audit.emit(e).await;
    }
    Ok(())
}

/// §7.2-②：同源 IP 15min 窗口失败 ≥5 ⇒ bans(ip, kind=auto, reason=login_burst, 15min)。
/// 凭据失败与验证码失败两条路径共用（T8-⑨ 口径 = login_attempts 失败 outcome 集合）。
async fn apply_login_burst(
    st: &AppState,
    interaction_id: &str,
    ip: &str,
    now: i64,
) -> ApiResult<()> {
    let ip2 = ip.to_string();
    let newly = st
        .db
        .send(move |conn| bans::maybe_apply_login_burst(conn, &ip2, now))
        .await
        .map_err(ApiError::internal)?;
    if newly {
        let mut e = AuditEvent::new(
            now,
            interaction_id.to_string(),
            EventType::BanAdd,
            ResultKind::Success,
        );
        e.source_ip = Some(ip.to_string());
        e.target_type = Some("ip".into());
        e.target_id = Some(ip.to_string());
        e.reason = Some("login_burst".into());
        st.audit.emit(e).await;
    }
    Ok(())
}

async fn bump_ip_streak(st: &AppState, ip: &str, now: i64) -> ApiResult<()> {
    let ip2 = ip.to_string();
    st.db
        .send(move |conn| qlogin::bump_ip_streak(conn, &ip2, now).map(|_| ()))
        .await
        .map_err(ApiError::internal)?;
    Ok(())
}

async fn qlogin_row(
    st: &AppState,
    interaction_id: &str,
    username: &str,
    ip: &str,
    outcome: qlogin::Outcome,
    captcha_required: bool,
    ua: Option<String>,
) -> ApiResult<()> {
    let now = st.now_ms();
    let uname = username.to_string();
    let ip = ip.to_string();
    st.db
        .send(move |conn| {
            qlogin::insert_attempt(
                conn,
                now,
                &uname,
                &ip,
                outcome,
                captcha_required,
                ua.as_deref(),
            )
        })
        .await
        .map_err(ApiError::internal)?;
    let _ = interaction_id; // interaction_id 进审计事件；attempts 表无该列（V10 列集）
    Ok(())
}

async fn note_failure_global(st: &AppState, now: i64) -> ApiResult<()> {
    let evt = {
        let mut g = st.global_captcha.lock().unwrap();
        g.record_failure(now, &Default::default())
    };
    emit_global_evt(st, now, evt).await
}

async fn evaluate_global_gate(st: &AppState, now: i64) -> ApiResult<()> {
    let evt = {
        let mut g = st.global_captcha.lock().unwrap();
        g.evaluate(now, &Default::default())
    };
    emit_global_evt(st, now, evt).await
}

async fn emit_global_evt(st: &AppState, now: i64, evt: Option<GlobalGateEvent>) -> ApiResult<()> {
    let Some(evt) = evt else { return Ok(()) };
    let (ty, res) = match evt {
        GlobalGateEvent::Engaged => (EventType::LoginGlobalCaptchaEngaged, "≥60/min"),
        GlobalGateEvent::Disengaged => (EventType::LoginGlobalCaptchaDisengaged, "<30/min"),
    };
    let mut e = AuditEvent::new(now, uuid::Uuid::now_v7().to_string(), ty, res_result(evt));
    e.reason = Some(res.into());
    st.audit.emit(e).await;
    let _ = ty;
    Ok(())
}

fn res_result(evt: GlobalGateEvent) -> ResultKind {
    match evt {
        GlobalGateEvent::Engaged => ResultKind::Success,
        GlobalGateEvent::Disengaged => ResultKind::Success,
    }
}

// ——————————————————————————————— GET /api/_/captcha ———————————————————————————————

pub async fn captcha_get(State(st): State<AppState>, req: Request) -> ApiResult<Response> {
    // §7.2-④：白名单同样约束 captcha 面（拿到验证码 = 爆破前置）。
    if !st.login_allow_cidrs.is_empty() {
        let ip = peer_ip_str(&req);
        let allowed = peer_addr(&req).is_some_and(|a| {
            st.login_allow_cidrs
                .iter()
                .any(|n| ipnet::IpNet::contains(n, &a.ip()))
        });
        if !allowed {
            let mut e = AuditEvent::new(
                st.now_ms(),
                uuid::Uuid::now_v7().to_string(),
                EventType::LoginDeniedByAllowlist,
                ResultKind::Denied,
            );
            e.source_ip = Some(ip);
            e.target_id = Some("captcha".into());
            st.audit.emit(e).await;
            return Err(ApiError::forbidden("login denied"));
        }
    }
    let c = st.captcha.issue();
    let mut resp = Response::new(Body::from(c.png));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    resp.headers_mut().insert(
        "X-Captcha-Id",
        HeaderValue::from_str(&c.id).map_err(|_| ApiError::internal(anyhow::anyhow!("bad id")))?,
    );
    Ok(resp)
}

// ——————————————————————————————— JWT 验证层（§7.3） ———————————————————————————————

/// must_change_password=1 时除以下路径外一律 403 password_change_required（§7.1）。
const MUST_CHANGE_ALLOWED: &[&str] = &["/api/_/changepassword", "/api/_/logout"];

pub async fn require_auth(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let interaction_id = uuid::Uuid::now_v7().to_string();
    let now = st.now_ms();

    // 1. Bearer 提取（§7.2-#12 仅 Authorization: Bearer，与 axiosBlocker 兼容）
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.trim().to_string());
    let Some(token) = token else {
        return ApiError::unauthorized("unauthorized").into_response();
    };

    // 2. 签名 → exp → abs（§7.3 验证链前段）
    let Ok(claims) = st.jwt.verify(&token, now) else {
        return ApiError::unauthorized("unauthorized").into_response();
    };

    // 3. DB 比对 token_epoch（改密/登出/禁用 ⇒ 全量失效；弥补原版无吊销 docs §B6）
    let uid = claims.uid.clone();
    let db_user = st.db.send(move |conn| qusers::find_by_id(conn, &uid)).await;
    let user = match db_user {
        Ok(Some(u)) => u,
        Ok(None) => return ApiError::unauthorized("unauthorized").into_response(),
        Err(e) => return ApiError::internal(e).into_response(),
    };
    if user.token_epoch != claims.ep {
        let mut e = AuditEvent::new(
            now,
            interaction_id.clone(),
            EventType::JwtRevoked,
            ResultKind::Denied,
        );
        e.actor_id = Some(user.id.clone());
        e.actor_name = Some(user.username.clone());
        e.reason = Some("epoch_mismatch".into());
        e.http_status = Some(401);
        st.audit.emit(e).await;
        return ApiError::unauthorized("session revoked").into_response();
    }

    // 4. must_change_password 门（§7.1）
    if user.must_change_password == 1 && !MUST_CHANGE_ALLOWED.contains(&path.as_str()) {
        return ApiError::forbidden("password_change_required").into_response();
    }

    // 5. 空闲窗（§7.3：30min 无请求失效；滑动续期）
    {
        let mut idle = st.idle_sessions.lock().unwrap();
        if let Some(last) = idle.get(&user.id) {
            if now - last > crate::security::jwt::IDLE_TIMEOUT_SECS * 1000 {
                idle.remove(&user.id);
                return ApiError::unauthorized("session idle expired").into_response();
            }
        }
        idle.insert(user.id.clone(), now);
    }

    // 6. 续期（剩余 <5min ⇒ X-Access-Token）
    let slot = RenewSlot::default();
    if claims.exp - now / 1000 < crate::security::jwt::RENEW_THRESHOLD_SECS {
        if let Ok(new_token) =
            st.jwt
                .issue(&user.id, &user.username, &user.role, user.token_epoch, now)
        {
            *slot.0.lock().unwrap() = Some(new_token);
        }
    }

    // 7. 主体注入 + RoleGate（本期单管理员：仅 admin）
    if user.role != "admin" {
        return ApiError::forbidden("forbidden").into_response();
    }
    req.extensions_mut().insert(AuthedUser {
        uid: user.id.clone(),
        username: user.username.clone(),
        role: user.role.clone(),
        epoch: user.token_epoch,
    });
    req.extensions_mut().insert(slot.clone());

    let mut resp = next.run(req).await;

    if let Some(t) = slot.0.lock().unwrap().take() {
        if let Ok(v) = HeaderValue::from_str(&t) {
            resp.headers_mut().insert(RENEW_HEADER, v);
        }
    }
    let _ = interaction_id;
    resp
}

// ——————————————————————————————— logout / changepassword ———————————————————————————————

pub async fn logout(
    State(st): State<AppState>,
    axum::Extension(user): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let uid = user.uid.clone();
    st.db
        .send(move |conn| qusers::bump_token_epoch(conn, &uid).map(|_| ()))
        .await
        .map_err(ApiError::internal)?;
    st.idle_sessions.lock().unwrap().remove(&user.uid);
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::Logout,
        ResultKind::Success,
    );
    e.actor_id = Some(user.uid.clone());
    e.actor_name = Some(user.username.clone());
    st.audit.emit(e).await;
    Ok(Json(json!({ "message": "ok" })))
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    #[serde(default)]
    pub old_password: String,
    #[serde(default)]
    pub new_password: String,
}

/// `POST /api/_/changepassword`（参数表 #13 每用户 5/min；首启强制走本路由）。
pub async fn changepassword(
    State(st): State<AppState>,
    axum::Extension(user): axum::Extension<AuthedUser>,
    body: crate::web::payload::JsonBody<ChangePasswordReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let crate::web::payload::JsonBody(body) = body;
    if let Err(deny) = st.changepw_gate.check(&user.uid) {
        return Err(ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            deny.retry_after_secs,
        ));
    }
    argon::validate_password_len(&body.new_password).map_err(ApiError::bad)?;

    let uid = user.uid.clone();
    let (ok, hash_new) = st
        .db
        .send(move |conn| {
            let u = qusers::find_by_id(conn, &uid)?.ok_or_else(|| anyhow::anyhow!("user gone"))?;
            let ok = argon::verify_password(&u.password_hash, &body.old_password);
            Ok((ok, u.password_hash))
        })
        .await
        .map_err(ApiError::internal)?;
    let _ = hash_new;
    if !ok {
        return Err(ApiError::unauthorized("invalid credentials"));
    }
    let new_hash = argon::hash_password(&body.new_password).map_err(ApiError::internal)?;
    let uid = user.uid.clone();
    st.db
        .send(move |conn| {
            qusers::set_password(conn, &uid, &new_hash)?;
            qusers::bump_token_epoch(conn, &uid).map(|_| ())
        })
        .await
        .map_err(ApiError::internal)?;
    st.idle_sessions.lock().unwrap().remove(&user.uid); // 旧 token 全失效（epoch+1）
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::PasswordChanged,
        ResultKind::Success,
    );
    e.actor_id = Some(user.uid.clone());
    e.actor_name = Some(user.username.clone());
    e.diff_after = Some(crate::audit::diff::redacted_json(
        &json!({ "password": "changed" }),
    ));
    st.audit.emit(e).await;
    Ok(Json(json!({ "message": "ok" })))
}

/// 登录/认证路由（公开段；§8.2 保名）。
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/api/_/login", axum::routing::post(login))
        .route("/api/_/captcha", axum::routing::get(captcha_get))
        .route("/api/ping", axum::routing::get(super::api::system::ping))
}
