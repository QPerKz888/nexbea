//! 安全面（§8.3 security 组，M3.3 交付：审计查询/CSV 导出/爆破痕迹/防爆破参数/封禁管理）。
//!
//! 全部只读或显式管理员写操作（ban_add/ban_remove 进审计，§7.6）；TOTP 生命周期=M4。
//! 参数表端点是 §7.2 单点定义的只读投影——前端不复制常量。

use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::{types::Value as SqlValue, Connection};
use serde::Deserialize;
use serde_json::json;

use crate::audit::export::{row_to_csv, BOM, CSV_HEADER};
use crate::audit::{AuditEvent, EventType, ResultKind};
use crate::db::query::{bans as qbans, login as qlogin};
use crate::models::audit::AuditRow;
use crate::security::argon;
use crate::security::captcha::CAPTCHA_TTL_MS;
use crate::security::jwt;
use crate::security::lockout::{GlobalCaptchaParams, LockoutParams};
use crate::security::ratelimit;
use crate::web::auth::AuthedUser;
use crate::web::error::{ApiError, ApiResult};
use crate::web::payload::JsonBody;
use crate::web::state::AppState;

// ——————————————————————————————— 审计查询/导出 ———————————————————————————————

#[derive(Debug, Default, Clone, Deserialize)]
pub struct AuditQuery {
    #[serde(default)]
    pub from: Option<i64>,
    #[serde(default)]
    pub to: Option<i64>,
    #[serde(default)]
    pub event: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    /// 游标 = id_gt（§8.1-4：audit 用游标分页）。
    #[serde(default)]
    pub cursor: Option<i64>,
    /// 反向游标 = id_lt + 按 id 倒序（面板“最新一页起、向更早翻页”的 UI 形态；
    /// 与 cursor 正序语义并存，§8.1 契约不冲突——同一 WHERE 面）。
    #[serde(default)]
    pub before: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

const AUDIT_SELECT: &str = "SELECT id, ts_ms, interaction_id, actor_id, actor_name, source_ip, \
     source_port, user_agent, event_type, target_type, target_id, diff_before, diff_after, \
     result, reason, http_status, severity, build_feature, app_name, app_version, code_location \
     FROM audit_log WHERE";

/// WHERE 子句 + 参数（查询/导出共用，保证「CSV 行数=审计 COUNT」同口径）。
fn audit_filter(q: &AuditQuery, cursor: i64) -> (String, Vec<SqlValue>) {
    let mut where_sql = String::from(" id > ?1");
    let mut vals: Vec<SqlValue> = vec![SqlValue::Integer(cursor)];
    let mut push = |sql: &str, v: SqlValue, w: &mut String| {
        w.push_str(&format!(" AND {sql}"));
        vals.push(v);
    };
    if let Some(from) = q.from {
        push("ts_ms >= ?{}", SqlValue::Integer(from), &mut where_sql);
    }
    if let Some(to) = q.to {
        push("ts_ms <= ?{}", SqlValue::Integer(to), &mut where_sql);
    }
    if let Some(e) = &q.event {
        if !e.is_empty() {
            push(
                "event_type = ?{}",
                SqlValue::Text(e.clone()),
                &mut where_sql,
            );
        }
    }
    if let Some(a) = &q.actor {
        if !a.is_empty() {
            push(
                "actor_name = ?{}",
                SqlValue::Text(a.clone()),
                &mut where_sql,
            );
        }
    }
    if let Some(s) = &q.severity {
        if !s.is_empty() {
            push("severity = ?{}", SqlValue::Text(s.clone()), &mut where_sql);
        }
    }
    if let Some(b) = q.before {
        push("id < ?{}", SqlValue::Integer(b), &mut where_sql);
    }
    (where_sql, vals)
}

/// 位置占位符改写：把 `?{}` 依序换成 `?n`（rusqlite 不认 `?{}`）。
/// 起点=2：`?1` 恒为 audit_filter 硬编码的 cursor 槽位（漏掉这一步会让第一个
/// 筛选条件覆写 cursor，联调实测必 500——参数错位是静默错误，钉死在此）。
fn bind_positions(sql: &str) -> String {
    let mut n = 1usize;
    let mut out = String::with_capacity(sql.len());
    let mut it = sql.chars().peekable();
    while let Some(c) = it.next() {
        if c == '?' && it.peek() == Some(&'{') {
            n += 1;
            out.push('?');
            out.push_str(&n.to_string());
            it.next();
            while it.peek() == Some(&'}') {
                it.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn map_audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        id: r.get(0)?,
        ts_ms: r.get(1)?,
        interaction_id: r.get(2)?,
        actor_id: r.get(3)?,
        actor_name: r.get(4)?,
        source_ip: r.get(5)?,
        source_port: r.get(6)?,
        user_agent: r.get(7)?,
        event_type: r.get(8)?,
        target_type: r.get(9)?,
        target_id: r.get(10)?,
        diff_before: r.get(11)?,
        diff_after: r.get(12)?,
        result: r.get(13)?,
        reason: r.get(14)?,
        http_status: r.get(15)?,
        severity: r.get(16)?,
        build_feature: r.get(17)?,
        app_name: r.get(18)?,
        app_version: r.get(19)?,
        code_location: r.get(20)?,
    })
}

fn query_audit(
    conn: &Connection,
    q: &AuditQuery,
    cursor: i64,
    limit: i64,
) -> anyhow::Result<Vec<AuditRow>> {
    let (w, vals) = audit_filter(q, cursor);
    // before=id_lt ⇒ 倒序页（面板“从最新向更早翻”）；cursor=id_gt ⇒ 正序（§8.1 原语义）
    let order = if q.before.is_some() { "DESC" } else { "ASC" };
    let sql = bind_positions(&format!(
        "{AUDIT_SELECT} {w} ORDER BY id {order} LIMIT ?{{}}"
    ));
    let mut all = vals;
    all.push(SqlValue::Integer(limit));
    let refs: Vec<&dyn rusqlite::ToSql> = all.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(refs.iter()), map_audit_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn audit_count(conn: &Connection, q: &AuditQuery, cursor: i64) -> anyhow::Result<i64> {
    let (w, vals) = audit_filter(q, cursor);
    let sql = bind_positions(&format!("SELECT COUNT(*) FROM audit_log WHERE {w}"));
    let refs: Vec<&dyn rusqlite::ToSql> = vals.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
    Ok(conn.query_row(&sql, rusqlite::params_from_iter(refs.iter()), |r| r.get(0))?)
}

/// `GET /api/nexbea/security/audit`（游标分页 + X-Total-Count + X-Next-Cursor）。
pub async fn audit_query(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Response> {
    let cursor = q.cursor.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let mut q_count = q.clone();
    q_count.cursor = None;
    q_count.before = None; // 总数口径=全量（不受分页游标影响）
    let (rows, total) = st
        .db
        .send(move |conn| {
            let rows = query_audit(conn, &q, cursor, limit)?;
            let total = audit_count(conn, &q_count, 0)?;
            Ok((rows, total))
        })
        .await
        .map_err(ApiError::internal)?;
    let next = rows.last().map(|r| r.id.to_string());
    let mut resp = Json(rows).into_response();
    if let Ok(v) = total.to_string().parse() {
        resp.headers_mut()
            .insert(header::HeaderName::from_static("x-total-count"), v);
    }
    if let Some(n) = next {
        if let Ok(v) = n.parse() {
            resp.headers_mut()
                .insert(header::HeaderName::from_static("x-next-cursor"), v);
        }
    }
    Ok(resp)
}

/// `GET /api/nexbea/security/audit/export.csv`（§8.3：UTF-8 BOM + 时间戳文件名）。
/// 本地单管理员面板的导出量级下整表缓冲可接受；分块流式在 M4.7 完备（登记）。
pub async fn audit_export_csv(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Response> {
    // 导出忽略游标，取全量（上限 200k 行护栏；超限如实报 400 让操作者缩小窗口）。
    let rows = st
        .db
        .send(move |conn| {
            let total = audit_count(conn, &q, 0)?;
            if total > 200_000 {
                return Err(anyhow::anyhow!("TOO_LARGE"));
            }
            query_audit(conn, &q, 0, total.max(1))
        })
        .await
        .map_err(|e| {
            if e.to_string() == "TOO_LARGE" {
                ApiError::bad("audit rows exceed 200000; narrow the time window")
            } else {
                ApiError::internal(e)
            }
        })?;
    let mut body = String::from(BOM);
    body.push_str(CSV_HEADER);
    body.push('\n');
    for r in &rows {
        body.push_str(&row_to_csv(r));
        body.push('\n');
    }
    let fname = csv_filename(st.now_ms());
    let resp = (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                &format!("attachment; filename=\"{fname}\"")[..],
            ),
        ],
        body,
    );
    Ok(resp.into_response())
}

fn csv_filename(now_ms: i64) -> String {
    // 文件名时间戳（§8.3）：UTC，nexbea-audit-YYYYMMDD-HHMMSS.csv。
    let secs = now_ms.div_euclid(1000);
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => {
            let f = time::macros::format_description!("[year][month][day]-[hour][minute][second]");
            match dt.format(f) {
                Ok(s) => format!("nexbea-audit-{s}.csv"),
                Err(_) => "nexbea-audit.csv".into(),
            }
        }
        Err(_) => "nexbea-audit.csv".into(),
    }
}

// ——————————————————————————————— 爆破痕迹 / 参数表 ———————————————————————————————

/// `GET /api/nexbea/security/login-attempts?username&from&limit`（§8.3；V10 痕迹表）。
pub async fn login_attempts(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<serde_json::Value>> {
    let username = map.get("username").filter(|s| !s.is_empty()).cloned();
    let from = map
        .get("from")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let rows = st
        .db
        .send(move |conn| qlogin::recent_attempts(conn, username.as_deref(), from, limit))
        .await
        .map_err(ApiError::internal)?;
    let out: Vec<_> = rows
        .into_iter()
        .map(|(ts_ms, username, source_ip, outcome)| {
            json!({"ts_ms": ts_ms, "username": username, "source_ip": source_ip, "outcome": outcome})
        })
        .collect();
    Ok(Json(json!(out)))
}

/// `GET /api/nexbea/security/params`（§7.2 参数表只读投影；面板「安全/设置」页展示，
/// 生效值=代码单点定义，前端不复制常量）。
pub async fn security_params(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let lo = LockoutParams::default();
    let gc = GlobalCaptchaParams::default();
    let engaged = st.global_captcha.lock().unwrap().is_engaged();
    let cidrs: Vec<String> = st.login_allow_cidrs.iter().map(|n| n.to_string()).collect();
    Ok(Json(json!({
        "argon2id": {
            "m_kib": argon::ARGON_M_KIB, "t": argon::ARGON_T, "p": argon::ARGON_P,
            "salt_bytes": 16, "out_bytes": argon::ARGON_OUT_LEN
        },
        "password_len_min": argon::PASSWORD_MIN_LEN,
        "password_len_max": argon::PASSWORD_MAX_LEN,
        "account_lockout": {
            "threshold": lo.threshold, "window_ms": lo.window_ms,
            "durations_ms": lo.durations_ms, "capped_generation": lo.capped_generation,
            "permanent_lock_via": ["cli", "panel_with_current_password"]
        },
        "login_ip_bucket": {
            "per_minute": ratelimit::LOGIN_PER_MINUTE, "burst": ratelimit::LOGIN_BURST,
            "retain_secs": ratelimit::RETAIN_INTERVAL_SECS
        },
        "captcha": {
            "streak_threshold": crate::web::auth::CAPTCHA_STREAK_THRESHOLD,
            "w": 220, "h": 120, "ttl_ms": CAPTCHA_TTL_MS, "single_use": true
        },
        "login_burst_ban": {
            "window_ms": qlogin::BURST_WINDOW_MS, "threshold": qlogin::BURST_THRESHOLD,
            "ban_ms": 15 * 60 * 1000
        },
        "global_captcha_gate": {
            "window_ms": gc.window_ms, "engage_per_window": gc.engage_per_window,
            "disengage_below_per_window": gc.disengage_below_per_window,
            "engaged_now": engaged
        },
        "jwt": {
            "access_ttl_secs": jwt::ACCESS_TTL_SECS, "absolute_ttl_secs": jwt::ABSOLUTE_TTL_SECS,
            "renew_threshold_secs": jwt::RENEW_THRESHOLD_SECS,
            "idle_timeout_secs": jwt::IDLE_TIMEOUT_SECS, "renew_header": jwt::RENEW_HEADER
        },
        "changepw_per_minute": ratelimit::CHANGEPW_PER_MINUTE,
        "import_per_minute": ratelimit::IMPORT_PER_MINUTE,
        "login_allow_cidrs": cidrs,
        "stratum_gates": {
            "per_ip_conns": 64, "handshake_timeout_secs": 10,
            "subscribe_per_min_per_port": 3, "line_max_bytes": 4096
        },
        "audit_retention_days_min": 180
    })))
}

// ——————————————————————————————— 封禁管理（§8.3 bans CRUD）———————————————————————————————

/// `GET /api/nexbea/security/bans?limit`。
pub async fn bans_list(
    State(st): State<AppState>,
    axum::Extension(_u): axum::Extension<AuthedUser>,
    Query(map): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Vec<qbans::BanRowWire>>> {
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let rows = st
        .db
        .send(move |conn| qbans::list_bans(conn, limit))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(rows))
}

#[derive(Debug, Deserialize)]
pub struct BanAddReq {
    pub ip: String,
    #[serde(default)]
    pub reason: Option<String>,
    /// 封禁分钟数；0/省略=永久（与 CLI 同级的手工操作，active 闸门立即生效）。
    #[serde(default)]
    pub minutes: Option<i64>,
}

/// `POST /api/nexbea/security/bans`（审计 ban_add，§7.6）。
pub async fn bans_add(
    State(st): State<AppState>,
    axum::Extension(user): axum::Extension<AuthedUser>,
    body: JsonBody<BanAddReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let JsonBody(req) = body;
    let ip: IpAddr = req
        .ip
        .trim()
        .parse()
        .map_err(|_| ApiError::bad("invalid ip address"))?;
    let reason = req
        .reason
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "manual".into());
    let duration = req.minutes.filter(|m| *m > 0).map(|m| m * 60_000);
    let now = st.now_ms();
    let id = st
        .db
        .send({
            let reason = reason.clone();
            move |conn| qbans::insert_manual_ban(conn, &ip.to_string(), &reason, now, duration)
        })
        .await
        .map_err(ApiError::internal)?;
    let mut e = AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        EventType::BanAdd,
        ResultKind::Success,
    );
    e.actor_id = Some(user.uid.clone());
    e.actor_name = Some(user.username.clone());
    e.target_type = Some("ip".into());
    e.target_id = Some(ip.to_string());
    e.reason = Some(reason);
    e.diff_after = Some(crate::audit::diff::redacted_json(&json!({
        "ban_id": id, "permanent": req.minutes.unwrap_or(0) <= 0
    })));
    st.audit.emit(e);
    Ok(Json(json!({ "id": id, "message": "ok" })))
}

/// `DELETE /api/nexbea/security/bans/{id}`（置 active=0；审计 ban_remove）。
pub async fn bans_delete(
    State(st): State<AppState>,
    axum::Extension(user): axum::Extension<AuthedUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let ok = st
        .db
        .send(move |conn| qbans::deactivate_ban(conn, id))
        .await
        .map_err(ApiError::internal)?;
    if !ok {
        return Err(ApiError::not_found());
    }
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::BanRemove,
        ResultKind::Success,
    );
    e.actor_id = Some(user.uid.clone());
    e.actor_name = Some(user.username.clone());
    e.target_type = Some("ban".into());
    e.target_id = Some(id.to_string());
    st.audit.emit(e);
    Ok(Json(json!({ "message": "ok" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 联调实测钉死的回归：`?1`=cursor 硬编码槽 ⇒ `?{}` 编号必须从 2 起
    /// （否则首个筛选条件覆写 cursor、LIMIT 参数错位 ⇒ 500）。
    #[test]
    fn bind_positions_numbering_after_cursor_slot() {
        let q = AuditQuery {
            event: Some("login_fail".into()),
            before: Some(999),
            ..Default::default()
        };
        let (w, vals) = audit_filter(&q, 7);
        let sql = bind_positions(&format!("{AUDIT_SELECT} {w} ORDER BY id DESC LIMIT ?{{}}"));
        assert!(sql.contains("id > ?1"), "{sql}");
        assert!(sql.contains("event_type = ?2"), "{sql}");
        assert!(sql.contains("id < ?3"), "{sql}");
        assert!(sql.ends_with("LIMIT ?4"), "{sql}");
        assert_eq!(vals.len(), 3); // cursor + event + before（limit 由调用方追加）
    }
}
