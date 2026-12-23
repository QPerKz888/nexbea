//! 平台 API 面（§4.4 公开 `/v1/*` + §4.5 管理 `/api/nexbea/platform/*`）。
//!
//! 鉴权分层（§4.1：复用面板栈，无第二套鉴权）：
//! - `/v1/*` 挂在**公开面**（免 JWT——v2 engine 客户端没有面板会话），自有
//!   per-IP 限流桶（pending 60/min、report 6/min，§4.4）；
//! - 管理面挂在**认证面**（`require_auth` 的 JWT 验证链 + RoleGate admin 之后，
//!   router.rs 装配），写操作逐条进追加式 `audit_log`（硬约束⑤）。
//!
//! 手打确认句（§4.5 尾，沿用原版 `alert_warning_text` 交互语义）：**钱包变更
//! （含上架新币）⇒ `我确认将开发费钱包改为 {wallet}`；费率变更 ⇒
//! `我确认将 {COIN} 费率改为 {bps}bps`**；缺失/不符 ⇒ 422，确认句原文入审计
//! diff。`POST /validate` 同步回显 `confirm_text_expected`，前后端句式的单点
//! 生成方在服务端。

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Path as AxPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::platform::config_file::{CoinEntry, FeeConfigFile};
use crate::platform::ledger::{self, LedgerFilter, MAX_ROWS_PER_BATCH};
use crate::platform::pending;
use crate::platform::publish::{
    self, PublishRejected, SOURCE_EDIT, SOURCE_RELOAD, SOURCE_ROLLBACK,
};
use crate::platform::tokens;
use crate::platform::validator::{self, ValidationIssue};
use crate::platform::PlatformRuntime;
use crate::web::auth::AuthedUser;
use crate::web::error::{ApiError, ApiResult};
use crate::web::payload::JsonBody;
use crate::web::state::AppState;

// —————————————————————————————— 路由装配 ——————————————————————————————

/// 公开下发面（§4.4；仅 platform 构建注册 ⇒ v1/v2 该前缀整体 404，T2 快照）。
pub fn public_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/fee-config", get(fee_config))
        .route("/v1/pending-coin", post(pending_coin))
        .route("/v1/fee-report", post(fee_report))
        .route("/v1/health", get(health))
}

/// 管理面（§4.5；经 router.rs 合并进认证段 ⇒ JWT+admin 已在链上）。
pub fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/api/nexbea/platform/fee-config", get(config_get))
        .route("/api/nexbea/platform/validate", post(validate_draft))
        .route("/api/nexbea/platform/status", get(status))
        .route("/api/nexbea/platform/coin", post(coin_new))
        .route(
            "/api/nexbea/platform/coin/{sym}",
            put(coin_update).delete(coin_delete),
        )
        .route("/api/nexbea/platform/coin/{sym}/enable", post(coin_enable))
        .route(
            "/api/nexbea/platform/coin/{sym}/disable",
            post(coin_disable),
        )
        .route("/api/nexbea/platform/reload", post(reload))
        .route("/api/nexbea/platform/publish", post(publish_btn))
        .route("/api/nexbea/platform/history", get(history_list))
        .route("/api/nexbea/platform/history/{version}", get(history_get))
        .route("/api/nexbea/platform/rollback/{version}", post(rollback))
        .route("/api/nexbea/platform/ledger", get(ledger_page))
        .route("/api/nexbea/platform/ledger/overview", get(ledger_overview))
        .route("/api/nexbea/platform/pending-coins", get(pending_list))
        .route(
            "/api/nexbea/platform/pending-coins/{coin}/dismiss",
            post(pending_dismiss),
        )
        // §4.7 注册制 report_token（F6：fee-report 基础准入；签发/列表/吊销）
        .route(
            "/api/nexbea/platform/report-token",
            post(report_token_issue),
        )
        .route("/api/nexbea/platform/report-tokens", get(report_token_list))
        .route(
            "/api/nexbea/platform/report-token/{hash8}/revoke",
            post(report_token_revoke),
        )
}

fn pf(st: &AppState) -> ApiResult<Arc<PlatformRuntime>> {
    st.platform.clone().ok_or_else(|| {
        ApiError::forbidden("platform runtime not enabled（platform 构建需以 mode=platform 运行）")
    })
}

fn peer_ip(addr: Option<SocketAddr>) -> String {
    addr.map(|a| a.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn norm_coin(s: &str) -> ApiResult<String> {
    let c = s.trim().to_uppercase();
    if c.is_empty() || c.len() > 12 || !c.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ApiError::bad("coin 必须是 1–12 位字母数字"));
    }
    Ok(c)
}

fn issues_json(issues: &[ValidationIssue]) -> serde_json::Value {
    json!({
        "message": "validation failed",
        "issues": issues.iter().map(|i| json!({
            "field": i.field, "code": i.code, "message": i.message, "error": i.error,
        })).collect::<Vec<_>>(),
    })
}

/// 校验失败 → 400 + issues[]（§4.3「不落盘不 bump」由此闸守；
/// 结构化体直出，面板逐字段红绿反馈不需二次解析字符串）。
fn reject(issues: Vec<ValidationIssue>) -> ApiError {
    ApiError::new_json(StatusCode::BAD_REQUEST, issues_json(&issues))
}

// —————————————————————————————— 公开面 ——————————————————————————————

#[derive(Debug, Deserialize)]
pub struct CoinQuery {
    #[serde(default)]
    coin: Option<String>,
}

/// ETag 弱比较（RFC 9110 §8.8.3.2：去 `W/` 前缀比 opaque-value；`*` 全命中）。
fn if_none_match_hit(headers: &HeaderMap, etag: &str) -> bool {
    let opaque = |e: &str| {
        e.trim()
            .trim_start_matches("W/")
            .trim_start_matches("w/")
            .to_string()
    };
    let want = opaque(etag);
    headers
        .get("if-none-match")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',').any(|c| {
                let c = c.trim();
                c == "*" || opaque(c) == want
            })
        })
}

/// `GET /v1/fee-config?coin=X`（§4.4）。
///
/// 同 Buffer 纪律：`render_coin_body` 产出的字节**一次性**用于 ETag 计算、
/// 签名与发送（杜绝「签的反序列化后≠发送的」，§4.4 尾注）；v2 端按原始字节
/// 验签（INV-4/D23）。未上架/禁用 ⇒ 404（体与路由级 404 同构，不泄露存在性）。
async fn fee_config(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CoinQuery>,
) -> ApiResult<Response> {
    let rt = pf(&st)?;
    let coin = norm_coin(
        q.coin
            .as_deref()
            .ok_or_else(|| ApiError::bad("coin required"))?,
    )?;
    let cfg = rt.current();
    let Some(body) = cfg.render_coin_body(&coin) else {
        return Err(ApiError::not_found());
    };
    let etag = FeeConfigFile::etag(cfg.version, &coin);
    if if_none_match_hit(&headers, &etag) {
        let mut resp = Response::new(axum::body::Body::empty());
        *resp.status_mut() = StatusCode::NOT_MODIFIED;
        resp.headers_mut().insert(
            header::ETAG,
            axum::http::HeaderValue::try_from(etag.as_str())
                .map_err(|e| ApiError::internal(anyhow::anyhow!("etag 构造失败: {e}")))?,
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, "no-cache".parse().expect("静态"));
        return Ok(resp);
    }
    let sig = rt.signing.sign_body(&body);
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    // 自产值（hex key_id / std-base64 签名 / 已消毒 coin）⇒ 合法 header 字节；
    // 仍走 from_str 显式化，解析失败如实 500 而非 panic。
    let hv = |s: String| -> ApiResult<axum::http::HeaderValue> {
        axum::http::HeaderValue::from_str(&s)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("header 构造失败: {e}")))
    };
    let h = resp.headers_mut();
    h.insert(
        header::ETAG,
        axum::http::HeaderValue::from_str(&etag)
            .map_err(|e| ApiError::internal(anyhow::anyhow!("etag 构造失败: {e}")))?,
    );
    h.insert(
        header::CONTENT_TYPE,
        "application/json".parse().expect("静态"),
    );
    h.insert(header::CACHE_CONTROL, "no-cache".parse().expect("静态"));
    h.insert("X-Nexbea-Signature", hv(format!("ed25519={sig}"))?);
    h.insert("X-Nexbea-Key-Id", hv(rt.signing.key_id.clone())?);
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct PendingCoinReq {
    #[serde(default)]
    coin: String,
    #[serde(default)]
    pool_host: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // 聚合表无该列（V16 列集）；频控在 v2 客户端 24h 窗
    engine_hint: Option<String>,
}

/// host 轻消毒（sample_pool 展示字段：拒注入换行/空白/控制字符；不做 DNS 校验）。
fn sanitize_host(s: Option<&str>) -> Option<String> {
    let t = s?.trim();
    if t.is_empty()
        || t.len() > 120
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some(t.to_string())
}

/// 对端地址（可缺省提取：axum 0.8 无 `Option<ConnectInfo>`，而测试装配的
/// router 经 tower oneshot 调用、扩展表无 ConnectInfo——缺省 ⇒ "unknown"
/// 共享桶，限流断言在测试里仍可按该键驱动）。
#[derive(Clone, Copy)]
struct MaybePeer(Option<SocketAddr>);

impl<S> axum::extract::FromRequestParts<S> for MaybePeer
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0),
        ))
    }
}

/// `POST /v1/pending-coin`（§4.4；限流 60/min/IP 独立桶；聚合入 pending_coins）。
async fn pending_coin(
    State(st): State<AppState>,
    peer: MaybePeer,
    body: JsonBody<PendingCoinReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let ip = peer_ip(peer.0);
    if rt.pending_gate.check(&ip).is_err() {
        return Err(ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            60,
        ));
    }
    let coin = norm_coin(&body.0.coin)?;
    let pool = sanitize_host(body.0.pool_host.as_deref());
    let now = st.now_ms();
    rt.db
        .send(move |c| pending::note_hit(c, &coin, pool.as_deref(), now))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
struct ReportReq {
    #[serde(default)]
    batch_id: String,
    #[serde(default)]
    rows: Vec<ledger::ReportRow>,
}

/// `POST /v1/fee-report`（§4.4/§4.7；6/min/IP；batch_id 幂等）。
/// **准入（F6，§4.7 注册制 report_token）**：`X-Report-Token` 头。注册表
/// 已有有效 token ⇒ 必须携带且命中有效 token（否则 401 同构拒收，防第三方
/// 灌伪造 device 行）；命中后台账 `engine_id`=绑定实例（对账可指认）。
/// 注册表为空 ⇒ 维持 §4.7 前段「不可信遥测」语义（匿名入账、source 面板
/// 标注）——签发第一枚 token 即整体切换到 fail-closed 准入。
async fn fee_report(
    State(st): State<AppState>,
    headers: HeaderMap,
    peer: MaybePeer,
    body: JsonBody<ReportReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let ip = peer_ip(peer.0);
    if let Err(deny) = rt.report_gate.check(&ip) {
        return Err(ApiError::with_retry(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests",
            deny.retry_after_secs,
        ));
    }
    // report_token 准入（先于结构闸：无准入=整批不落库，与 400 拒整批同构
    // 不给探测者差分信息；401 body 与「缺 batch_id」等格式错一致粒度）
    let presented = headers
        .get("x-report-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let engine_id: Option<String> = {
        let db = rt.db.clone();
        let (reg_active, bound) = db
            .send(move |conn| {
                let active = tokens::has_active(conn)?;
                let bound = match presented.as_deref() {
                    Some(p) => tokens::verify(conn, p)?,
                    None => None,
                };
                Ok::<_, anyhow::Error>((active, bound))
            })
            .await
            .map_err(ApiError::internal)?;
        if reg_active {
            let Some(bound) = bound else {
                // 同构 401（不区分「未带/带错/token 已吊销」=无枚举面）
                return Err(ApiError::unauthorized("unauthorized"));
            };
            Some(bound)
        } else {
            // 注册表空 ⇒ 匿名遥测档（engine_id=anon，见 ledger::ingest_report）
            None
        }
    };
    let body = body.0;
    if !ledger::batch_id_ok(&body.batch_id) {
        return Err(ApiError::bad("batch_id 非法"));
    }
    if body.rows.is_empty() || body.rows.len() > MAX_ROWS_PER_BATCH {
        return Err(ApiError::bad(format!(
            "rows 数量必须 1–{MAX_ROWS_PER_BATCH}"
        )));
    }
    // 结构闸先于 DB（整批拒，防半收半拒破坏 batch 幂等语义）
    if let Some(i) = body
        .rows
        .iter()
        .position(|r| ledger::row_issue(r).is_some())
    {
        return Err(ApiError::bad(format!(
            "rows[{i}] 非法: {}",
            ledger::row_issue(&body.rows[i]).unwrap_or("?")
        )));
    }
    let batch = body.batch_id.clone();
    let rows = body.rows.clone();
    let now = st.now_ms();
    let outcome = rt
        .db
        .send(move |c| ledger::ingest_report(c, &batch, engine_id.as_deref(), &rows, now))
        .await
        .map_err(ApiError::internal)?;
    // 对账缺口（§4.7）：同 batch_id 报来不同行数=客户端 bug/篡改信号 ⇒
    // high 审计（应答仍幂等 200，不给探测者差分信息）。
    if let ledger::Ingest::Duplicate { gap: true } = outcome {
        let mut e = crate::audit::AuditEvent::new(
            st.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            crate::audit::EventType::LedgerReconcileGap,
            crate::audit::ResultKind::Fail,
        );
        e.source_ip = Some(ip.clone());
        e.target_type = Some("fee_report_batch".into());
        e.target_id = Some(body.batch_id.clone());
        e.reason = Some("batch_rows_count_mismatch".into());
        e.severity = crate::audit::Severity::High;
        st.audit.emit(e).await;
    }
    Ok(Json(match outcome {
        ledger::Ingest::Inserted { rows } => json!({ "ok": true, "inserted": rows }),
        ledger::Ingest::Duplicate { .. } => json!({ "ok": true, "duplicate": true }),
    }))
}

/// `GET /v1/health`（不含敏感信息；版本=当前生效 fee_config version）。
async fn health(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let cfg = rt.current();
    Ok(Json(
        json!({ "ok": true, "fee_config_version": cfg.version }),
    ))
}

// —————————————————————————————— 管理面：读 ——————————————————————————————

/// 当前生效全文（含未上架/禁用币，§4.5 行 1）。
async fn config_get(State(st): State<AppState>) -> ApiResult<Json<FeeConfigFile>> {
    let rt = pf(&st)?;
    Ok(Json((*rt.current()).clone()))
}

/// 运行态自述（面板状态条 + onboarding 文档的 pin 值来源；公钥非秘密可回显，
/// 私钥任何字段都不出现）。
async fn status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let cfg = rt.current();
    Ok(Json(json!({
        "key_id": rt.signing.key_id,
        "pubkey_b64": rt.signing.pubkey_b64,
        "ephemeral_key": rt.signing.ephemeral,
        "degraded_file": rt.degraded_file,
        "version": cfg.version,
        "updated_at": cfg.updated_at,
        "coins_total": cfg.coins.len(),
        "coins_enabled": cfg.coins.values().filter(|c| c.enabled).count(),
    })))
}

#[derive(Debug, Deserialize)]
struct ValidateReq {
    #[serde(default)]
    coin: Option<String>,
}

/// 草稿校验（无副作用；表单逐字段防抖走此口，§4.3 尾注）。body=整文件草稿。
async fn validate_draft(
    State(st): State<AppState>,
    Query(q): Query<ValidateReq>,
    body: JsonBody<serde_json::Value>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let draft: FeeConfigFile =
        serde_json::from_value(body.0).map_err(|_| ApiError::bad("invalid request"))?;
    let issues = validator::validate_for_storage(&draft);
    let cur = rt.current();
    let confirm = match q.coin.as_deref() {
        Some(raw) => {
            let coin = norm_coin(raw)?;
            match draft.coins.get(&coin) {
                Some(after) => confirm_expected(cur.coins.get(&coin), after, &coin),
                None => None,
            }
        }
        None => None,
    };
    Ok(Json(json!({
        "ok": !issues.iter().any(|i| i.error),
        "issues": issues.iter().map(|i| json!({
            "field": i.field, "code": i.code, "message": i.message, "error": i.error,
        })).collect::<Vec<_>>(),
        "confirm_text_expected": confirm,
    })))
}

/// 历史列表（version/时间/操作者/note，§4.5；limit 上限 500）。
#[derive(Debug, Deserialize)]
struct HistoryQuery {
    #[serde(default)]
    limit: Option<i64>,
}

async fn history_list(
    State(st): State<AppState>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let rows = rt
        .db
        .send(move |c| publish::history_list(c, limit))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "history": rows })))
}

async fn history_get(
    State(st): State<AppState>,
    AxPath(version): AxPath<i64>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    if version < 0 {
        return Err(ApiError::bad("version 非法"));
    }
    let v = version as u64;
    let snap = rt
        .db
        .send(move |c| publish::history_snapshot(c, v))
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::not_found)?;
    let parsed: serde_json::Value =
        serde_json::from_str(&snap).map_err(|_| ApiError::internal(anyhow::anyhow!("快照损坏")))?;
    Ok(Json(json!({ "version": v, "snapshot": parsed })))
}

async fn ledger_page(
    State(st): State<AppState>,
    Query(f): Query<LedgerFilter>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let (rows, total) = rt
        .db
        .send(move |c| ledger::page(c, &f))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "rows": rows, "total": total })))
}

async fn ledger_overview(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let now = st.now_ms();
    let v = rt
        .db
        .send(move |c| ledger::overview(c, now))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(v))
}

#[derive(Debug, Deserialize)]
struct PendingQuery {
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    include_dismissed: Option<bool>,
}

async fn pending_list(
    State(st): State<AppState>,
    Query(q): Query<PendingQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let rows = rt
        .db
        .send(move |c| pending::list(c, q.since, q.include_dismissed.unwrap_or(false)))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "pending_coins": rows })))
}

// —————————————————————————————— 管理面：写（§4.6 发布流程） ——————————————————————————

/// 手打确认句单点生成（§4.5 尾注：改钱包/费率必须确认；钱包优先于费率）。
fn confirm_expected(before: Option<&CoinEntry>, after: &CoinEntry, coin: &str) -> Option<String> {
    match before {
        None => Some(format!("我确认将开发费钱包改为 {}", after.wallet)),
        Some(b) => {
            if b.wallet != after.wallet {
                Some(format!("我确认将开发费钱包改为 {}", after.wallet))
            } else if b.fee_bps != after.fee_bps {
                Some(format!("我确认将 {coin} 费率改为 {}bps", after.fee_bps))
            } else {
                None
            }
        }
    }
}

fn require_confirm(expected: Option<&str>, given: Option<&str>) -> ApiResult<()> {
    let Some(exp) = expected else { return Ok(()) };
    match given {
        Some(g) if g == exp => Ok(()),
        Some(_) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirm_text_mismatch（手打确认句与面板展示句不一致）",
        )),
        None => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "confirm_text_required（改钱包/费率需手打确认句）",
        )),
    }
}

struct AuditDiff {
    coin: String,
    before: Option<CoinEntry>,
    after: Option<CoinEntry>,
    version_before: u64,
    confirm_text: Option<String>,
}

/// 编辑型发布统一出口：prepare(校验+bump) → persist(文件+快照) → store → 审计。
/// 返回（新全文, outcome）；校验失败 ⇒ Err(400+issues)（不落盘不 bump）。
async fn publish_edit(
    rt: &Arc<PlatformRuntime>,
    actor: &AuthedUser,
    interaction_id: &str,
    candidate: &FeeConfigFile,
    event: EventType,
    audit_diff: AuditDiff,
    note: Option<&str>,
) -> ApiResult<publish::PublishOutcome> {
    let cur = rt.current();
    let now = rt.now_ms();
    let prepared = match publish::prepare(candidate, cur.version, now) {
        Ok(p) => p,
        Err(PublishRejected(issues)) => return Err(reject(issues)),
    };
    let warnings = validator::validate_for_storage(&prepared)
        .into_iter()
        .filter(|i| !i.error)
        .collect::<Vec<_>>();
    let persist = prepared.clone();
    let data_dir = rt.data_dir.clone();
    let actor_name = actor.username.clone();
    let note_owned = note.map(|s| s.to_string());
    rt.db
        .send(move |c| {
            publish::persist(
                c,
                &data_dir,
                &persist,
                &actor_name,
                SOURCE_EDIT,
                note_owned.as_deref(),
                now,
            )
        })
        .await
        .map_err(ApiError::internal)?;
    rt.store(prepared.clone());
    let mut e = AuditEvent::new(now, interaction_id.to_string(), event, ResultKind::Success);
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("fee_config".into());
    e.target_id = Some(audit_diff.coin.clone());
    e.diff_before = serde_json::to_string(&json!({
        "coin": audit_diff.coin, "before": audit_diff.before,
        "version": audit_diff.version_before,
    }))
    .ok();
    e.diff_after = serde_json::to_string(&json!({
        "coin": audit_diff.coin, "after": audit_diff.after,
        "version": prepared.version,
        "confirm_text": audit_diff.confirm_text,
    }))
    .ok();
    e.http_status = Some(200);
    rt.audit.emit(e).await;
    Ok(publish::PublishOutcome {
        version: prepared.version,
        updated_at: prepared.updated_at,
        warnings,
    })
}

fn outcome_json(o: &publish::PublishOutcome) -> serde_json::Value {
    json!({
        "ok": true, "version": o.version, "updated_at": o.updated_at,
        "warnings": o.warnings.iter().map(|w| json!({"field": w.field, "code": w.code, "message": w.message})).collect::<Vec<_>>(),
    })
}

#[derive(Debug, Deserialize)]
struct CoinNewReq {
    #[serde(default)]
    coin: String,
    entry: CoinEntry,
    #[serde(default)]
    confirm_text: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

/// 新增币种（校验→version+1→落盘→快照，§4.5）。
async fn coin_new(
    State(st): State<AppState>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
    body: JsonBody<CoinNewReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let body = body.0;
    let coin = norm_coin(&body.coin)?;
    let cur = rt.current();
    if cur.coins.contains_key(&coin) {
        return Err(ApiError::bad(format!("{coin} 已存在（编辑用 PUT）")));
    }
    require_confirm(
        confirm_expected(None, &body.entry, &coin).as_deref(),
        body.confirm_text.as_deref(),
    )?;
    let mut candidate = (*cur).clone();
    candidate.coins.insert(coin.clone(), body.entry.clone());
    let interaction = uuid::Uuid::now_v7().to_string();
    let o = publish_edit(
        &rt,
        &actor,
        &interaction,
        &candidate,
        EventType::FeeConfigChange,
        AuditDiff {
            coin: coin.clone(),
            before: None,
            after: Some(body.entry.clone()),
            version_before: cur.version,
            confirm_text: body.confirm_text.clone(),
        },
        body.note.as_deref(),
    )
    .await?;
    Ok(Json(outcome_json(&o)))
}

#[derive(Debug, Deserialize)]
struct CoinEditReq {
    entry: CoinEntry,
    #[serde(default)]
    confirm_text: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

async fn coin_update(
    State(st): State<AppState>,
    AxPath(sym): AxPath<String>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
    body: JsonBody<CoinEditReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let coin = norm_coin(&sym)?;
    let body = body.0;
    let cur = rt.current();
    let before = cur
        .coins
        .get(&coin)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    require_confirm(
        confirm_expected(Some(&before), &body.entry, &coin).as_deref(),
        body.confirm_text.as_deref(),
    )?;
    let mut candidate = (*cur).clone();
    candidate.coins.insert(coin.clone(), body.entry.clone());
    let interaction = uuid::Uuid::now_v7().to_string();
    let o = publish_edit(
        &rt,
        &actor,
        &interaction,
        &candidate,
        EventType::FeeConfigChange,
        AuditDiff {
            coin,
            before: Some(before),
            after: Some(body.entry.clone()),
            version_before: cur.version,
            confirm_text: body.confirm_text.clone(),
        },
        body.note.as_deref(),
    )
    .await?;
    Ok(Json(outcome_json(&o)))
}

/// 启停（disable ⇒ 下发侧 404，§4.5）；目标态与当前一致 ⇒ 不 bump version。
async fn set_enabled(
    rt: &Arc<PlatformRuntime>,
    actor: &AuthedUser,
    sym: String,
    enabled: bool,
) -> ApiResult<Json<serde_json::Value>> {
    let coin = norm_coin(&sym)?;
    let cur = rt.current();
    let before = cur
        .coins
        .get(&coin)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    if before.enabled == enabled {
        return Ok(Json(
            json!({ "ok": true, "unchanged": true, "version": cur.version }),
        ));
    }
    let mut candidate = (*cur).clone();
    candidate.coins.get_mut(&coin).unwrap().enabled = enabled;
    let interaction = uuid::Uuid::now_v7().to_string();
    let o = publish_edit(
        rt,
        actor,
        &interaction,
        &candidate,
        EventType::FeeConfigChange,
        AuditDiff {
            coin: coin.clone(),
            before: Some(before),
            after: candidate.coins.get(&coin).cloned(),
            version_before: cur.version,
            confirm_text: None,
        },
        Some(if enabled { "enable" } else { "disable" }),
    )
    .await?;
    Ok(Json(outcome_json(&o)))
}

async fn coin_enable(
    State(st): State<AppState>,
    AxPath(sym): AxPath<String>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    set_enabled(&rt, &actor, sym, true).await
}

async fn coin_disable(
    State(st): State<AppState>,
    AxPath(sym): AxPath<String>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    set_enabled(&rt, &actor, sym, false).await
}

async fn coin_delete(
    State(st): State<AppState>,
    AxPath(sym): AxPath<String>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let coin = norm_coin(&sym)?;
    let cur = rt.current();
    let before = cur
        .coins
        .get(&coin)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    let mut candidate = (*cur).clone();
    candidate.coins.remove(&coin);
    let interaction = uuid::Uuid::now_v7().to_string();
    let o = publish_edit(
        &rt,
        &actor,
        &interaction,
        &candidate,
        EventType::FeeConfigChange,
        AuditDiff {
            coin: coin.clone(),
            before: Some(before),
            after: None,
            version_before: cur.version,
            confirm_text: None,
        },
        Some("delete"),
    )
    .await?;
    Ok(Json(outcome_json(&o)))
}

/// reload（§4.5：手工改文件后热加载；校验失败回 400 **保持旧生效副本**；
/// 文件版本 < 生效版本 ⇒ 400「版本倒退」——version 只增不减的入口闸）；
/// publish 按钮=同流程 + `fee_config_active` 事件。
async fn do_reload(
    st: &AppState,
    rt: &Arc<PlatformRuntime>,
    actor: &AuthedUser,
    emit_active: bool,
) -> ApiResult<Json<serde_json::Value>> {
    let disk = FeeConfigFile::load(&rt.data_dir)
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("读取/解析 fee_config.json 失败: {e:#}"),
            )
        })?
        .ok_or_else(|| ApiError::bad("fee_config.json 不存在"))?;
    let issues = validator::validate_for_storage(&disk);
    if issues.iter().any(|i| i.error) {
        return Err(reject(issues)); // 旧副本原样保留
    }
    let cur = rt.current();
    if disk.version < cur.version {
        return Err(ApiError::bad(format!(
            "文件 version={} 小于生效 version={}（version 只增不减，回滚走 rollback）",
            disk.version, cur.version
        )));
    }
    let now = st.now_ms();
    let persist = disk.clone();
    let data_dir = rt.data_dir.clone();
    let actor_name = actor.username.clone();
    rt.db
        .send(move |c| {
            publish::persist(
                c,
                &data_dir,
                &persist,
                &actor_name,
                SOURCE_RELOAD,
                None,
                now,
            )
        })
        .await
        .map_err(ApiError::internal)?;
    rt.store(disk.clone());
    let interaction = uuid::Uuid::now_v7().to_string();
    let mut e = AuditEvent::new(
        now,
        interaction.clone(),
        EventType::FeeConfigChange,
        ResultKind::Success,
    );
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("fee_config".into());
    e.reason = Some(if emit_active { "publish" } else { "reload" }.into());
    e.diff_before = Some(json!({ "version": cur.version }).to_string());
    e.diff_after =
        Some(json!({ "version": disk.version, "updated_at": disk.updated_at }).to_string());
    rt.audit.emit(e).await;
    if emit_active {
        // 发布动作与生效状态分列两条（§7.6 fee_config_publish=操作面，
        // fee_config_active=状态面；T13 全枚举：publish 变体的唯一产线路径）。
        let mut p = AuditEvent::new(
            now,
            interaction.clone(),
            EventType::FeeConfigPublish,
            ResultKind::Success,
        );
        p.actor_id = Some(actor.uid.clone());
        p.actor_name = Some(actor.username.clone());
        p.target_type = Some("fee_config".into());
        p.diff_after = Some(json!({ "version": disk.version }).to_string());
        p.severity = crate::audit::Severity::High;
        rt.audit.emit(p).await;
        let mut a = AuditEvent::new(
            now,
            interaction,
            EventType::FeeConfigActive,
            ResultKind::Success,
        );
        a.actor_id = Some(actor.uid.clone());
        a.actor_name = Some(actor.username.clone());
        a.target_type = Some("fee_config".into());
        a.diff_after = Some(json!({ "version": disk.version }).to_string());
        rt.audit.emit(a).await;
    }
    Ok(Json(
        json!({ "ok": true, "version": disk.version, "updated_at": disk.updated_at }),
    ))
}

async fn reload(
    State(st): State<AppState>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    do_reload(&st, &rt, &actor, false).await
}

async fn publish_btn(
    State(st): State<AppState>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    do_reload(&st, &rt, &actor, true).await
}

/// 回滚 = 旧快照走同一发布流程（version=current+1 再发布，**只增不减**，
/// §4.5；快照按自身版本号存自身全文 ⇒ history[n] 语义无 off-by-one）。
async fn rollback(
    State(st): State<AppState>,
    AxPath(version): AxPath<i64>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    if version < 1 {
        return Err(ApiError::bad("version 非法"));
    }
    let v = version as u64;
    let snap = rt
        .db
        .send(move |c| publish::history_snapshot(c, v))
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::not_found)?;
    let rolled: FeeConfigFile = serde_json::from_str(&snap)
        .map_err(|_| ApiError::internal(anyhow::anyhow!("快照损坏，无法回滚")))?;
    let cur = rt.current();
    let now = st.now_ms();
    let prepared = match publish::prepare(&rolled, cur.version, now) {
        Ok(p) => p,
        Err(PublishRejected(issues)) => return Err(reject(issues)),
    };
    let persist = prepared.clone();
    let data_dir = rt.data_dir.clone();
    let actor_name = actor.username.clone();
    rt.db
        .send(move |c| {
            publish::persist(
                c,
                &data_dir,
                &persist,
                &actor_name,
                SOURCE_ROLLBACK,
                Some(&format!("rollback:{v}")),
                now,
            )
        })
        .await
        .map_err(ApiError::internal)?;
    rt.store(prepared.clone());
    let mut e = AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        EventType::FeeConfigRollback,
        ResultKind::Success,
    );
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("fee_config".into());
    e.target_id = Some(v.to_string());
    e.diff_before = Some(json!({ "version": cur.version }).to_string());
    e.diff_after = Some(
        json!({ "rolled_back_to": v, "new_version": prepared.version,
                "note": "确认句=面板二次确认对话框（服务端不重放句柄校验，回滚不改钱包）" })
        .to_string(),
    );
    rt.audit.emit(e).await;
    Ok(Json(
        json!({ "ok": true, "rolled_back_to": v, "version": prepared.version }),
    ))
}

/// 忽略某币上报（§4.5；审计 `coin_report_dismiss`）。
/// 无需确认句：dismiss 不触收益面（币仍未上架，加币上架时才过确认闸）。
async fn pending_dismiss(
    State(st): State<AppState>,
    AxPath(coin): AxPath<String>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let coin = norm_coin(&coin)?;
    let coin_for_db = coin.clone();
    let done = rt
        .db
        .send(move |c| pending::dismiss(c, &coin_for_db))
        .await
        .map_err(ApiError::internal)?;
    if !done {
        return Err(ApiError::not_found());
    }
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::CoinReportDismiss,
        ResultKind::Success,
    );
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("pending_coin".into());
    e.target_id = Some(coin);
    rt.audit.emit(e).await;
    Ok(Json(json!({ "ok": true })))
}

// —————————————————————— report_token 准入签发（§4.7，F6）——————————————————————

#[derive(Debug, Deserialize)]
struct ReportTokenIssueReq {
    /// 绑定实例（instance_hint/哈希；engine 侧 `[fee] instance` 同源字符串）。
    #[serde(default)]
    instance: String,
    #[serde(default)]
    label: Option<String>,
}

/// `POST /api/nexbea/platform/report-token`——签发（明文**仅本次响应出现**，
/// 库内只存 SHA-256；high 审计=准入凭据签发必可追）。
async fn report_token_issue(
    State(st): State<AppState>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
    body: JsonBody<ReportTokenIssueReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let instance = body.0.instance.trim().to_string();
    if instance.is_empty() || instance.len() > 128 {
        return Err(ApiError::bad("instance 必填（≤128B，绑定实例哈希/标识）"));
    }
    let label = body
        .0
        .label
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .filter(|l| l.len() <= 200);
    let now = st.now_ms();
    let (plain, hash) = {
        let (inst2, lbl2) = (instance.clone(), label.clone());
        rt.db
            .send(move |c| tokens::issue(c, &inst2, lbl2.as_deref(), now))
            .await
            .map_err(ApiError::internal)?
    };
    let mut e = AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        EventType::ReportTokenChange,
        ResultKind::Success,
    );
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("report_token".into());
    e.target_id = Some(hash.chars().take(8).collect());
    e.reason = Some("issue".into());
    e.diff_after = Some(crate::audit::diff::redacted_json(&json!({
        "instance": instance, "label": label,
    })));
    e.severity = Severity::High;
    rt.audit.emit(e).await;
    Ok(Json(json!({
        "token": plain,
        "hash8": hash.chars().take(8).collect::<String>(),
        "instance": instance,
        "note": "明文仅此一次；配到 engine proxy.toml [fee] report_token",
    })))
}

/// `GET /api/nexbea/platform/report-tokens`——列表（只出指纹，不出明文）。
async fn report_token_list(
    State(st): State<AppState>,
    axum::Extension(_actor): axum::Extension<AuthedUser>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let rows = rt
        .db
        .send(|c| tokens::list(c))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "tokens": rows })))
}

/// `POST /api/nexbea/platform/report-token/{hash8}/revoke`——吊销。
async fn report_token_revoke(
    State(st): State<AppState>,
    axum::Extension(actor): axum::Extension<AuthedUser>,
    AxPath(hash8): AxPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let rt = pf(&st)?;
    let now = st.now_ms();
    let hash8_for_db = hash8.clone();
    let done = rt
        .db
        .send(move |c| tokens::revoke(c, &hash8_for_db, now))
        .await
        .map_err(ApiError::internal)?;
    if !done {
        return Err(ApiError::not_found());
    }
    let mut e = AuditEvent::new(
        now,
        uuid::Uuid::now_v7().to_string(),
        EventType::ReportTokenChange,
        ResultKind::Success,
    );
    e.actor_id = Some(actor.uid.clone());
    e.actor_name = Some(actor.username.clone());
    e.target_type = Some("report_token".into());
    e.target_id = Some(hash8);
    e.reason = Some("revoke".into());
    e.severity = Severity::High;
    rt.audit.emit(e).await;
    Ok(Json(json!({ "ok": true })))
}
