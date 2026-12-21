//! wallets 面（§8.2）：**v1 只读观测、写路径不注册**；行为门 = `POST /api/wallet/new`
//! 在 v1 返回 405（路由存在但方法集只含 GET → axum MethodNotAllowed 405，T2 快照断言）。
//!
//! v2 写路径（D13-E1）：创建/启用/上调 `fee_bps>0` 必须带手打 `confirm_text`：
//! 期望句 = `我确认对本端口矿工启用 {fee_bps} bps 费率`；缺省/不匹配 ⇒ 422，
//! 确认句原文进审计 diff（high）。

#[cfg(feature = "v2")]
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use crate::web::state::AppState;
use serde_json::json;

#[cfg(feature = "v2")]
use crate::audit::{AuditEvent, EventType, ResultKind};
#[cfg(feature = "v2")]
use crate::db::query::wallets as qwallets;
#[cfg(feature = "v2")]
use crate::web::error::ApiError;
#[cfg(feature = "v2")]
use crate::web::error::ApiResult;
#[cfg(feature = "v2")]
use crate::web::payload::JsonBody;

/// v1：`/api/wallet/*` 的 GET 占位 —— 仅为保证 POST/PUT/DELETE 得到 **405**
/// （§2.3 行为门「v1 无钱包写路由」；405 由方法集缺失产生，非 404）。
pub async fn v1_wallet_readonly() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::OK,
        Json(
            json!({ "message": "wallets are read-only observations in v1; fee management requires the v2 build" }),
        ),
    )
}

#[cfg(feature = "v2")]
#[derive(serde::Deserialize)]
pub struct WalletUpsert {
    pub id: String,
    pub server_id: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub pool_address: String,
    #[serde(default)]
    pub pool_protocol: i32,
    #[serde(default)]
    pub fee_bps: i32,
    #[serde(default = "default_one")]
    pub enabled: i32,
    /// D13-E1 手打确认句（fee_bps>0 的新建/启用/上调必需）。
    #[serde(default)]
    pub confirm_text: Option<String>,
}

#[cfg(feature = "v2")]
fn default_one() -> i32 {
    1
}

#[cfg(feature = "v2")]
pub fn expected_confirm_text(fee_bps: i32) -> String {
    format!("我确认对本端口矿工启用 {fee_bps} bps 费率")
}

/// INV-3 保存期闸（§3.2）：user_bps ≤ 2000（与运行期钳制双闸；运行期在 fee 模块）。
#[cfg(feature = "v2")]
fn validate_bps(bps: i32) -> Result<(), ApiError> {
    if !(0..=crate::fee::accumulator::MAX_TOTAL_BPS).contains(&bps) {
        return Err(ApiError::bad("fee_bps must be within [0, 2000] (INV-3)"));
    }
    Ok(())
}

#[cfg(feature = "v2")]
pub async fn wallet_new(
    State(st): State<AppState>,
    body: JsonBody<WalletUpsert>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let JsonBody(req) = body;
    validate_bps(req.fee_bps)?;
    if req.fee_bps > 0 {
        // 新建即带费率 ⇒ 确认句必需
        match req.confirm_text.as_deref() {
            Some(t) if t == expected_confirm_text(req.fee_bps) => {}
            _ => {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "confirm_text missing or mismatched",
                ))
            }
        }
    }
    let row = crate::models::wallet::WalletRow {
        id: req.id.clone(),
        server_id: req.server_id.clone(),
        addr: req.addr.clone(),
        device: req.device.clone(),
        pool_address: req.pool_address.clone(),
        pool_protocol: req.pool_protocol,
        fee_bps: req.fee_bps,
        enabled: req.enabled,
        note: None,
        status: 0,
        error: None,
        created_at: None,
        updated_at: None,
    };
    let row2 = row.clone();
    st.db
        .send(move |conn| qwallets::upsert_wallet(conn, &row2))
        .await
        .map_err(ApiError::internal)?;
    audit_wallet(
        &st,
        EventType::WalletCreate,
        &req.server_id,
        &req.id,
        req.fee_bps,
        req.confirm_text.clone(),
        None,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "message": "ok", "id": req.id })),
    ))
}

#[cfg(feature = "v2")]
pub async fn wallet_update(
    State(st): State<AppState>,
    Path(id): Path<String>,
    body: JsonBody<WalletUpsert>,
) -> ApiResult<Json<serde_json::Value>> {
    let JsonBody(req) = body;
    if req.id != id {
        return Err(ApiError::bad("id path/body mismatch"));
    }
    validate_bps(req.fee_bps)?;
    let prev = st
        .db
        .send({
            let id = id.clone();
            move |conn| {
                let mut stmt =
                    conn.prepare("SELECT server_id, fee_bps, enabled FROM wallets WHERE id = ?1")?;
                let out = stmt
                    .query_map(rusqlite::params![id], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i32>(1)?,
                            r.get::<_, i32>(2)?,
                        ))
                    })?
                    .next()
                    .transpose()?;
                Ok(out)
            }
        })
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "wallet not found"))?;

    // D13-E1 触发面：新值 fee_bps>0 且（启用 或 费率上调 或 从禁用启用）⇒ 确认句必需
    let rate_increased = req.fee_bps > prev.1;
    let enabling = prev.2 == 0 && req.enabled == 1;
    if req.fee_bps > 0 && (rate_increased || enabling || prev.0 != req.server_id) {
        match req.confirm_text.as_deref() {
            Some(t) if t == expected_confirm_text(req.fee_bps) => {}
            _ => {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "confirm_text missing or mismatched",
                ))
            }
        }
    }
    let row = crate::models::wallet::WalletRow {
        id: id.clone(),
        server_id: req.server_id.clone(),
        addr: req.addr.clone(),
        device: req.device.clone(),
        pool_address: req.pool_address.clone(),
        pool_protocol: req.pool_protocol,
        fee_bps: req.fee_bps,
        enabled: req.enabled,
        note: None,
        status: 0,
        error: None,
        created_at: None,
        updated_at: None,
    };
    let row2 = row.clone();
    st.db
        .send(move |conn| qwallets::upsert_wallet(conn, &row2))
        .await
        .map_err(ApiError::internal)?;
    audit_wallet(
        &st,
        EventType::WalletUpdate,
        &req.server_id.clone(),
        &id,
        req.fee_bps,
        req.confirm_text.clone(),
        Some(prev.1),
    )
    .await;
    Ok(Json(json!({ "message": "ok" })))
}

#[cfg(feature = "v2")]
pub async fn wallet_delete(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let n =
        st.db
            .send({
                let id = id.clone();
                move |conn| {
                    Ok(conn.execute("DELETE FROM wallets WHERE id = ?1", rusqlite::params![id])?)
                }
            })
            .await
            .map_err(ApiError::internal)?;
    if n == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "wallet not found"));
    }
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        EventType::WalletDelete,
        ResultKind::Success,
    );
    e.target_type = Some("wallet".into());
    e.target_id = Some(id);
    st.audit.emit(e);
    Ok(Json(json!({ "message": "ok" })))
}

/// D13-E1：确认句原文入审计（high）；多费率行检测（INV-1/D15 黄条+审计各一次）。
#[cfg(feature = "v2")]
async fn audit_wallet(
    st: &AppState,
    event: EventType,
    server_id: &str,
    wallet_id: &str,
    new_bps: i32,
    confirm_text: Option<String>,
    old_bps: Option<i32>,
) {
    let mut e = AuditEvent::new(
        st.now_ms(),
        uuid::Uuid::now_v7().to_string(),
        event,
        ResultKind::Success,
    );
    e.target_type = Some("wallet".into());
    e.target_id = Some(wallet_id.to_string());
    e.diff_before = old_bps.map(|b| json!({ "old_rate": b }).to_string());
    let mut after = json!({ "new_rate": new_bps });
    if let Some(ct) = &confirm_text {
        after["confirm_text"] = json!(ct);
    }
    e.diff_after = Some(crate::audit::diff::redacted_json(&after));
    st.audit.emit(e);

    // INV-1 唯一生效行检查（§3.2/§12-D15）：>1 条 enabled=1 且 fee_bps>0 ⇒ 审计黄条源
    let sid = server_id.to_string();
    let wid = wallet_id.to_string();
    let dup = st
        .db
        .send({
            let sid = sid.clone();
            move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id FROM wallets WHERE server_id = ?1 AND enabled = 1 AND fee_bps > 0 ORDER BY created_at ASC, id ASC",
                )?;
                let ids = stmt.query_map(rusqlite::params![sid], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(ids)
            }
        })
        .await
        .unwrap_or_default();
    if dup.len() > 1 {
        let mut e = AuditEvent::new(
            st.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::WalletMultipleFeeRows,
            ResultKind::Success,
        );
        e.target_type = Some("server".into());
        e.target_id = Some(sid.clone());
        e.diff_after = Some(
            json!({ "fee_rows_active": dup, "effective_first": dup.first(), "touched": wid })
                .to_string(),
        );
        st.audit.emit(e);
    }
}

/// 405 面注册辅助：v1 构建下 GET-only 路由 ⇒ POST/PUT/DELETE 自动 405（T2 行为门）。
pub fn v1_route_stub() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/api/wallet/new", axum::routing::get(v1_wallet_readonly))
        .route("/api/wallet/{id}", axum::routing::get(v1_wallet_readonly))
}
