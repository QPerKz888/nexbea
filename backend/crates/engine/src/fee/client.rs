//! fee-config 拉取客户端（§3.4/§3.5）。
//!
//! 实装面：ETag 条件请求 + Ed25519 验签 + 状态机（Active/GraceCached/Suspended/
//! Unlisted）+ 404→pending-coin 上报（24h 去重）+ Suspended 期欠账入
//! `fee_repay_queue` + 恢复后分批注入（`accrete_debt`）。
//!
//! 安全边界（INV-4/D23）：
//! - 拉取失败/验签失败/超时 ⇒ **零参数更新**：宽限内 GraceCached 沿用上一份
//!   验签通过的配置继续计费（source=cache）；Suspended 仅由宽限超期触发。
//! - 本接口只能收紧本地开发费参数（费率/钱包仍需面板展示，§3.6）；不存在
//!   「按远端配置改写钱包」的通用通道（原版 REMOTE_* 的架构性风险不复存在）。
//! - 任何路径都不触碰矿工份额转发面。
//!
//! 端点 = `[fee] platform_base_url`（发行配置注入；二进制内无内置源站，§2.3）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Deserialize;

use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::db::DbHandle;
use crate::fee::cache::{CoinFeeState, FeeStateMap};
use crate::models::fee::FeeState;
use crate::security::Clock;

/// §3.4 响应体 schema（字段缺失=坏配置；version 必须单调不回退按 §4.5 发布语义，
/// 客户端只认「最新一次验签通过」，不做本地回退判定）。
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigJson {
    pub coin: String,
    #[serde(default = "default_pool_match")]
    pub pool: String,
    pub wallet: String,
    pub fee_bps: i64,
    #[serde(default = "default_suffix")]
    pub worker_suffix: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    #[allow(dead_code)]
    pub updated_at: Option<String>,
    /// §3.5：平台可远程关闭补缴（false ⇒ Suspended 期欠账直接作废并记录）。
    #[serde(default)]
    pub repay_allowed: Option<bool>,
}

fn default_pool_match() -> String {
    "same_as_user".into()
}
fn default_suffix() -> String {
    ".nb".into()
}

/// 单次拉取的网络结果（HTTP 层已归一；签名尚未验证）。
#[derive(Debug, Clone)]
pub enum FetchOutcome {
    New {
        raw: Vec<u8>,
        etag: Option<String>,
        signature: Option<String>,
        key_id: Option<String>,
    },
    NotModified,
    Unlisted,
    Failed(String),
}

/// 状态机事件类别（网络结果 + 验签结论归一后的纯输入，§3.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvKind {
    FetchOk,
    NotModified,
    /// 验签失败/坏配置：**等同 5xx**（D23），参数零更新。
    SigInvalid,
    Unlisted,
    FetchFailed,
}

/// 纯状态转移结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub status: FeeState,
    /// 重置宽限时钟（仅 FetchOk/NotModified）。
    pub grace_reset: bool,
    /// 进入 Suspended 的沿（调用方审计 + 后续入队开启）。
    pub entered_suspended: bool,
}

/// §3.5 状态机的唯一纯函数（集成测试 T7 通过驱动 `poll_coin` 间接覆盖；
/// 单元层直接钉死转移表）。`has_config` = 已握有一份验签通过的配置。
pub fn next_state(
    prev: FeeState,
    has_config: bool,
    ev: EvKind,
    now_ms: i64,
    grace_deadline_ms: Option<i64>,
) -> Transition {
    let grace_hit = grace_deadline_ms.map(|d| now_ms > d).unwrap_or(true);
    let (status, grace_reset) = match ev {
        EvKind::FetchOk => (FeeState::Active, true),
        EvKind::NotModified => (FeeState::Active, true),
        EvKind::Unlisted => (FeeState::Unlisted, false),
        // 失败/坏签名：有缓存配置 ⇒ 宽限内 GraceCached；超期 ⇒ Suspended。
        // 从未拿到配置 ⇒ Suspended 无可停（Inactive：dev 恒 0，语义等同）。
        EvKind::SigInvalid | EvKind::FetchFailed => {
            if !has_config {
                (FeeState::Inactive, false)
            } else if grace_hit {
                (FeeState::Suspended, false)
            } else {
                (FeeState::GraceCached, false)
            }
        }
    };
    Transition {
        status,
        grace_reset,
        entered_suspended: prev != FeeState::Suspended && status == FeeState::Suspended,
    }
}

/// 验签（§3.4）：`X-Nexbea-Signature: ed25519=<base64>`，摘要
/// `SHA-512(b"nexbea/fee-config v1\n" || raw_body)`，公钥按 `X-Nexbea-Key-Id`
/// （sha256(pubkey)[..4] hex8）从 pinned_pubkeys 选择；无匹配=验签失败。
/// 摘要与验签实现在 [`crate::fee::sig`]（platform 签/ engine 验同一代码路径）。
pub fn verify_signature(
    raw: &[u8],
    sig_header: Option<&str>,
    key_id: Option<&str>,
    pinned: &[(String, ed25519_dalek::VerifyingKey)],
) -> bool {
    let Some(rest) = sig_header else { return false };
    let b64 = match rest.strip_prefix("ed25519=") {
        Some(s) => s.trim(),
        // 容错：裸 base64（无算法前缀）
        None => rest.trim(),
    };
    let Some(want_id) = key_id.map(|s| s.trim().to_ascii_lowercase()) else {
        return false;
    };
    pinned
        .iter()
        .find(|(id, _)| *id == want_id)
        .is_some_and(|(_, vk)| crate::fee::sig::verify_body(vk, raw, b64))
}

/// 验签通过后的参数应用（INV-2：只在这里更新 fee_bps/wallet/suffix/version）。
pub fn apply_config(st: &mut CoinFeeState, cfg: &ConfigJson, now_ms: i64, grace_ms: i64) {
    st.state = FeeState::Active;
    st.fee_bps = cfg
        .fee_bps
        .clamp(0, crate::fee::accumulator::MAX_TOTAL_BPS as i64) as u16;
    st.wallet = cfg.wallet.clone();
    st.worker_suffix = cfg.worker_suffix.clone();
    st.pool_match = cfg.pool.clone();
    st.version = cfg.version.max(0) as u64;
    st.fetched_at_ms = now_ms;
    st.grace_deadline_ms = Some(now_ms + grace_ms);
    st.last_error = None;
    st.failure_streak = 0;
    if let Some(v) = cfg.repay_allowed {
        st.repay_allowed = v;
    }
}

/// 失败类事件的参数侧效应（**INV-4/D23：零参数更新** + 退避计数 + 错误留痕）。
/// 状态可迁移到 GraceCached/Suspended，但 `fee_bps/wallet/version` 不动——
/// 计费门控在 [`CoinFeeState::effective_dev_bps`]，Suspended 期「本应计费」走
/// [`CoinFeeState::suspended_should_bps`]（补缴队列基准）。
pub fn apply_failure(st: &mut CoinFeeState, status: FeeState, err: &str) {
    st.state = status;
    st.failure_streak = st.failure_streak.saturating_add(1);
    st.last_error = Some(err.to_string());
}

/// pending-coin 上报去重窗（§3.4：每币每 24h 至多一次）。
pub const PENDING_REPORT_MIN_GAP_MS: i64 = 24 * 3600 * 1000;

/// 运行期开关：运维手动暂停开发费（§8.3 pause/resume；与自动 Suspended 同语义，
/// 仍需审计 fee_config_change result=deferred）。
#[derive(Default)]
pub struct ManualPause(AtomicBool);

impl ManualPause {
    pub fn paused(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    pub fn set(&self, v: bool) {
        self.0.store(v, Ordering::Relaxed);
    }
}

/// 拉取调度（纯函数便于 T7 快进测试）：`poll_interval ±10% 抖动`、失败退避
/// 1→2→4→…→上限 4×interval（§3.4 周期）。
pub fn next_delay_ms(base_ms: u64, failure_streak: u32, jitter_ratio: f64) -> u64 {
    let base = base_ms.max(1);
    let exp = base.saturating_mul(1u64 << failure_streak.min(6));
    let capped = exp.min(base.saturating_mul(4).max(base));
    let j = (jitter_ratio.clamp(-0.5, 0.5) * capped as f64).round() as i64;
    (capped as i64 + j).max(250) as u64
}

// —————————————————————————— 网络层（可注入 base_url；T7 用 axum stub） ——————————————————————————

pub struct FeeHttpClient {
    pub tls: Arc<rustls::ClientConfig>,
    pub connect_timeout: std::time::Duration,
}

impl FeeHttpClient {
    pub fn new(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            tls,
            connect_timeout: std::time::Duration::from_secs(10),
        }
    }

    pub async fn fetch(&self, base_url: &str, coin: &str, etag: Option<&str>) -> FetchOutcome {
        let url = format!(
            "{}/v1/fee-config?coin={}",
            base_url.trim_end_matches('/'),
            urlencoding(coin)
        );
        let mut headers: Vec<(&str, String)> = Vec::new();
        if let Some(e) = etag {
            headers.push(("If-None-Match", e.to_string()));
        }
        let total = std::time::Duration::from_secs(15);
        match tokio::time::timeout(
            total,
            crate::fee::http::request(
                &url,
                "GET",
                &headers,
                None,
                Some(self.tls.clone()),
                self.connect_timeout,
            ),
        )
        .await
        {
            Err(_) => FetchOutcome::Failed("fetch timeout".into()),
            Ok(Err(e)) => FetchOutcome::Failed(format!("{e:#}")),
            Ok(Ok(r)) => {
                // 先取头再移 body（HttpResponse 部分移动防护）
                let etag = r.header("etag").map(|s| s.to_string());
                let signature = r.header("x-nexbea-signature").map(|s| s.to_string());
                let key_id = r.header("x-nexbea-key-id").map(|s| s.to_string());
                match r.status {
                    200 => FetchOutcome::New {
                        raw: r.body,
                        etag,
                        signature,
                        key_id,
                    },
                    304 => FetchOutcome::NotModified,
                    404 => FetchOutcome::Unlisted,
                    other => FetchOutcome::Failed(format!("http {other}")),
                }
            }
        }
    }

    pub async fn post_json(&self, url: &str, body: &[u8]) -> Result<u16, String> {
        self.post_json_h(url, body, &[]).await
    }

    /// 带额外请求头的 POST（F6：`/v1/fee-report` 的 `X-Report-Token` 准入头；
    /// pending-coin 等其余面继续走无头 `post_json`）。
    pub async fn post_json_h(
        &self,
        url: &str,
        body: &[u8],
        extra_headers: &[(&str, String)],
    ) -> Result<u16, String> {
        let mut headers: Vec<(&str, String)> =
            vec![("content-type", "application/json".to_string())];
        headers.extend(extra_headers.iter().map(|(k, v)| (*k, v.clone())));
        match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            crate::fee::http::request(
                url,
                "POST",
                &headers,
                Some(body),
                Some(self.tls.clone()),
                self.connect_timeout,
            ),
        )
        .await
        {
            Err(_) => Err("post timeout".into()),
            Ok(Err(e)) => Err(format!("{e:#}")),
            Ok(Ok(r)) => Ok(r.status),
        }
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// §3.4 周期：连接复用 reqwest client——本项目零 reqwest（见 workspace 注），
/// 每币每周期复用 [`FeeHttpClient`] 内的 rustls ClientConfig（会话票据复用），
/// TCP 层每请求一连接（低频拉取，开销可忽；登记偏差）。
pub struct ClientConfig {
    pub base_url: String,
    pub poll_interval_ms: u64,
    pub grace_ms: i64,
    /// (key_id hex8, VerifyingKey)——启动期从 pinned_pubkeys 解析。
    pub pinned: Vec<(String, ed25519_dalek::VerifyingKey)>,
}

/// poll_coin 结果（changed=参数/状态变化 ⇒ 调用方扇出；report_due=本轮应
/// 上报 pending-coin——404 去重窗已在状态更新时判定/续期）。
#[derive(Debug, Clone, Copy, Default)]
pub struct PollSummary {
    pub changed: bool,
    pub report_due: bool,
}

/// 单币一次完整拉取（网络 → 验签 → 状态机 → 缓存表 → 审计）。
pub async fn poll_coin(
    db: &DbHandle,
    audit: &crate::audit::AuditHandle,
    clock: &Arc<dyn Clock>,
    http: &FeeHttpClient,
    cfg: &ClientConfig,
    states: &FeeStateMap,
    coin: &str,
) -> PollSummary {
    let now = clock.now_ms();
    let prev = states.get(coin);
    let outcome = http.fetch(&cfg.base_url, coin, prev.etag.as_deref()).await;
    // —— 归一事件 ——
    let mut raw_text: Option<String> = None;
    let (ev, cfg_json, err_text, etag_new, sig_field, key_field) = match outcome {
        FetchOutcome::New {
            raw,
            etag,
            signature,
            key_id,
        } => {
            // raw_body 留档 = **验签原文**（§3.4：先验签后反序列化；缓存表存原始字节）
            raw_text = Some(String::from_utf8_lossy(&raw).to_string());
            let ok = verify_signature(&raw, signature.as_deref(), key_id.as_deref(), &cfg.pinned);
            if !ok {
                (
                    EvKind::SigInvalid,
                    None,
                    Some("signature verify failed".to_string()),
                    etag,
                    signature,
                    key_id,
                )
            } else {
                match serde_json::from_slice::<ConfigJson>(&raw) {
                    Ok(c) if c.coin.eq_ignore_ascii_case(coin) => {
                        (EvKind::FetchOk, Some(c), None, etag, signature, key_id)
                    }
                    Ok(_) => (
                        EvKind::SigInvalid, // 签名有效但 coin 不符 = 配置异常，按等同面处理
                        None,
                        Some("coin mismatch in signed config".into()),
                        etag,
                        signature,
                        key_id,
                    ),
                    Err(e) => (
                        EvKind::SigInvalid,
                        None,
                        Some(format!("config parse: {e}")),
                        etag,
                        signature,
                        key_id,
                    ),
                }
            }
        }
        FetchOutcome::NotModified => (EvKind::NotModified, None, None, None, None, None),
        FetchOutcome::Unlisted => (EvKind::Unlisted, None, None, None, None, None),
        FetchOutcome::Failed(e) => (EvKind::FetchFailed, None, Some(e), None, None, None),
    };

    let has_config = !prev.wallet.is_empty() && prev.version > 0;
    let tr = next_state(prev.state, has_config, ev, now, prev.grace_deadline_ms);
    let changed_state = tr.status != prev.state;

    // —— 应用（INV-2：仅 FetchOk 改参数；NotModified 只刷新时钟/etag） ——
    let (applied, report_due) = states.update(coin, |st| {
        match ev {
            EvKind::FetchOk => {
                let c = cfg_json.as_ref().expect("FetchOk carries config");
                let wallet_changed = st.wallet != c.wallet || st.fee_bps as i64 != c.fee_bps;
                apply_config(st, c, now, cfg.grace_ms);
                if let Some(e) = &etag_new {
                    st.etag = Some(e.clone());
                }
                (wallet_changed, false)
            }
            EvKind::NotModified => {
                st.state = tr.status;
                st.fetched_at_ms = now;
                st.grace_deadline_ms = Some(now + cfg.grace_ms);
                st.failure_streak = 0;
                (false, false)
            }
            EvKind::Unlisted => {
                st.state = FeeState::Unlisted;
                st.fee_bps = 0;
                st.wallet = String::new();
                st.grace_deadline_ms = None;
                st.failure_streak = 0;
                // pending 上报去重（§3.4：每币 24h ≤1）
                let due = now - st.last_pending_report_ms >= PENDING_REPORT_MIN_GAP_MS;
                if due {
                    st.last_pending_report_ms = now;
                }
                (false, due)
            }
            EvKind::SigInvalid | EvKind::FetchFailed => {
                let e = err_text.clone().unwrap_or_else(|| "fetch failed".into());
                apply_failure(st, tr.status, &e);
                (false, false)
            }
        }
    });

    // —— 缓存表镜像（V8；面板披露直读）。raw_body 存验签原文（若有），
    //    供 disclosure「raw」字段与事后复核。——
    let snap = states.get(coin);
    // 全部 owned 化后进闭包（单写者队列要求 'static）。
    let sig_col = sig_field.clone();
    let key_col = key_field.clone();
    let pool_col = snap.pool_match.clone();
    let wallet_col = snap.wallet.clone();
    let suffix_col = snap.worker_suffix.clone();
    let etag_col = snap.etag.clone();
    let err_col = snap.last_error.clone();
    let status_col = snap.state.as_str().to_string();
    let db2 = db.clone();
    let coin2 = coin.to_string();
    let _ = db2
        .send(move |conn| {
            crate::db::query::fee::cache_upsert(
                conn,
                &coin2,
                Some(&pool_col),
                Some(&wallet_col),
                snap.fee_bps as i64,
                Some(&suffix_col),
                snap.version as i64,
                etag_col.as_deref(),
                sig_col.as_deref(),
                key_col.as_deref(),
                &status_col,
                snap.fetched_at_ms,
                snap.grace_deadline_ms,
                err_col.as_deref(),
                raw_text.as_deref(),
            )
        })
        .await;

    // —— 审计 ——
    if ev == EvKind::SigInvalid {
        let mut e = AuditEvent::new(
            now,
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeConfigSigInvalid,
            ResultKind::Fail,
        );
        e.target_type = Some("fee-config".into());
        e.target_id = Some(coin.to_string());
        e.reason = err_text.clone();
        e.severity = Severity::High;
        audit.emit(e).await;
    } else if ev == EvKind::FetchFailed && changed_state {
        let mut e = AuditEvent::new(
            now,
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeConfigFetchFailed,
            ResultKind::Fail,
        );
        e.target_type = Some("fee-config".into());
        e.target_id = Some(coin.to_string());
        e.reason = err_text.clone();
        audit.emit(e).await;
    }
    if tr.entered_suspended {
        // 进入 Suspended：宽限超期停收（后续接受份额转入补缴队列）
        let mut e = AuditEvent::new(
            now,
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeConfigChange,
            ResultKind::Deferred,
        );
        e.target_id = Some(coin.to_string());
        e.reason =
            Some("grace expired -> suspended (dev fee paused, accrual to repay queue)".into());
        audit.emit(e).await;
    }
    if (applied || changed_state)
        && matches!(ev, EvKind::FetchOk | EvKind::NotModified | EvKind::Unlisted)
    {
        // §3.6-4：费率/钱包变化 ⇒ fee_config_change（high，diff old/new）
        if !matches!(ev, EvKind::NotModified) {
            let mut e = AuditEvent::new(
                now,
                uuid::Uuid::now_v7().to_string(),
                EventType::FeeConfigChange,
                ResultKind::Success,
            );
            e.target_type = Some("fee-config".into());
            e.target_id = Some(coin.to_string());
            e.diff_before = Some(
                serde_json::json!({"old_rate": prev.fee_bps, "old_addr": prev.wallet, "old_version": prev.version})
                    .to_string(),
            );
            e.diff_after = Some(crate::audit::diff::redacted_json(&serde_json::json!({
                "new_rate": snap.fee_bps, "new_addr": snap.wallet,
                "new_version": snap.version, "source": snap.source(),
            })));
            audit.emit(e).await;
        }
    }
    PollSummary {
        changed: applied || changed_state,
        report_due,
    }
}

/// §4.4 POST /v1/pending-coin（404 触发，24h 去重在调用方已做）。
pub async fn report_pending_coin(
    http: &FeeHttpClient,
    base_url: &str,
    coin: &str,
    pool_host: &str,
    engine_hint: &str,
) -> Result<(), String> {
    let url = format!("{}/v1/pending-coin", base_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "coin": coin, "pool_host": pool_host, "engine_hint": engine_hint,
    });
    let status = http.post_json(&url, body.to_string().as_bytes()).await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("pending-coin http {status}"))
    }
}

/// 启动时装载 V8 → 内存（重启不丢 etag/grace 时钟）。
pub async fn load_cache_into_states(db: &DbHandle, states: &FeeStateMap, now_ms: i64) {
    let rows = db
        .send(|conn| {
            let mut stmt = conn.prepare(
                "SELECT coin, pool, wallet, fee_bps, worker_suffix, version, etag, signature,
                        key_id, status, fetched_at_ms, grace_deadline_ms, last_error, raw_body
                 FROM fee_config_cache",
            )?;
            let mut out = Vec::new();
            let q = stmt.query_map([], |r| {
                Ok(crate::db::query::fee::ConfigCacheRow {
                    coin: r.get(0)?,
                    pool: r.get(1)?,
                    wallet: r.get(2)?,
                    fee_bps: r.get(3)?,
                    worker_suffix: r.get(4)?,
                    version: r.get(5)?,
                    etag: r.get(6)?,
                    signature: r.get(7)?,
                    key_id: r.get(8)?,
                    status: r.get(9)?,
                    fetched_at_ms: r.get(10)?,
                    grace_deadline_ms: r.get(11)?,
                    last_error: r.get(12)?,
                    raw_body: r.get(13)?,
                })
            })?;
            for row in q {
                out.push(row?);
            }
            Ok(out)
        })
        .await
        .unwrap_or_default();
    for row in rows {
        let mut st = CoinFeeState::from_cache_row(row);
        // 装载后立刻按当前时刻重新过一遍宽限判定（离线重启=失败事件语义）。
        // 仅迁移状态，fee_bps 保留作补缴基准（effective_dev_bps 已按状态门控）。
        let grace_hit = st.grace_deadline_ms.map(|d| now_ms > d).unwrap_or(true);
        if matches!(st.state, FeeState::Active | FeeState::GraceCached) && grace_hit {
            st.state = FeeState::Suspended;
        }
        let coin = st.coin.clone();
        states.update(&coin, |slot| *slot = st);
    }
}

/// 时钟推进后的宽限复检（scheduler 30s tick；不拉网也能从 GraceCached 落
/// Suspended——T7-②⑤ 的快进路径）。返回进入 Suspended 的币列表。
pub fn recheck_grace(states: &FeeStateMap, now_ms: i64) -> Vec<String> {
    let mut suspended = Vec::new();
    for st in states.snapshot() {
        if matches!(st.state, FeeState::Active | FeeState::GraceCached) {
            let hit = st.grace_deadline_ms.map(|d| now_ms > d).unwrap_or(false);
            if hit {
                states.update(&st.coin, |slot| {
                    slot.state = FeeState::Suspended;
                    // fee_bps 保留（补缴基准）；effective_dev_bps 已按状态返回 0
                });
                suspended.push(st.coin);
            }
        }
    }
    suspended
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};

    fn st(state: FeeState, deadline: Option<i64>) -> CoinFeeState {
        CoinFeeState {
            coin: "ETC".into(),
            state,
            fee_bps: 10,
            wallet: "0xabc".into(),
            worker_suffix: ".nb".into(),
            pool_match: "same_as_user".into(),
            version: 7,
            etag: Some("W/7-ETC".into()),
            fetched_at_ms: 0,
            grace_deadline_ms: deadline,
            last_error: None,
            repay_allowed: true,
            failure_streak: 0,
            last_pending_report_ms: 0,
        }
    }

    #[test]
    fn transition_table() {
        // Active + 失败（宽限内） ⇒ GraceCached，时钟不重置
        let t = next_state(FeeState::Active, true, EvKind::FetchFailed, 100, Some(1000));
        assert_eq!(t.status, FeeState::GraceCached);
        assert!(!t.grace_reset);
        // Active + 验签失败（宽限内）⇒ GraceCached（D23：不即刻 Suspended）
        let t = next_state(FeeState::Active, true, EvKind::SigInvalid, 100, Some(1000));
        assert_eq!(t.status, FeeState::GraceCached);
        // 宽限超期 ⇒ Suspended（沿=true）
        let t = next_state(
            FeeState::GraceCached,
            true,
            EvKind::FetchFailed,
            1001,
            Some(1000),
        );
        assert_eq!(t.status, FeeState::Suspended);
        assert!(t.entered_suspended);
        // Suspended + 成功 ⇒ Active（恢复；补缴注入在 repay）
        let t = next_state(FeeState::Suspended, true, EvKind::FetchOk, 2000, None);
        assert_eq!(t.status, FeeState::Active);
        assert!(t.grace_reset);
        // 从未有配置 + 失败 ⇒ Inactive（无费可停；dev 恒 0）
        let t = next_state(FeeState::Inactive, false, EvKind::FetchFailed, 1, None);
        assert_eq!(t.status, FeeState::Inactive);
        // 404 ⇒ Unlisted（无论有无缓存）
        let t = next_state(FeeState::Active, true, EvKind::Unlisted, 1, Some(1000));
        assert_eq!(t.status, FeeState::Unlisted);
        // 304 ⇒ Active + 宽限重置（恢复沿）
        let t = next_state(
            FeeState::GraceCached,
            true,
            EvKind::NotModified,
            1,
            Some(1000),
        );
        assert_eq!(t.status, FeeState::Active);
        assert!(t.grace_reset);
    }

    #[test]
    fn backoff_schedule() {
        // 1→2→4→上限 4×interval（±10% 抖动在 ratio 参数上）
        assert_eq!(next_delay_ms(1000, 0, 0.0), 1000);
        assert_eq!(next_delay_ms(1000, 1, 0.0), 2000);
        assert_eq!(next_delay_ms(1000, 2, 0.0), 4000);
        assert_eq!(next_delay_ms(1000, 3, 0.0), 4000); // capped at 4×
        let j = next_delay_ms(1000, 0, 0.1);
        assert!((900..=1100).contains(&j));
    }

    #[test]
    fn config_parse_defaults() {
        let c: ConfigJson = serde_json::from_slice(
            br#"{"coin":"ETC","wallet":"0x1","fee_bps":10,"version":42,"updated_at":"x"}"#,
        )
        .unwrap();
        assert_eq!(c.worker_suffix, ".nb");
        assert_eq!(c.pool, "same_as_user");
        assert_eq!(c.repay_allowed, None);
    }

    #[test]
    fn recheck_grace_suspends_on_clock_advance() {
        let states = FeeStateMap::default();
        states.update("ETC", |s| {
            *s = st(FeeState::GraceCached, Some(1000));
        });
        assert!(recheck_grace(&states, 999).is_empty());
        let hit = recheck_grace(&states, 1001);
        assert_eq!(hit, vec!["ETC".to_string()]);
        assert_eq!(states.get("ETC").state, FeeState::Suspended);
        assert_eq!(
            states.get("ETC").effective_dev_bps(),
            0,
            "Suspended ⇒ 可计费开发费=0"
        );
        assert_eq!(
            states.get("ETC").suspended_should_bps(),
            10,
            "补缴基准=本应计费值（不清零）"
        );
    }

    #[test]
    fn verify_sig_helper() {
        use ed25519_dalek::{Signer, SigningKey};
        let seed = [5u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        // key_id = sha256(vk)[..4] hex8（与 sig.rs 同式）
        let mut h = sha2::Sha256::new();
        h.update(vk.as_bytes());
        let d: [u8; 32] = h.finalize().into();
        let kid: String = d[..4].iter().map(|b| format!("{b:02x}")).collect();
        let body = br#"{"coin":"ETC","wallet":"0x1","fee_bps":10,"version":1}"#;
        let mut hh = Sha512::new();
        hh.update(b"nexbea/fee-config v1\n");
        hh.update(body);
        let digest: [u8; 64] = hh.finalize().into();
        let sig = sk.sign(&digest);
        let hdr = format!(
            "ed25519={}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes())
        );
        let pinned = vec![(kid.clone(), vk)];
        assert!(verify_signature(body, Some(&hdr), Some(&kid), &pinned));
        assert!(!verify_signature(
            b"tampered",
            Some(&hdr),
            Some(&kid),
            &pinned
        ));
        assert!(!verify_signature(
            body,
            Some(&hdr),
            Some("deadbeef"),
            &pinned
        ));
        assert!(!verify_signature(body, None, Some(&kid), &pinned));
    }
}
