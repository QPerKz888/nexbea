//! fee-config 缓存态（§3.4 尾：`fee_config_cache` V8 + 进程内镜像）。
//!
//! 内存态是**热路径唯一读面**（会话 attach / 披露 / verify），DB 表是其持久
//! 镜像（重启恢复 + 面板直读）。状态语义与 §3.5 状态机一一对应；`as_str()`
//! 的取值 = V8 status 列值域（unknown|active|unlisted|stale_cache|suspended）。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::db::query::fee::ConfigCacheRow;
use crate::models::fee::FeeState;

/// 单币生效态（`Active`/`GraceCached` 时 `fee_bps>0` 且 wallet 已验签）。
#[derive(Debug, Clone)]
pub struct CoinFeeState {
    pub coin: String,
    pub state: FeeState,
    /// 当前可计费的开发费 bps（0=不抽开发费）。**GraceCached 沿用上一份验签
    /// 通过的值**（D23），Suspended/Unlisted/Inactive=0。
    pub fee_bps: u16,
    pub wallet: String,
    pub worker_suffix: String,
    /// fee-config 的 pool 字段（"same_as_user" | 显式池；跨池约束 §3.2）。
    pub pool_match: String,
    pub version: u64,
    pub etag: Option<String>,
    pub fetched_at_ms: i64,
    pub grace_deadline_ms: Option<i64>,
    pub last_error: Option<String>,
    /// 下发附加开关（§3.5：false ⇒ Suspended 期欠账直接作废并记录）。
    pub repay_allowed: bool,
    /// 连续失败计数（退避 1→2→4→…→4×interval，§3.4 周期）。
    pub failure_streak: u32,
    /// pending-coin 上报去重（每币 24h ≤1，§3.4 404 行）。
    pub last_pending_report_ms: i64,
}

impl CoinFeeState {
    fn unknown(coin: &str) -> Self {
        Self {
            coin: coin.to_string(),
            state: FeeState::Inactive,
            fee_bps: 0,
            wallet: String::new(),
            worker_suffix: ".nb".into(),
            pool_match: "same_as_user".into(),
            version: 0,
            etag: None,
            fetched_at_ms: 0,
            grace_deadline_ms: None,
            last_error: None,
            repay_allowed: true,
            failure_streak: 0,
            last_pending_report_ms: 0,
        }
    }

    /// 面板披露 `source` 字段（§8.3：live|cache|suspended；INV-2/D23）。
    pub fn source(&self) -> &'static str {
        match self.state {
            FeeState::Active => "live",
            FeeState::GraceCached => "cache",
            FeeState::Suspended => "suspended",
            _ => "none",
        }
    }

    /// 当前**可计费**开发费 bps（§3.5）：Active/GraceCached 沿用验签通过值，
    /// Unlisted/Suspended/Inactive ⇒ 0（不改派）。`fee_bps` 本身保留最近一次
    /// 验签通过值，不因挂起清零——Suspended 期欠账要用它算「本应计费」。
    pub fn effective_dev_bps(&self) -> u16 {
        match self.state {
            FeeState::Active | FeeState::GraceCached => self.fee_bps,
            _ => 0,
        }
    }

    /// Suspended 期每条被接受矿工份额「本应」计入补缴队列的开发费单位（§3.5）。
    pub fn suspended_should_bps(&self) -> u16 {
        if self.state == FeeState::Suspended {
            self.fee_bps
        } else {
            0
        }
    }

    /// 从 V8 行恢复（启动装载）：DB 只存最近一份，内存重建运行字段。
    pub fn from_cache_row(r: ConfigCacheRow) -> Self {
        let state = match r.status.as_str() {
            "active" => FeeState::Active,
            "unlisted" => FeeState::Unlisted,
            "stale_cache" => FeeState::GraceCached,
            "suspended" => FeeState::Suspended,
            _ => FeeState::Inactive,
        };
        // fee_bps 恒保留最近验签通过值（计费门控在 effective_dev_bps/suspended_should_bps）。
        Self {
            coin: r.coin,
            state,
            fee_bps: r.fee_bps.max(0) as u16,
            wallet: r.wallet.unwrap_or_default(),
            worker_suffix: r.worker_suffix.unwrap_or_else(|| ".nb".into()),
            pool_match: r.pool.unwrap_or_else(|| "same_as_user".into()),
            version: r.version.max(0) as u64,
            etag: r.etag,
            fetched_at_ms: r.fetched_at_ms,
            grace_deadline_ms: r.grace_deadline_ms,
            last_error: r.last_error,
            repay_allowed: true,
            failure_streak: 0,
            last_pending_report_ms: 0,
        }
    }
}

/// 全币内存表（client 单写、会话/端点多读）。
#[derive(Default)]
pub struct FeeStateMap {
    inner: RwLock<HashMap<String, CoinFeeState>>,
}

impl FeeStateMap {
    pub fn new() -> Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// 读快照（会话 attach / 披露用）；无条目 = unknown 零态。
    pub fn get(&self, coin: &str) -> CoinFeeState {
        self.inner
            .read()
            .unwrap()
            .get(coin)
            .cloned()
            .unwrap_or_else(|| CoinFeeState::unknown(coin))
    }

    pub fn update<R>(&self, coin: &str, f: impl FnOnce(&mut CoinFeeState) -> R) -> R {
        let mut w = self.inner.write().unwrap();
        let e = w
            .entry(coin.to_string())
            .or_insert_with(|| CoinFeeState::unknown(coin));
        f(e)
    }

    pub fn coins(&self) -> Vec<String> {
        self.inner.read().unwrap().keys().cloned().collect()
    }

    pub fn snapshot(&self) -> Vec<CoinFeeState> {
        self.inner.read().unwrap().values().cloned().collect()
    }
}
