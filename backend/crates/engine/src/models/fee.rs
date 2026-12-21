//! fee 域共享类型（§3.1 术语表强制：`user_fee`/`dev_fee`/`hosting_fee` 三名永不混写；
//! 原版 `pump` 语义污染，§A6/D3）。
//!
//! M1 = 类型骨架；记账/路由/拉取客户端实现在 `nexbea::fee`（M4.1，T5/T7）。

use serde::{Deserialize, Serialize};

/// 生效费率三元组（INV-3 校验前的请求值；钳制规则见 §3.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rates {
    pub user_bps: i32,
    pub dev_bps: i32,
}

/// fee-config 状态机状态（§3.5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeeState {
    /// 无生效开发费（INV-1 未触发或从未拿到配置）。
    Inactive,
    /// 最近一次拉取验签通过，Active。
    Active,
    /// 币种未上架（§4.4 pending 上报路径）。
    Unlisted,
    /// 宽限期内沿用上一份验签通过的配置（§3.5 GraceCached）。
    GraceCached,
    /// 宽限超期，暂停计费（§3.5 Suspended）。
    Suspended,
}

impl FeeState {
    pub fn as_str(self) -> &'static str {
        match self {
            FeeState::Inactive => "inactive",
            FeeState::Active => "active",
            FeeState::Unlisted => "unlisted",
            FeeState::GraceCached => "stale_cache",
            FeeState::Suspended => "suspended",
        }
    }
}
