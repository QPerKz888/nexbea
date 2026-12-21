//! `wallets` 行（V6 后 = 显式费率钱包 + 观测行；§8.5 wallets[] 方言）。
//!
//! 兼容契约（§2.3-4 豁免清单）：`ratio` 作为 `fee_bps/10000.0` 的**别名输出**在
//! v1 响应同样存在（观测值），`fee_bps` 为权威字段；v1 对钱包**零写入零路由**。

use serde::{Deserialize, Serialize};

/// 与 V6 后 wallets 表逐列一致；ratio 为派生别名（声明顺序对齐 §8.5 键序）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletRow {
    pub id: String,
    pub server_id: String,
    pub addr: String,
    pub device: String,
    pub pool_address: String,
    pub pool_protocol: i32,
    /// 权威费率字段（V6 起 DB 只存 fee_bps；ratio 仅存在于 Wire 输出层）。
    pub fee_bps: i32,
    pub enabled: i32,
    pub note: Option<String>,
    pub status: i32,
    pub error: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

/// 线上响应形态（§8.5：`{id,server_id,addr,device,pool_address,pool_protocol,ratio,fee_bps,enabled}` + 其余观测列）。
#[derive(Debug, Clone, Serialize)]
pub struct WalletWire {
    pub id: String,
    pub server_id: String,
    pub addr: String,
    pub device: String,
    pub pool_address: String,
    pub pool_protocol: i32,
    /// 兼容别名：fee_bps/10000.0（§8.5；v1 恒原样输出观测值）。
    pub ratio: f64,
    /// 权威字段（§2.3 兼容契约豁免：v1 亦合法输出）。
    pub fee_bps: i32,
    pub enabled: i32,
    pub note: Option<String>,
    pub status: i32,
    pub error: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl From<&WalletRow> for WalletWire {
    fn from(w: &WalletRow) -> Self {
        Self {
            id: w.id.clone(),
            server_id: w.server_id.clone(),
            addr: w.addr.clone(),
            device: w.device.clone(),
            pool_address: w.pool_address.clone(),
            pool_protocol: w.pool_protocol,
            ratio: w.fee_bps as f64 / 10000.0,
            fee_bps: w.fee_bps,
            enabled: w.enabled,
            note: w.note.clone(),
            status: w.status,
            error: w.error.clone(),
            created_at: w.created_at.clone(),
            updated_at: w.updated_at.clone(),
        }
    }
}
