//! `servers` 行 + `GET /api/ports` 聚合方言（§8.5/§8.6）。
//!
//! V5 后**不存在** pattern_addr/replace_addr/proxy_addr/proxy_device（D14/D9）；
//! protocol 值域 0/1/3（3=nginx 隧道监听观测值，运行期不启动，§6.2-V5）。

use serde::{Deserialize, Serialize};

/// 与 V5 后 servers 表逐列一致；序列化顺序 = 原版 port-config.json 兼容子集顺序。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerRow {
    pub id: String,
    pub port: i32,
    pub name: Option<String>,
    pub currency: Option<String>,
    pub category: Option<String>,
    pub protocol: i32,
    pub limit_connections: i32,
    pub pool_address: Option<String>,
    pub pool_address2: Option<String>,
    pub connect_mode: i32,
    pub connect_mode2: i32,
    pub mode: i32,
    pub status: i32,
    pub error: Option<String>,
    pub nc: i32,
    pub created_at: String,
    pub updated_at: String,
}

/// `GET /api/ports` 聚合单元（§C:98 / §8.6：`[{server, wallets, stat, setting}]`）。
#[derive(Debug, Clone, Serialize)]
pub struct PortAggregate {
    pub server: ServerRow,
    /// §8.5 wallets[] 方言（含 ratio 别名 + fee_bps 权威字段）——非裸 DB 行。
    pub wallets: Vec<super::wallet::WalletWire>,
    pub stat: super::stats::PortStat,
    pub setting: super::super::config::legacy::PortSetting,
}

/// PUT /api/port/{id} 补丁体（缺省字段保持原值）。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServerPatch {
    pub port: Option<i32>,
    pub name: Option<String>,
    pub currency: Option<String>,
    pub category: Option<String>,
    pub protocol: Option<i32>,
    pub limit_connections: Option<i32>,
    pub pool_address: Option<String>,
    pub pool_address2: Option<String>,
    pub connect_mode: Option<i32>,
    pub connect_mode2: Option<i32>,
    pub mode: Option<i32>,
    pub status: Option<i32>,
}

impl ServerRow {
    /// nginx 隧道监听判别（全工程唯一判据 = protocol=3，D14）。
    pub fn is_nginx_tunnel(&self) -> bool {
        self.protocol == 3
    }
}

/// §6.2-V5 运行期裁决固定文案（error 列内容；测试断言引用本常量）。
pub const PROTOCOL3_ERROR: &str = "protocol=3 (nginx tunnel) not implemented; see spec §12.2-6";
