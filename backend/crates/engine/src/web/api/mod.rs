//! REST 处理器分组（§1.2 `web/api/`）。
//! 门控说明（§2.2）：`ports/devices/stats/system/security` 全构建注册；
//! `wallets` 写路径仅 v2+（v1 = 只读观测 + 405 面，见 wallets.rs）；
//! `fee/auto/bridge/platform` 子模块在对应 feature 才存在（v1 Router 对象图
//! 内**不存在** `/v1/fee-config`、`/api/nexbea/platform/*`、`/api/nexbea/auto/*`）。

pub mod ports;
pub mod security;
pub mod system;
pub mod wallets;
