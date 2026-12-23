//! REST 处理器分组（§1.2 `web/api/`）。
//! 门控说明（§2.2）：`ports/devices/stats/system/security` 全构建注册；
//! `wallets` 写路径仅 v2+（v1 = 只读观测 + 405 面，见 wallets.rs）；
//! `fee/auto/bridge/platform` 子模块在对应 feature 才存在（v1 Router 对象图
//! 内**不存在** `/v1/fee-config`、`/api/nexbea/platform/*`、`/api/nexbea/auto/*`）。

#[cfg(feature = "v2")]
pub mod bridge;
#[cfg(feature = "v2")]
pub mod fee;
/// §8.2 保名兼容子集（日志族/聚合观测/系统盘/cert 别名/ratio 410；全构建）。
pub mod legacy;
pub mod ports;
// 平台管理/下发面不在此处：处理器与路由装配位于 `crate::platform::api`
// （§4 整目录 cfg；router.rs 经 crate::platform::api::{public_routes, admin_routes}）。
pub mod security;
pub mod system;
pub mod wallets;
