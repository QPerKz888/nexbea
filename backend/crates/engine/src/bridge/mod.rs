//! 免部署 EXE 桥（§5.6；整目录 `#[cfg(feature="v2")]`——bridge 是 v2 的客户端角色，
//! platform 构建通过蕴含 v2 亦含本模块）。
//!
//! M1 = 模块声明。M4.5 实装：`wizard.rs`（首启向导）、`tunnel.rs`（出站 wss + 退避 +
//! 缓冲）、`beacon.rs`（UDP 信标，默认关）、`lan.rs`（地址枚举）。
//! 上游 = `[bridge] upstream_wss`（发行注入，同样无内置端点）。
