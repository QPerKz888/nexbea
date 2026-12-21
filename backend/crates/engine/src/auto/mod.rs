//! 自动通道（§5；整目录 `#[cfg(feature="platform")]` = 服务端角色）。
//!
//! M4.4 实装：`listener.rs`（tcp/wss 接入，共用 §7.5 闸门）、`infer.rs`（币种判定
//! 唯一优先级表 D18：authorize 后缀 > ?coin= > default_coin > subscribe 提示；
//! 提示永不改写字节，§5.2.1 剥离是唯一声明式改写）、`scheduler.rs`（打分+故障切换）、
//! `wss.rs`（stratum-over-WebSocket）。托管费 fee_bps 走同一累加器（§3.1 hosting_fee）。
