//! 平台运营模式（§4；整目录 `#[cfg(feature="platform")]`）。
//!
//! D1：platform 不是独立程序——同一 engine 二进制 + 同一面板（「平台运营」Tab），
//! 复用既有 JWT/防爆破/审计栈，无第二套鉴权（§4.1）。
//!
//! M4.2/M4.3 实装：`config_file.rs`（fee_config.json §4.2）、`validator.rs`（§4.3
//! 校验失败不落盘）、`publish.rs`（版本+快照+回滚）、`sign.rs`（Ed25519）、
//! `ledger.rs`（台账 §4.7 + report 上报幂等 batch）、`pending.rs`（未上架聚合 §4.4）、
//! `api.rs`（管理 `/api/nexbea/platform/*` + 公开 `/v1/*`——v1/v2 构建该前缀 404）。
