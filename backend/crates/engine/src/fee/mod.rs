//! V2 开发费机制（§3；整目录 `#[cfg(any(feature="v2",feature="platform"))]` 隔离——
//! v1 编译单元内不存在 `nexbea::fee::` 模块路径串，§2.3 符号门/字节门据此审计）。
//!
//! M1 = 术语与边界声明。M4.1 实装（T5/T7/T16）：
//! - `accumulator.rs`：确定性份额路由器 ShareRouter + FeeAccumStore（§3.3；
//!   worker_key=(server_id, 完整 username 观测串)；INV-3 运行期只可下调钳制；
//!   暂停冻结记账 + acc 上界 11999/19999，D22）；
//! - `channel.rs`：fee 钱包 authorize/难度域策略（注 5：宁少收不批量拒）；
//! - `client.rs`：fee-config 拉取 + ETag + Ed25519 验签 + 状态机（§3.4/§3.5，
//!   验签失败=等同 5xx 宽限，D23）；
//! - `cache.rs` / `repay.rs`：fee_config_cache(V8) / fee_repay_queue(V13) 持久化；
//! - `disclosure.rs`：面板披露区块聚合（§3.6）+ 矿工自证端点数据面（§8.3 fee·公开）。
//!
//! 红线（硬约束③/§3.2）：开发费只来自平台下发（INV-2）、仅当用户抽水>0 触发（INV-1）、
//! 10 bps 固定档、(user+dev)≤2000（INV-3）、永不阻断矿工份额（INV-4）。

pub mod accumulator;
pub mod channel;
pub mod client;
