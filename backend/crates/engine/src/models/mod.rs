//! 跨模块共享数据类型（§1.2 边界规则：业务模块之间只经 models + 三个句柄通信）。

pub mod audit;
pub mod cert;
pub mod server;
pub mod stats;
pub mod user;
pub mod wallet;

#[cfg(feature = "platform")]
pub mod auto;
#[cfg(any(feature = "v2", feature = "platform"))]
pub mod fee;
