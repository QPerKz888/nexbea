//! 自动通道共享类型（§5；platform feature，M4.4 实现）。

use serde::{Deserialize, Serialize};

/// 调度表行的状态机（§6.2-V15 state 列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    Candidate,
    Active,
    Standby,
    Cooldown,
}
