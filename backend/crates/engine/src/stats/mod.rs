//! 实时统计（§1.2 `stats/`）：store.rs=短键内存态宿主（§6.3 内存=秒级实时源），
//! scheduler.rs=30s/15min/45–60min 采样落库（M2.5）。

pub mod scheduler;
pub mod store;

pub use scheduler::{Scheduler, SchedulerIntervals};
pub use store::{GuardCounters, StatsHandle, StatsStore};
