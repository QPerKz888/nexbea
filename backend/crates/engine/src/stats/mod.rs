//! 实时统计 store（§1.2 `stats/`：store.rs 短键内存态宿主，§6.3 内存=秒级实时源）。
//! M1 = 空壳句柄（`GET /api/ports` 的 stat 恒零 + 连接数占位）；
//! M2 填入 thh/f_h/phh/rr 短键环形缓冲与 30s/15min/45–60min 采样落库。

pub mod store;

pub use store::{StatsHandle, StatsStore};
