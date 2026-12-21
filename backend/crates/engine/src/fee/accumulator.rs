//! 确定性份额路由器（§3.3）——M1 声明接口与常量，实现在 M4.1（T5 口径 = 记账基数 A）。

/// 记账单位：bps·share（满 10000 = 路由 1 条份额）。
pub const BPS_BASE: u64 = 10_000;
/// 平台开发费固定档（§3.1 dev_fee=10 bps=0.1%；来自 fee-config，本地不可改，INV-2）。
pub const DEV_FEE_BPS: i32 = 10;
/// INV-3 上限：user+dev ≤ 2000 bps。
pub const MAX_TOTAL_BPS: i32 = 2000;
/// V17 CHECK 值域（D22：封顶保证 flush 行恒满足约束）。
pub const ACC_USER_MAX: u64 = 11_999;
pub const ACC_DEV_MAX: u64 = 19_999;
