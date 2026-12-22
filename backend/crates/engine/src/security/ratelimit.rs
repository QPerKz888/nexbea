//! 每 IP 令牌桶（§7.2 参数表 #5/#6：governor `Quota::per_minute(10).allow_burst(6)`，
//! `retain_recent()` 每 60s）。
//!
//! 生产实现 [`GovernorGate`] 严格使用 governor（规格选型）；集成测试需要确定性时钟，
//! 经同一 [`RateGate`] trait 注入 [`ManualRateGate`]（同参数语义的纯算术令牌桶）。
//! 两个实现共用参数常量，不存在口径漂移。

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Mutex;

use governor::{Quota, RateLimiter};

use crate::security::Clock;

/// 参数表 #5（单点定义）。
pub const LOGIN_PER_MINUTE: u32 = 10;
/// 参数表 #5 burst。
pub const LOGIN_BURST: u32 = 6;
/// 参数表 #6：桶内存回收节奏 60s。
pub const RETAIN_INTERVAL_SECS: u64 = 60;
/// 参数表 #13：`/changepassword` 每用户 5/min。
pub const CHANGEPW_PER_MINUTE: u32 = 5;
/// 参数表 #14：配置导入每 IP 5/min。
pub const IMPORT_PER_MINUTE: u32 = 5;

/// 限流裁决结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDeny {
    /// 429 的 Retry-After 秒数（≥1）。
    pub retry_after_secs: u64,
}

pub trait RateGate: Send + Sync + 'static {
    /// 允许 → Ok(())；超限 → 拒绝（含建议等待时间）。
    fn check(&self, key: &str) -> Result<(), RateDeny>;
}

type LoginLimiter = RateLimiter<
    String,
    governor::state::keyed::DefaultKeyedStateStore<String>,
    governor::clock::DefaultClock,
>;

fn login_quota() -> Quota {
    Quota::per_minute(NonZeroU32::new(LOGIN_PER_MINUTE).unwrap())
        .allow_burst(NonZeroU32::new(LOGIN_BURST).unwrap())
}

/// 生产实现：governor keyed GCRA 桶（时钟 = quanta，单调防回拨）。
pub struct GovernorGate {
    limiter: LoginLimiter,
}

impl Default for GovernorGate {
    fn default() -> Self {
        Self::new()
    }
}

impl GovernorGate {
    pub fn new() -> Self {
        Self {
            limiter: LoginLimiter::keyed(login_quota()),
        }
    }

    /// 独立配额桶（§4.4 pending-coin=60/min/IP 等「与登录互不影响」的公开面）。
    pub fn with_quota(per_minute: u32, burst: u32) -> Self {
        let q = Quota::per_minute(NonZeroU32::new(per_minute.max(1)).expect("quota≥1"))
            .allow_burst(NonZeroU32::new(burst.max(1)).expect("burst≥1"));
        Self {
            limiter: LoginLimiter::keyed(q),
        }
    }

    /// 参数表 #6：每 60s 回收不活跃桶（面板登录速率低时桶数量恒定小）。
    pub fn spawn_retain_task(gate: std::sync::Arc<GovernorGate>) {
        tokio::spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_secs(RETAIN_INTERVAL_SECS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                gate.limiter.retain_recent();
            }
        });
    }
}

impl RateGate for GovernorGate {
    fn check(&self, key: &str) -> Result<(), RateDeny> {
        match self.limiter.check_key(&key.to_string()) {
            Ok(()) => Ok(()),
            Err(negative) => {
                use governor::clock::Clock as _;
                let wait = negative.wait_time_from(self.limiter.clock().now());
                Err(RateDeny {
                    retry_after_secs: wait.as_secs().max(1),
                })
            }
        }
    }
}

/// 确定性实现（集成测试注入 Clock）：容量 burst、每秒按 per_minute/60 回补。
pub struct ManualRateGate {
    per_minute: u32,
    burst: u32,
    clock: std::sync::Arc<dyn Clock>,
    cells: Mutex<HashMap<String, (f64, i64)>>,
}

impl ManualRateGate {
    pub fn new(per_minute: u32, burst: u32, clock: std::sync::Arc<dyn Clock>) -> Self {
        Self {
            per_minute,
            burst,
            clock,
            cells: Mutex::new(HashMap::new()),
        }
    }
    pub fn login(clock: std::sync::Arc<dyn Clock>) -> Self {
        Self::new(LOGIN_PER_MINUTE, LOGIN_BURST, clock)
    }
}

impl RateGate for ManualRateGate {
    fn check(&self, key: &str) -> Result<(), RateDeny> {
        let now_ms = self.clock.now_ms();
        let mut map = self.cells.lock().unwrap();
        let entry = map
            .entry(key.to_string())
            .or_insert((self.burst as f64, now_ms));
        // 回补：per_minute/60000 每毫秒
        let refill = (now_ms - entry.1).max(0) as f64 * (self.per_minute as f64 / 60_000.0);
        entry.0 = (entry.0 + refill).min(self.burst as f64);
        entry.1 = now_ms;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            Ok(())
        } else {
            let need = 1.0 - entry.0;
            let wait_ms = (need / (self.per_minute as f64 / 60_000.0)).ceil() as u64;
            Err(RateDeny {
                retry_after_secs: wait_ms.div_ceil(1000).max(1),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::TestClock;

    #[test]
    fn manual_gate_burst_then_reject_with_retry_after() {
        let clock = TestClock::new(0);
        let gate = ManualRateGate::login(clock.clone());
        for _ in 0..LOGIN_BURST {
            gate.check("1.2.3.4").expect("burst 内容量应放行");
        }
        let deny = gate.check("1.2.3.4").expect_err("burst 后应拒绝");
        assert!(
            deny.retry_after_secs >= 1 && deny.retry_after_secs <= 7,
            "1 cell 回补 = 6s"
        );
        // 回补 1 格
        clock.advance_ms(6_100);
        gate.check("1.2.3.4").expect("回补后放行");
        // 不同 key 互不影响
        gate.check("9.9.9.9").expect("新 key 满桶");
    }

    #[test]
    fn governor_gate_accepts_burst_and_rejects_overflow() {
        // governor 用真实 quanta 时钟：同一瞬间打满 burst 的语义与手动桶一致。
        let gate = GovernorGate::new();
        for _ in 0..LOGIN_BURST {
            gate.check("5.6.7.8").expect("burst 内放行");
        }
        let deny = gate.check("5.6.7.8").expect_err("瞬时第 7 个必须 429");
        assert!(deny.retry_after_secs >= 1);
    }
}
