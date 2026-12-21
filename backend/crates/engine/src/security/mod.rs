//! 安全栈（§7）：口令哈希 / JWT / 锁定状态机 / captcha / 限流 / bans。
//!
//! 所有时间判定走注入的 [`Clock`]：生产 = SystemClock；测试 = TestClock（T8 的
//! 快进场景要求确定性，禁止真实 sleep）。

pub mod argon;
pub mod bans;
pub mod captcha;
pub mod jwt;
pub mod lockout;
pub mod ratelimit;
pub mod totp;

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

/// 时间源（epoch 毫秒）。
pub trait Clock: Send + Sync + 'static {
    fn now_ms(&self) -> i64;
}

#[derive(Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// 测试时钟：单调可手动推进（集成测试注入；对生产代码不可见仅为 pub）。
#[derive(Debug, Default)]
pub struct TestClock {
    ms: AtomicI64,
}

impl TestClock {
    pub fn new(start_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            ms: AtomicI64::new(start_ms),
        })
    }
    pub fn advance_ms(&self, delta: i64) {
        self.ms.fetch_add(delta, Ordering::SeqCst);
    }
    pub fn set_ms(&self, v: i64) {
        self.ms.store(v, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.ms.load(Ordering::SeqCst)
    }
}

/// epoch ms → ISO8601 UTC（审计/展示用；无外部时间库依赖）。
pub fn epoch_ms_to_rfc3339(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .map(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| ms.to_string())
        })
        .unwrap_or_else(|_| ms.to_string())
}
