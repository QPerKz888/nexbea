//! 出站隧道状态机 + 在途缓冲（§5.6 tunnel.rs）：
//!
//! ```text
//! Connecting ──open──► Online ──write/read err/pong 超时──► Backoff(1s→2→4→…→60s，±20% 抖动)
//!     ▲                    │                                    │ retry timer
//!     └────────────────────┴───────────────────────────────────► Connecting
//! ```
//! - **Offline 期间新矿机连接立即拒绝**（TCP 层 drop，`allow_dial=false`）；
//! - 在途方向仅「submit 上行」有界缓冲：全局 FIFO [`INFLIGHT_CAP`]=10000，
//!   满则丢最旧并计数（面板可见）；notify 下行不缓冲（离线即弃=读侧不落地）；
//! - 退避基数经 [`Backoff::jitter`]（可注入恒等函数做确定性测试），时钟经
//!   [`crate::security::Clock`] 注入（虚拟时钟直测退避序列 1→2→4→…→60）。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use serde_json::json;
use tokio::sync::mpsc;

use crate::security::Clock;

/// §5.6 在途 submit 全局 FIFO 上限。
pub const INFLIGHT_CAP: usize = 10_000;
/// 退避上限/起点（秒）。
pub const BACKOFF_BASE_SECS: u64 = 1;
pub const BACKOFF_MAX_SECS: u64 = 60;

/// 退避调度（虚拟时钟可测）：失败 → base=min(MAX, 1<<failures)，
/// 实际等待 = base × jitter()（jitter ∈ [0.8,1.2]，测试注入恒等 ⇒ 精确序列）。
pub struct Backoff {
    pub clock: Arc<dyn Clock>,
    failures: AtomicU32,
    next_retry_ms: AtomicI64,
    pub jitter: Arc<dyn Fn(f64) -> f64 + Send + Sync>,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(std::sync::Arc::new(crate::security::SystemClock) as Arc<dyn Clock>)
    }
}

impl Backoff {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            failures: AtomicU32::new(0),
            next_retry_ms: AtomicI64::new(0),
            jitter: Arc::new(|_x| {
                // ±20%（rand 均匀采样；生产默认。入参=未抖动因子 1.0，
                // 返回值=抖动因子，见 note_failure）
                let r: f64 = rand::random();
                0.8 + r * 0.4
            }),
        }
    }

    /// 指数基数（秒，封顶 60）：第 n 次失败 ⇒ min(60, 2^(n-1))。
    pub fn base_secs(&self) -> u64 {
        let n = self.failures.load(Ordering::Relaxed);
        if n == 0 {
            return 0;
        }
        (BACKOFF_BASE_SECS << ((n - 1).min(6))).min(BACKOFF_MAX_SECS)
    }

    /// 记一次失败并返回本次排定的重试时刻（ms）。
    pub fn note_failure(&self) -> i64 {
        let n = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        let base = (BACKOFF_BASE_SECS << ((n - 1).min(6))).min(BACKOFF_MAX_SECS);
        let jittered = ((base as f64) * (self.jitter)(1.0)).max(0.2);
        let wait_ms = (jittered * 1000.0) as i64;
        let now = self.clock.now_ms();
        self.next_retry_ms.store(now + wait_ms, Ordering::Relaxed);
        now + wait_ms
    }

    /// 成功 ⇒ 失败计数与退避清零（1s 起退）。
    pub fn note_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.next_retry_ms.store(0, Ordering::Relaxed);
    }

    /// 当前是否允许发起出站连接（退避窗内=false）。
    pub fn allow_dial(&self) -> bool {
        self.clock.now_ms() >= self.next_retry_ms.load(Ordering::Relaxed)
    }

    /// 距下次可重试的毫秒（0=可试）。
    pub fn next_retry_in_ms(&self) -> i64 {
        (self.next_retry_ms.load(Ordering::Relaxed) - self.clock.now_ms()).max(0)
    }

    pub fn failures(&self) -> u32 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// 隧道宏观态（面板/status 用）：Online / Backoff / Connecting。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplinkState {
    Connecting,
    Online,
    Backoff,
}

/// 出站可用性（每桥进程一个）：state + 退避 + 最近 RTT。
pub struct Tunnel {
    pub backoff: Backoff,
    online: AtomicUsize, // 0=Connecting/Backoff, 1=Online
    rtt_ms: AtomicI64,
}

impl Tunnel {
    pub fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            backoff: Backoff::new(clock),
            online: AtomicUsize::new(0),
            rtt_ms: AtomicI64::new(-1),
        })
    }
    pub fn state(&self) -> UplinkState {
        if self.online.load(Ordering::Relaxed) == 1 {
            UplinkState::Online
        } else if self.backoff.next_retry_in_ms() > 0 {
            UplinkState::Backoff
        } else {
            UplinkState::Connecting
        }
    }
    pub fn note_up(&self, rtt_ms: i64) {
        self.backoff.note_success();
        self.rtt_ms.store(rtt_ms, Ordering::Relaxed);
        self.online.store(1, Ordering::Relaxed);
    }
    pub fn note_down(&self) {
        self.online.store(0, Ordering::Relaxed);
        self.backoff.note_failure();
    }
    pub fn allow_dial(&self) -> bool {
        self.backoff.allow_dial()
    }
    pub fn snapshot(&self) -> serde_json::Value {
        json!({
            "uplink_state": match self.state() {
                UplinkState::Online => "online",
                UplinkState::Backoff => "backoff",
                UplinkState::Connecting => "connecting",
            },
            "next_retry_in_ms": self.backoff.next_retry_in_ms(),
            "backoff_failures": self.backoff.failures(),
            "rtt_ms": self.rtt_ms.load(Ordering::Relaxed),
        })
    }
}

/// 在途缓冲条目：帧 + 归属会话的投递通道（drain 时按通道回投，会话重连后
/// 从自己通道按序取走 ⇒ 全局 FIFO 的跨会话时序 = 入队时序）。
struct BufEntry {
    target: mpsc::UnboundedSender<Bytes>,
    frame: Bytes,
}

/// 全局在途 submit FIFO（§5.6：满则丢最旧并计数；跨会话共享一个上限）。
pub struct InflightQueue {
    q: Mutex<VecDeque<BufEntry>>,
    cap: usize,
    pub dropped_full: AtomicU64,
    /// drain 时会话已消失（矿机断开）=帧不可投递丢弃（与「满丢」分口径）。
    pub dropped_stale: AtomicU64,
    /// 历史最高水位（面板缓冲水位展示）。
    peak: AtomicUsize,
}

impl InflightQueue {
    pub fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            q: Mutex::new(VecDeque::new()),
            cap,
            dropped_full: AtomicU64::new(0),
            dropped_stale: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
        })
    }

    /// 入队；容量满 ⇒ 丢最旧并计数（返回被丢帧数 0/1）。
    pub fn push(self: &Arc<Self>, target: mpsc::UnboundedSender<Bytes>, frame: Bytes) -> bool {
        let mut dropped = false;
        {
            let mut q = self.q.lock().unwrap();
            if q.len() >= self.cap {
                q.pop_front();
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                dropped = true;
            }
            q.push_back(BufEntry { target, frame });
            let len = q.len();
            self.peak.fetch_max(len, Ordering::Relaxed);
        }
        dropped
    }

    /// 排空（隧道恢复）：把全部条目回投各自会话通道；通道关闭=会话已散，
    /// 计 dropped_stale。返回 (已投递, 不可投递)。
    pub fn drain(self: &Arc<Self>) -> (usize, usize) {
        let entries: VecDeque<BufEntry> = std::mem::take(&mut *self.q.lock().unwrap());
        let (mut ok, mut stale) = (0usize, 0usize);
        for e in entries {
            if e.target.send(e.frame).is_ok() {
                ok += 1;
            } else {
                stale += 1;
                self.dropped_stale.fetch_add(1, Ordering::Relaxed);
            }
        }
        (ok, stale)
    }

    pub fn buffered(&self) -> usize {
        self.q.lock().unwrap().len()
    }
    pub fn snapshot(&self) -> serde_json::Value {
        json!({
            "buffered": self.buffered(),
            "cap": self.cap,
            "dropped_full": self.dropped_full.load(Ordering::Relaxed),
            "dropped_stale": self.dropped_stale.load(Ordering::Relaxed),
            "peak": self.peak.load(Ordering::Relaxed),
        })
    }
}

/// 上行帧方向嗅探（只读不写）：**仅按 method 名**识别 submit（§5.6 桥不解析
/// stratum 语义、永不改写；嗅探失败一律按「非 submit」处理=离线即弃，
/// 宁弃不冒险缓冲错类型）。serde 紧凑形态（MockMiner/主流矿机）直查子串，
/// 其余带空白方言走 JSON 解析兜底。
pub fn is_submit_uplink(frame: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(frame) else {
        return false;
    };
    if text.contains("\"method\":\"mining.submit\"") {
        return true;
    }
    serde_json::from_str::<serde_json::Value>(text.trim_end())
        .ok()
        .and_then(|v| {
            v.get("method")
                .and_then(|m| m.as_str())
                .map(|m| m == "mining.submit")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::TestClock;

    fn backoff_with(clock: Arc<TestClock>) -> Backoff {
        let mut b = Backoff::new(clock as Arc<dyn Clock>);
        b.jitter = Arc::new(|x| x); // 恒等 ⇒ 精确退避序列（T14 断言 [1,2,4,…]）
        b
    }

    #[test]
    fn backoff_sequence_1_2_4_to_60_with_virtual_clock() {
        let clock = TestClock::new(0);
        let b = backoff_with(clock.clone());
        let expected = vec![1, 2, 4, 8, 16, 32, 60, 60, 60];
        let mut got = Vec::new();
        for _ in 0..expected.len() {
            let at = b.note_failure();
            // note_failure 返回绝对重试时刻 ⇒ 断言等待时长本身
            got.push((at - clock.now_ms()) / 1000); // 恒等抖动 ⇒ 秒精确
            clock.advance_ms(1000); // 推进到下一次失败时刻（仍在窗内递增退避）
        }
        expected
            .iter()
            .zip(got.iter())
            .for_each(|(e, g)| assert_eq!(e, g, "退避序列（§5.6 1→2→4→…→60）: got {got:?}"));
        // 成功清零后再失败 ⇒ 回到 1s 起
        b.note_success();
        clock.advance_ms(70_000);
        assert!(b.allow_dial());
        let at = b.note_failure();
        assert_eq!(at - clock.now_ms(), 1000);
    }

    #[test]
    fn jitter_band_is_20pct() {
        let clock = TestClock::new(0);
        let b = Backoff::new(clock.clone() as Arc<dyn Clock>);
        // 生产抖动：base=60s 的 12 次采样落 [48,72]s
        b.failures.store(7, Ordering::Relaxed);
        for _ in 0..12 {
            b.failures.store(7, Ordering::Relaxed);
            let at = b.note_failure();
            let d = at - clock.now_ms();
            assert!((48_000..=72_000).contains(&d), "±20% 窗: {d}ms");
        }
    }

    #[test]
    fn inflight_full_drops_oldest_and_counts_overflow() {
        let q = InflightQueue::new(4);
        let (tx, mut _rx) = mpsc::unbounded_channel();
        for i in 0..9u8 {
            q.push(tx.clone(), Bytes::from(vec![i]));
        }
        // 9 入 4 容 ⇒ 满丢最旧 5 次（==超额数，T14 断言口径）；留存=最新 4 条
        assert_eq!(q.dropped_full.load(Ordering::Relaxed), 5);
        assert_eq!(q.buffered(), 4);
        let (ok, stale) = q.drain();
        assert_eq!((ok, stale), (4, 0));
        let mut got = Vec::new();
        while let Ok(f) = _rx.try_recv() {
            got.push(f);
        }
        assert_eq!(
            got.first().unwrap().as_ref(),
            &[5u8],
            "丢最旧后首条=第 6 入"
        );
        assert_eq!(got.last().unwrap().as_ref(), &[8u8]);
        assert_eq!(q.peak.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn inflight_drain_keeps_order_and_counts_stale() {
        // drain 保序 + 死亡会话（通道已关）计入 dropped_stale
        let (tx_live, mut rx_live) = mpsc::unbounded_channel();
        let q = InflightQueue::new(10);
        let dead = {
            let (t, r) = mpsc::unbounded_channel::<Bytes>();
            drop(r);
            t
        };
        q.push(tx_live.clone(), Bytes::from_static(b"a"));
        q.push(dead, Bytes::from_static(b"b"));
        q.push(tx_live.clone(), Bytes::from_static(b"c"));
        let (ok, stale) = q.drain();
        assert_eq!((ok, stale), (2, 1));
        assert_eq!(q.dropped_stale.load(Ordering::Relaxed), 1);
        assert_eq!(rx_live.try_recv().unwrap(), Bytes::from_static(b"a"));
        assert_eq!(rx_live.try_recv().unwrap(), Bytes::from_static(b"c"));
    }

    #[test]
    fn submit_sniffing_shapes() {
        assert!(is_submit_uplink(
            b"{\"id\":7,\"method\":\"mining.submit\",\"params\":[\"w\",\"j\",\"e\",\"t\",\"n\"]}\n"
        ));
        // 带空白方言（pretty JSON）也要命中
        assert!(is_submit_uplink(
            b"{ \"id\" : 7, \"method\" : \"mining.submit\", \"params\" : [] }\n"
        ));
        assert!(!is_submit_uplink(
            b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"w\",\"x\"]}\n"
        ));
        assert!(!is_submit_uplink(b"garbage\n"));
    }
}
