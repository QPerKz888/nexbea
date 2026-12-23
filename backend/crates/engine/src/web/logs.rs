//! 进程内日志环形缓冲（§8.2 日志族 `/api/running/log`、`/api/error/log`、
//! `/api/request/log`、`/api/worker/{id}/error/log` 的真实数据源，安全审查④）。
//!
//! 设计：tracing `Layer` 把经过全局 EnvFilter 的事件（含 tower_http 请求面）
//! 复制进有界 `VecDeque`——**有界**（内存红线 §7.5：会话缓冲预算同族纪律，
//! 永不按日志量增长）；面板日志视图从环尾读「最近 N 行」。不落盘、不外发
//! （无远程语义；日志内容含钱包/用户名时仅在已认证的 JWT 面可见）。
//!
//! 测试装配不装全局 subscriber ⇒ 环为空，端点如实返回空尾（不造假行）。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

/// 环容量（行）。每行 ≤2KB 量级 ⇒ 上界 ≈8MB 量级，远低于会话缓冲预算。
pub const LOG_RING_CAP: usize = 4000;
/// 单行最大长度（超长截断，防单事件撑爆环预算）。
const LINE_MAX_CHARS: usize = 2048;

#[derive(Debug, Clone)]
pub struct LogRecord {
    pub ts_ms: i64,
    /// "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE"
    pub level: &'static str,
    pub target: String,
    pub line: String,
}

#[derive(Default)]
pub struct LogRing {
    inner: Mutex<VecDeque<LogRecord>>,
}

impl LogRing {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 全局环（run 装配与 init_tracing 的 RingLayer 必须同源；main.rs 与
    /// run() 双调 init_tracing 的既有时序下，只有进程级单例能保证「装 subscriber
    /// 的那条路」和「AppState 读的那条路」指向同一个环）。
    pub fn global() -> Arc<Self> {
        static RING: std::sync::OnceLock<Arc<LogRing>> = std::sync::OnceLock::new();
        RING.get_or_init(LogRing::new).clone()
    }

    pub(crate) fn push(&self, rec: LogRecord) {
        let mut q = self.inner.lock().unwrap();
        if q.len() >= LOG_RING_CAP {
            q.pop_front();
        }
        q.push_back(rec);
    }

    /// 环尾 `limit` 行，`keep` 过滤器决定纳入（保序：旧→新）。
    pub fn tail<F: Fn(&LogRecord) -> bool>(&self, limit: usize, keep: F) -> Vec<String> {
        let q = self.inner.lock().unwrap();
        q.iter()
            .filter(|r| keep(r))
            .rev()
            .take(limit.min(10_000))
            .map(|r| r.line.clone())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 把事件写入环的 tracing Layer（挂在 registry 上，与 stderr fmt 层并列）。
pub struct RingLayer {
    ring: Arc<LogRing>,
}

impl RingLayer {
    pub fn new(ring: Arc<LogRing>) -> (Self, Arc<LogRing>) {
        (Self { ring: ring.clone() }, ring)
    }
}

struct LineVisitor {
    msg: String,
    extra: String,
}

impl Visit for LineVisitor {
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "message" {
            self.msg.push_str(v);
        } else {
            self.extra.push_str(&format!(" {}={}", f.name(), v));
        }
    }
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            self.msg.push_str(&format!("{v:?}"));
        } else {
            self.extra.push_str(&format!(" {}={:?}", f.name(), v));
        }
    }
}

impl<S: Subscriber> Layer<S> for RingLayer {
    fn on_event(&self, ev: &Event<'_>, _ctx: Context<'_, S>) {
        let md = ev.metadata();
        let mut v = LineVisitor {
            msg: String::new(),
            extra: String::new(),
        };
        ev.record(&mut v);
        let mut line = format!(
            "{} {:>5} {}: {}{}",
            now_wall_ms(),
            md.level().as_str(),
            md.target(),
            v.msg,
            v.extra
        );
        if line.chars().count() > LINE_MAX_CHARS {
            line.truncate(LINE_MAX_CHARS.saturating_mul(2).min(line.len()));
            if let Some(cut) = line.char_indices().nth(LINE_MAX_CHARS) {
                line.truncate(cut.0);
            }
            line.push_str("···[truncated]");
        }
        self.ring.push(LogRecord {
            ts_ms: now_wall_ms(),
            level: match *md.level() {
                tracing::Level::ERROR => "ERROR",
                tracing::Level::WARN => "WARN",
                tracing::Level::INFO => "INFO",
                tracing::Level::DEBUG => "DEBUG",
                tracing::Level::TRACE => "TRACE",
            },
            target: md.target().to_string(),
            line,
        });
    }
}

fn now_wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 全局请求面事件的 target 前缀（tower_http TraceLayer ⇒ 「请求日志」真实源）。
pub const REQUEST_TARGET_PREFIX: &str = "tower_http";

pub fn is_request_record(r: &LogRecord) -> bool {
    r.target.starts_with(REQUEST_TARGET_PREFIX)
}

pub fn is_error_record(r: &LogRecord) -> bool {
    matches!(r.level, "ERROR" | "WARN")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_bounded_and_tail_order() {
        let ring = LogRing::new();
        for i in 0..(LOG_RING_CAP + 500) {
            ring.push(LogRecord {
                ts_ms: i as i64,
                level: "INFO",
                target: "t".into(),
                line: format!("line-{i}"),
            });
        }
        assert_eq!(ring.len(), LOG_RING_CAP, "有界：旧行被逐出");
        let t = ring.tail(3, |_| true);
        assert_eq!(
            t,
            vec![
                format!("line-{}", LOG_RING_CAP + 497),
                format!("line-{}", LOG_RING_CAP + 498),
                format!("line-{}", LOG_RING_CAP + 499)
            ],
            "尾=最新，输出保序旧→新"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn layer_captures_tracing_events() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let (layer, ring) = RingLayer::new(LogRing::new());
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::info!(target: "nexbea::test", "hello {}", 42);
        tracing::warn!("careful");
        let t = ring.tail(10, |_| true);
        assert_eq!(t.len(), 2);
        assert!(
            t[0].contains("hello 42") && t[0].contains("nexbea::test"),
            "{t:?}"
        );
        assert!(ring
            .tail(10, is_error_record)
            .iter()
            .all(|l| l.contains("WARN")));
    }
}
