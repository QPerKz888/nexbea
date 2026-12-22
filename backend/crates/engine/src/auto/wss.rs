//! stratum-over-WebSocket（§5.4；wss 监听器的下游行抽象 [`WsConn`]）。
//!
//! 语义钉：
//! - **一个文本帧 = 一行 stratum JSON**（不要求 `\n`；收到含 `\n` 容错 trim、
//!   发出前剥行尾 `\n`）；**二进制帧拒绝**、单帧 >4096B 拒绝（§7.5 行上限
//!   同口径）；
//! - keepalive：服务器周期 Ping（默认 30s）、超时无入站活动断开（默认 60s）；
//!   客户端 Ping 回 Pong（经控制帧通道直发 writer）；间隔/超时可注入——
//!   **用真实时钟**（传输层健康检查与业务 TestClock 无关，参数即测试注入点）；
//! - 背压：会话下行有界队列 64（§5.4 mpsc(64) 的等价实现=Mutex 队列+Notify，
//!   因丢弃策略需要**按内容**驱逐）；上游满 ⇒ 先丢**最旧 notify**（job 幂等
//!   可被新 job 覆盖），submit/subscribe/authorize/set_diff 与协议控制帧
//!   **永不丢弃**；无 notify 可丢 ⇒ 等待排空（有界 10s），超时=慢对端断会话；
//!   丢弃计数进 [`WsDropHooks`]（→ AutoCounters，面板可见）；
//! - 握手 query `?coin=X`（§5.2 规则 2 / §5.6 桥提示）经 [`HintCallback`] 捕获。

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::stream::{SplitSink, StreamExt};
use futures_util::SinkExt;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::proxy::connection::LineResult;
use crate::proxy::frame::{FrameError, MAX_LINE_BYTES};

/// 下行有界队列容量（§5.4 mpsc(64)）。
pub const WS_QUEUE: usize = 64;
/// 队列满且无 notify 可丢时的排空等待上限（超时=对端过慢，断会话）。
pub const WS_PUSH_WAIT: Duration = Duration::from_secs(10);

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// 握手提示捕获（`?coin=`；取一次，采信规则在 infer.rs 规则 2）。
#[derive(Clone, Default)]
pub struct CoinHint(pub Arc<std::sync::Mutex<Option<String>>>);

impl CoinHint {
    pub fn take(&self) -> Option<String> {
        self.0.lock().unwrap().take()
    }
}

/// tungstenite 服务端握手回调：从请求 URI query 提取 `coin` 参数。
pub struct HintCallback(pub CoinHint);

impl Callback for HintCallback {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        if let Some(q) = request.uri().query() {
            for pair in q.split('&') {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k.eq_ignore_ascii_case("coin") && !v.is_empty() {
                    *self.0 .0.lock().unwrap() = Some(v.to_string());
                }
            }
        }
        Ok(response)
    }
}

/// keepalive 参数 + 入站活动打点（任意入站帧=活着，含 Pong）。
#[derive(Clone)]
pub struct WsKeepalive {
    last_activity_ms: Arc<AtomicI64>,
    pub ping_every: Duration,
    pub pong_timeout: Duration,
}

impl Default for WsKeepalive {
    /// §5.4 默认：30s Ping / 60s 无 Pong 断。
    fn default() -> Self {
        Self {
            last_activity_ms: Arc::new(AtomicI64::new(now_unix_ms())),
            ping_every: Duration::from_secs(30),
            pong_timeout: Duration::from_secs(60),
        }
    }
}

impl WsKeepalive {
    /// 测试/自定义注入点（真实时钟；`pong_timeout=0` ⇒ 关闭健康超时）。
    pub fn new(ping_every: Duration, pong_timeout: Duration) -> Self {
        Self {
            last_activity_ms: Arc::new(AtomicI64::new(now_unix_ms())),
            ping_every,
            pong_timeout,
        }
    }
    fn touch(&self) {
        self.last_activity_ms
            .store(now_unix_ms(), Ordering::Relaxed);
    }
    fn stale(&self) -> bool {
        !self.pong_timeout.is_zero()
            && now_unix_ms() - self.last_activity_ms.load(Ordering::Relaxed)
                > self.pong_timeout.as_millis() as i64
    }
}

/// 丢弃计数钩子（AutoRuntime.counters 的原子别名，零锁）。
#[derive(Clone, Default)]
pub struct WsDropHooks {
    pub dropped_notify: Arc<AtomicUsize>,
    pub dropped_other: Arc<AtomicUsize>,
}

struct QFrame {
    msg: Message,
    /// 池→矿工的 mining.notify 帧（唯一可被驱逐的类型）。
    is_notify: bool,
    /// 协议控制帧（Pong 回复等）：永不驱逐。
    control: bool,
}

struct WsShared {
    queue: AsyncMutex<VecDeque<QFrame>>,
    closed: AtomicBool,
    notify: Notify,
}

/// wss 下游连接（`Conn` 行抽象家族的第 4 员；auto 状态机对传输无感知）。
pub struct WsConn {
    rx: mpsc::Receiver<Result<Message, tokio_tungstenite::tungstenite::Error>>,
    shared: Arc<WsShared>,
    hooks: WsDropHooks,
    writer: Option<tokio::task::JoinHandle<()>>,
    /// 读泵任务句柄：shutdown 必须两侧任务都回收——split  halves 分别挂在
    /// 两个任务上，只 drop writer 时 reader 仍持有 stream half ⇒ TCP 不关，
    /// 对端永远等不到 FIN/Close（T17 拒绝类用例抓出）。
    reader: Option<tokio::task::JoinHandle<()>>,
}

/// 升格完成后的绑定：拆读写两半，各起一个任务（读泵 → 会话 mpsc(4)；
/// writer 任务拥有 Sink：队列排空 + keepalive + 超时）。
pub fn bind<S>(stream: WebSocketStream<S>, ka: WsKeepalive, hooks: WsDropHooks) -> WsConn
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sink, mut src) = stream.split();
    let shared = Arc::new(WsShared {
        queue: AsyncMutex::new(VecDeque::new()),
        closed: AtomicBool::new(false),
        notify: Notify::new(),
    });

    // —— 读泵 ——
    let (tx, rx) = mpsc::channel::<Result<Message, tokio_tungstenite::tungstenite::Error>>(4);
    let (ctl_tx, ctl_rx) = mpsc::channel::<Message>(8);
    let reader = {
        let shared = shared.clone();
        let ka_touch = ka.clone();
        tokio::spawn(async move {
            while let Some(item) = src.next().await {
                if matches!(
                    &item,
                    Ok(Message::Text(_) | Message::Binary(_) | Message::Ping(_) | Message::Pong(_))
                ) {
                    ka_touch.touch();
                }
                // §5.4：客户端主动 Ping 也回 Pong（控制帧通道；通道满=
                // 对端已失速，放弃本次回复不致命）
                if let Ok(Message::Ping(payload)) = &item {
                    let _ = ctl_tx.try_send(Message::Pong(payload.clone()));
                }
                let is_terminal = matches!(item, Ok(Message::Close(_)) | Err(_));
                let stop = tx.send(item).await.is_err();
                if is_terminal || stop {
                    break;
                }
            }
            shared.closed.store(true, Ordering::Relaxed);
            shared.notify.notify_waiters();
        })
    };

    // —— writer 任务 ——
    let writer = tokio::spawn(run_writer(sink, shared.clone(), ka, ctl_rx));

    WsConn {
        rx,
        shared,
        hooks,
        writer: Some(writer),
        reader: Some(reader),
    }
}

async fn run_writer<S>(
    mut sink: SplitSink<WebSocketStream<S>, Message>,
    shared: Arc<WsShared>,
    ka: WsKeepalive,
    mut ctl_rx: mpsc::Receiver<Message>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut ping_tick = if ka.ping_every.is_zero() {
        None
    } else {
        let mut t = tokio::time::interval(ka.ping_every);
        t.reset(); // 首 tick 立即到期=建连即发 Ping，无意义；推迟一个间隔
        Some(t)
    };
    let mut health = tokio::time::interval(Duration::from_millis(250));
    loop {
        let next: Option<QFrame> = tokio::select! {
            biased;
            c = ctl_rx.recv() => match c {
                Some(m) => Some(QFrame { msg: m, is_notify: false, control: true }),
                None => {
                    shared.closed.store(true, Ordering::Relaxed);
                    break;
                }
            },
            _ = async {
                match &mut ping_tick {
                    Some(t) => {
                        t.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                if let Err(e) = sink.send(Message::Ping(Vec::new())).await {
                    tracing::debug!("ws ping send failed: {e}");
                    break;
                }
                continue;
            }
            _ = health.tick() => {
                if ka.stale() {
                    tracing::debug!("ws pong 超时（无入站活动）→ 断链");
                    break;
                }
                if shared.closed.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
            f = wait_frame(&shared) => f,
        };
        let Some(qf) = next else { break };
        if let Err(e) = sink.send(qf.msg).await {
            tracing::debug!("ws send failed: {e}");
            break;
        }
    }
    shared.closed.store(true, Ordering::Relaxed);
    shared.notify.notify_waiters();
    let _ = sink.close().await;
}

async fn wait_frame(shared: &Arc<WsShared>) -> Option<QFrame> {
    loop {
        {
            let mut q = shared.queue.lock().await;
            if let Some(f) = q.pop_front() {
                return Some(f);
            }
            if shared.closed.load(Ordering::Relaxed) {
                return None;
            }
        }
        shared.notify.notified().await;
    }
}

impl WsConn {
    /// 一行 = 一个文本帧（trim `\n` 容错；输出恒带 `\n`，与 Conn::read_line
    /// 契约一致——状态机两侧无感知）。
    pub async fn read_line(&mut self) -> LineResult {
        loop {
            let item = self.rx.recv().await.ok_or_else(|| {
                FrameError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "ws reader gone"))
            })?;
            let msg = item.map_err(|e| {
                FrameError::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    e.to_string(),
                ))
            })?;
            match msg {
                Message::Text(t) => {
                    if t.len() > MAX_LINE_BYTES {
                        return Err(FrameError::TooLong);
                    }
                    let trimmed = t.trim_end_matches('\n');
                    if trimmed.is_empty() {
                        continue; // 空文本帧=噪音，不视为行
                    }
                    let mut buf = bytes::BytesMut::from(trimmed.as_bytes());
                    buf.extend_from_slice(b"\n");
                    return Ok(Some(buf.freeze()));
                }
                // §5.4：二进制帧拒绝（stratum 面只认文本）
                Message::Binary(_) => {
                    return Err(FrameError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "binary ws frame rejected",
                    )))
                }
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => return Ok(None),
                // Stream 模式不会把原始 Frame 交给消费者；不可达分支保持穷举
                Message::Frame(_) => continue,
            }
        }
    }

    /// 入队（64 上限 + drop-oldest-notify 策略；见模块头）。
    pub async fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        if self.shared.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "ws closed"));
        }
        let body = frame.strip_suffix(b"\n").unwrap_or(frame);
        let text = std::str::from_utf8(body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 frame"))?;
        let is_notify = text.contains("\"method\":\"mining.notify\"");
        let msg = Message::Text(text.to_string());
        let deadline = Instant::now() + WS_PUSH_WAIT;
        loop {
            {
                let mut q = self.shared.queue.lock().await;
                if self.shared.closed.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "ws closed"));
                }
                if q.len() < WS_QUEUE {
                    q.push_back(QFrame {
                        msg,
                        is_notify,
                        control: false,
                    });
                    self.shared.notify.notify_one();
                    return Ok(());
                }
                // 满 ⇒ 先丢最旧 notify（§5.4：job 幂等可被新 job 覆盖）
                if let Some(pos) = q.iter().position(|f| f.is_notify && !f.control) {
                    q.remove(pos);
                    self.hooks.dropped_notify.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if Instant::now() >= deadline {
                    // 无 notify 可丢且排空无望：本帧丢弃并断会话（不静默：
                    // 计数面板可见）
                    self.hooks.dropped_other.fetch_add(1, Ordering::Relaxed);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "ws downstream queue stuck",
                    ));
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.shared.closed.store(true, Ordering::Relaxed);
        self.shared.notify.notify_waiters();
        if let Some(w) = self.writer.take() {
            w.abort();
        }
        if let Some(r) = self.reader.take() {
            r.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws_request(target: &str) -> Request {
        axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri(target)
            .body(())
            .unwrap()
    }

    fn ok_response() -> Response {
        Response::new(())
    }

    #[test]
    fn hint_callback_extracts_coin() {
        let hint = CoinHint::default();
        HintCallback(hint.clone())
            .on_request(&ws_request("/stratum?coin=KAS"), ok_response())
            .unwrap();
        assert_eq!(hint.take().as_deref(), Some("KAS"));
        // 无 query / 空值 ⇒ 不采信
        let h2 = CoinHint::default();
        HintCallback(h2.clone())
            .on_request(&ws_request("/stratum"), ok_response())
            .unwrap();
        assert!(h2.take().is_none());
        let h3 = CoinHint::default();
        HintCallback(h3.clone())
            .on_request(&ws_request("/stratum?x=1&coin=&y=2"), ok_response())
            .unwrap();
        assert!(h3.take().is_none(), "空值不采信");
    }

    #[test]
    fn notify_detection_is_consistent_with_frame_shape() {
        // write_frame 的 is_notify 判据 = serde 紧凑形态（broadcast_error/
        // rewrite_id 都经 serde_json::to_vec 输出，无空格变体）
        let f = crate::proxy::frame::broadcast_error("all pools unavailable");
        let s = String::from_utf8(f).unwrap();
        assert!(s.contains("\"method\":\"mining.notify\""));
        let r = crate::proxy::frame::error_reply(None, 20, "x", "y");
        let s = String::from_utf8(r).unwrap();
        assert!(!s.contains("\"method\":\"mining.notify\""));
    }
}
