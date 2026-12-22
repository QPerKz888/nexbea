//! 桥会话（§5.6）：矿机 LAN tcp ⇄ 出站 wss **1:1 字节直通**。
//!
//! 铁律：**桥永不改写矿机报文**（T14 字节级相等）；不解析 stratum 语义，
//! 只对「submit 上行」做**只读嗅探**（[`super::tunnel::is_submit_uplink`]）
//! 用于离线期缓冲分类；非 UTF-8 行=协议垃圾 ⇒ 断会话（绝不 lossy 改写）。
//!
//! 会话拓扑（通道生命周期注释在字段处；重拨只重建出站两任务）：
//! - 主循环：本地读行（4096 闸）→ 在线直发 / 离线分类（submit→全局 FIFO，
//!   其他→丢弃计数）；tick 重拨（受隧道退避闸）；恢复后全局 FIFO 排空回投；
//! - 本地写任务（全程唯一）：wss 下行帧 → 矿机；写失败=Evt::LocalDead；
//! - 出站写/读任务（每拨一对）：写失败/流尽=Evt::UpDown ⇒ 主循环记死重拨。
//!
//! 下行不缓冲（出站一断，reader 任务即止；恢复后池自然推新 job，§5.6）。

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::tunnel::is_submit_uplink;
use super::BridgeRuntime;

/// 出站重拨尝试节奏（窗内可否拨由 Tunnel.allow_dial 决定）。
const DIAL_POLL: Duration = Duration::from_millis(200);
/// 本地行长闸（§7.5/§5.4 同口径：4096B 超限断会话）。
const MAX_LINE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evt {
    UpDown,
    LocalDead,
}

/// 一次拨号建立的出站任务对（写通道 + 收尾句柄）。
struct UpLink {
    tx: mpsc::UnboundedSender<Bytes>,
    writer: tokio::task::JoinHandle<()>,
    reader: tokio::task::JoinHandle<()>,
}

impl UpLink {
    async fn kill(self) {
        let UpLink { tx, writer, reader } = self;
        drop(tx); // writer 任务 rx 断 ⇒ 自然收尾
        writer.abort();
        reader.abort();
    }
}

pub async fn handle_miner(
    rt: Arc<BridgeRuntime>,
    stream: TcpStream,
    peer: SocketAddr,
    coin_label: Option<String>,
) {
    // 全局 live/per-port 计数与递减均在 accept 层（bind_accept + PortGuard）：
    // 闸②判据与计数同一处，杜绝「先放行后计数」的容量竞态。
    let _ = peer;
    let _ = stream.set_nodelay(true);
    let (mut lr, lw) = stream.into_split();

    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<Evt>();

    // 本地写任务（全程唯一）：wss 下行帧经此落地矿机；写失败=矿机消失。
    let (local_tx, mut local_rx) = mpsc::unbounded_channel::<Bytes>();
    let evt_ld = evt_tx.clone();
    let local_writer = tokio::spawn(async move {
        let mut lw = lw;
        while let Some(frame) = local_rx.recv().await {
            if lw.write_all(&frame).await.is_err() || lw.flush().await.is_err() {
                let _ = evt_ld.send(Evt::LocalDead);
                return;
            }
        }
    });

    // 在途回投通道（会话级固定；FIFO 条目携带其发送端，跨拨号不乱序）。
    let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<Bytes>();

    // 初次拨号（Offline 期新矿机=拒接；accept 层是第一道，这里是第二道）。
    // 成功也排空全局 FIFO：别的会话死掉前缓冲的 submit 搭这趟车回投，
    // 否则将滞留队列直到下一次上下线（不可接受的隐性丢单窗口）。
    let mut up: Option<UpLink> =
        match dial(&rt, coin_label.as_deref(), evt_tx.clone(), local_tx.clone()).await {
            Some(link) => Some(link),
            None => return,
        };
    rt.inflight.drain();

    let mut tick = tokio::time::interval(DIAL_POLL);
    loop {
        tokio::select! {
            // biased 序=保序契约：flush 回投优先于矿机新行——恢复瞬间积压
            // 帧绝不被后来帧插队（§5.6「按序 flush」）；evt 先于两者
            // （链路已断时积压帧回投无意义，先摘 up）。
            biased;
            e = evt_rx.recv() => {
                match e {
                    None | Some(Evt::LocalDead) => break,
                    Some(Evt::UpDown) => kill_up(&rt, up.take()).await,
                }
            }
            f = flush_rx.recv() => {
                // 全局 FIFO 回投到本会话：在线直发；未恢复⇒submit 回队保序
                let Some(frame) = f else { continue };
                let sent = match up.as_ref() {
                    Some(l) => l.tx.send(frame.clone()).is_ok(),
                    None => false,
                };
                if !sent {
                    if up.is_some() {
                        kill_up(&rt, up.take()).await;
                    }
                    if is_submit_uplink(&frame) {
                        rt.inflight.push(flush_tx.clone(), frame);
                    } else {
                        rt.dropped_other_offline.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            f = read_local_line(&mut lr) => {
                match f {
                    Some(frame) => {
                        let sent = match up.as_ref() {
                            Some(l) => l.tx.send(frame.clone()).is_ok(),
                            None => false,
                        };
                        if !sent {
                            if up.is_some() {
                                kill_up(&rt, up.take()).await;
                            }
                            route_offline(&rt, frame, &flush_tx);
                        }
                    }
                    None => break, // 矿机断开 / 超限帧：会话终结
                }
            }
            _ = tick.tick() => {
                if up.is_none() && rt.tunnel.allow_dial() {
                    if let Some(link) = dial(&rt, coin_label.as_deref(), evt_tx.clone(), local_tx.clone()).await {
                        up = Some(link);
                        // 恢复 ⇒ 全局排空回投（各会话按自己通道取回；死会话
                        // 条目计入 dropped_stale）
                        rt.inflight.drain();
                    }
                }
            }
        }
    }
    if let Some(l) = up.take() {
        l.kill().await;
    }
    drop(local_tx);
    local_writer.abort();
}

/// 出站断链统一收尾：记死（退避推进）+ 回收任务。
async fn kill_up(rt: &Arc<BridgeRuntime>, l: Option<UpLink>) {
    if let Some(l) = l {
        rt.tunnel.note_down();
        l.kill().await;
    }
}

/// 离线帧分类：submit→全局 FIFO；其他→丢弃计数（§5.6 只缓冲 submit 上行）。
fn route_offline(rt: &Arc<BridgeRuntime>, frame: Bytes, flush_tx: &mpsc::UnboundedSender<Bytes>) {
    if is_submit_uplink(&frame) {
        rt.inflight.push(flush_tx.clone(), frame);
    } else {
        rt.dropped_other_offline.fetch_add(1, Ordering::Relaxed);
    }
}

/// 建立一条出站 wss（TLS 在传输层 + tungstenite ws 握手，§1.1 选型）；
/// 失败=隧道记死并返回 None。
async fn dial(
    rt: &Arc<BridgeRuntime>,
    coin: Option<&str>,
    evt_tx: mpsc::UnboundedSender<Evt>,
    local_tx: mpsc::UnboundedSender<Bytes>,
) -> Option<UpLink> {
    let upstream = rt.upstream_wss.load_full().clone();
    if upstream.trim().is_empty() {
        return None;
    }
    let t0 = Instant::now();
    let ws = match rt.dial_ws(&upstream, coin).await {
        Ok(ws) => ws,
        Err(e) => {
            tracing::debug!("bridge dial {upstream} failed: {e}");
            rt.tunnel.note_down();
            return None;
        }
    };
    rt.tunnel.note_up(t0.elapsed().as_millis() as i64);
    let (mut sink, mut src) = ws.split();

    // 出站写任务：字节保真——剥行尾 `\n`（ws 帧边界自带）后必须仍是合法
    // UTF-8，否则=垃圾帧 ⇒ 断会话（不做 lossy 改写）。
    let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
    let et = evt_tx.clone();
    let writer = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let body = frame.strip_suffix(b"\n" as &[u8]).unwrap_or(&frame);
            let Ok(text) = std::str::from_utf8(body) else {
                let _ = et.send(Evt::UpDown);
                return;
            };
            if sink.send(Message::Text(text.to_string())).await.is_err() {
                let _ = et.send(Evt::UpDown);
                return;
            }
        }
    });

    // 出站读任务：Text → 本地写队列（补行尾）；流尽/错误 ⇒ UpDown。
    let et2 = evt_tx;
    let reader = tokio::spawn(async move {
        while let Some(item) = src.next().await {
            match item {
                Ok(Message::Text(t)) => {
                    let mut v = t.into_bytes();
                    v.push(b'\n');
                    if local_tx.send(Bytes::from(v)).is_err() {
                        return; // 本地已散
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {} // 控制帧由 tungstenite 消化（keepalive）
            }
        }
        let _ = et2.send(Evt::UpDown);
    });

    Some(UpLink { tx, writer, reader })
}

/// 本地行读（含 `\n`；4096 闸）。None=EOF/超限/IO 错误 ⇒ 断会话。
async fn read_local_line(lr: &mut OwnedReadHalf) -> Option<Bytes> {
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let mut one = [0u8; 1];
    loop {
        let n = lr.read(&mut one).await.ok()?;
        if n == 0 {
            return None;
        }
        if one[0] == b'\n' {
            buf.push(b'\n');
            return Some(Bytes::from(buf));
        }
        if buf.len() >= MAX_LINE {
            tracing::debug!("bridge local line > {MAX_LINE}B, closing session");
            return None;
        }
        buf.push(one[0]);
    }
}
