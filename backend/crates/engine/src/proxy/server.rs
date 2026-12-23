//! 端口监听器与 supervisor（原版 `proxy_server.rs` 的 Nexbea 等价，蓝本 §2.2-1）。
//!
//! accept 闸门顺序（§7.5）：**bans 命中 ⇒ 立即断（hits+1）** → **每 IP 新建
//! 令牌桶**（accept_per_sec + burst，§7.2 参数表同源；被限流计数
//! `accept_throttled`）→ **并发双闸**（每 IP 每端口 64 / 每端口总量
//! `servers.limit_connections`，拒绝计数 `conn_gate_denied`）。
//! 握手洪泛闸（subscribe ≤3/min/IP/端口）在 worker 的 Init 相位调用本模块
//! [`PortGate::try_subscribe`]，越限 ⇒ `handshake_flood_ban` 计数 + bans 行。
//!
//! protocol=3 端口在装配层不进入本模块（§6.2-V5 运行期裁决；start 路由二次拦截）。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use super::connection::{accept_tls_miner, miner_server_config, tls_acceptor, Conn};
use super::worker::Session;
use super::{PortSpec, ProxyDeps};
use crate::audit::{AuditEvent, EventType, ResultKind, Severity};
use crate::db::query::bans;

/// 端口级闸门状态（跨会话共享；内存窗+计数，DB 只存结果行 bans/ip_buckets）。
pub struct PortGate {
    subscribe_per_min: u32,
    subscribe: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    accept_per_sec: f64,
    accept_burst: f64,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    per_ip_limit: u32,
    ip_conns: Mutex<HashMap<IpAddr, u32>>,
    total_limit: u32,
    total_conns: AtomicU32,
}

/// 并发槽位（Drop 归还——会话无论正常/异常退出都不泄漏配额）。
pub struct ConnSlot {
    gate: Arc<PortGate>,
    ip: IpAddr,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut m = self.gate.ip_conns.lock().unwrap();
        if let Some(c) = m.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&self.ip);
            }
        }
        self.gate.total_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 闸拒绝类型（计数口径区分）。
#[derive(Debug, PartialEq, Eq)]
pub enum GateDeny {
    /// accept 令牌桶（洪泛新建连接）。
    Throttled,
    /// 每 IP 每端口 64 / 每端口 limit_connections。
    Concurrency,
}

impl PortGate {
    pub fn new(spec: &PortSpec, cfg: &crate::config::proxy_toml::ProxySection) -> Arc<Self> {
        Arc::new(Self {
            subscribe_per_min: cfg.subscribe_per_min,
            subscribe: Mutex::new(HashMap::new()),
            accept_per_sec: cfg.accept_per_sec.max(1) as f64,
            accept_burst: 1.0 + cfg.accept_burst as f64,
            buckets: Mutex::new(HashMap::new()),
            per_ip_limit: cfg.per_ip_conns,
            ip_conns: Mutex::new(HashMap::new()),
            total_limit: spec.limit_connections.max(1),
            total_conns: AtomicU32::new(0),
        })
    }

    /// 令牌桶：容量 = 1+burst（T12 口径 per_second(1)+burst(8) ⇒ 瞬时 9）。
    pub fn try_accept(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut m = self.buckets.lock().unwrap();
        let cap = self.accept_burst;
        let e = m.entry(ip).or_insert((cap, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * self.accept_per_sec).min(cap);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            if m.len() > 65536 {
                // 桶表有界（攻击面=海量源 IP；清最旧一半的近似 LRU 足够）
                let cutoff = now - Duration::from_secs(120);
                m.retain(|_, (_, ts)| *ts > cutoff);
            }
            false
        }
    }

    /// 并发双闸；Ok(slot) 已占用，Drop 归还。
    pub fn try_reserve(self: &Arc<Self>, ip: IpAddr) -> Result<ConnSlot, GateDeny> {
        if self.total_conns.fetch_add(1, Ordering::Relaxed) >= self.total_limit {
            self.total_conns.fetch_sub(1, Ordering::Relaxed);
            return Err(GateDeny::Concurrency);
        }
        {
            let mut m = self.ip_conns.lock().unwrap();
            let c = m.entry(ip).or_insert(0);
            if *c >= self.per_ip_limit {
                self.total_conns.fetch_sub(1, Ordering::Relaxed);
                return Err(GateDeny::Concurrency);
            }
            *c += 1;
        }
        Ok(ConnSlot {
            gate: self.clone(),
            ip,
        })
    }

    /// subscribe ≤3/min/IP/端口（§7.5）；滑窗。
    pub fn try_subscribe(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut m = self.subscribe.lock().unwrap();
        let q = m.entry(ip).or_default();
        while let Some(&t) = q.front() {
            if now.duration_since(t) > Duration::from_secs(60) {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.subscribe_per_min as usize {
            if m.len() > 65536 {
                m.retain(|_, q| {
                    q.front()
                        .is_some_and(|t| now.duration_since(*t) <= Duration::from_secs(60))
                });
            }
            return false;
        }
        q.push_back(now);
        true
    }

    pub fn live_conns(&self) -> u32 {
        self.total_conns.load(Ordering::Relaxed)
    }
}

/// 运行中的监听端口。
struct Running {
    stop_tx: watch::Sender<bool>,
    addr: SocketAddr,
    gate: Arc<PortGate>,
}

/// 端口 supervisor（热启停：`POST /api/port/{id}/start|stop` + 启动编排）。
pub struct ProxySupervisor {
    deps: Arc<ProxyDeps>,
    running: Mutex<HashMap<String, Running>>,
}

impl ProxySupervisor {
    pub fn new(deps: Arc<ProxyDeps>) -> Arc<Self> {
        Arc::new(Self {
            deps,
            running: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_running(&self, server_id: &str) -> bool {
        self.running.lock().unwrap().contains_key(server_id)
    }

    pub fn addr_of(&self, server_id: &str) -> Option<SocketAddr> {
        self.running.lock().unwrap().get(server_id).map(|r| r.addr)
    }

    pub fn running_ids(&self) -> Vec<String> {
        self.running.lock().unwrap().keys().cloned().collect()
    }

    /// 闸后在活下游连接数（该端口 `PortGate` 已占槽总量；拒绝路径不占槽）。
    /// 用途：观测面 + 测试的**确定性收敛判据**——`handle_conn` 在占槽前有一跳
    /// 异步 DB 查禁，负载下各连接的占槽顺序会被重排；依赖「第 N 条必然被拒」
    /// 的时序假设是 flaky 根源，正确做法是等闸真实到位再断言。
    pub fn live_gate_conns(&self, server_id: &str) -> Option<u32> {
        self.running
            .lock()
            .unwrap()
            .get(server_id)
            .map(|r| r.gate.live_conns())
    }

    /// 运行参数面（start 路由读 reject 开关等）。
    pub fn cfg(&self) -> &crate::config::proxy_toml::ProxySection {
        &self.deps.cfg
    }

    /// 启动一个端口监听（幂等）。protocol=1 需 certs 表有可用证书，否则 Err
    /// （调用方写 error 列——面板可见，不静默降级成明文口）。
    pub async fn start(self: &Arc<Self>, spec: Arc<PortSpec>) -> anyhow::Result<SocketAddr> {
        anyhow::ensure!(
            spec.protocol == 0 || spec.protocol == 1,
            "protocol not startable"
        );
        {
            let r = self.running.lock().unwrap();
            if let Some(existing) = r.get(&spec.server_id.to_string()) {
                return Ok(existing.addr);
            }
        }
        let tls_acceptor = if spec.protocol == 1 {
            let (pem, key) = {
                let db = self.deps.db.clone();
                let pair = db
                    .send(|conn| crate::db::query::servers::get_first_cert(conn))
                    .await?;
                pair.ok_or_else(|| {
                    anyhow::anyhow!(
                        "tls certificate missing: import cert via panel before starting tls port"
                    )
                })?
            };
            let cfg = miner_server_config(pem.as_bytes(), key.as_bytes())?;
            Some(tls_acceptor(cfg))
        } else {
            None
        };

        let bind_ip: IpAddr = self
            .deps
            .cfg
            .bind
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        // backlog 4096：矿场风暴建连（T12 10k 口径）；tokio 默认 128 会在
        // accept 稍慢时丢 SYN（生产=矿机重连风暴同源问题）。
        let lsock = tokio::net::TcpSocket::new_v4()?;
        lsock.set_reuseaddr(true)?;
        lsock.bind(SocketAddr::new(bind_ip, spec.port))?;
        let listener = lsock.listen(4096)?;
        let addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let gate = PortGate::new(&spec, &self.deps.cfg);
        {
            let mut r = self.running.lock().unwrap();
            // 并发 start 竞态：后到者复用先绑定的监听（自己的 listener 随作用域丢弃）
            if let Some(existing) = r.get(spec.server_id.as_ref()) {
                return Ok(existing.addr);
            }
            r.insert(
                spec.server_id.to_string(),
                Running {
                    stop_tx: stop_tx.clone(),
                    addr,
                    gate: gate.clone(),
                },
            );
        }
        let sup = self.clone();
        tokio::spawn(async move {
            accept_loop(
                sup.deps.clone(),
                spec,
                listener,
                tls_acceptor,
                gate,
                stop_rx,
            )
            .await;
        });
        Ok(addr)
    }

    /// 停止端口（会话收到 stop 信号后收尾；观测行清除）。
    pub async fn stop(&self, server_id: &str) -> bool {
        let running = self.running.lock().unwrap().remove(server_id);
        match running {
            Some(r) => {
                let _ = r.stop_tx.send(true);
                true
            }
            None => false,
        }
    }

    pub async fn stop_all(&self) {
        let ids: Vec<String> = self.running.lock().unwrap().keys().cloned().collect();
        for id in ids {
            self.stop(&id).await;
        }
    }
}

/// 每端口一份的会话环境（accept 循环逐连接复用 Arc，避免 handle_conn 参数膨胀）。
struct PortEnv {
    deps: Arc<ProxyDeps>,
    spec: Arc<PortSpec>,
    port_rt: Arc<crate::stats::store::PortRuntime>,
    gate: Arc<PortGate>,
    tls_acceptor: Option<TlsAcceptor>,
}

async fn accept_loop(
    deps: Arc<ProxyDeps>,
    spec: Arc<PortSpec>,
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    gate: Arc<PortGate>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let port_rt = deps
        .stats
        .0
        .ensure_port(&spec.server_id, crate::app::now_ms());
    let env = Arc::new(PortEnv {
        deps: deps.clone(),
        spec: spec.clone(),
        port_rt,
        gate,
        tls_acceptor,
    });
    tracing::info!(
        "proxy port {} (protocol={}) listening on {}",
        spec.port,
        spec.protocol,
        listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    loop {
        let accepted = tokio::select! {
            biased;
            c = stop_rx.changed() => {
                // 停机信号必须「resolved 后判定」而非 select 的 `if` 守卫：
                // 守卫在本轮 select 构造时定格，期间 accept 一直 pending 时
                // watch 的 false→true 翻转无人观察 ⇒ 无流量端口的 stop 热停
                // 热停失效隐患（M4.4 T17 定位）；非停机变更 ⇒ 重新入列。
                if c.is_ok() && *stop_rx.borrow() {
                    tracing::info!("========== Proxy Server Shutdown (port {}) ==========", spec.port);
                    break;
                }
                continue;
            }
            a = listener.accept() => a,
        };
        let (stream, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("accept error: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let env2 = env.clone();
        let stop2 = stop_rx.clone();
        tokio::spawn(async move {
            handle_conn(env2, stop2, stream, peer.ip()).await;
        });
    }
    deps.stats.0.remove(&spec.server_id);
}

async fn handle_conn(
    env: Arc<PortEnv>,
    stop: watch::Receiver<bool>,
    stream: TcpStream,
    ip: IpAddr,
) {
    let deps = &env.deps;
    let spec = &env.spec;
    let now = crate::app::now_ms();
    // ① bans（§7.5-15：命中 ⇒ 立即断，hits+1）
    let db = deps.db.clone();
    let port_i = spec.port as i32;
    let ip_s = ip.to_string();
    let hit = db
        .send(move |conn: &mut rusqlite::Connection| bans::active_ban_for(conn, &ip_s, port_i, now))
        .await
        .ok()
        .flatten();
    if let Some((ban_id, _reason)) = hit {
        let db2 = deps.db.clone();
        tokio::spawn(async move {
            let _ = db2
                .send(move |conn: &mut rusqlite::Connection| bans::bump_hits(conn, ban_id))
                .await;
        });
        drop(stream);
        return;
    }
    // ② accept 令牌桶（洪泛新建；§7.2 同源参数面，T12 断言）
    if !env.gate.try_accept(ip) {
        deps.stats
            .guards()
            .accept_throttled
            .fetch_add(1, Ordering::Relaxed);
        drop(stream);
        return;
    }
    // ③ 并发双闸（每 IP 每端口 / 每端口总量）
    let slot = match env.gate.try_reserve(ip) {
        Ok(s) => s,
        Err(GateDeny::Concurrency) => {
            deps.stats
                .guards()
                .conn_gate_denied
                .fetch_add(1, Ordering::Relaxed);
            drop(stream);
            return;
        }
        Err(GateDeny::Throttled) => {
            deps.stats
                .guards()
                .accept_throttled
                .fetch_add(1, Ordering::Relaxed);
            drop(stream);
            return;
        }
    };
    // ④ TLS 升级（protocol=1；握手超时=HandshakeGate 同源时限）
    let down = match wrap_down(env.tls_acceptor.clone(), stream, deps).await {
        Ok(c) => c,
        Err(()) => {
            deps.stats
                .guards()
                .handshake_dropped
                .fetch_add(1, Ordering::Relaxed);
            return; // slot Drop 归还
        }
    };
    // ⑤ 会话状态机
    let session = Session::new(
        env.deps.clone(),
        env.spec.clone(),
        env.port_rt.clone(),
        ip,
        down,
        env.gate.clone(),
    );
    session.run(stop).await;
    drop(slot);
}

async fn wrap_down(
    tls_acceptor: Option<TlsAcceptor>,
    stream: TcpStream,
    deps: &ProxyDeps,
) -> Result<Conn, ()> {
    match tls_acceptor {
        None => Ok(Conn::new_tcp(stream)),
        Some(acc) => {
            let budget = Duration::from_secs(deps.cfg.handshake_timeout_secs.max(1));
            match tokio::time::timeout(budget, accept_tls_miner(&acc, stream)).await {
                Ok(Ok(c)) => Ok(c),
                _ => Err(()),
            }
        }
    }
}

/// flood_ban 落库 + 审计（worker 越限 subscribe 调用；fire-and-forget DB 写）。
pub(crate) fn note_handshake_flood(deps: &ProxyDeps, spec: &PortSpec, ip: IpAddr) {
    deps.stats
        .guards()
        .handshake_flood_ban
        .fetch_add(1, Ordering::Relaxed);
    let db = deps.db.clone();
    let audit = deps.audit.clone();
    let now = crate::app::now_ms();
    let duration = deps.cfg.flood_ban_secs;
    let port = Some(spec.port as i32);
    let ip_s = ip.to_string();
    let iid = uuid::Uuid::now_v7().to_string();
    tokio::spawn(async move {
        let is_new = db
            .send(move |conn: &mut rusqlite::Connection| {
                bans::apply_ban(conn, &ip_s, port, "handshake_flood", now, duration)
            })
            .await
            .unwrap_or(false);
        if is_new {
            let mut e = AuditEvent::new(now, iid, EventType::HandshakeFloodBan, ResultKind::Denied);
            e.reason = Some("subscribe > limit/min/ip -> ban 10min".into());
            e.severity = Severity::Medium;
            audit.emit(e).await;
        }
    });
}
