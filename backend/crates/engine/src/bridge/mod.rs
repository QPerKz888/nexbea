//! 免部署 EXE 桥（§5.6；整目录 `#[cfg(feature="v2")]`——bridge 是 v2 的客户端角色，
//! platform 构建通过蕴含 v2 亦含本模块）。
//!
//! - [`tunnel`]：出站隧道状态机（Connecting/Online/Backoff 1→2→…→60s ±20%）
//!   + 在途 submit 全局 FIFO（10000，满丢最旧计数）；
//! - [`session`]：矿机⇄wss 1:1 字节直通（桥零改写，T14）；
//! - [`beacon`]：UDP 255.255.255.255:48217 发现信标（默认关）；
//! - [`lan`]：非回环 IPv4 枚举（向导展示矿机接入示例）；
//! - [`wizard`]：首启向导（`--wizard`；`--dry-run` 非交互冒烟）；
//! - 面板：bridge 模式只读迷你面板（GET `/api/nexbea/bridge/status` +
//!   PUT `/api/nexbea/bridge/map`，§8.3 bridge 组）。
//!
//! 配置源：proxy.toml `[bridge]` 段为基础；`<data_dir>/bridge.toml`（向导/面板
//! 产物）存在时**逐字段覆盖**——引擎从不回写 proxy.toml（全工程一致策略）。
//! `user_fee=0 ⇒ ShareRouter 永不构造`：bridge 代码零 fee 引用，本模块不存在
//! 抽水/改派路径=T10 桥侧纯度的构造性保证。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub mod beacon;
pub mod lan;
pub mod session;
pub mod tunnel;
pub mod wizard;

use tunnel::{InflightQueue, Tunnel};

/// 单端口→币种映射（§1.4 `[[bridge.map]]`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeMapEntry {
    /// "0.0.0.0:8008" 形态（T14：绑定必须是未指定地址=矿机经 LAN 可达）。
    pub listen: String,
    /// 空串=不注入 `?coin=` 提示（依赖 authorize 后缀推断，§5.2/§5.6）。
    #[serde(default)]
    pub coin: String,
}

/// 归一后的桥配置（proxy [bridge] ∪ bridge.toml 覆盖）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BridgeConfig {
    #[serde(default)]
    pub map: Vec<BridgeMapEntry>,
    /// 官方 auto 的 wss 端点 `host:port`（发行注入；无内置真实源站）。
    #[serde(default)]
    pub upstream_wss: String,
    #[serde(default)]
    pub max_miners: i64,
    #[serde(default)]
    pub enable_beacon: bool,
}

pub const DEFAULT_MAX_MINERS: i64 = 5000;

/// 单次出站拨号总预算（TCP+TLS+ws 握手；超时=本次失败进退避，见 dial_ws）。
pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl BridgeConfig {
    /// proxy.toml 段 + `<data_dir>/bridge.toml`（存在则逐字段覆盖）。
    pub fn load(data_dir: &std::path::Path, base: Option<&BridgeConfig>) -> BridgeConfig {
        let mut cfg = base.cloned().unwrap_or_default();
        if cfg.max_miners <= 0 {
            cfg.max_miners = DEFAULT_MAX_MINERS;
        }
        let path = data_dir.join("bridge.toml");
        if let Ok(text) = std::fs::read_to_string(&path) {
            match toml::from_str::<BridgeFile>(&text) {
                Ok(f) => {
                    if let Some(b) = f.bridge {
                        if !b.map.is_empty() {
                            cfg.map = b.map;
                        }
                        if let Some(u) = Some(b.upstream_wss).filter(|s| !s.trim().is_empty()) {
                            cfg.upstream_wss = u;
                        }
                        if b.max_miners > 0 {
                            cfg.max_miners = b.max_miners;
                        }
                        cfg.enable_beacon |= b.enable_beacon;
                    }
                }
                Err(e) => tracing::warn!("bridge.toml 解析失败（忽略并沿用 [bridge]）: {e}"),
            }
        }
        cfg
    }

    /// 序列化 bridge.toml 文本（save 与 --dry-run 预览共用一份真相）。
    pub fn toml_text(&self) -> anyhow::Result<String> {
        let f = BridgeFile {
            bridge: Some(self.clone()),
        };
        Ok(toml::to_string_pretty(&f)?)
    }

    /// 原子写 bridge.toml（tmp+rename，同 platform/config_file.rs 纪律）。
    pub fn save(&self, data_dir: &std::path::Path) -> anyhow::Result<()> {
        let text = self.toml_text()?;
        let path = data_dir.join("bridge.toml");
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text.as_bytes())?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// proxy.toml `[bridge]` 段 → 归一配置（app.rs 装配入口）。
    pub fn from_section(s: &crate::config::proxy_toml::BridgeSection) -> BridgeConfig {
        BridgeConfig {
            map: s
                .map
                .iter()
                .map(|m| BridgeMapEntry {
                    listen: m.listen.clone(),
                    coin: m.coin.clone(),
                })
                .collect(),
            upstream_wss: s.upstream_wss.clone().unwrap_or_default(),
            max_miners: s.max_miners.unwrap_or(0) as i64,
            enable_beacon: s.enable_beacon,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BridgeFile {
    #[serde(default)]
    bridge: Option<BridgeConfig>,
}

/// 桥运行态（AppState.bridge；bridge 模式 Some）。
pub struct BridgeRuntime {
    pub data_dir: std::path::PathBuf,
    pub cfg: ArcSwap<BridgeConfig>,
    /// 出站端点热读句柄（dial 每会话取；PUT map 同步刷新）。
    pub upstream_wss: ArcSwap<String>,
    pub tunnel: Arc<Tunnel>,
    pub inflight: Arc<InflightQueue>,
    pub tls: Arc<rustls::ClientConfig>,
    pub live: AtomicU64,
    pub peak: AtomicU64,
    pub rejected_max: AtomicU64,
    pub rejected_offline: AtomicU64,
    pub dropped_other_offline: AtomicU64,
    per_port: Mutex<HashMap<u16, Arc<AtomicU64>>>,
    listeners: Mutex<Vec<watch::Sender<bool>>>,
}

impl BridgeRuntime {
    pub fn new(
        data_dir: std::path::PathBuf,
        cfg: BridgeConfig,
        clock: Arc<dyn crate::security::Clock>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Arc<Self> {
        let upstream = cfg.upstream_wss.clone();
        Arc::new(Self {
            data_dir,
            upstream_wss: ArcSwap::from_pointee(upstream),
            cfg: ArcSwap::from_pointee(cfg),
            tunnel: Tunnel::new(clock),
            inflight: InflightQueue::new(tunnel::INFLIGHT_CAP),
            tls,
            live: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            rejected_max: AtomicU64::new(0),
            rejected_offline: AtomicU64::new(0),
            dropped_other_offline: AtomicU64::new(0),
            per_port: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
        })
    }

    /// 起监听（全部 map 行）+ 信标（可选）。bind 失败=Err（启动报错退出，
    /// 不半启动——桥是单机便携件，静默缺端口=矿机白连）。
    pub fn start(self: &Arc<Self>) -> anyhow::Result<Vec<SocketAddr>> {
        let cfg = self.cfg.load_full();
        if cfg.map.is_empty() {
            anyhow::bail!("bridge.map 为空：先跑 `nexbea bridge --wizard` 或在面板配置端口映射");
        }
        let mut addrs = Vec::new();
        for (i, m) in cfg.map.iter().enumerate() {
            let addr: SocketAddr = m
                .listen
                .parse()
                .map_err(|_| anyhow::anyhow!("bridge.map[{i}] listen 非法: {:?}", m.listen))?;
            let coin = if m.coin.trim().is_empty() {
                None
            } else {
                Some(m.coin.trim().to_ascii_uppercase())
            };
            let (stop_tx, stop_rx) = watch::channel(false);
            self.listeners.lock().unwrap().push(stop_tx);
            let (actual, task) = bind_accept(self.clone(), addr, coin)?;
            addrs.push(actual);
            tokio::spawn(async move {
                let mut rx = stop_rx;
                let _ = rx.changed().await;
                task.abort();
            });
        }
        if cfg.enable_beacon {
            let rt = self.clone();
            beacon::spawn_beacon_loop(move || {
                let c = rt.cfg.load_full();
                let ports: Vec<u16> = c
                    .map
                    .iter()
                    .filter_map(|m| {
                        m.listen
                            .rsplit(':')
                            .next()
                            .and_then(|p| p.parse::<u16>().ok())
                    })
                    .collect();
                let coin = c
                    .map
                    .first()
                    .map(|m| m.coin.clone())
                    .filter(|c| !c.trim().is_empty());
                (ports, coin)
            });
        }
        Ok(addrs)
    }

    pub async fn stop_all(&self) {
        for tx in self.listeners.lock().unwrap().drain(..) {
            let _ = tx.send(true);
        }
    }

    /// PUT /api/nexbea/bridge/map：校验→落盘→热替换（重启监听生效新 map）。
    pub async fn apply_map(
        self: &Arc<Self>,
        map: Vec<BridgeMapEntry>,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        if map.is_empty() {
            anyhow::bail!("map 不能为空（桥无监听=砖机）");
        }
        for m in &map {
            m.listen
                .parse::<SocketAddr>()
                .map_err(|_| anyhow::anyhow!("listen 非法: {:?}", m.listen))?;
            let c = m.coin.trim();
            if !c.is_empty() && (c.len() > 12 || !c.chars().all(|ch| ch.is_ascii_alphanumeric())) {
                anyhow::bail!("coin 非法: {c:?}");
            }
        }
        let mut cfg: BridgeConfig = (*self.cfg.load_full()).clone();
        cfg.map = map;
        self.upstream_wss.store(Arc::new(cfg.upstream_wss.clone()));
        cfg.save(&self.data_dir)?;
        self.cfg.store(Arc::new(cfg));
        self.stop_all().await;
        // 旧 accept 任务 abort 是即时的；留一点调度余量防 bind 竞争
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        self.start()
    }

    fn note_conn_open(&self) {
        let n = self.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(n, Ordering::Relaxed);
    }
    fn note_conn_close(&self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }

    /// 出站拨号：TCP→TLS→ws 握手；`?coin=` 附加（§5.6 规则 2 提示，不改帧）。
    /// 全程 10s 预算（DIAL_TIMEOUT）：SYN 进半开 backlog/TLS 无响应都必须
    /// 以「本次失败」收场，否则会话主循环被一次卡死的握手钉死=违背退避
    /// 重拨模型（§5.6 连接池僵死场景的自愈前提）。
    pub async fn dial_ws(
        &self,
        upstream: &str,
        coin: Option<&str>,
    ) -> anyhow::Result<
        tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    > {
        let fut = tokio::time::timeout(DIAL_TIMEOUT, self.dial_ws_inner(upstream, coin));
        match fut.await {
            Ok(inner) => inner,
            Err(_) => anyhow::bail!("dial {upstream} timeout (>{}s)", DIAL_TIMEOUT.as_secs()),
        }
    }

    async fn dial_ws_inner(
        &self,
        upstream: &str,
        coin: Option<&str>,
    ) -> anyhow::Result<
        tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    > {
        use tokio_rustls::rustls::pki_types::ServerName;
        let host = upstream
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(upstream);
        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow::anyhow!("upstream host 非法: {host}"))?;
        let tcp = tokio::net::TcpStream::connect(upstream).await?;
        let _ = tcp.set_nodelay(true);
        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        let tls = connector.connect(sni, tcp).await?;
        let path = match coin {
            Some(c) => format!("ws://{upstream}/stratum?coin={c}"),
            None => format!("ws://{upstream}/stratum"),
        };
        let (ws, _resp) = tokio_tungstenite::client_async(&path, tls).await?;
        Ok(ws)
    }

    /// 面板 status（§5.6：per 端口连接数、隧道态/RTT、缓冲水位、丢弃计数）。
    pub fn status_json(&self) -> serde_json::Value {
        let cfg = self.cfg.load_full();
        let per_port: serde_json::Map<String, serde_json::Value> = self
            .per_port
            .lock()
            .unwrap()
            .iter()
            .map(|(p, c)| (p.to_string(), json!(c.load(Ordering::Relaxed))))
            .collect();
        json!({
            "mode": "bridge",
            "upstream_host_masked": mask_host(&cfg.upstream_wss),
            "tunnel": self.tunnel.snapshot(),
            "inflight": self.inflight.snapshot(),
            "lan_conns": self.live.load(Ordering::Relaxed),
            "lan_conns_peak": self.peak.load(Ordering::Relaxed),
            "per_port": per_port,
            "rejected_max": self.rejected_max.load(Ordering::Relaxed),
            "rejected_offline": self.rejected_offline.load(Ordering::Relaxed),
            "dropped_nonsubmit_offline": self.dropped_other_offline.load(Ordering::Relaxed),
            "max_miners": cfg.max_miners,
            "enable_beacon": cfg.enable_beacon,
            "map": cfg
                .map
                .iter()
                .map(|m| json!({"listen": m.listen, "coin": m.coin}))
                .collect::<Vec<_>>(),
        })
    }
}

/// 发行件面板不泄露真实源站：status 的 upstream 仅出打码 host（本机除外）。
fn mask_host(up: &str) -> String {
    let h = up.rsplit_once(':').map(|(h, _)| h).unwrap_or(up);
    if h == "localhost" || h == "127.0.0.1" {
        return h.to_string();
    }
    let chars: Vec<char> = h.chars().collect();
    if chars.len() <= 4 {
        return "···".to_string();
    }
    let head: String = chars[..2].iter().collect();
    format!("{head}···")
}

/// 单 map 行 accept 循环。
fn bind_accept(
    rt: Arc<BridgeRuntime>,
    addr: SocketAddr,
    coin: Option<String>,
) -> anyhow::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let std_l =
        std::net::TcpListener::bind(addr).map_err(|e| anyhow::anyhow!("bind {addr}: {e}"))?;
    std_l.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_l)?;
    let actual = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            // 闸①：Offline 立即拒接（§5.6：TCP 层 drop，矿机自会重连别家）
            if !rt.tunnel.allow_dial() {
                rt.rejected_offline.fetch_add(1, Ordering::Relaxed);
                drop(stream);
                continue;
            }
            // 闸②：max_miners 容量
            let cap = rt.cfg.load_full().max_miners.max(1) as u64;
            if rt.live.load(Ordering::Relaxed) >= cap {
                rt.rejected_max.fetch_add(1, Ordering::Relaxed);
                drop(stream);
                continue;
            }
            let counter = {
                let mut g = rt.per_port.lock().unwrap();
                g.entry(actual.port())
                    .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                    .clone()
            };
            counter.fetch_add(1, Ordering::Relaxed);
            rt.note_conn_open();
            let rt2 = rt.clone();
            let coin2 = coin.clone();
            tokio::spawn(async move {
                let _port_guard = PortGuard(rt2.clone(), actual.port());
                session::handle_miner(rt2, stream, peer, coin2).await;
            });
        }
    });
    Ok((actual, task))
}

/// 会话生命周期守卫：per-port 与全局 live 成对递减（含首拨失败早退路径）。
struct PortGuard(Arc<BridgeRuntime>, u16);
impl Drop for PortGuard {
    fn drop(&mut self) {
        if let Some(c) = self.0.per_port.lock().unwrap().get(&self.1) {
            c.fetch_sub(1, Ordering::Relaxed);
        }
        self.0.note_conn_close();
    }
}
