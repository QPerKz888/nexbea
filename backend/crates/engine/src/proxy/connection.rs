//! 行级传输抽象（对应原版 `connection.rs` 三通道 `Get Tcp Lines / Tls Lines /
//! Kenc Frame`；**KENC 不做**——蓝本 §6.6/§2.2，以 TLS 等价替代）。
//!
//! [`Conn`] 是 worker 状态机唯一感知的 IO 面：读=一条 ≤[`MAX_LINE_BYTES`] 的
//! 行（含 `\n`），写=整帧原样落线。Tcp / Tls(client) / Tls(server) 三态同一
//! 类型族（§5.4 的 wss `WsTextLines` 在 platform M4.4 复用同一读行闸）。
//! 静态分发 enum，无 dyn/装箱异步——10k 会话的每会话分配最小化（T12 预算）。

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::frame::{FrameError, MAX_LINE_BYTES};

/// 读行结果：`Ok(None)` = 干净 EOF（对端关闭）。
pub type LineResult = Result<Option<Bytes>, FrameError>;

/// 读缓冲 4KB（§1.1 内存预算：双向小缓冲是 T12「10k 会话 <300MB」的基础；
/// 超限时按 §12.2-7 调参并如实记录，不反向放宽验收数）。
const READ_BUF: usize = 4096;

/// 共享读行实现：逐字节读入 `BytesMut`，超上限即断（BufReader::read_until
/// 无上限参数，§7.5 行长闸要求显式上限）。半行 EOF 视为对端异常关闭（None，
/// 由 worker 按 IO 错误走主备切换语义）。
pub(crate) async fn read_line_from<R: AsyncRead + Unpin>(rd: &mut BufReader<R>) -> LineResult {
    let mut buf = BytesMut::new();
    loop {
        match rd.read_u8().await {
            Ok(b'\n') => {
                buf.extend_from_slice(b"\n");
                return Ok(Some(buf.freeze()));
            }
            Ok(b) => {
                if buf.len() >= MAX_LINE_BYTES {
                    return Err(FrameError::TooLong);
                }
                buf.extend_from_slice(&[b]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::BrokenPipe =>
            {
                return Ok(None)
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
}

async fn write_all_framed<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> std::io::Result<()> {
    w.write_all(frame).await?;
    w.flush().await
}

/// 一条 stratum 连接（下游=矿机 / 上游=矿池，共用类型）。
pub enum Conn {
    Tcp {
        io: BufReader<TcpStream>,
    },
    TlsClient {
        io: BufReader<ClientTlsStream<TcpStream>>,
    },
    TlsServer {
        io: BufReader<ServerTlsStream<TcpStream>>,
    },
}

impl Conn {
    pub fn new_tcp(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        Conn::Tcp {
            io: BufReader::with_capacity(READ_BUF, stream),
        }
    }

    pub fn new_tls_client(stream: ClientTlsStream<TcpStream>) -> Self {
        Conn::TlsClient {
            io: BufReader::with_capacity(READ_BUF, stream),
        }
    }

    pub fn new_tls_server(stream: ServerTlsStream<TcpStream>) -> Self {
        Conn::TlsServer {
            io: BufReader::with_capacity(READ_BUF, stream),
        }
    }

    /// 上游是否 TLS（计数/展示方言）。
    pub fn is_tls(&self) -> bool {
        !matches!(self, Conn::Tcp { .. })
    }

    pub async fn read_line(&mut self) -> LineResult {
        match self {
            Conn::Tcp { io } => read_line_from(io).await,
            Conn::TlsClient { io } => read_line_from(io).await,
            Conn::TlsServer { io } => read_line_from(io).await,
        }
    }

    pub async fn write_frame(&mut self, frame: &[u8]) -> std::io::Result<()> {
        match self {
            Conn::Tcp { io } => write_all_framed(io.get_mut(), frame).await,
            Conn::TlsClient { io } => write_all_framed(io.get_mut(), frame).await,
            Conn::TlsServer { io } => write_all_framed(io.get_mut(), frame).await,
        }
    }

    /// 收尾 best-effort 半关闭。
    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Tcp { io } => io.get_mut().shutdown().await,
            Conn::TlsClient { io } => io.get_mut().get_mut().0.shutdown().await,
            Conn::TlsServer { io } => io.get_mut().get_mut().0.shutdown().await,
        }
    }
}

// —————————————————————————— TLS 装配 ——————————————————————————

/// 安装 ring 为进程级默认 crypto provider（rustls 0.23 多 provider 环境必须
/// 显式安装；重复调用 Err 忽略——首次成功者生效）。
///
/// provider 选择=**ring**（发行决策，非漂移）：aws-lc-rs 需要 Windows 上的
/// cmake/nasm 工具链，而本仓库交付基线含 Git Bash/Windows 构建；rustls 0.23.48
/// 将 ring provider 标记 deprecated 仅因「无 post-quantum key update」——
/// stratum 池侧连接不涉及 PQ 需求，记录于此供审计指认。
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

pub fn ensure_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::CryptoProvider::install_default(ring_install_value());
}

fn ring_install_value() -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    {
        rustls::crypto::ring::default_provider()
    }
}

/// 池侧 TLS 客户端配置（上游=矿池）。根证书 = webpki-roots + 管理员追加 PEM
/// （`[proxy] tls_ca_pem`，§1.4 集中式密钥管理；内网自签池场景）。
/// **证书验证常开、无跳过开关**——不做自欺面。
pub fn pool_client_config(
    extra_ca_pem: Option<&[u8]>,
) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    ensure_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        let mut cursor = std::io::Cursor::new(pem);
        while let Ok(Some(item)) = rustls_pemfile::read_one(&mut cursor) {
            if let rustls_pemfile::Item::X509Certificate(cert) = item {
                roots
                    .add(cert)
                    .map_err(|e| anyhow::anyhow!("tls_ca_pem 证书加入根库失败: {e}"))?;
            }
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("client tls provider: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// 矿机侧 TLS 服务端配置（protocol=1 端口）。证书来源 = `certs` 表
/// （原版语义：面板上传/重置，面板化=M4.8）；本函数只做 pem/key → rustls。
pub fn miner_server_config(pem: &[u8], key: &[u8]) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("证书链解析失败: {e}"))?;
    anyhow::ensure!(!certs.is_empty(), "证书链为空");
    let key = rustls_pemfile::private_key(&mut std::io::Cursor::new(key))
        .map_err(|e| anyhow::anyhow!("私钥解析失败: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("未找到 PEM 私钥（PKCS8 \"PRIVATE KEY\"）"))?;
    let cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow::anyhow!("server tls provider: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("TLS 服务端配置失败: {e}"))?;
    Ok(Arc::new(cfg))
}

// —————————————————————————— 建连 ——————————————————————————

/// 上游池地址解析：容忍原版配置里的 scheme 前缀
/// （`stratum+tcp://` / `stratum+ssl://` / `ssl://` / 裸 `host:port`）。
/// scheme **不决定**协议——协议由行 `connect_mode`/`connect_mode2` 决定
/// （原版语义，docs §B4：主备可不同协议 tcp/ssl）。
pub fn parse_pool_addr(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let rest = s
        .strip_prefix("stratum2+tcp://")
        .or_else(|| s.strip_prefix("stratum2+ssl://"))
        .or_else(|| s.strip_prefix("stratum+tcp://"))
        .or_else(|| s.strip_prefix("stratum+ssl://"))
        .or_else(|| s.strip_prefix("ssl://"))
        .or_else(|| s.strip_prefix("tcp://"))
        .unwrap_or(s);
    let (host, port) = rest.rsplit_once(':')?;
    let port: u16 = port.trim().parse().ok()?;
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// 上游建连尝试超时（主备切换 3s 预算的构成：1.2s 建连 + TLS 2s 上限仅在
/// 上游要求 TLS 时进入；同机 mock 池毫秒级，蓝本 §8 M2 指标留裕量）。
pub const POOL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);

/// 池建连失败的**重试类别**（首连侧决策；运行期 failover 语义不受影响）：
/// - `Extended`：对端 accept 调度慢/全局 TCP 资源紧张（超时、ENOBUFS、
///   EADDRNOTAVAIL）——瞬态「忙」，首连在长预算内重试；
/// - `Brief`：连接被拒（含 backlog 溢出时的内核 RST，与「端口死亡」不可区分）
///   ——§B4 探测语义仍以快速失败为主，但真实池在 accept 风暴下也会瞬时 RST，
///   故给一个必须远小于下游等待窗口的短预算（all_pools_dead：帧必须 <5s 到）；
/// - `None`：确定性失败（地址非法/TLS 协议拒绝），立即切下一候选。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolConnectRetry {
    Extended,
    Brief,
    None,
}

#[derive(Debug)]
pub struct PoolConnectError {
    pub msg: String,
    pub retry: PoolConnectRetry,
}

impl std::fmt::Display for PoolConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for PoolConnectError {}

/// OS 错误 → 重试类别（仅 connect/握手失败路径调用）。
fn classify_connect_io_err(e: &std::io::Error) -> PoolConnectRetry {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => PoolConnectRetry::Brief,
        // Windows: 10049=WSAEADDRNOTAVAIL 10055=WSAENOBUFS；Linux: 由 kind 映射
        K::AddrNotAvailable | K::OutOfMemory => PoolConnectRetry::Extended,
        _ if cfg!(windows) => match e.raw_os_error() {
            Some(10049) | Some(10055) => PoolConnectRetry::Extended,
            _ => PoolConnectRetry::None,
        },
        _ => PoolConnectRetry::None,
    }
}

/// 连一个上游（tls=false ⇔ connect_mode=0 tcp；true ⇔ 1 ssl）。
/// Err 载荷见 [`PoolConnectError`]。
pub async fn connect_pool(
    addr: &str,
    tls: bool,
    client_cfg: &Arc<rustls::ClientConfig>,
) -> anyhow::Result<Conn> {
    let (host, port) = match parse_pool_addr(addr) {
        Some(v) => v,
        None => {
            return Err(PoolConnectError {
                msg: format!("pool address invalid: {addr:?}"),
                retry: PoolConnectRetry::None,
            }
            .into())
        }
    };
    let stream = match tokio::time::timeout(
        POOL_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Err(_) => {
            return Err(PoolConnectError {
                msg: format!("pool connect timeout: {host}:{port}"),
                retry: PoolConnectRetry::Extended,
            }
            .into())
        }
        Ok(Err(e)) => {
            return Err(PoolConnectError {
                msg: format!("pool connect error {host}:{port}: {e}"),
                retry: classify_connect_io_err(&e),
            }
            .into())
        }
        Ok(Ok(s)) => s,
    };
    let _ = stream.set_nodelay(true);
    if !tls {
        return Ok(Conn::new_tcp(stream));
    }
    let sni = ServerName::try_from(host.clone())
        .or_else(|_| ServerName::try_from("localhost"))
        .map_err(|e| anyhow::anyhow!("pool host name invalid: {e}"))?;
    let connector = TlsConnector::from(client_cfg.clone());
    let tls_stream =
        match tokio::time::timeout(Duration::from_secs(2), connector.connect(sni, stream)).await {
            Err(_) => {
                return Err(PoolConnectError {
                    msg: "pool tls handshake timeout".into(),
                    retry: PoolConnectRetry::Extended,
                }
                .into())
            }
            Ok(Err(e)) => {
                return Err(PoolConnectError {
                    msg: format!("pool tls handshake error: {e}"),
                    retry: classify_connect_io_err(&e),
                }
                .into())
            }
            Ok(Ok(s)) => s,
        };
    Ok(Conn::new_tls_client(tls_stream))
}

/// 首连重试决策读取的错误类别（非 PoolConnectError 一律 None=不重试）。
pub fn pool_connect_retry_class(err: &anyhow::Error) -> PoolConnectRetry {
    err.downcast_ref::<PoolConnectError>()
        .map(|e| e.retry)
        .unwrap_or(PoolConnectRetry::None)
}

/// 矿机侧 TLS 升级（accept 后握手；整体超时由 server.rs 的会话闸控制）。
pub async fn accept_tls_miner(acceptor: &TlsAcceptor, stream: TcpStream) -> anyhow::Result<Conn> {
    let _ = stream.set_nodelay(true);
    let tls = acceptor.accept(stream).await?;
    Ok(Conn::new_tls_server(tls))
}

pub fn tls_acceptor(cfg: Arc<rustls::ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(cfg)
}

/// TLS 测试/上游泛型入口（mock 池侧构造服务端 Conn 用）。
pub async fn tls_server_wrap(acceptor: &TlsAcceptor, stream: TcpStream) -> anyhow::Result<Conn> {
    accept_tls_miner(acceptor, stream).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_addr_forms_all_parse() {
        for s in [
            "etc.f2pool.com:8008",
            "stratum+tcp://ethw.f2pool.com:6688",
            "stratum+ssl://ethwssl.f2pool.com:6698",
            "ssl://kas.f2pool.com:443",
            " 127.0.0.1:3333 ",
        ] {
            assert!(parse_pool_addr(s).is_some(), "{s}");
        }
        assert_eq!(
            parse_pool_addr("stratum+ssl://a.example:1234"),
            Some(("a.example".to_string(), 1234))
        );
    }

    #[test]
    fn bad_pool_addr_rejected() {
        for s in ["", "   ", "host", "host:0", "host:notaport", ":1234"] {
            assert!(parse_pool_addr(s).is_none(), "{s:?}");
        }
    }

    #[tokio::test]
    async fn line_cap_and_eof_semantics() {
        let (mut w, r) = tokio::io::duplex(8192);
        let mut rd = BufReader::with_capacity(64, r);
        // 正常行
        w.write_all(b"{\"id\":1}\n").await.unwrap();
        assert_eq!(
            read_line_from(&mut rd).await.unwrap(),
            Some(Bytes::from("{\"id\":1}\n"))
        );
        // 超限行 → TooLong
        let big = vec![b'a'; MAX_LINE_BYTES + 2];
        w.write_all(&big).await.unwrap();
        w.write_all(b"\n").await.unwrap();
        assert!(matches!(
            read_line_from(&mut rd).await,
            Err(FrameError::TooLong)
        ));
        // 干净 EOF → None
        drop(w);
        let (mut w2, r2) = tokio::io::duplex(16);
        let mut rd2 = BufReader::new(r2);
        w2.write_all(b"abc").await.unwrap();
        drop(w2);
        assert_eq!(read_line_from(&mut rd2).await.unwrap(), None);
    }
}
