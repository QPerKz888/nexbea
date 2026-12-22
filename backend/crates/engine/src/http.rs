//! 最小 HTTP/1.1 客户端（§1.3「reqwest 0.12 rustls = fee-config 拉取」的 M4 落地
//! 替代，偏差已在阶段报告登记）：
//!
//! 理由：reqwest 0.12.28 的 rustls 特性组合绑定 aws-lc-rs +
//! rustls-platform-verifier（cargo info 实测），与 M2「Windows 用 ring 后端避开
//! cmake/nasm」同源冲突；本客户端只覆盖 fee-config 协议面（GET/POST + 自定义头 +
//! 304/404 语义），复用代理平面同一 `tokio-rustls(ring)` 信任栈
//! （`connection::pool_client_config`：webpki-roots + 追加 CA）。
//!
//! 语义：每请求一连接（`Connection: close`，无 keepalive/无重定向跟随）；
//! 响应支持 Content-Length 与 chunked；头名大小写不敏感；超时由调用方
//! `tokio::time::timeout` 包裹。
//!
//! M4.8 起升格为 crate 级模块（全构建可用）：fee 拉取（v2+）与 `notify::webhook`
//! （全 feature——掉线告警不是抽水面，v1 自用版同样有权收通知）共用同一出站
//! 实现，杜绝第二份 HTTP 栈。出站目标零内置：URL 只能来自用户配置=红线
//! （无远程配置路径）不破。

use std::pin::Pin;
use std::task::{Context as PollContext, Poll};
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    /// 头名已小写。
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// 目标解析：仅 http/https；缺省端口 80/443。
pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(url: &str) -> Result<Target> {
    let (scheme, rest) = url
        .split_once("://")
        .with_context(|| format!("URL 缺 scheme: {url}"))?;
    let tls = match scheme {
        "http" => false,
        "https" => true,
        other => bail!("不支持的 scheme: {other}"),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.to_string(),
            p.parse::<u16>().with_context(|| format!("端口非法: {p}"))?,
        )
    } else {
        (authority.to_string(), if tls { 443 } else { 80 })
    };
    if host.is_empty() {
        bail!("URL 缺 host: {url}");
    }
    Ok(Target {
        tls,
        host,
        port,
        path: path.to_string(),
    })
}

/// 明文/TLS 双态统一为 AsyncRead/AsyncWrite（写侧用 match 展开即可）。
enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut PollContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

/// 发起请求。`headers` = 额外请求头（原样发送）。`client_tls`=https 时的
/// rustls ClientConfig（Arc 共享信任栈；http 目标忽略）。
pub async fn request(
    url: &str,
    method: &str,
    headers: &[(&str, String)],
    body: Option<&[u8]>,
    client_tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    connect_timeout: Duration,
) -> Result<HttpResponse> {
    let t = parse_url(url)?;
    let tcp = tokio::time::timeout(
        connect_timeout,
        TcpStream::connect((t.host.as_str(), t.port)),
    )
    .await
    .context("tcp connect timeout")?
    .with_context(|| format!("connect {}:{}", t.host, t.port))?;
    tcp.set_nodelay(true).ok();

    let mut req: Vec<u8> = Vec::with_capacity(256);
    req.extend_from_slice(format!("{method} {} HTTP/1.1\r\n", t.path).as_bytes());
    req.extend_from_slice(format!("Host: {}\r\n", t.host).as_bytes());
    req.extend_from_slice(b"User-Agent: nexbea-engine/0.1 (feature=v2)\r\n");
    req.extend_from_slice(b"Accept: application/json\r\n");
    req.extend_from_slice(b"Connection: close\r\n");
    for (k, v) in headers {
        req.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if let Some(b) = body {
        req.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        req.extend_from_slice(b);
    }

    let mut stream = if t.tls {
        let cfg = client_tls.context("https 目标需要 TLS 客户端配置")?;
        let sni = rustls::pki_types::ServerName::try_from(t.host.clone())
            .with_context(|| format!("SNI 非法 host: {}", t.host))?;
        let conn = tokio_rustls::TlsConnector::from(cfg)
            .connect(sni, tcp)
            .await
            .context("tls handshake")?;
        Stream::Tls(Box::new(conn))
    } else {
        Stream::Plain(tcp)
    };
    match &mut stream {
        Stream::Plain(s) => {
            s.write_all(&req).await?;
            s.flush().await?;
        }
        Stream::Tls(s) => {
            s.write_all(&req).await?;
            s.flush().await?;
        }
    }

    // —— 响应头 ——
    let mut head: Vec<u8> = Vec::with_capacity(2048);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            bail!("连接在读完响应头前关闭");
        }
        head.push(byte[0]);
        if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if head.len() > 64 * 1024 {
            bail!("响应头超限（64KB）");
        }
    }
    let head_text = String::from_utf8_lossy(&head[..head.len() - 4]).to_string();
    let mut lines = head_text.lines();
    let status_line = lines.next().context("空响应")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("状态行非法: {status_line}"))?;
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    if status == 304 || status == 204 {
        return Ok(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    // —— 响应体 ——
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let content_length: Option<usize> = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok());
    let mut body: Vec<u8> = Vec::new();
    if chunked {
        loop {
            let line = read_crlf_line(&mut stream).await?;
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or("0"), 16)
                .with_context(|| format!("chunk size 非法: {line:?}"))?;
            if size == 0 {
                let _ = read_crlf_line(&mut stream).await; // 尾部 CRLF/ Trailer 容错
                break;
            }
            if body.len() + size > 8 * 1024 * 1024 {
                bail!("响应体超 8MB 上限");
            }
            let mut chunk = vec![0u8; size];
            stream.read_exact(&mut chunk).await?;
            body.extend_from_slice(&chunk);
            read_crlf_line(&mut stream).await?; // chunk 尾 CRLF
        }
    } else if let Some(len) = content_length {
        if len > 8 * 1024 * 1024 {
            bail!("响应体超 8MB 上限");
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        body = buf;
    } else {
        // 读至关闭（HTTP/1.0 风格兜底；我们的 platform 恒发 Content-Length）。
        let mut tmp = [0u8; 8192];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            if body.len() > 8 * 1024 * 1024 {
                bail!("响应体超 8MB 上限");
            }
        }
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn read_crlf_line<S>(s: &mut S) -> Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut line: Vec<u8> = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        let n = s.read(&mut b).await?;
        if n == 0 {
            bail!("EOF 于行读取中");
        }
        if b[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(String::from_utf8_lossy(&line).to_string());
        }
        line.push(b[0]);
        if line.len() > 1024 {
            bail!("行超限");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_variants() {
        let t = parse_url("http://127.0.0.1:8080/v1/fee-config?coin=ETC").unwrap();
        assert!(!t.tls);
        assert_eq!(t.host, "127.0.0.1");
        assert_eq!(t.port, 8080);
        assert_eq!(t.path, "/v1/fee-config?coin=ETC");
        let t = parse_url("https://fee.example").unwrap();
        assert!(t.tls);
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/");
        assert!(parse_url("ftp://x").is_err());
    }

    /// 对一个真实 axum 服务器跑通 GET/304/chunked（本模块自证；T7 是完整链路）。
    #[tokio::test]
    async fn roundtrip_against_axum() {
        use axum::body::Body;
        use axum::http::{header, HeaderValue, Response, StatusCode};
        use axum::routing::get;
        use axum::Router;

        async fn h(
            axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
        ) -> Response<Body> {
            if q.contains_key("notmodified") {
                return Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header("etag", "\"W/1-A\"")
                    .body(Body::empty())
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, HeaderValue::from_static("\"W/42-ETC\""))
                .header("x-nexbea-signature", "sig")
                .body(Body::from(r#"{"coin":"ETC"}"#))
                .unwrap()
        }
        let app = Router::new().route("/", get(h));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let r = request(
            &format!("http://{addr}/"),
            "GET",
            &[("If-None-Match", "\"W/41-ETC\"".to_string())],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("etag"), Some("\"W/42-ETC\""));
        assert_eq!(r.header("x-nexbea-signature"), Some("sig"));
        assert_eq!(r.body, br#"{"coin":"ETC"}"#);

        let r = request(
            &format!("http://{addr}/?notmodified=1"),
            "GET",
            &[],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 304);
        assert!(r.body.is_empty());
    }

    /// chunked 分支：手写 socket 吐 chunked 帧（axum 默认发 Content-Length）。
    #[tokio::test]
    async fn chunked_body_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut sink = [0u8; 1024];
            let _ = sock.read(&mut sink).await; // 吞掉请求头
            let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                         5\r\npart1\r\n5\r\npart2\r\n0\r\n\r\n";
            let _ = sock.write_all(resp).await;
        });
        let r = request(
            &format!("http://{addr}/"),
            "GET",
            &[],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"part1part2");
    }
}
