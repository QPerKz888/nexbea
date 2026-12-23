//! Mock 矿池（§10 约定：tokio 内存实现，**绝不外联**）。
//!
//! 能力（对齐 T3/T15/T16 mock 池规格）：
//! - `mining.subscribe` → result:[extranonce1, extranonce2_size, id]；
//! - `mining.authorize` → result:true（可按 username 定向拒绝 `reject_user`）；
//! - `mining.submit` → 默认 result:true；可注入按 username 定向拒绝、按 nonce
//!   值拒绝（支撑「无效份额」用例）、可注入「不回执」（支撑守恒下的丢帧对抗）；
//! - 运行中主动断连（`kill()`：drop 所有已建 socket，触发 worker 主备切换）；
//! - **记录每条实收 authorize username 与 submit 报文**（T3/T9 断言面）；
//! - 主动推 `mining.set_difficulty`（按 username，T16-⑥；M2 用于建立 session 难度）。
//!
//! 一个 `MockPool` = 一个 accept 循环 + N 个连接任务；计数走原子量，测试直接读。
//! TLS 变体：`MockPool::start_tls(rcgen cert)`——用与生产同一 rustls provider。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone)]
pub struct PoolPolicy {
    /// 这些 username 的 authorize 直接拒（result:false）。
    pub reject_users: Vec<String>,
    /// 这些 nonce 值的 submit 拒（result:false, error）。
    pub reject_nonces: Vec<String>,
    /// true ⇒ submit 一律**不回执**（模拟池吞帧；worker 侧不因此造真，
    /// 但会话侧有在途上限+切换，守恒测试用于负向对照）。
    pub swallow_submits: bool,
    /// authorize 成功后是否立刻推 set_difficulty。
    pub push_difficulty_on_auth: bool,
    pub difficulty: f64,
    // ———————— M4 fee 面（T5/T6/T16/T19） ————————
    /// 这些 username **前缀**的 submit 定向拒（params[0] 口径 ⇒ 只拒被路由的
    /// fee 份额、矿工本人份额照常——T6/T19「routed_rejected+如实回执」用例）。
    pub reject_submit_users: Vec<String>,
    /// fee 账号识别后缀（如 ".nb"；username 以它结尾 ⇒ fee 域会话）。
    pub fee_suffix: String,
    /// fee 账号 authorize 后推送的难度（None=沿用 difficulty）。
    /// Some(>difficulty) ⇒ 复现「d_fee>d_miner 暂停」（T16-②③）。
    pub fee_difficulty: Option<f64>,
    /// fee 账号 authorize 后**额外**推 mining.set_extranonce（T16-⑦：
    /// 代理必须吞帧+暂停，矿工侧不得见到这条 extranonce）。
    pub push_fee_extranonce: bool,
    /// 所有 authorize（含 fee 域）都**不回 ack**（T16 边界：fee 通道悬挂时
    /// 矿工路径零阻塞——矿工 ack 先回，fee ack 永不回）。
    pub hang_fee_authorize: bool,
    /// 本连接累计收到 N 条 submit 后，推一条 `mining.set_difficulty(x)`
    /// （窗口外 ⇒ 矿工域 retarget；T16-③「暂停自动恢复」驱动源）。
    pub retarget_after_submits: Option<(usize, f64)>,
    /// true ⇒ `reject_users` 只作用于 authorize，**不再**顺带拒绝该用户 submit
    /// （M2 遗留语义的显式关闭；fee 测试「拒 authorize 但不影响 submit 面」用）。
    pub reject_users_auth_only: bool,
    /// true ⇒ 非 fee 账号的 authorize **记录但不回 ack**（sub/submit 照常）。
    /// 双故障切换回归用：让会话卡在 replaying（重放 auth 悬空），矿工新帧
    /// 确定性进 replay_queue；配合主池 kill-listener-alive 复现
    /// 「queued submit 先收 lost 回执又被重发到新池」的双回执路径。
    pub swallow_authorize_acks: bool,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            reject_users: Vec::new(),
            reject_nonces: Vec::new(),
            swallow_submits: false,
            push_difficulty_on_auth: true,
            difficulty: 16.0,
            reject_submit_users: Vec::new(),
            fee_suffix: String::new(),
            fee_difficulty: None,
            push_fee_extranonce: false,
            hang_fee_authorize: false,
            retarget_after_submits: None,
            reject_users_auth_only: false,
            swallow_authorize_acks: false,
        }
    }
}

#[derive(Default)]
pub struct PoolStats {
    pub subscribes: AtomicU64,
    pub authorizes: AtomicU64,
    pub accepted: AtomicU64,
    pub rejected: AtomicU64,
    /// 活跃连接数（= 代理侧持有的 1:1 上游连接数；T12 双 socket 口径断言源）。
    pub live_conns: AtomicU64,
    pub peak_conns: AtomicU64,
}

impl PoolStats {
    pub fn snap(&self) -> PoolSnap {
        PoolSnap {
            subscribes: self.subscribes.load(Ordering::Relaxed),
            authorizes: self.authorizes.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            live_conns: self.live_conns.load(Ordering::Relaxed),
            peak_conns: self.peak_conns.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PoolSnap {
    pub subscribes: u64,
    pub authorizes: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub live_conns: u64,
    pub peak_conns: u64,
}

pub struct MockPool {
    pub addr: SocketAddr,
    pub stats: Arc<PoolStats>,
    /// 每个 username 首次 authorize 的到达时间（ms since UNIX_EPOCH；T11 时差断言）。
    pub auth_times: Arc<Mutex<HashMap<String, i64>>>,
    /// 收到的全部 submit（(username, nonce, raw)），T3「池端无额外账号」审计。
    pub submits: Arc<Mutex<Vec<(String, String, String)>>>,
    /// 收到的 authorize username 集合（有序去重表）。
    pub auth_users: Arc<Mutex<Vec<String>>>,
    kill_tx: Arc<tokio::sync::broadcast::Sender<()>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl MockPool {
    pub async fn start(policy: PoolPolicy) -> Arc<Self> {
        Self::start_ex("pool", policy, None).await
    }

    /// TLS 矿池（connect_mode=1 上游测试）：acceptor 由 `test_tls_server_and_client` 提供。
    pub async fn start_tls(policy: PoolPolicy, acceptor: TlsAcceptor) -> Arc<Self> {
        Self::start_ex("pool-tls", policy, Some(acceptor)).await
    }

    pub async fn start_named(name: &str, policy: PoolPolicy) -> Arc<Self> {
        Self::start_ex(name, policy, None).await
    }

    pub async fn start_ex(
        name: &str,
        policy: PoolPolicy,
        acceptor: Option<TlsAcceptor>,
    ) -> Arc<Self> {
        // 大 backlog：10k 建连风暴（T12）下默认 listen 队列是测试侧瓶颈。
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = sock.listen(8192).unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(PoolStats::default());
        let kill_tx = Arc::new(tokio::sync::broadcast::channel::<()>(1).0);
        let auth_times = Arc::new(Mutex::new(HashMap::new()));
        let submits = Arc::new(Mutex::new(Vec::new()));
        let auth_users = Arc::new(Mutex::new(Vec::new()));

        let (st, kt, at, sb, au, pol) = (
            stats.clone(),
            kill_tx.clone(),
            auth_times.clone(),
            submits.clone(),
            auth_users.clone(),
            Arc::new(policy),
        );
        let _ = name;
        let accept_task = tokio::spawn(async move {
            let mut kill_rx = kt.subscribe();
            loop {
                tokio::select! {
                    _ = kill_rx.recv() => break,
                    a = listener.accept() => {
                        if let Ok((sock, _)) = a {
                            let (st, kt, at, sb, au, pol, acceptor) =
                                (st.clone(), kt.clone(), at.clone(), sb.clone(), au.clone(), pol.clone(), acceptor.clone());
                            tokio::spawn(async move {
                                let mut kill_rx = kt.subscribe();
                                let conn = match &acceptor {
                                    Some(acc) => match acc.accept(sock).await {
                                        Ok(c) => Conn::Tls(Box::new(c)),
                                        Err(_) => return,
                                    },
                                    None => Conn::Tcp(sock),
                                };
                                let live = st.live_conns.fetch_add(1, Ordering::Relaxed) + 1;
                                st.peak_conns.fetch_max(live, Ordering::Relaxed);
                                serve_conn(conn, st.clone(), &mut kill_rx, at, sb, au, pol).await;
                                st.live_conns.fetch_sub(1, Ordering::Relaxed);
                            });
                        }
                    }
                }
            }
        });
        Arc::new(Self {
            addr,
            stats,
            auth_times,
            submits,
            auth_users,
            kill_tx,
            accept_task: Some(accept_task),
        })
    }

    /// 运行中「kill 主池」：断掉全部活跃连接（触发 worker IO 错误 → 切备）。
    pub fn kill(&self) {
        let _ = self.kill_tx.send(());
    }

    /// 彻底停（含停止 accept）——用于「主池不可连」场景。
    pub fn shutdown(&self) {
        self.kill();
        if let Some(t) = self.accept_task.as_ref() {
            t.abort();
        }
    }

    pub fn addr_str(&self) -> String {
        self.addr.to_string()
    }
}

enum Conn {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl Conn {
    async fn read_u8(&mut self) -> std::io::Result<u8> {
        match self {
            Conn::Tcp(s) => s.read_u8().await,
            Conn::Tls(s) => s.read_u8().await,
        }
    }
    async fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Conn::Tcp(s) => s.write_all(b).await,
            Conn::Tls(s) => s.write_all(b).await,
        }
    }
}

async fn serve_conn(
    mut conn: Conn,
    stats: Arc<PoolStats>,
    kill: &mut tokio::sync::broadcast::Receiver<()>,
    auth_times: Arc<Mutex<HashMap<String, i64>>>,
    submits: Arc<Mutex<Vec<(String, String, String)>>>,
    auth_users: Arc<Mutex<Vec<String>>>,
    pol: Arc<PoolPolicy>,
) {
    let mut line: Vec<u8> = Vec::new();
    let mut cur_user = String::new();
    let mut conn_submits: usize = 0;
    let mut retarget_done = false;
    loop {
        let frame = tokio::select! {
            _ = kill.recv() => return,
            r = read_line(&mut conn, &mut line) => r,
        };
        let frame = match frame {
            Ok(f) => f,
            Err(_) => return,
        };
        let v: serde_json::Value = match serde_json::from_slice(&frame) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
        match method {
            "mining.subscribe" => {
                stats.subscribes.fetch_add(1, Ordering::Relaxed);
                let resp = serde_json::json!({
                    "id": id,
                    "result": ["deadbeef", 4, 8],
                    "error": serde_json::Value::Null,
                });
                if write_line(&mut conn, &resp).await.is_err() {
                    return;
                }
            }
            "mining.authorize" => {
                stats.authorizes.fetch_add(1, Ordering::Relaxed);
                let user = v
                    .get("params")
                    .and_then(|p| p.get(0))
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();
                cur_user = user.clone();
                {
                    let mut au = auth_users.lock().unwrap();
                    if !au.contains(&user) {
                        au.push(user.clone());
                    }
                    auth_times
                        .lock()
                        .unwrap()
                        .entry(user.clone())
                        .or_insert_with(now_ms);
                }
                let reject = pol
                    .reject_users
                    .iter()
                    .any(|r| user.starts_with(r.as_str()));
                if reject {
                    let resp = serde_json::json!({
                        "id": id, "result": serde_json::Value::Null,
                        "error": [24, "Unauthorized worker", "not logged in"]
                    });
                    if write_line(&mut conn, &resp).await.is_err() {
                        return;
                    }
                    continue;
                }
                // fee 域会话（username 尾缀命中 fee_suffix）
                let is_fee = !pol.fee_suffix.is_empty() && user.ends_with(&pol.fee_suffix);
                if is_fee && pol.hang_fee_authorize {
                    continue; // 不回 ack（T16：矿工 ack 已先回，会话照常 Working）
                }
                if pol.swallow_authorize_acks && !is_fee {
                    continue; // 双故障切换回归：记录但吞 ack（会话卡 replaying）
                }
                let resp =
                    serde_json::json!({"id": id, "result": true, "error": serde_json::Value::Null});
                if write_line(&mut conn, &resp).await.is_err() {
                    return;
                }
                if pol.push_difficulty_on_auth {
                    let d = if is_fee {
                        pol.fee_difficulty.unwrap_or(pol.difficulty)
                    } else {
                        pol.difficulty
                    };
                    // fee 侧 extranonce（T16-⑦：fee ack 后**首帧**=set_extranonce
                    // ⇒ 归因窗内、代理必须吞帧+暂停；不补 sd/notify，暂停在整个
                    // 测试窗口内持续可观察——恢复语义由 unit 测试钉）
                    if is_fee && pol.push_fee_extranonce {
                        let x = serde_json::json!({"id": serde_json::Value::Null, "method": "mining.set_extranonce",
                            "params": ["cafe0000", 4]});
                        if write_line(&mut conn, &x).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    let sd = serde_json::json!({"id": serde_json::Value::Null, "method": "mining.set_difficulty", "params": [d]});
                    if write_line(&mut conn, &sd).await.is_err() {
                        return;
                    }
                    let notify = serde_json::json!({"id": serde_json::Value::Null, "method": "mining.notify",
                        "params": ["job1", "prevhash", "coinbase1", "coinbase2", [], d, 1u64<<60, 0u32, false]});
                    if write_line(&mut conn, &notify).await.is_err() {
                        return;
                    }
                }
            }
            "mining.submit" => {
                let user = v
                    .get("params")
                    .and_then(|p| p.get(0))
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();
                let nonce = v
                    .get("params")
                    .and_then(|p| p.get(4))
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();
                submits.lock().unwrap().push((
                    user.clone(),
                    nonce.clone(),
                    String::from_utf8_lossy(&frame).to_string(),
                ));
                conn_submits += 1;
                // 窗口外矿工域 retarget（T16-③ 恢复驱动）：ack 之后再推
                if !retarget_done
                    && pol
                        .retarget_after_submits
                        .is_some_and(|(n, _)| conn_submits >= n)
                {
                    let d = pol.retarget_after_submits.map(|(_, d)| d).unwrap();
                    let sd = serde_json::json!({"id": serde_json::Value::Null,
                        "method": "mining.set_difficulty", "params": [d]});
                    if write_line(&mut conn, &sd).await.is_err() {
                        return;
                    }
                    retarget_done = true;
                }
                if pol.swallow_submits {
                    continue;
                }
                let reject = pol.reject_nonces.iter().any(|n| n == &nonce)
                    || pol
                        .reject_submit_users
                        .iter()
                        .any(|r| user.starts_with(r.as_str()))
                    || (!pol.reject_users_auth_only
                        && cur_user
                            .split('.')
                            .next()
                            .map(|w| pol.reject_users.iter().any(|r| w == r.as_str()))
                            .unwrap_or(false));
                let resp = if reject {
                    stats.rejected.fetch_add(1, Ordering::Relaxed);
                    serde_json::json!({"id": id, "result": serde_json::Value::Null,
                        "error": [20, "Failed to validate job", "h-not-zero"]})
                } else {
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                    serde_json::json!({"id": id, "result": true, "error": serde_json::Value::Null})
                };
                if write_line(&mut conn, &resp).await.is_err() {
                    return;
                }
            }
            "mining.configure" | "client.reconnect" | "mining.extranonce.subscribe" => {
                let resp = serde_json::json!({"id": id, "result": [true, {}], "error": serde_json::Value::Null});
                if write_line(&mut conn, &resp).await.is_err() {
                    return;
                }
            }
            _ => {
                // 其它方法：空回执（不影响守恒，只是不被本 mock 语义化）。
                if !id.is_null() {
                    let resp = serde_json::json!({"id": id, "result": serde_json::Value::Null, "error": serde_json::Value::Null});
                    if write_line(&mut conn, &resp).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn read_line(conn: &mut Conn, buf: &mut Vec<u8>) -> std::io::Result<Bytes> {
    loop {
        let b = conn.read_u8().await?;
        if b == b'\n' {
            let out = Bytes::copy_from_slice(buf.as_slice());
            buf.clear();
            return Ok(out);
        }
        buf.push(b);
        if buf.len() > 65536 {
            buf.clear();
        }
    }
}

async fn write_line(conn: &mut Conn, v: &serde_json::Value) -> std::io::Result<()> {
    let mut s = serde_json::to_vec(v).unwrap();
    s.push(b'\n');
    conn.write_all(&s).await
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// 测试证书（rcgen 自签，SAN=localhost+127.0.0.1）；返回 (cert_pem, key_pem)。
/// 生产路径无此函数——TLS 证书来自 certs 表（面板上传，M4.8）。
pub fn test_tls_cert() -> (String, String) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, SanType};
    nexbea::proxy::connection::ensure_crypto_provider();
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "nexbea-test");
    params.distinguished_name = dn;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// 构造测试 TLS acceptor + 一份「信任该自签证书」的 PEM（供 proxy 的
/// `pool_client_config(extra_ca_pem)` 用；同一证书=自签根）。
pub fn test_tls_server_and_client() -> (TlsAcceptor, Vec<u8>) {
    let (cert_pem, key_pem) = test_tls_cert();
    let cfg =
        nexbea::proxy::connection::miner_server_config(cert_pem.as_bytes(), key_pem.as_bytes())
            .expect("test tls server config");
    (TlsAcceptor::from(cfg), cert_pem.into_bytes())
}
