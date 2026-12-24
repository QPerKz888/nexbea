//! 假矿机（脚本化 stratum 客户端，tokio 内存；§10 约定）。
//!
//! 会话脚本：`subscribe → authorize → N×submit`，每条 submit 记录是否收到回执。
//! 可构造**无效份额**（nonce 段可控，配合 mock 池 `reject_nonces` 或代理本地拦截）。
//! 断言口径：`submitted`（发出数）、`acked`（收到 result:true 数）、
//! `rejected`（收到 result:false/error 数）、`no_receipt`（无任何回执数=吞帧）。
//!
//! 守恒不变量（T3/T15）：`acked + rejected + no_receipt == submitted`，且开启
//! 本地拦截时 `no_receipt==0`（每条都有回执，无静默）。

use std::collections::HashSet;
use std::time::Duration;

use bytes::BytesMut;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

/// 连接对象（Tcp 或 Tls，与生产同一 rustls provider）。
pub enum MinerConn {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl MinerConn {
    async fn read_until_nl(&mut self, buf: &mut BytesMut) -> Option<BytesMut> {
        let mut byte = [0u8; 1];
        loop {
            let n = self.read(&mut byte).await.ok()?;
            if n == 0 {
                return if buf.is_empty() {
                    None
                } else {
                    Some(buf.split())
                };
            }
            if byte[0] == b'\n' {
                return Some(buf.split());
            }
            buf.extend_from_slice(&byte);
            if buf.len() > 65536 {
                buf.clear();
            }
        }
    }
    async fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            MinerConn::Tcp(s) => s.write_all(b).await,
            MinerConn::Tls(s) => s.write_all(b).await,
        }
    }
    async fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            MinerConn::Tcp(s) => s.read(b).await,
            MinerConn::Tls(s) => s.read(b).await,
        }
    }
}

/// 一次 submit 的描述。
#[derive(Clone, Debug)]
pub struct Share {
    pub nonce: String,
    /// 附加 hash 段（用于本地低难度用例；None=普通 5 段 submit）。
    pub pow_hash: Option<String>,
}

impl Share {
    pub fn valid(nonce: &str) -> Self {
        Self {
            nonce: nonce.to_string(),
            pow_hash: None,
        }
    }
    pub fn zero_nonce() -> Self {
        Self {
            nonce: "00000000".into(),
            pow_hash: None,
        }
    }
    pub fn weak_hash(hash: &str) -> Self {
        Self {
            nonce: "aabbccdd".into(),
            pow_hash: Some(hash.to_string()),
        }
    }
}

/// 一个假矿机会话（调用 run 之前只持有目标地址；run 建立连接并跑脚本）。
pub struct MockMiner {
    pub target: String,
    pub tls: bool,
    pub client_tls: Option<std::sync::Arc<rustls::ClientConfig>>,
    /// 源地址绑定（T3 矩阵：每矿机独立 127.x 源 IP=真实矿场 NAT 前形态，
    /// §7.5 每 IP 闸门因此无需为测试放宽）。
    pub bind_ip: Option<std::net::IpAddr>,
    pub wallet: String,
    pub device: String,
    pub ua: String,
    pub shares: Vec<Share>,
    /// submit 间隔（0=尽量快，但仍逐条串行）。
    pub share_gap: Duration,
    /// 等待每条 submit 回执的超时（T15：每条必在限时内回执）。
    pub ack_timeout: Duration,
    /// 全网格门（T3 峰值断言用）：>0 时，authorize 发出后、首条 submit 前
    /// 轮询等待 `mesh_pool.authorizes ≥ mesh_target`（上限 30s，超时如实放行
    /// 让守恒断言自己揭穿异常）。= 把「全部上游连接同时在场」做成**确定性
    /// 状态**而非调度运气——release 下首发矿机会在尾批会话建连前完成整场
    /// （2026-12-24 实测 peak=194/200 假阳性），debug 侥幸掩盖。0=关闭，
    /// 其余测试行为零变化。
    pub mesh_target: usize,
    pub mesh_pool: Option<std::sync::Arc<super::mock_pool::PoolStats>>,
    /// 首条 submit 前的布尔探针门（与 mesh 门同族，用途=挂载态确定性）：
    /// Some(f) ⇒ 出账前轮询等待 `f()==true`（上限 30s，超时如实放行让后续
    /// 断言自证）。T19 披露测试用它等「fee 通道已挂载」（池侧 authorize ack→
    /// fee_attach 完成后路由才会发生）——否则 release 高速连发下 120 条
    /// submit 可在挂载前全部出账 ⇒ `routed_user=0` 假阳性（2026-12-24
    /// chain2 实测；产品侧该行为恰为「未挂载零改派」的 fail-safe，非缺陷）。
    pub pre_submit_probe: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// 会话结果（守恒断言输入）。
#[derive(Debug, Default)]
pub struct MinerResult {
    pub subscribed: bool,
    pub authorized: bool,
    /// authorize 被拒（result:false）。
    pub auth_rejected: bool,
    pub submitted: usize,
    pub acked: usize,
    pub rejected: usize,
    /// 无任何回执的 submit（被吞）。
    pub no_receipt: usize,
    /// 上游切换期间收到的广播 error 帧（"all pools unavailable"）。
    pub saw_all_pools_unavailable: bool,
    /// 收到的 mining.notify 数（job 连续性观察）。
    pub notifies: usize,
    /// 收到的 mining.set_extranonce 数（T16-⑦：fee 域 extranonce 必须被代理
    /// 吞帧 ⇒ 矿机侧此计数恒 0）。
    pub set_extranonces: usize,
    /// 收到的 mining.set_difficulty 数（T16：矿工只见自己域的推送——
    /// fee 域帧被吞 ⇒ 计数=矿工 authorize 触发的推送数）。
    pub set_difficulties: usize,
    /// 收到的 set_difficulty **数值**序列（T16：证明 fee 域难度值从未出现在
    /// 矿工面前——仅计数无法区分「谁的 32」）。
    pub diff_values: Vec<f64>,
    /// 本地拒收回执（error[2] ∈ {h-not-zero, low difficulty share}）。
    pub local_rejected: usize,
}

impl MockMiner {
    pub fn new(
        target: impl Into<String>,
        wallet: impl Into<String>,
        device: impl Into<String>,
    ) -> Self {
        Self {
            target: target.into(),
            tls: false,
            client_tls: None,
            bind_ip: None,
            wallet: wallet.into(),
            device: device.into(),
            ua: "mockminer/1.0".into(),
            shares: Vec::new(),
            share_gap: Duration::ZERO,
            ack_timeout: Duration::from_secs(5),
            mesh_target: 0,
            mesh_pool: None,
            pre_submit_probe: None,
        }
    }

    pub fn username(&self) -> String {
        format!("{}.{}", self.wallet, self.device)
    }

    /// builder 便捷面（M4 fee 测试高频形态；语义=字段赋值）。
    pub fn with_shares(mut self, v: Vec<Share>) -> Self {
        self.shares = v;
        self
    }
    pub fn with_gap(mut self, d: Duration) -> Self {
        self.share_gap = d;
        self
    }

    async fn connect(&self) -> std::io::Result<MinerConn> {
        let stream = match self.bind_ip {
            None => TcpStream::connect(&self.target).await?,
            Some(ip) => {
                let peer: std::net::SocketAddr = self.target.parse().expect("ip:port target");
                let sock = tokio::net::TcpSocket::new_v4()?;
                sock.set_reuseaddr(true)?;
                sock.bind(std::net::SocketAddr::new(ip, 0))?;
                sock.connect(peer).await?
            }
        };
        if !self.tls {
            return Ok(MinerConn::Tcp(stream));
        }
        let cfg = self.client_tls.clone().expect("tls miner needs client_tls");
        let host = self
            .target
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or("localhost");
        let sni = rustls::pki_types::ServerName::try_from(host.to_string())
            .or_else(|_| rustls::pki_types::ServerName::try_from("localhost"))
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(cfg);
        let tls = connector.connect(sni, stream).await?;
        Ok(MinerConn::Tls(Box::new(tls)))
    }

    /// 跑完整脚本，返回守恒断言所需的结果。
    pub async fn run(&self) -> MinerResult {
        let conn = match self.connect().await {
            Ok(c) => c,
            Err(_) => return MinerResult::default(),
        };
        self.run_on(conn).await
    }

    /// 在已建立的连接上跑脚本（供失败切换测试复用同一连接做后续观察）。
    pub async fn run_on(&self, mut conn: MinerConn) -> MinerResult {
        let mut out = MinerResult::default();
        let mut buf = BytesMut::new();
        let mut next_id = 1u64;

        // subscribe
        let sub_id = next_id;
        next_id += 1;
        let sub = serde_json::json!({"id":sub_id,"method":"mining.subscribe","params":[self.ua]});
        if self.send(&mut conn, &sub).await.is_err() {
            return out;
        }
        // authorize
        let auth_id = next_id;
        next_id += 1;
        let auth = serde_json::json!({"id":auth_id,"method":"mining.authorize","params":[self.username(), "x"]});
        if self.send(&mut conn, &auth).await.is_err() {
            return out;
        }

        // 全网格门（见 mesh_target 字段注释）：等池侧 authorizes 达标再出账。
        // authorize→ack 的转发链在门等待期间照常进行（读任务独立轮询）。
        if self.mesh_target > 0 {
            if let Some(st) = &self.mesh_pool {
                use std::sync::atomic::Ordering as O;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                while (st.authorizes.load(O::Relaxed) as usize) < self.mesh_target
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }

        // 探针门（见 pre_submit_probe 字段注释）：等待「挂载态」条件成立再出账。
        if let Some(probe) = &self.pre_submit_probe {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while !probe() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        // 提交所有份额（逐条，记录 id→是否已回执）
        let mut submit_ids: Vec<u64> = Vec::new();
        let mut pending: HashSet<u64> = HashSet::new();
        for share in &self.shares {
            let sid = next_id;
            next_id += 1;
            let mut params = vec![
                Value::String(self.username()),
                Value::String("job1".into()),
                Value::String("0000abcd".into()),
                Value::String("6543ab12".into()),
                Value::String(share.nonce.clone()),
            ];
            if let Some(h) = &share.pow_hash {
                params.push(Value::String(h.clone()));
            }
            let submit = serde_json::json!({"id":sid,"method":"mining.submit","params":params});
            if self.send(&mut conn, &submit).await.is_err() {
                break;
            }
            submit_ids.push(sid);
            pending.insert(sid);
            if !self.share_gap.is_zero() {
                tokio::time::sleep(self.share_gap).await;
            }
        }

        // 收集回执直到 pending 空或超时/EOF
        let deadline = tokio::time::Instant::now() + self.ack_timeout;
        loop {
            if pending.is_empty() {
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let line = tokio::time::timeout(remaining, self.read_line(&mut conn, &mut buf)).await;
            match line {
                Err(_) => break,   // 超时：剩余 pending 视为无回执
                Ok(None) => break, // EOF
                Ok(Some(bytes)) => {
                    let v: Value = match serde_json::from_slice(&bytes) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
                        match method {
                            "mining.notify" => out.notifies += 1,
                            "mining.set_extranonce" => out.set_extranonces += 1,
                            "mining.set_difficulty" => {
                                out.set_difficulties += 1;
                                if let Some(d) = v
                                    .get("params")
                                    .and_then(|p| p.get(0))
                                    .and_then(|d| d.as_f64())
                                {
                                    out.diff_values.push(d);
                                }
                            }
                            "mining.subscribe" | "mining.authorize" | "mining.submit" => {}
                            _ => {}
                        }
                        // 广播 error 帧（all pools unavailable）
                        if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                            if e.contains("all pools unavailable") {
                                out.saw_all_pools_unavailable = true;
                            }
                        }
                        continue;
                    }
                    // 回执：匹配 subscribe/authorize/submit id
                    let id = v.get("id").and_then(|i| i.as_u64());
                    match id {
                        Some(i) if i == sub_id => {
                            out.subscribed = v.get("result").map(|r| !r.is_null()).unwrap_or(false);
                        }
                        Some(i) if i == auth_id => {
                            out.authorized = v
                                .get("result")
                                .map(|r| r == &Value::Bool(true))
                                .unwrap_or(false);
                            out.auth_rejected = !out.authorized;
                        }
                        Some(i) if pending.contains(&i) => {
                            pending.remove(&i);
                            let err = v.get("error");
                            let err_none = matches!(err, None | Some(Value::Null));
                            let result_true = v
                                .get("result")
                                .map(|r| r == &Value::Bool(true))
                                .unwrap_or(false);
                            if err_none && result_true {
                                out.acked += 1;
                            } else {
                                out.rejected += 1;
                                // 本地拒收方言：error[2] 命中
                                if let Some(arr) = err.and_then(|e| e.as_array()) {
                                    if let Some(data) = arr.get(2).and_then(|d| d.as_str()) {
                                        if data == "h-not-zero" || data == "low difficulty share" {
                                            out.local_rejected += 1;
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        out.no_receipt = pending.len();
        out.submitted = submit_ids.len();
        out
    }

    async fn send(&self, conn: &mut MinerConn, v: &Value) -> std::io::Result<()> {
        let mut s = serde_json::to_vec(v).unwrap();
        s.push(b'\n');
        conn.write_all(&s).await
    }

    async fn read_line(&self, conn: &mut MinerConn, buf: &mut BytesMut) -> Option<BytesMut> {
        conn.read_until_nl(buf).await
    }
}
