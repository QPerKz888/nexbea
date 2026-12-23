//! T12（§10/§7.5.1/§12.2-7）：闸门 + 并发内存预算。
//!
//! 非 #[ignore] 组（CI 常跑）：
//! - accept 令牌桶：单 IP 50 conn 洪泛 ⇒ `accept_throttled` 计数符合
//!   per_second(1)+burst(8) 口径（瞬时通过 ≤ 9）；
//! - 并发双闸：同 IP 第 65 条并发 ⇒ 立即断（`conn_gate_denied`+1）；
//! - `GET /api/sys/info` 防护计数器递增（§7.5 可观测）。
//!
//! #[ignore] 组（验收手动，`cargo test --release --test mem_and_gate -- --ignored`）：
//! - `t12_10k_tcp_sessions_under_300mb`：1 万合成矿机会话，**双 socket 口径**
//!   （mock 池侧 fd 计数==1 万，防「上游未建连」虚绿），进程 RSS < 300MB（sysinfo）；
//! - `t12_10k_tls_sessions_budget`：全 TLS 变体（矿机↔代理 + 代理↔池双端 TLS），
//!   预算口径=每会话 4 条 TLS 记录缓冲——按 §12.2-7 重算并**如实记录实测值**，
//!   不反向放宽 TCP 组的 300MB 验收数。
//!
//! 地址细节：矿机绑 127.x 独立源 IP + 显式源端口（不占 Windows 动态端口段），
//! 代理→池的 1 万条上游连接吃动态端口——本机实测动态段仅 13977 个
//! （`netsh int ipv4 show dynamicport tcp`：1024 起 13977 个，非 Win11 默认
//! 49152 起 16384），一组 10k 已接近上限，两组**并发必饥饿**（2026-12-23
//! 并发实跑：pool fd 7628/5326、up_connect_fail 5.3 万、RSS 互染 665/626MB）。
//! ⇒ 两个 `#[ignore]` 重组经 [`ten_k_slot`] 进程级串行 + 组间 150s 冷却
//! （TIME_WAIT 120s+裕量），闸只隔离测量环境，**不改任何验收断言口径**。全部 127/8 本地回环。

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, ProxyTestApp};
use nexbea::config::proxy_toml::ProxySection;
use tokio::net::{TcpSocket, TcpStream};

fn loopback_ip(i: usize) -> IpAddr {
    let n = i as u32 + 0x00010000;
    std::net::Ipv4Addr::new(
        127,
        ((n >> 16) & 0xff) as u8,
        ((n >> 8) & 0xff) as u8,
        (n & 0xff) as u8,
    )
    .into()
}

/// 显式绑定源 ip:port 的连接（避开动态端口耗尽；端口区间 20000..60000 空闲段）。
async fn hold_conn(
    bind_ip: IpAddr,
    bind_port: u16,
    target: SocketAddr,
) -> std::io::Result<TcpStream> {
    let sock = TcpSocket::new_v4()?;
    sock.set_reuseaddr(true)?;
    sock.bind(SocketAddr::new(bind_ip, bind_port))?;
    sock.connect(target).await
}

// —————————————————————————— 并发双闸（每 IP 64） ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_per_ip_65th_concurrent_dropped() {
    // 该组只测并发闸 → 放宽 accept 桶（否则 65 新建会被桶先行拦下，测不到点）。
    let section = ProxySection {
        bind: "127.0.0.1".into(),
        accept_per_sec: 5000,
        accept_burst: 5000,
        handshake_timeout_secs: 30, // 让前 64 条活到断言时刻
        ..Default::default()
    };
    let app = ProxyTestApp::with_section(section).await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-gate64", pool.addr_str(), None, 0, 0, 0))
        .await;

    // 前 64 条同一源 IP；静默不发包（占并发槽）。
    let ip_x = loopback_ip(700);
    let mut held = Vec::new();
    for i in 0..64u16 {
        let s = hold_conn(ip_x, 31000 + i, addr).await.expect("conn");
        held.push(s);
    }
    // 确定性收敛：handle_conn 在占槽前有一跳异步 DB 查禁（§7.5 闸序：bans→桶→
    // 并发闸），负载下 64 条的占槽会被重排——第 65 条若先于某些连接占槽，会
    // 「合法」落进空槽不被拒（闸的总量语义并未泄漏，被拒的只是别的连接）。
    // 必须等闸真实占满 64 再测第 65 条，否则该测试是时序掷骰子。
    // 上限 25ms×480≈12s：并发跑其他测试二进制时任务调度可被饿到秒级。
    let mut live = 0u32;
    for _ in 0..480 {
        live = app.supervisor.live_gate_conns("srv-gate64").unwrap_or(0);
        if live >= 64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(live, 64, "前 64 条应已全部占住闸槽（live=64），got {live}");
    // 第 65 条：并发闸 ⇒ 立即断（read 到 EOF）。5s 只覆盖 FIN 投递（含被
    // 饿后的调度延迟），不兼职「是否被拒」的判据（判据=上面的闸占用收敛）。
    let mut c65 = hold_conn(ip_x, 31100, addr).await.expect("65th connect");
    let mut buf = [0u8; 4];
    let r = tokio::time::timeout(
        Duration::from_millis(5000),
        tokio::io::AsyncReadExt::read(&mut c65, &mut buf),
    )
    .await
    .expect("读应有结果")
    .expect("io");
    assert_eq!(r, 0, "同 IP 第 65 条必须被立即断开（§7.5 每 IP 每端口 64）");
    assert_eq!(
        app.app
            .state
            .stats
            .0
            .guards()
            .conn_gate_denied
            .load(Ordering::Relaxed),
        1
    );
    // 其他 IP 不受影响（闸按 (ip,port) 维度）
    let mut ok_other = hold_conn(loopback_ip(701), 31200, addr).await.unwrap();
    let r = tokio::time::timeout(
        Duration::from_millis(200),
        tokio::io::AsyncReadExt::read(&mut ok_other, &mut buf),
    )
    .await;
    assert!(r.is_err(), "第 65 条限制不应误伤其他 IP");
    drop(held);
}

// —————————————————————————— accept 令牌桶（洪泛新建） ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_accept_bucket_flood_throttled() {
    // 单 IP 瞬时 50 连接 ⇒ 通过 ≤ 1+burst(8)=9（+回补容忍 1），其余
    // accept_throttled 计数并断开（§7.5 令牌桶；T12「50 conn/s ⇒ ≤9/s」）。
    let section = ProxySection {
        bind: "127.0.0.1".into(),
        handshake_timeout_secs: 30,
        ..Default::default() // accept_per_sec=1, burst=8（§7.5 默认口径）
    };
    let app = ProxyTestApp::with_section(section).await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    let (_sid, addr) = app
        .start_port(server_row("srv-bkt", pool.addr_str(), None, 0, 0, 0))
        .await;

    let ip_x = loopback_ip(800);
    // 并发洪泛：50 条一次性发起。旧口径「逐条 connect+60ms 探测」在负载下
    // 把「瞬时」拉长成数秒，且令牌桶在异步 DB 查禁之后才决策——决策未完成的
    // 连接还没收到 FIN，被误判为「通过」，实测瞬时通过虚高到 16~25。
    let mut join = tokio::task::JoinSet::new();
    for i in 0..50u16 {
        join.spawn(async move { hold_conn(ip_x, 32100 + i, addr).await.ok() });
    }
    let mut conns: Vec<TcpStream> = Vec::new();
    while let Some(r) = join.join_next().await {
        if let Ok(Some(s)) = r {
            conns.push(s);
        }
    }
    // 并发洪泛本身可能有个位数 connect 被调度饿死在超时里——守恒断言按
    // 实际建立数 N 逐条严格成立，不放松任何等式；下限 45 只是环境哨兵。
    let n_conn = conns.len();
    assert!(
        n_conn >= 45,
        "50 条里至少 45 条应完成 TCP 握手（backlog=4096），got {n_conn}"
    );
    // 服务端决策收敛：每条连接最终要么进 accept_throttled 计数，要么占住闸槽
    //（per_ip=64 ≥ 50 ⇒ 过桶必占槽）⇒ throttled+live==N 即决策全部落定。
    // 上限 50ms×240≈12s：与其他测试二进制并发时决策链（DB+闸）可被饿到秒级。
    let guards = app.app.state.stats.0.guards();
    let t0 = std::time::Instant::now();
    let mut throttled = 0u64;
    let mut live = 0u32;
    let mut settled = false;
    for _ in 0..240 {
        throttled = guards.accept_throttled.load(Ordering::Relaxed);
        live = app.supervisor.live_gate_conns("srv-bkt").unwrap_or(0);
        if throttled as u32 + live == n_conn as u32 {
            settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        settled,
        "12s 内桶决策未收敛（throttled={throttled} live={live} n={n_conn}）"
    );
    let window = t0.elapsed();
    // 客户端分类（决策已收敛 ⇒ 探测只覆盖 FIN 投递时延，1s 含饿后调度余量）：
    // 被拒=已关闭（read 立刻 EOF）；通过=握手静默无数据（handshake_timeout=30s 内不断）。
    let mut closed = 0usize;
    for s in &mut conns {
        let mut b = [0u8; 1];
        if matches!(
            tokio::time::timeout(
                Duration::from_millis(1000),
                tokio::io::AsyncReadExt::read(s, &mut b)
            )
            .await,
            Ok(Ok(0))
        ) {
            closed += 1;
        }
    }
    let throttled = guards.accept_throttled.load(Ordering::Relaxed);
    let live = app.supervisor.live_gate_conns("srv-bkt").unwrap_or(0);
    let alive = conns.len() - closed;
    // 守恒（双口径交叉核对）：客户端「被关闭」逐条 == 服务端 accept_throttled，
    // 客户端「仍存活」逐条 == 闸槽占用；两路合起来恰为 50。
    assert_eq!(
        closed, throttled as usize,
        "每条被关闭连接必须恰对应一次 accept_throttled（closed={closed} throttled={throttled}）"
    );
    assert_eq!(
        alive, live as usize,
        "通过桶的连接必须都占着闸槽（alive={alive} live={live}）"
    );
    // 瞬时通过 ≤ burst(8)+per_second(1)=9，再加决策窗口内的合法回补（1/s，
    // 向上取整；空闲机 window<1s ⇒ 上界=10，与原容差同口径）。
    let refill = window.as_secs_f64().ceil() as usize;
    assert!(
        alive <= 9 + refill,
        "瞬时通过数必须 ≤ burst(8)+per_second(1)+窗口回补({window:?})，got {alive}"
    );
    drop(conns);
}

// —————————————————————————— /api/sys/info 计数可见 ——————————————————————————

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t12_sys_info_exposes_guard_counters() {
    let app = ProxyTestApp::with_proxy(false, false).await;
    let pool = MockPool::start(PoolPolicy::default()).await;
    app.start_port(server_row("srv-sys", pool.addr_str(), None, 0, 0, 0))
        .await;
    // 制造一次闸拒绝：64 并发占槽后第 65 条被断（accept 桶放宽）。
    let addr = app.supervisor.addr_of("srv-sys").unwrap();
    let ip_x = loopback_ip(900);
    let mut held = Vec::new();
    for i in 0..64u16 {
        // 该 app 的 accept 桶是默认 1/s ⇒ 只能慢慢攒；改用握手静默 + 少量即可
        //（本测试重点是「计数出现在 API」而非数量精度）。
        // 3s×64 上限内逐条攒；个别条被调度饿死则跳过（本测试判据是
        // 「计数出现在 API」，不依赖精确条数；被饿跳过的连接在服务端
        // 照常走桶，不损失 accept_throttled 递增判据）。
        if let Ok(Ok(s)) = tokio::time::timeout(
            Duration::from_millis(3000),
            hold_conn(ip_x, 33000 + i, addr),
        )
        .await
        {
            held.push(s);
        }
    }
    let uid = app.app.seed_admin("root", "Passw0rd!x").await;
    let tok = app.app.token_for(&uid, "root", 0);
    let resp = app
        .app
        .get_authorized("/api/sys/info", &tok, "127.0.0.1")
        .await;
    assert_eq!(resp.status, 200);
    let v: serde_json::Value = resp.json();
    for k in [
        "handshake_dropped",
        "handshake_flood_ban",
        "softban",
        "conn_gate_denied",
        "accept_throttled",
        "authorize_invalid",
        "up_connect_fail",
        "up_rejected",
        "up_closed",
    ] {
        assert!(
            v["guards"][k].is_number(),
            "guards.{k} 必须出现在 /api/sys/info"
        );
    }
    assert!(
        v["guards"]["accept_throttled"].as_u64().unwrap() >= 1,
        "洪泛桶已触发应可见"
    );
    drop(held);
}

// —————————————————————————— 10k 并发内存（#[ignore]，release 手动） ——————————————————————————

fn rss_mb() -> f64 {
    use sysinfo::{Pid, ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes(
        ProcessesToUpdate::Some(&[Pid::from_u32(std::process::id())]),
        true,
    );
    sys.process(Pid::from_u32(std::process::id()))
        .map(|p| p.memory() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0)
}

fn t12_n() -> usize {
    std::env::var("NEXBEA_T12_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000)
}

// —————————————————————————— 10k 重组串行闸 ——————————————————————————
//
// 背景（2026-12-23 实测）：libtest 对 `-- --ignored` 默认并行跑两个 10k 测试，
// 两组各自需要 1 万上游动态端口，而本机动态段仅 13977 个 ⇒ 端口饥饿 + 上一组
// TIME_WAIT 未消退即开跑下一组 + RSS 交叉污染（一个进程的堆被两组会话共享）。
// 单跑口径（阶段报告 M2：TCP 270.9MB / TLS 553.4MB）才是该预算的本意。
// 本闸把两组强制串行并加组间冷却；**所有验收断言原样保留**。

fn ten_k_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}
static LAST_10K_EXIT_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
/// Windows TIME_WAIT 默认 120s + 裕量。
const TEN_K_COOLDOWN_MS: i64 = 150_000;

fn epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

struct TenKSlot(Option<tokio::sync::MutexGuard<'static, ()>>);
impl Drop for TenKSlot {
    fn drop(&mut self) {
        // 先记退出时刻（含 panic 撤退路径），再释放互斥 ⇒ 后到者必付冷却。
        LAST_10K_EXIT_MS.store(epoch_ms(), Ordering::Relaxed);
        drop(self.0.take());
    }
}

async fn ten_k_slot() -> TenKSlot {
    let g = ten_k_gate().lock().await;
    let last = LAST_10K_EXIT_MS.load(Ordering::Relaxed);
    let wait = last + TEN_K_COOLDOWN_MS - epoch_ms();
    if wait > 0 {
        eprintln!("[T12] 组间冷却 {wait}ms（等上一组 10k 上游 TIME_WAIT 端口消退）");
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
    }
    TenKSlot(Some(g))
}

#[allow(non_snake_case)] // N=测试规模常量（环境变量可覆盖）
async fn ten_k_sessions(tls_miner: bool, tls_pool: bool) -> (f64, u64, u64, usize) {
    let _slot = ten_k_slot().await;
    let N: usize = t12_n();
    const BATCH: usize = 250;
    let batch_pause = if tls_miner { 250 } else { 150 }; // 握手/accept 风暴限流
    let section = ProxySection {
        bind: "127.0.0.1".into(),
        accept_per_sec: 30_000,
        accept_burst: 30_000,
        subscribe_per_min: 100_000,
        per_ip_conns: 20_000,
        handshake_timeout_secs: 600,
        ..Default::default()
    };
    let (acc, ca) = common::mock_pool::test_tls_server_and_client();
    let (cert_pem, key_pem) = common::mock_pool::test_tls_cert();
    let app = ProxyTestApp::with_section_ca(section, if tls_pool { Some(&ca) } else { None }).await;
    if tls_miner {
        let (p1, k1) = (cert_pem.clone(), key_pem.clone());
        app.app
            .state
            .db
            .send(move |conn| {
                conn.execute(
                    "INSERT INTO certs (id, pem, key) VALUES ('default', ?1, ?2)",
                    rusqlite::params![p1, k1],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }
    let pool = if tls_pool {
        MockPool::start_tls(PoolPolicy::default(), acc).await
    } else {
        MockPool::start(PoolPolicy::default()).await
    };
    let pool_side_addr = if tls_pool {
        format!("stratum+ssl://127.0.0.1:{}", pool.addr.port())
    } else {
        pool.addr_str()
    };
    let (_sid, addr) = app
        .start_port(server_row(
            "srv-10k",
            pool_side_addr,
            None,
            if tls_miner { 1 } else { 0 },
            if tls_pool { 1 } else { 0 },
            0,
        ))
        .await;

    let miner_cfg: Arc<rustls::ClientConfig> =
        nexbea::proxy::connection::pool_client_config(if tls_miner {
            Some(cert_pem.as_bytes())
        } else {
            None
        })
        .unwrap();
    let ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let err = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let connected = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    // 矿机持有任务：连接（绑独立 127.x 源）→[TLS]→ 写合法 subscribe
    // （握手闸通过 ⇒ 代理按 §7.5-17 建立 1:1 上游）→ 停在 stop 信号上，
    // **连接全程持有**（RSS 在稳态峰值采样；采样完才放行关闭）。
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut join = tokio::task::JoinSet::new();
    for i in 0..N {
        let ip = loopback_ip(i);
        let port = 20_000u16 + (i as u16 % 30_000);
        let mcfg = miner_cfg.clone();
        let ok = ok.clone();
        let err = err.clone();
        let connected = connected.clone();
        let mut stop = stop_rx.clone();
        join.spawn(async move {
            let r: std::io::Result<()> = async {
                let stream = hold_conn(ip, port, addr).await?;
                let line = b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"bulk/1\"]}
";
                let mut b = [0u8; 32];
                if tls_miner {
                    // 流在本分支作用域内持有，直到 stop 信号（勿提前 drop）
                    let connector = tokio_rustls::TlsConnector::from(mcfg);
                    let sni = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
                    let mut tls = connector.connect(sni, stream).await?;
                    tokio::io::AsyncWriteExt::write_all(&mut tls, line).await?;
                    tokio::io::AsyncWriteExt::flush(&mut tls).await?;
                    connected.fetch_add(1, Ordering::Relaxed);
                    let _ = stop.wait_for(|v| *v).await;
                    let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut b).await;
                } else {
                    let mut s = stream;
                    tokio::io::AsyncWriteExt::write_all(&mut s, line).await?;
                    tokio::io::AsyncWriteExt::flush(&mut s).await?;
                    connected.fetch_add(1, Ordering::Relaxed);
                    let _ = stop.wait_for(|v| *v).await;
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut b).await;
                }
                Ok(())
            }
            .await;
            if r.is_ok() {
                ok.fetch_add(1, Ordering::Relaxed);
            } else {
                err.fetch_add(1, Ordering::Relaxed);
            }
        });
        if (i + 1) % BATCH == 0 {
            tokio::time::sleep(Duration::from_millis(batch_pause)).await;
        }
    }
    drop(stop_rx); // 主侧只留 stop_tx

    // 收敛：池侧 1:1 上游 fd 追平「已发出 subscribe 的下游数」
    let mut established = 0usize;
    let mut live = 0u64;
    for _ in 0..1200 {
        established = connected.load(Ordering::Relaxed);
        live = pool.stats.snap().live_conns;
        if established >= N && live + 50 >= (N.min(established)) as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let peak = pool.stats.snap().peak_conns;
    let held_down = established; // 稳态在途会话数（connected 终值；ok 仅在关闭后计数）
                                 // 稳态峰值 RSS（连接仍在手上）
    let rss = rss_mb();
    let guards = app.app.state.stats.0.guards();
    eprintln!(
        "[T12] miner_connected={established} miner_ok={held_down} miner_err={} pool_live={live}          peak={peak} RSS={rss:.1}MB up_connect_fail={} up_rejected={} up_closed={}",
        err.load(Ordering::Relaxed),
        guards.up_connect_fail.load(Ordering::Relaxed),
        guards.up_rejected.load(Ordering::Relaxed),
        guards.up_closed.load(Ordering::Relaxed),
    );
    // 采样完毕：放行关闭，回收任务（防泄漏到其他并行测试）
    let _ = stop_tx.send(true);
    while join.join_next().await.is_some() {}
    (rss, live, peak, held_down)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "T12 性能验收：cargo test --release --test mem_and_gate -- --ignored"]
async fn t12_10k_tcp_sessions_under_300mb() {
    let n = t12_n();
    let (rss, live, peak, established) = ten_k_sessions(false, false).await;
    eprintln!("[T12-TCP] 最终 RSS={rss:.1}MB（采样于稳态峰值）pool_live={live} peak={peak} connected={established}/{n}");
    let floor = (n as f64 * 0.99) as u64;
    assert!(
        established as u64 >= floor,
        "{n} 矿机会话至少 99% 建立（got {established}）"
    );
    assert!(
        live >= floor.saturating_sub(50),
        "双 socket 口径：上游 fd 必须与下游等量（pool={live} miner={established}）"
    );
    assert!(
        rss < 300.0,
        "10k 会话 RSS 必须 <300MB（蓝本 M2/T12），实测 {rss:.1}MB"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 12)]
#[ignore = "T12 全 TLS 变体：cargo test --release --test mem_and_gate -- --ignored tls"]
async fn t12_10k_tls_sessions_budget() {
    // 全 TLS：矿机↔代理 + 代理↔池 ⇒ 每会话 4 条 TLS 记录缓冲。
    // 预算口径（§12.2-7 重算并如实登记，**不反向放宽** TCP 组的 300MB）：
    // 见阶段报告 M2 数字。
    let n = t12_n();
    let (rss, live, peak, established) = ten_k_sessions(true, true).await;
    eprintln!("[T12-TLS] 最终 RSS={rss:.1}MB（采样于稳态峰值）pool_live={live} peak={peak} connected={established}/{n}");
    let floor = (n as f64 * 0.99) as u64;
    assert!(
        established as u64 >= floor,
        "{n} 矿机会话至少 99% 建立（got {established}）"
    );
    assert!(
        live >= floor.saturating_sub(50),
        "双 socket 口径（miner={established} pool={live}）"
    );
    assert!(
        rss < 1_800.0,
        "全 TLS 变体实测 {rss:.1}MB，超重算预算上界=触发 §12.2-7 调参并记录"
    );
}
