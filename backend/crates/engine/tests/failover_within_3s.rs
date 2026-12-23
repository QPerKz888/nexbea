//! M2.2（蓝本 §8 M2 / 规格 §11）：**断主池 3s 内切备池**（T11 的原生端口版本）。
//!
//! 断言（对齐 docs §B4 `Pool address connect error, try Connect Pool address2`
//! 与 §7.5.1 会话模型）：
//! - 主池 A 运行中被 kill ⇒ 矿工连接**不断**（UpLost 原位重建），
//!   B 池在同一会话上完成 subscribe+authorize 重放，且**池侧时间差 < 3s**
//!   （蓝本 M2 指标，对齐 T11「断言池侧时间戳差<3s」）；
//! - 切换后矿工收到 B 的 `mining.notify`（job 连续性观察）与新份额回执；
//! - 切换前已发往 A 未获回执的份额 ⇒ 矿工收到**诚实回执**
//!   （"upstream connection lost"），绝不静默、也绝不伪造成功；
//! - A/B 全灭 ⇒ 矿工收到 `error="all pools unavailable"` 标准帧 + 断开（§5.3）；
//! - 建连探测语义：主池开不了 ⇒ 立即用 `pool_address2`（connect_mode2 协议独立）。

mod common;

use std::time::{Duration, Instant};

use common::mock_pool::{MockPool, PoolPolicy};
use common::{server_row, ProxyTestApp};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// 行级裸矿机（故障切换用例要精确控制时序，不用 MockMiner 的一次性脚本）。
struct RawMiner {
    w: tokio::net::tcp::OwnedWriteHalf,
    r: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    next_id: u64,
}

impl RawMiner {
    async fn connect(addr: std::net::SocketAddr) -> Self {
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, w) = s.into_split();
        Self {
            w,
            r: tokio::io::BufReader::new(r),
            next_id: 1,
        }
    }
    async fn send(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let msg = serde_json::json!({"id":id,"method":method,"params":params});
        let mut s = serde_json::to_vec(&msg).unwrap();
        s.push(b'\n');
        self.w.write_all(&s).await.unwrap();
        id
    }
    async fn submit(&mut self, user: &str, nonce: &str) -> u64 {
        self.send(
            "mining.submit",
            serde_json::json!([user, "job1", "0000abcd", "6543ab12", nonce]),
        )
        .await
    }
    /// 读一帧（超时=None ⇒ 连接 EOF 或静默）。
    async fn read_frame(&mut self, timeout: Duration) -> Option<Value> {
        let mut line = String::new();
        let r = tokio::time::timeout(timeout, self.r.read_line(&mut line))
            .await
            .ok()?;
        match r {
            Ok(0) => None, // EOF
            Ok(_) => serde_json::from_str(line.trim()).ok(),
            Err(_) => None,
        }
    }
    /// 读到满足条件的帧（超时=None）；途中帧回调（计数用）。
    async fn read_until<F>(&mut self, timeout: Duration, mut f: F) -> Option<Value>
    where
        F: FnMut(&Value) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            let v = self.read_frame(left).await?;
            if f(&v) {
                return Some(v);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_primary_switches_to_backup_within_3s() {
    // 主池吞 submit 回执 ⇒ 「切换前发出的份额」确定性地处于悬空状态，
    // 用于钉死「切换丢帧 = 诚实回执，不伪造成功」断言。
    let a_pol = PoolPolicy {
        swallow_submits: true,
        ..Default::default()
    };
    let a = MockPool::start_named("A", a_pol).await;
    let b = MockPool::start_named("B", PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row(
            "srv-fo",
            a.addr_str(),
            Some(b.addr_str()),
            0,
            0,
            0,
        ))
        .await;

    let user = "0xFOO.rig9";
    let mut m = RawMiner::connect(addr).await;
    m.send("mining.subscribe", serde_json::json!(["foaminer/1"]))
        .await;
    let auth_id = m
        .send("mining.authorize", serde_json::json!([user, "x"]))
        .await;
    let ack = m
        .read_until(Duration::from_secs(3), |v| {
            v["id"] == serde_json::json!(auth_id)
        })
        .await
        .expect("authorize ack");
    assert_eq!(ack["result"], true);
    assert_eq!(a.stats.snap().authorizes, 1, "会话建立在上游 A（1:1）");
    assert_eq!(b.stats.snap().authorizes, 0, "B 未参与");

    // 切换前发出 1 条份额、**不读回执**（它悬在 A 上 ⇒ 切换时必须拿到诚实回执）。
    // 同步点=「A 已实收该 nonce」（MockPool 先记录后吞帧）：仅写到矿工 socket 就
    // kill 的话，高负载下代理可能还没从矿工侧读到该行 ⇒ 帧进入 UpLost 缓冲被
    // 诚实重放到 B ⇒ B 真接受回 true 是**合法回执**，本用例「悬在 A」前提被破坏
    // （门禁全量并行下实测 ≈10% 假阳性）。等待期间帧必已登记 forward_pending
    // （worker 登记先于 dispatch_up），此后 kill ⇒ 诚实回执路径必覆盖它。
    let lost_id = m.submit(user, "before-kill").await;
    let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if a.submits
            .lock()
            .unwrap()
            .iter()
            .any(|(_, n, _)| n == "before-kill")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < sync_deadline,
            "A 未在 3s 内实收 before-kill 份额（转发链路退化）"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // t0：kill 主池（墙钟+单调钟双口径）
    let t0 = Instant::now();
    let t0_wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    a.kill();

    // 切换后继续投 4 条（部分会进 UpLost 队列，重放后按序 flush 到 B）
    let mut post_ids = Vec::new();
    for i in 0..4 {
        post_ids.push(m.submit(user, &format!("after-{i}")).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // ① B 完成 subscribe+authorize 重放，池侧时间差 < 3s（蓝本 M2 指标）
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if b.stats.snap().authorizes >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "3s 内未切到备池（B.authorizes={})",
            b.stats.snap().authorizes
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let b_auth_at = b
        .auth_times
        .lock()
        .unwrap()
        .get(user)
        .cloned()
        .expect("B 收到该用户 authorize");
    // 池侧时间差 = B 首次实收该用户 authorize（墙钟）− kill 发起（墙钟），
    // 单调钟交叉校验防系统时钟抖动。
    let elapsed_ms = b_auth_at - t0_wall;
    assert!(
        elapsed_ms >= 0 && (elapsed_ms as u128) < 3000 && t0.elapsed() < Duration::from_secs(3),
        "池侧时间差必须 <3s（蓝本 M2 / T11），实测 {elapsed_ms}ms / 本地 {:?}",
        t0.elapsed()
    );

    // ② 矿工连接没断：B 的 ack 都在这条矿工连接上回来（1:1 会话重建在上游侧）。
    //    注意：A 吞回执 ⇒ 悬帧只可能是那一条 lost_id；其余 true 均来自 B。
    let mut got_true = 0;
    let mut got_lost_honest = 0;
    let mut saw_notify = false;
    for _ in 0..24 {
        let v = match m.read_frame(Duration::from_millis(800)).await {
            Some(v) => v,
            None => break,
        };
        if v.get("method").and_then(|x| x.as_str()) == Some("mining.notify") {
            saw_notify = true;
        }
        if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
            if id == lost_id {
                // 诚实回执：明确 error 说明上游丢失，不是 result:true
                assert_ne!(v["result"], serde_json::json!(true), "不得伪造成功");
                let s = v.to_string();
                assert!(
                    s.contains("upstream connection lost"),
                    "切换丢帧必须如实回执，got {s}"
                );
                got_lost_honest += 1;
            } else if post_ids.contains(&id) && v["result"] == serde_json::json!(true) {
                got_true += 1;
            }
        }
        if got_true >= 4 && saw_notify && got_lost_honest >= 1 {
            break;
        }
    }
    assert_eq!(got_lost_honest, 1, "切换前悬帧恰好一条诚实回执");
    assert!(
        got_true >= 3,
        "切换后份额在 B 上得到回执（队列按序 flush），got {got_true}"
    );
    assert!(saw_notify, "矿工收到 B 的 notify（job 连续性）");

    // ③ B 侧实收 username 集合不含额外账号（v1 零改写）
    let users = b.auth_users.lock().unwrap().clone();
    assert_eq!(users, vec![user.to_string()]);
    // 上游计数可见（§7.5.1 池侧风控披露）
    assert!(
        app.app
            .state
            .stats
            .0
            .guards()
            .up_closed
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "A 断开必须进 up_closed 计数"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_pools_dead_sends_standard_error_and_closes() {
    let a = MockPool::start_named("A2", PoolPolicy::default()).await;
    let b = MockPool::start_named("B2", PoolPolicy::default()).await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row(
            "srv-fo2",
            a.addr_str(),
            Some(b.addr_str()),
            0,
            0,
            0,
        ))
        .await;
    let mut m = RawMiner::connect(addr).await;
    m.send("mining.subscribe", serde_json::json!(["m/1"])).await;
    m.send("mining.authorize", serde_json::json!(["0xA.b", "x"]))
        .await;
    // 等 B 建立
    tokio::time::sleep(Duration::from_millis(300)).await;
    a.kill();
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.kill(); // 全灭
              // 矿工侧：标准错误帧 error="all pools unavailable" + 随后断开（§5.3 不缓冲假 job）
    let v = m
        .read_until(Duration::from_secs(5), |v| {
            v.to_string().contains("all pools unavailable")
        })
        .await
        .expect("全灭必须发标准错误帧");
    assert!(v.to_string().contains("all pools unavailable"));
    // 之后连接断开
    let closed = m.read_frame(Duration::from_secs(2)).await;
    assert!(closed.is_none(), "错误帧后断开，不再假 job");
}

/// 安全审查②回归钉：**二次故障切换 = 每条矿工请求恰好一条诚实回执**。
///
/// 构造：主池 A 正常（kill() 只断存量连接、listener 保留 ⇒ 第二轮可回切）；
/// 备池 B `swallow_authorize_acks`（收 authorize 但不回 ack ⇒ 会话永远卡在
/// replaying）。时间线：
/// 1. 会话建立在 A（sub/auth ack 已送达矿工 ⇒ awaiting 旗标落定）；
/// 2. kill A ⇒ failover#1 ⇒ 重连 B ⇒ begin_replay 的 auth 被 B 吞 ⇒ replaying=true；
/// 3. 矿工 q1/q2 确定性进 replay_queue（登记 forward_pending 后入队）；
/// 4. 等过 FAILOVER_BUDGET(2200ms) 再发 q3 ⇒ pump_queue 静默守卫 ⇒ failover#2：
///    flush 对 q1..q3 各发一条 "upstream connection lost" 并清映射；
/// 5. failover#2 回切 A（正常 ack 一切）⇒ 重放完成 ⇒ pump_queue 冲刷 replay_queue。
///
/// 缺陷形态（修复前）：第 5 步把已发过丢失回执的 q1..q3 **重发**给 A ⇒ 矿工对
/// 同一 submit 先收 lost 后收池 true（双回执）+ A 实收本该「未达池」的份额
/// （收益/审计口径失真）。修复后：failover 丢弃「已定回执」帧 ⇒ 每 id 恰一条。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn double_failover_never_double_acks_queued_submits() {
    let a = MockPool::start_named("A-df", PoolPolicy::default()).await;
    let b = MockPool::start_named(
        "B-df",
        PoolPolicy {
            swallow_authorize_acks: true,
            ..Default::default()
        },
    )
    .await;
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row(
            "srv-df",
            a.addr_str(),
            Some(b.addr_str()),
            0,
            0,
            0,
        ))
        .await;

    let user = "0xDF.rig1";
    let mut m = RawMiner::connect(addr).await;
    m.send("mining.subscribe", serde_json::json!(["dfminer/1"]))
        .await;
    let auth_id = m
        .send("mining.authorize", serde_json::json!([user, "x"]))
        .await;
    let ack = m
        .read_until(Duration::from_secs(3), |v| {
            v["id"] == serde_json::json!(auth_id)
        })
        .await
        .expect("authorize ack via A");
    assert_eq!(ack["result"], true);

    // ② kill A ⇒ failover#1 重连 B：等 B 实收重放 authorize（此时 replaying=true，
    //    且 B 吞 ack ⇒ 守卫窗口可靠）。
    a.kill();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if b.stats.snap().authorizes >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "3s 内未重放 authorize 到 B（failover#1 退化）"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // ③ 卡 replaying 期间投两条（确定性进 replay_queue；不读回执）。
    let q1 = m.submit(user, "q1").await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let q2 = m.submit(user, "q2").await;

    // ④ 静默超预算 ⇒ 下一条帧的 pump 触发 failover#2（对 q1/q2/q3 flush 丢失回执）。
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let q3 = m.submit(user, "q3").await;

    // failover#2 回切 A：重放 sub+auth 得到 ack ⇒ replaying=false ⇒ 冲刷队列。
    // 若缺陷存在，q1..q3 会在这一刻被重发进 A。
    let mut got_lost = 0usize;
    let mut got_true = 0usize;
    let qids = [q1, q2, q3];
    let collect_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < collect_deadline {
        let v = match m.read_frame(Duration::from_millis(600)).await {
            Some(v) => v,
            None => break,
        };
        if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
            if qids.contains(&id) {
                if v["result"] == serde_json::json!(true) {
                    got_true += 1;
                } else if v.to_string().contains("upstream connection lost") {
                    got_lost += 1;
                }
            }
        }
        if got_lost + got_true >= 3 {
            break;
        }
    }
    assert_eq!(
        got_lost, 3,
        "q1..q3 各恰一条诚实丢失回执（先 lost 后池 true = 双回执违规）"
    );
    assert_eq!(
        got_true, 0,
        "已回执 lost 的 submit 绝不得再出现池端成功回执"
    );
    let a_seen: Vec<String> = a
        .submits
        .lock()
        .unwrap()
        .iter()
        .map(|(_, n, _)| n.clone())
        .filter(|n| n == "q1" || n == "q2" || n == "q3")
        .collect();
    assert!(
        a_seen.is_empty(),
        "A 不得实收已发丢失回执的 queued submit（实际收到 {a_seen:?}）"
    );
    let b_seen: usize = b
        .submits
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, n, _)| n == "q1" || n == "q2" || n == "q3")
        .count();
    assert_eq!(
        b_seen, 0,
        "queued 帧滞留 B 期间不得被送达（B 全程静默吞 ack）"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_probe_falls_back_to_address2() {
    // 建连探测语义：主池=已关闭端口（连不上）⇒ 首连即用备用池（docs §B4）。
    let b = MockPool::start_named("B3", PoolPolicy::default()).await;
    let dead = {
        let tmp = MockPool::start_named("dead", PoolPolicy::default()).await;
        let s = tmp.addr_str();
        tmp.shutdown();
        // shutdown 后端口立刻可复用风险小（本测试窗口内保持关闭语义）
        s
    };
    let app = ProxyTestApp::with_proxy(false, false).await;
    let (_sid, addr) = app
        .start_port(server_row(
            "srv-fo3",
            dead.clone(),
            Some(b.addr_str()),
            0,
            0,
            0,
        ))
        .await;
    let mut m = RawMiner::connect(addr).await;
    m.send("mining.subscribe", serde_json::json!(["m/1"])).await;
    let aid = m
        .send("mining.authorize", serde_json::json!(["0xD.d1", "x"]))
        .await;
    let ack = m
        .read_until(Duration::from_secs(5), |v| {
            v["id"] == serde_json::json!(aid)
        })
        .await
        .expect("备用池握手完成");
    assert_eq!(ack["result"], true, "主池不可达 ⇒ 会话建立在备用池");
    assert_eq!(b.stats.snap().authorizes, 1);
    assert!(
        app.app
            .state
            .stats
            .0
            .guards()
            .up_connect_fail
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "主池建连失败必须进 up_connect_fail 计数（面板可见）"
    );
}
