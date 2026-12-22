//! UDP 广播信标（§5.6；可选 `enable_beacon`，默认关）：
//! 30s 向 `255.255.255.255:48217` 广播
//! `{"nexbea":"bridge","v":1,"tcp_ports":[8008],"coin":"ETH"}`，
//! 供局域网工具发现。报文构造为纯函数（T18：`bridge/beacon.rs 报文格式`
//! 单元钉死），发送失败静默重试下轮（信标=尽力而为的发现面，不影响转发）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;

/// §5.6 信标端口。
pub const BEACON_PORT: u16 = 48217;
/// 广播周期（秒）。
pub const BEACON_INTERVAL_SECS: u64 = 30;

/// 构造信标报文（§5.6 原文键序语义；serde_json Map 经 serde 输出为字典序，
/// 消费方按 JSON 解析而非字节比对——格式断言用解析后字段）。
pub fn beacon_payload(ports: &[u16], coin: Option<&str>) -> String {
    let v = match coin {
        Some(c) => serde_json::json!({"nexbea":"bridge","v":1,"tcp_ports":ports,"coin":c}),
        None => serde_json::json!({"nexbea":"bridge","v":1,"tcp_ports":ports}),
    };
    v.to_string()
}

/// 一次性广播（测试与 beacon_loop 共用；返回发送字节数）。
pub async fn send_beacon(
    sock: &UdpSocket,
    ports: &[u16],
    coin: Option<&str>,
) -> std::io::Result<usize> {
    let payload = beacon_payload(ports, coin);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), BEACON_PORT);
    sock.send_to(payload.as_bytes(), dst).await
}

/// 建广播 socket（std bind 临时口 + SO_BROADCAST + 非阻塞→tokio 壳；
/// 同步构造=测试内无需先 await bind）。
pub fn broadcast_socket() -> std::io::Result<Arc<UdpSocket>> {
    let s = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    Ok(Arc::new(UdpSocket::from_std(s)?))
}

/// 周期信标任务（enable_beacon=true 时由 BridgeRuntime 拉起）。
/// 端口集合与币种经闭包取最新快照（map 面板编辑后自动跟随）。
pub fn spawn_beacon_loop(get_ports: impl Fn() -> (Vec<u16>, Option<String>) + Send + 'static) {
    tokio::spawn(async move {
        let Ok(sock) = broadcast_socket() else {
            tracing::warn!("beacon: UDP socket 不可用，信标关闭");
            return;
        };
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(BEACON_INTERVAL_SECS));
        loop {
            iv.tick().await;
            let (ports, coin) = get_ports();
            if let Err(e) = send_beacon(&sock, &ports, coin.as_deref()).await {
                tracing::debug!("beacon send failed: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_shape_matches_spec() {
        // T18：报文格式钉（§5.6 原文）
        let p = beacon_payload(&[8008, 14444], Some("ETH"));
        let v: serde_json::Value = serde_json::from_str(&p).unwrap();
        assert_eq!(v["nexbea"], "bridge");
        assert_eq!(v["v"], 1);
        assert_eq!(v["tcp_ports"].as_array().unwrap().len(), 2);
        assert_eq!(v["tcp_ports"][0], 8008);
        assert_eq!(v["coin"], "ETH");
        // 无币种映射（coin=""）⇒ 不带 coin 键（发现工具按可选字段处理）
        let p2 = beacon_payload(&[8008], None);
        let v2: serde_json::Value = serde_json::from_str(&p2).unwrap();
        assert!(v2.get("coin").is_none());
        assert_eq!(v2["tcp_ports"][0], 8008);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broadcast_reachable_on_loopback_host() {
        // 本机能收自家广播（SO_BROADCAST + 0.0.0.0:48217 绑定）——环境相关
        // 部分（路由器转发）不在单测断言面。
        let recv = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, BEACON_PORT)).await;
        let Ok(recv) = recv else {
            // 端口被占=宿主环境不适合本用例，跳过不算失败（如实记录）
            eprintln!("skip: 48217 被占用");
            return;
        };
        let send = broadcast_socket().unwrap();
        let n = send_beacon(&send, &[8008], Some("KAS")).await.unwrap();
        assert!(n > 20);
        let mut buf = [0u8; 512];
        let m = tokio::time::timeout(std::time::Duration::from_secs(2), recv.recv(&mut buf))
            .await
            .expect("广播应本机可达")
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&buf[..m]).unwrap();
        assert_eq!(v["nexbea"], "bridge");
        assert_eq!(v["coin"], "KAS");
    }
}
