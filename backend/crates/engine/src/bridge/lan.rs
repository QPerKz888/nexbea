//! 局域网 IPv4 枚举（§5.6 首启向导第 3 步：「枚举非回环 IPv4 → 显示矿机填写
//! 示例」）。Windows=GetAdaptersAddresses（windows-sys，与发行目标一致）；
//! 其他平台退化为 UDP-connect 主地址探测（无完整枚举，只给单一出口 IP）。
//! 向导对空结果有兜底文案，本函数永不报错（返回可为空）。

use std::net::IpAddr;

/// 非回环 IPv4 列表（过滤 127/8、169.254/16 APIPA、未指定；IPv4-only：
/// 矿机接入示例面向 v4）。
pub fn lan_ipv4s() -> Vec<IpAddr> {
    #[cfg(windows)]
    {
        windows_lan_ipv4s()
    }
    #[cfg(not(windows))]
    {
        primary_via_probe()
    }
}

fn keep(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(_) => false,
    }
}

/// 通用退化：UDP「连接」不发包，仅让内核选出接口 → 取本机源地址。
#[cfg(not(windows))]
fn primary_via_probe() -> Vec<IpAddr> {
    let s = match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    if s.connect("8.8.8.8:53").is_err() {
        return Vec::new();
    }
    match s.local_addr() {
        Ok(a) if keep(a.ip()) => vec![a.ip()],
        _ => Vec::new(),
    }
}

#[cfg(windows)]
fn windows_lan_ipv4s() -> Vec<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR, SOCKADDR_IN};

    // 不 SKIP_UNICAST ⇒ 单播地址链可用；只要 v4 表。
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];
    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == 0 {
            break;
        }
        if rc == 111 {
            // ERROR_BUFFER_OVERFLOW：size 已写入所需值，放大重试
            buf = vec![0; size as usize];
            continue;
        }
        // ERROR_NO_DATA(233)=无适配器；其他错误码同样静默（向导有兜底文案）
        return Vec::new();
    }
    let mut out = Vec::new();
    unsafe {
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let mut ua = (*cur).FirstUnicastAddress;
            while !ua.is_null() {
                let lp = (*ua).Address.lpSockaddr;
                if !lp.is_null() {
                    let sa = &*(lp as *const SOCKADDR);
                    if sa.sa_family == AF_INET {
                        let sin = &*(lp as *const SOCKADDR_IN);
                        // S_addr 的**内存字节序=网络序 a.b.c.d**（WinSock 语义）
                        // ⇒ 直接取 to_ne_bytes 的四字节按序构造（此前误走
                        // from(u32)=大端解释 ⇒ 反序四元组+回环漏过滤）。
                        let b = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                        if keep(IpAddr::V4(ip)) {
                            out.push(IpAddr::V4(ip));
                        }
                    }
                }
                ua = (*ua).Next;
            }
            cur = (*cur).Next;
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeration_never_panics_and_filters_loopback() {
        let ips = lan_ipv4s();
        for ip in &ips {
            assert!(keep(*ip), "过滤违例: {ip}");
        }
        // 不断言非空：CI/隔离网络可以没有非回环 IPv4（如实原则）。
    }
}
