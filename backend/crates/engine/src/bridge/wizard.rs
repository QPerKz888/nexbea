//! 首启向导（§5.6）：`nexbea bridge --wizard`（交互）/ `--wizard --dry-run`
//! （非交互冒烟：只用默认值、**不落盘不执行防火墙**，打印计划后退出 0）。
//!
//! 三步：①端口组（默认 `8008/ETH + 14444/KAS`，可自定义两行）→ ②防火墙入站
//! 规则（Windows `netsh advfirewall`；失败=打印手动指引**不阻塞**，桥照常
//! 可用——多数家用环境在 NAT 后，矿机同网段不需要规则）→ ③枚举非回环 IPv4
//! 打印矿机接入示例。产物=bridge.toml（map + 沿用现有 upstream/max/beacon）。

use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::Path;

use super::{BridgeConfig, BridgeMapEntry};

/// §5.6 默认端口组（双币家庭矿场开箱形态）。
pub fn default_map() -> Vec<BridgeMapEntry> {
    vec![
        BridgeMapEntry {
            listen: "0.0.0.0:8008".into(),
            coin: "ETH".into(),
        },
        BridgeMapEntry {
            listen: "0.0.0.0:14444".into(),
            coin: "KAS".into(),
        },
    ]
}

/// 矿机接入示例行（纯函数，T14 面钉格式）。
pub fn miner_example_line(ip: IpAddr, entry: &BridgeMapEntry) -> String {
    let port = entry
        .listen
        .rsplit(':')
        .next()
        .unwrap_or(entry.listen.as_str());
    if entry.coin.trim().is_empty() {
        format!("  矿机地址 {ip}:{port}（币种由矿工程授权后缀自动识别）")
    } else {
        format!(
            "  矿机地址 {ip}:{port} → 币种 {}",
            entry.coin.to_ascii_uppercase()
        )
    }
}

/// Windows 入站放行命令（打印/执行共用文案；其余平台打印通用指引）。
pub fn firewall_commands(map: &[BridgeMapEntry]) -> Vec<String> {
    map.iter()
        .filter_map(|m| {
            m.listen
                .rsplit(':')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .map(|port| {
                    format!(
                        "netsh advfirewall firewall add rule name=\"Nexbea Bridge {port}\" dir=in action=allow protocol=TCP localport={port}"
                    )
                })
        })
        .collect()
}

/// 向导主体。`dry_run=true` ⇒ 非交互 + 零副作用（不落盘、不跑 netsh）。
pub fn run(data_dir: &Path, dry_run: bool) -> anyhow::Result<()> {
    let base = BridgeConfig::load(data_dir, None);
    println!("== Nexbea 桥首启向导 ==");
    println!(
        "上游（官方 auto wss）：{}",
        if base.upstream_wss.trim().is_empty() {
            "（未配置——发行件会预置；开发环境请写 proxy.toml [bridge] upstream_wss）".to_string()
        } else {
            base.upstream_wss.clone()
        }
    );

    // ① 端口组
    let map = if dry_run {
        println!("[dry-run] 端口组取默认：8008/ETH + 14444/KAS");
        default_map()
    } else {
        ask_map()?
    };

    // ② 防火墙（失败不阻塞：打印手动指引）
    println!("\n-- 防火墙入站规则 --");
    let cmds = firewall_commands(&map);
    if dry_run {
        for c in &cmds {
            println!("[dry-run] 将执行: {c}");
        }
    } else {
        #[cfg(windows)]
        {
            let mut all_ok = true;
            for c in &cmds {
                let ok = run_netsh(c);
                if !ok {
                    all_ok = false;
                }
            }
            if !all_ok {
                println!("自动添加未全部成功（可能权限不足）。可管理员手动执行：");
                for c in &cmds {
                    println!("  {c}");
                }
                println!("（家用 NAT 后 + 矿机同网段时可忽略，桥照常工作）");
            }
        }
        #[cfg(not(windows))]
        {
            println!("非 Windows：请自行放行以下 TCP 端口（如 ufw/iptables）：");
            for m in &map {
                println!("  {}", m.listen);
            }
        }
    }

    // ③ LAN 示例
    println!("\n-- 矿机接入示例（把矿机池地址指向下面 ip:port）--");
    let ips = super::lan::lan_ipv4s();
    if ips.is_empty() {
        println!("  （未枚举到非回环 IPv4——请手工查 ipconfig/ifconfig）");
    }
    for ip in &ips {
        for e in &map {
            println!("{}", miner_example_line(*ip, e));
        }
    }

    if dry_run {
        let mut preview = base.clone();
        preview.map = map;
        println!("\n[dry-run] 将写入 bridge.toml（本次未写）：");
        let f = BridgeConfig::toml_text(&preview)?;
        for line in f.lines() {
            println!("  | {line}");
        }
        println!("\n[dry-run] 完成：未落盘、未改防火墙。去掉 --dry-run 正式执行。");
        return Ok(());
    }

    let mut out = base;
    out.map = map;
    out.save(data_dir)?;
    println!(
        "\n已写入 {}。运行 `nexbea bridge` 启动。",
        data_dir.join("bridge.toml").display()
    );
    Ok(())
}

#[cfg(windows)]
fn run_netsh(cmd_line: &str) -> bool {
    let mut parts = cmd_line.split_whitespace();
    let prog = parts.next().unwrap_or("netsh");
    let out = std::process::Command::new(prog).args(parts).output();
    match out {
        Ok(o) if o.status.success() => {
            println!(
                "  防火墙规则 OK: {}",
                String::from_utf8_lossy(&o.stdout).trim()
            );
            true
        }
        Ok(o) => {
            tracing::debug!(
                "netsh failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(_) => false,
    }
}

/// 交互问端口组：默认直通；任意输入先按「自定义两行」处理，读失败/EOF=默认。
fn ask_map() -> anyhow::Result<Vec<BridgeMapEntry>> {
    print!("端口组默认 8008=ETH、14444=KAS，直接回车采用，输入 n 自定义: ");
    std::io::stdout().flush().ok();
    let mut ans = String::new();
    if std::io::stdin().lock().read_line(&mut ans).unwrap_or(0) == 0 {
        return Ok(default_map()); // 非交互（管道/EOF）⇒ 默认
    }
    let a = ans.trim().to_ascii_lowercase();
    if a.is_empty() || a == "y" || a == "yes" {
        return Ok(default_map());
    }
    let mut map = Vec::new();
    for i in 1..=2usize {
        print!("第 {i} 行 监听地址（例 0.0.0.0:8008）: ");
        std::io::stdout().flush().ok();
        let mut l = String::new();
        if std::io::stdin().lock().read_line(&mut l).unwrap_or(0) == 0 {
            break;
        }
        let l = l.trim().to_string();
        if l.is_empty() {
            break;
        }
        l.parse::<std::net::SocketAddr>()
            .map_err(|_| anyhow::anyhow!("listen 非法: {l}（需 ip:port）"))?;
        print!("第 {i} 行 币种（留空=按矿工程授权后缀自动识别）: ");
        std::io::stdout().flush().ok();
        let mut c = String::new();
        std::io::stdin().lock().read_line(&mut c).ok();
        map.push(BridgeMapEntry {
            listen: l,
            coin: c.trim().to_ascii_uppercase(),
        });
    }
    if map.is_empty() {
        println!("未提供自定义行 ⇒ 回退默认端口组。");
        return Ok(default_map());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_map_and_example_lines() {
        let m = default_map();
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].coin, "ETH");
        let l = miner_example_line("192.168.1.50".parse().unwrap(), &m[1]);
        assert!(l.contains("192.168.1.50:14444"), "{l}");
        assert!(l.contains("KAS"), "{l}");
        let anon = miner_example_line(
            "192.168.1.50".parse().unwrap(),
            &BridgeMapEntry {
                listen: "0.0.0.0:9999".into(),
                coin: String::new(),
            },
        );
        assert!(anon.contains("9999") && anon.contains("自动识别"), "{anon}");
    }

    #[test]
    fn firewall_cmds_cover_all_ports() {
        let cmds = firewall_commands(&default_map());
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].contains("localport=8008"));
        assert!(cmds[1].contains("localport=14444"));
    }

    #[test]
    fn dry_run_is_side_effect_free() {
        let dir = std::env::temp_dir().join(format!("nb-wiz-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        run(&dir, true).unwrap();
        assert!(
            !dir.join("bridge.toml").exists(),
            "dry-run 不得落盘（§5.6 非交互冒烟口径）"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
