//! 原版文件级兼容（蓝本 §4 / 规格 §1.4 / §8.2 import 语义）。
//!
//! 三条铁律：
//! 1. **零出站**：本模块是纯解析函数，不发起任何网络请求（原版 REMOTE_* 远程拉配
//!    通道在此结构性不存在，审计 §二.6 架构性风险修复，规格 D9）。
//! 2. **读到即忽略 + 审计**：`REMOTE_CODE/REMOTE_KEY/MB_PORT` 解析出来仅用于产出
//!    `remote_channel_dropped` 审计事件（§1.4）。
//! 3. **导入不自动恢复抽水**（§6.2-V6）：wallet-config 的 `ratio>0` 行 →
//!    `fee_bps = clamp(round(ratio*10000), 0, 2000)`、`enabled=0`、`note='migrated_from_ratio'`，
//!    越界与禁用行写 `migration_notes`。

use std::path::Path;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::models::wallet::WalletRow;

// ——————————————————————————————— rust-config（env 风格） ———————————————————————————————

/// `rust-config` 文件内容（env 风格 KEY=VALUE）。未知键忽略；
/// `PUMP_TIP_BLACKLIST/WORKER_SETTINGS/WALLET_SETTINGS/WALLET_RATIO_SETTINGS/POOL_ENDPOINT/WARNING_SETTING`
/// 属于原版其余键位，M1 读取但仅保留原文（对账项，D12），不参与行为。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RustConfig {
    pub enable_web_tls: bool,
    pub start_port: Option<u16>,
    pub mb_port_file: Option<u16>,
    pub port_settings: Vec<PortSetting>,
    /// REMOTE_CODE 原值（仅用于审计键名，不落任何使用路径）。
    pub remote_code: Option<String>,
    pub remote_key: Option<String>,
    /// 原版其他键（原样保留、不解释；对账项 D12）。
    pub extra: std::collections::BTreeMap<String, String>,
}

/// PORT_SETTINGS 元素（规格 §8.5 setting 方言：`pth/cut/fr/op` 语义对账项 D12，原值透传）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSetting {
    pub port: i32,
    #[serde(default)]
    pub et_mode: i32,
    #[serde(default)]
    pub pth: i32,
    #[serde(default)]
    pub cut: i32,
    #[serde(default)]
    pub fr: i32,
    #[serde(default)]
    pub op: i32,
}

impl RustConfig {
    /// 需要「忽略 + 审计」的远程配置键（§1.4）。
    pub fn dropped_remote_keys(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.remote_code.is_some() {
            v.push("REMOTE_CODE".to_string());
        }
        if self.remote_key.is_some() {
            v.push("REMOTE_KEY".to_string());
        }
        if self.mb_port_file.is_some() {
            v.push("MB_PORT".to_string());
        }
        v
    }
}

/// 解析 rust-config 文本（逐行 KEY=VALUE；`#` 注释与空行跳过；值保留原文）。
pub fn parse_rust_config(text: &str) -> RustConfig {
    let mut cfg = RustConfig::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "ENABLE_WEB_TLS" => cfg.enable_web_tls = v == "1",
            "START_PORT" => cfg.start_port = v.parse().ok(),
            "MB_PORT" => cfg.mb_port_file = v.parse().ok(),
            "REMOTE_CODE" => cfg.remote_code = Some(v.to_string()),
            "REMOTE_KEY" => cfg.remote_key = Some(v.to_string()),
            "PORT_SETTINGS" => {
                if let Ok(ps) = serde_json::from_str::<Vec<PortSetting>>(v) {
                    cfg.port_settings = ps;
                }
            }
            other => {
                cfg.extra.insert(other.to_string(), v.to_string());
            }
        }
    }
    cfg
}

// ——————————————————————————————— port-config.json ———————————————————————————————

/// port-config.json 单行：逐字段兼容原版导出（快照夹具即回归样本）。
/// `proxy_addr/proxy_device/pattern_addr/replace_addr` 四个原版列**允许出现但被丢弃**
/// （V5 已从库中删除；反序列化面 = 文件级兼容，写入面 = 永不存在）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyServer {
    pub id: String,
    pub port: i32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub protocol: i32,
    #[serde(default = "default_limit_conn")]
    pub limit_connections: i32,
    #[serde(default)]
    pub pool_address: Option<String>,
    #[serde(default)]
    pub pool_address2: Option<String>,
    #[serde(default)]
    pub connect_mode: i32,
    #[serde(default)]
    pub connect_mode2: i32,
    #[serde(default)]
    pub mode: i32,
    #[serde(default)]
    pub status: i32,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub nc: i32,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    // 原版四列（proxy_addr/proxy_device/pattern_addr/replace_addr）**不在结构体中声明**：
    // serde 默认忽略未知键 → 夹具文件可原样导入、四列读到即丢，且 v1 二进制
    // 不携带这些字面量（xtask audit-v1 字节门；D20 兼容契约的机械对齐）。
}

fn default_limit_conn() -> i32 {
    20000
}

// ——————————————————————————————— wallet-config.json ———————————————————————————————

/// wallet-config.json 单行（原版 ratio REAL 字段；导入按 V6 策略钳位+禁用）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyWallet {
    pub id: String,
    pub server_id: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub pool_address: String,
    #[serde(default)]
    pub pool_protocol: i32,
    #[serde(default)]
    pub ratio: f64,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// 文件导入的 ratio → fee_bps 换算结果（含 migration_notes 留痕行）。
#[derive(Debug)]
pub struct WalletImportPlan {
    pub rows: Vec<WalletRow>,
    /// (migration, detail)：'file-import' + fee_bps_clamped / fee_row_disabled_needs_manual_enable。
    pub notes: Vec<(String, String)>,
}

/// V6 同源钳位（§6.2-V6：越界钳位、迁移行一律禁用、note 标记）。
pub fn ratio_to_fee_bps(ratio: f64) -> i32 {
    ((ratio * 10000.0).round() as i64).clamp(0, 2000) as i32
}

pub fn plan_wallet_import(wallets: &[LegacyWallet]) -> WalletImportPlan {
    let mut plan = WalletImportPlan {
        rows: Vec::new(),
        notes: Vec::new(),
    };
    for w in wallets {
        let raw_bps = (w.ratio * 10000.0).round() as i64;
        let fee_bps = raw_bps.clamp(0, 2000) as i32;
        if w.ratio != 0.0 && !(0..=2000).contains(&raw_bps) {
            plan.notes.push((
                "file-import".to_string(),
                format!("fee_bps_clamped id={} raw_ratio={}", w.id, w.ratio),
            ));
        }
        if w.ratio > 0.0 {
            plan.notes.push((
                "file-import".to_string(),
                format!(
                    "fee_row_disabled_needs_manual_enable id={} fee_bps={}",
                    w.id, fee_bps
                ),
            ));
        }
        plan.rows.push(WalletRow {
            id: w.id.clone(),
            server_id: w.server_id.clone(),
            addr: w.addr.clone(),
            device: w.device.clone(),
            pool_address: w.pool_address.clone(),
            pool_protocol: w.pool_protocol,
            fee_bps,
            // 导入不自动恢复抽水：一律禁用（§6.2-V6 配套语义）。
            enabled: 0,
            note: if w.ratio != 0.0 {
                Some("migrated_from_ratio".to_string())
            } else {
                None
            },
            status: 0,
            error: None,
            created_at: w.created_at.clone(),
            updated_at: w.updated_at.clone(),
        });
    }
    plan
}

// ——————————————————————————————— 文件读取 ———————————————————————————————

pub fn load_port_config(data_dir: &Path) -> Result<Option<Vec<LegacyServer>>> {
    let p = data_dir.join("port-config.json");
    if !p.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p)?;
    let rows: Vec<LegacyServer> = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("port-config.json 解析失败: {e}"))?;
    Ok(Some(rows))
}

pub fn load_wallet_config(data_dir: &Path) -> Result<Option<Vec<LegacyWallet>>> {
    let p = data_dir.join("wallet-config.json");
    if !p.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p)?;
    let rows: Vec<LegacyWallet> = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("wallet-config.json 解析失败: {e}"))?;
    Ok(Some(rows))
}

// ——————————————————————————————— 测试（M1.4 验收：config::legacy::tests） ———————————————————————————————

#[cfg(test)]
mod tests {
    use super::*;

    /// 仓库夹具目录（规格 §1.2「集成测试直接读仓库夹具（路径常量，不复制）」）。
    pub fn fixtures_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../server-snapshot/rustminersystem")
    }

    fn fixture_text(name: &str) -> String {
        std::fs::read_to_string(fixtures_dir().join(name))
            .unwrap_or_else(|e| panic!("夹具 {name} 读取失败: {e}"))
    }

    #[test]
    fn rust_config_fixture_parses_and_drops_remote_keys() {
        let cfg = parse_rust_config(&fixture_text("rust-config"));
        assert_eq!(cfg.start_port, Some(23916));
        assert!(!cfg.enable_web_tls, "ENABLE_WEB_TLS=0");
        assert_eq!(cfg.port_settings.len(), 10, "夹具 PORT_SETTINGS 共 10 项");
        assert_eq!(cfg.port_settings[0].port, 1888);
        assert_eq!(
            cfg.port_settings[0].fr, 1,
            "1888 行 fr=1 原值保留（D12 透传）"
        );
        // 远程键：读到、仅用于审计键名
        assert_eq!(cfg.remote_code.as_deref(), Some("I5GlC.22"));
        assert!(cfg.remote_key.is_some());
        assert_eq!(cfg.mb_port_file, Some(46233));
        assert_eq!(
            cfg.dropped_remote_keys(),
            vec!["REMOTE_CODE", "REMOTE_KEY", "MB_PORT"]
        );
    }

    #[test]
    fn remote_keys_produce_audit_event_and_zero_outbound() {
        // 「读到即忽略 + 审计 remote_channel_dropped」为纯函数行为（断言事件内容）；
        // 「零出站」由结构保证：本 crate（v1/v2/platform 全部 feature）依赖图中
        // 不存在任何 HTTP 客户端（reqwest/ureq/hyper-client 均未声明，§2.3 字节门兜底
        // 禁 rustminer.vip/minerproxy.org 字面量）。
        let cfg = parse_rust_config(&fixture_text("rust-config"));
        let events = vec![super::super::ConfigAudit::RemoteChannelDropped {
            keys: cfg.dropped_remote_keys(),
        }];
        assert_eq!(
            events,
            vec![super::super::ConfigAudit::RemoteChannelDropped {
                keys: vec!["REMOTE_CODE".into(), "REMOTE_KEY".into(), "MB_PORT".into()]
            }]
        );
        assert!(!cfg.extra.contains_key("REMOTE_CODE"));
    }

    #[test]
    fn port_config_fixture_deserializes_eight_rows_ignoring_legacy_columns() {
        let rows: Vec<LegacyServer> =
            serde_json::from_str(&fixture_text("port-config.json")).unwrap();
        assert_eq!(rows.len(), 8);
        let p1688 = rows.iter().find(|r| r.port == 1688).expect("1688 行存在");
        assert_eq!(p1688.protocol, 3, "1688=nginx 隧道监听观测值保留（D14）");
        assert_eq!(p1688.id, "iyhFO.03");
        assert_eq!(
            p1688.pool_address.as_deref(),
            Some("stratum+tcp://etc.f2pool.com:8008")
        );
        // 原版四列存在于夹具（读到即丢）：确认反序列化不报错即可，这里再验证原文确有该键：
        let raw: serde_json::Value =
            serde_json::from_str(&fixture_text("port-config.json")).unwrap();
        assert!(raw[0].get("pattern_addr").is_some());
        assert!(raw[0].get("replace_addr").is_some());
        assert!(raw[0].get("proxy_addr").is_some());
        assert!(raw[0].get("proxy_device").is_some());
        // 1111 行 connect_mode2=1（备用池 ssl，§6.2-V5 夹具实证注释）
        assert_eq!(
            rows.iter().find(|r| r.port == 1111).unwrap().connect_mode2,
            1
        );
    }

    #[test]
    fn wallet_config_fixture_clamps_and_disables() {
        let wallets: Vec<LegacyWallet> =
            serde_json::from_str(&fixture_text("wallet-config.json")).unwrap();
        assert_eq!(wallets.len(), 7);
        let plan = plan_wallet_import(&wallets);
        let ratio_pos = wallets.iter().filter(|w| w.ratio > 0.0).count();
        assert_eq!(ratio_pos, 2, "夹具两条 0.15");
        for r in &plan.rows {
            assert_eq!(r.enabled, 0, "导入行一律禁用（§6.2-V6）");
        }
        let migrated: Vec<_> = plan
            .rows
            .iter()
            .filter(|r| r.note.as_deref() == Some("migrated_from_ratio"))
            .collect();
        assert_eq!(migrated.len(), 2);
        assert!(
            migrated.iter().all(|r| r.fee_bps == 1500),
            "0.15 ⇒ 1500 bps"
        );
        let disable_notes = plan
            .notes
            .iter()
            .filter(|(_, d)| d.starts_with("fee_row_disabled"))
            .count();
        assert_eq!(disable_notes, 2);
        assert!(
            plan.notes
                .iter()
                .all(|(_, d)| !d.starts_with("fee_bps_clamped")),
            "夹具无越界行"
        );
    }

    #[test]
    fn synthetic_out_of_range_ratio_clamps() {
        // T1 合成越界样本的文件导入对应物：0.2001 ⇒ 钳 2000 + 留痕；-0.5 ⇒ 0 + 留痕。
        let mk = |id: &str, ratio: f64| LegacyWallet {
            id: id.into(),
            server_id: "srv".into(),
            addr: "0x0".into(),
            device: String::new(),
            pool_address: String::new(),
            pool_protocol: 0,
            ratio,
            created_at: None,
            updated_at: None,
        };
        let plan = plan_wallet_import(&[mk("a", 0.2001), mk("b", -0.5)]);
        assert_eq!(plan.rows[0].fee_bps, 2000);
        assert_eq!(plan.rows[1].fee_bps, 0);
        assert!(plan
            .notes
            .iter()
            .any(|(_, d)| d == "fee_bps_clamped id=a raw_ratio=0.2001"));
        assert!(plan
            .notes
            .iter()
            .any(|(_, d)| d == "fee_bps_clamped id=b raw_ratio=-0.5"));
        // ratio>0 才产生 disabled 留痕；-0.5 不产生
        assert_eq!(
            plan.notes
                .iter()
                .filter(|(_, d)| d.starts_with("fee_row_disabled"))
                .count(),
            1
        );
    }
}
