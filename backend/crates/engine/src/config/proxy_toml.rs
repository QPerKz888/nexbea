//! `proxy.toml`（规格 §1.4 全量 schema，M1 落地；除 `[panel]` 外均可缺省）。
//!
//! 唯一敏感文件：`[secrets]` 首启生成（JWT secret ≥32B、master_key 32B，base64）。
//!
//! **feature × 解析面（与 §2.3 字节门自洽的设计，D20 逻辑的延伸）**：
//! - `[fee]` 仅 v2/platform 构建**类型化解析**；`[bridge]` 仅 v2+；
//!   `[platform]/[[auto_listener]]/[auto]` 仅 platform；
//! - 当前构建未类型化的段落入 `extra`（serde flatten 捕获）：文件级兼容不损
//!   （v1 读得到、丢弃、warn 审计），且 v1 二进制**不含** `auto_listener` 等
//!   段名字面量（段名来自用户文件 = 运行期数据，不是代码常量）——
//!   `xtask audit-v1` 的 FORBIDDEN_V1 字节门因此在 v1 上可机械通过。

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use super::legacy::PortSetting;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyToml {
    /// `[mode] name = "engine"|"platform"|"bridge"`（§2.4，CLI --mode 优先）。
    #[serde(default)]
    pub mode: Option<ModeSection>,
    #[serde(default)]
    pub panel: PanelSection,
    #[serde(default)]
    pub secrets: SecretsSection,
    #[serde(default)]
    pub security: SecuritySection,
    /// 代理平面运行参数（M2；§7.5 参数表的可运维覆盖面。规格 §1.4 未含本段，
    /// 新增理由=蓝本 §6.3「无效份额本地拦截必须可配置」+ §12.2-7「缓冲/闸参数
    /// 可调并如实记录实测」——已登记阶段报告 M2 偏差记录）。
    #[serde(default)]
    pub proxy: ProxySection,
    /// 当前构建未识别的段（含按 feature 应忽略的 fee/platform/auto_listener/…）。
    /// 审计事件对每个键产出 SectionIgnored（§1.4「读到即忽略并 warn」的泛化，
    /// 段名零常量入 v1 字节面）。
    #[serde(flatten, default)]
    pub extra: BTreeMap<String, toml::Value>,

    /// 仅 v2/platform 构建类型化读取（§1.4）。
    #[cfg(any(feature = "v2", feature = "platform"))]
    #[serde(default)]
    pub fee: Option<FeeSection>,
    /// 仅 v2（含 platform 蕴含）bridge 模式读取（§5.6）。
    #[cfg(feature = "v2")]
    #[serde(default)]
    pub bridge: Option<BridgeSection>,
    /// 以下仅 platform 构建类型化读取（§4/§5.1）。
    #[cfg(feature = "platform")]
    #[serde(default)]
    pub platform: Option<PlatformSection>,
    #[cfg(feature = "platform")]
    #[serde(default)]
    pub auto_listener: Vec<AutoListenerSection>,
    #[cfg(feature = "platform")]
    #[serde(default)]
    pub auto: Option<AutoTuningSection>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModeSection {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelSection {
    /// 兼容原版 START_PORT；rust-config 存在则覆盖（config::LoadedConfig::load 完成合并）。
    #[serde(default = "default_start_port")]
    pub start_port: u16,
    /// 首启向导提示：默认 0.0.0.0；运维建议 127.0.0.1 + 反代（§1.4）。
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default)]
    pub enable_tls: bool,
    /// PORT_SETTINGS 合并后的设置方言（§8.5 setting 对象；rust-config 覆盖 proxy.toml）。
    #[serde(default)]
    pub port_settings: Vec<PortSetting>,
}

fn default_start_port() -> u16 {
    23916
}
fn default_bind() -> String {
    "0.0.0.0".to_string()
}

impl Default for PanelSection {
    fn default() -> Self {
        Self {
            start_port: default_start_port(),
            bind: default_bind(),
            enable_tls: false,
            port_settings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsSection {
    /// ≥32B，base64；首启生成。
    #[serde(default)]
    pub jwt_secret: Option<String>,
    /// 32B，base64（AES-256-GCM 加密 TOTP secret 用，M4 消费）；首启生成。
    #[serde(default)]
    pub master_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySection {
    /// 空=不限；非空时仅白名单来源可达 `/api/_/login` 与 `/api/_/captcha`（§7.2-④）。
    #[serde(default)]
    pub login_allow_cidrs: Vec<String>,
}

/// `[proxy]`（M2，规格 §1.4 之外的新增段——理由见字段注）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySection {
    /// 代理监听绑定地址（默认 0.0.0.0，与原版一致；建议运维改内网段）。
    #[serde(default = "default_bind")]
    pub bind: String,
    /// 无效份额本地拦截开关（蓝本 §6.3：可配置；**默认关**=纯透传，
    /// §5.3「唯一差异=本地拦截开关保持默认关」。开启后拒收必计数+回执）。
    #[serde(default)]
    pub reject_invalid_shares: bool,
    /// 低难度份额判定的 dialect opt-in（**默认关**，M2 安全边界：自带长 hex 段
    /// 可能是 mixHash=无前置零要求，误开=误杀有效份额；逐币种安全矩阵=币种
    /// 解析器目录 M5）。仅影响 `low difficulty share`；`h-not-zero` 恒安全。
    #[serde(default)]
    pub low_diff_check: bool,
    /// 握手首行超时 s（§7.5 HandshakeGate=10s）。
    #[serde(default = "default_handshake_secs")]
    pub handshake_timeout_secs: u64,
    /// subscribe ≤3/min/IP/端口（§7.5 握手优先序闸）。
    #[serde(default = "default_subscribe_per_min")]
    pub subscribe_per_min: u32,
    /// 并发双闸：每 IP 每端口上限（§7.5=64）。
    #[serde(default = "default_per_ip_conns")]
    pub per_ip_conns: u32,
    /// accept 令牌桶：每秒回补（T12 per_second(1)）。
    #[serde(default = "default_accept_per_sec")]
    pub accept_per_sec: u32,
    /// accept 令牌桶：突发容量（T12 burst(8) ⇒ 瞬时可容 1+8=9）。
    #[serde(default = "default_accept_burst")]
    pub accept_burst: u32,
    /// 池侧 TLS 追加根证书 PEM 路径（内网自签池；**无跳过验证开关**）。
    #[serde(default)]
    pub tls_ca_pem: Option<String>,
    /// authorize 非法计数**检测窗**（毫秒；规格 #20=10min）。旧字段名
    /// `softban_secs` 系误标（值一直是毫秒）——安全审查修复：更名消歧义，
    /// 旧 TOML 键经 serde alias 兼容读取。
    #[serde(
        default = "default_softban_window_ms",
        alias = "softban_secs",
        rename = "softban_window_ms"
    )]
    pub softban_window_ms: i64,
    /// authorize 非法软封**封禁时长**（毫秒；规格 #20=15min，与检测窗解耦——
    /// 此前二者共用一个值，封禁被配成 10min）。
    #[serde(default = "default_authorize_ban_ms")]
    pub authorize_invalid_ban_ms: i64,
    /// 握手洪泛封禁时长（**毫秒**——字段名历史遗留，值语义=ms；§7.5 flood_ban）。
    #[serde(default = "default_floodban_secs")]
    pub flood_ban_secs: i64,
}

fn default_handshake_secs() -> u64 {
    10
}
fn default_subscribe_per_min() -> u32 {
    3
}
fn default_per_ip_conns() -> u32 {
    64
}
fn default_accept_per_sec() -> u32 {
    1
}
fn default_accept_burst() -> u32 {
    8
}
fn default_softban_window_ms() -> i64 {
    10 * 60 * 1000
}
/// 规格参数表 #20：非法 authorize 软封 15min（封禁时长与检测窗解耦）。
fn default_authorize_ban_ms() -> i64 {
    15 * 60 * 1000
}
fn default_floodban_secs() -> i64 {
    10 * 60 * 1000
}

impl Default for ProxySection {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            reject_invalid_shares: false,
            low_diff_check: false,
            handshake_timeout_secs: default_handshake_secs(),
            subscribe_per_min: default_subscribe_per_min(),
            per_ip_conns: default_per_ip_conns(),
            accept_per_sec: default_accept_per_sec(),
            accept_burst: default_accept_burst(),
            tls_ca_pem: None,
            softban_window_ms: default_softban_window_ms(),
            authorize_invalid_ban_ms: default_authorize_ban_ms(),
            flood_ban_secs: default_floodban_secs(),
        }
    }
}

impl SecuritySection {
    /// 解析 CIDR 白名单；非法条目直接报错（启动失败优于静默放行）。
    pub fn allow_cidrs(&self) -> Result<Vec<ipnet::IpNet>> {
        self.login_allow_cidrs
            .iter()
            .map(|s| {
                s.parse::<ipnet::IpNet>()
                    .with_context(|| format!("login_allow_cidrs 非法条目: {s}"))
            })
            .collect()
    }
}

#[cfg(any(feature = "v2", feature = "platform"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeSection {
    /// 发行内置占位；README 不出现真实源站（§12.2-5）。
    #[serde(default)]
    pub platform_base_url: Option<String>,
    #[serde(default = "default_poll")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_grace")]
    pub offline_grace_secs: u64,
    #[serde(default)]
    pub pinned_pubkeys: Vec<String>,
    /// §4.7 注册制 report_token（platform 面板签发、绑定实例哈希；
    /// F6=fee-report 上报基础准入，防灌数据）。
    #[serde(default)]
    pub report_token: Option<String>,
}
#[cfg(any(feature = "v2", feature = "platform"))]
fn default_poll() -> u64 {
    3600
}
#[cfg(any(feature = "v2", feature = "platform"))]
fn default_grace() -> u64 {
    604800
}

#[cfg(feature = "platform")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformSection {
    #[serde(default)]
    pub signing_key: Option<String>,
    #[serde(default)]
    pub data_note: Option<String>,
}

#[cfg(feature = "platform")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoListenerSection {
    pub id: String,
    pub bind: String,
    #[serde(default = "default_tcp")]
    pub transport: String,
    #[serde(default)]
    pub default_coin: Option<String>,
    #[serde(default)]
    pub fee_bps: i32,
    #[serde(default)]
    pub fee_wallet: Option<String>,
    #[serde(default = "default_max_conn")]
    pub max_connections: i32,
}
#[cfg(feature = "platform")]
fn default_tcp() -> String {
    "tcp".to_string()
}
#[cfg(feature = "platform")]
fn default_max_conn() -> i32 {
    65535
}

#[cfg(feature = "platform")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoTuningSection {
    #[serde(default)]
    pub probe_interval_secs: Option<u64>,
    #[serde(default)]
    pub failover_consecutive_errors: Option<u32>,
    #[serde(default)]
    pub failover_no_notify_secs: Option<u64>,
    #[serde(default)]
    pub sticky_secs: Option<u64>,
    /// §5.3 打分权重（规格 §1.4 示例 `score_weights = {...}`；缺省=出厂默认
    /// {1.0, 50.0, 20.0}）。浮点仅限调度评分——费率算术恒整数 bps（§3.3）。
    #[serde(default)]
    pub score_weights: Option<AutoScoreWeightsSection>,
}

#[cfg(feature = "platform")]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoScoreWeightsSection {
    pub latency_ms: f64,
    pub pool_fee_bps: f64,
    pub accept_fail_pct: f64,
}

#[cfg(feature = "v2")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeSection {
    #[serde(default)]
    pub map: Vec<BridgeMap>,
    #[serde(default)]
    pub upstream_wss: Option<String>,
    #[serde(default)]
    pub max_miners: Option<i32>,
    #[serde(default)]
    pub enable_beacon: bool,
}

#[cfg(feature = "v2")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeMap {
    pub listen: String,
    #[serde(default)]
    pub coin: String,
}

impl ProxyToml {
    pub const FILE_NAME: &'static str = "proxy.toml";

    /// 读取；缺文件时返回内存默认值。`create=true`（run 模式）且缺 secrets 时
    /// 生成随机密钥并落盘（首启行为，§1.4/§7.1）。
    pub fn load_or_default(data_dir: &Path, create: bool) -> Result<Self> {
        let path = data_dir.join(Self::FILE_NAME);
        let mut cfg = if path.is_file() {
            let text = std::fs::read_to_string(&path)?;
            toml::from_str::<ProxyToml>(&text)
                .with_context(|| format!("proxy.toml 解析失败: {}", path.display()))?
        } else {
            Self::default()
        };
        let mut changed = false;
        if cfg.secrets.jwt_secret.is_none() {
            cfg.secrets.jwt_secret = Some(random_b64(32));
            changed = true;
        } else {
            let dec = base64::engine::general_purpose::STANDARD
                .decode(cfg.secrets.jwt_secret.as_deref().unwrap())
                .with_context(|| "secrets.jwt_secret 不是合法 base64".to_string())?;
            anyhow::ensure!(
                dec.len() >= 32,
                "secrets.jwt_secret 解码后必须 ≥32 字节（§7.2-#11）"
            );
        }
        if cfg.secrets.master_key.is_none() {
            cfg.secrets.master_key = Some(random_b64(32));
            changed = true;
        }
        if create && !path.is_file() {
            std::fs::create_dir_all(data_dir)?;
            let text = toml::to_string_pretty(&cfg)?;
            std::fs::write(&path, header_comment() + &text)?;
        } else if create && changed {
            // 已有文件但缺 secrets：不覆盖用户文件，仅内存生效并提示（避免静默改敏感文件）。
            tracing::warn!("proxy.toml 缺少 [secrets]，本次运行使用临时随机密钥（重启后 token 失效）；请补齐或运行首启流程");
        }
        Ok(cfg)
    }
}

/// TOML 注释必须以 `#` 起始——M3 联调实测：C 风格 `/* */` 头让**首启自生成、
/// 二启即解析失败**（首启走内存配置不重读文件，掩盖了坏文件），数据目录无法重启
/// =生产级故障。模板头改 `#` 并加往返回归测试 `generated_file_reparses`。
fn header_comment() -> String {
    "# Nexbea 唯一敏感文件（0600/ACL）。绝对 12h 会话阈值系书面记录的低风险档（规格 §7.2-#11，ASVS V7.1）。\n".to_string()
}

pub fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64::engine::general_purpose::STANDARD.encode(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_toml_gets_defaults_and_valid_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ProxyToml::load_or_default(dir.path(), false).unwrap();
        assert_eq!(cfg.panel.start_port, 23916);
        assert_eq!(cfg.panel.bind, "0.0.0.0");
        let dec = base64::engine::general_purpose::STANDARD
            .decode(cfg.secrets.jwt_secret.unwrap())
            .unwrap();
        assert!(dec.len() >= 32);
    }

    /// M3 联调回归：首启生成的 proxy.toml **必须可被第二次启动重新解析**
    /// （旧版 `/* */` 头非法 TOML ⇒ 二启崩溃；本测试钉死生成面=合法输入面）。
    #[test]
    fn generated_file_reparses() {
        let dir = tempfile::tempdir().unwrap();
        let first = ProxyToml::load_or_default(dir.path(), true).unwrap();
        let raw = std::fs::read_to_string(dir.path().join("proxy.toml")).unwrap();
        assert!(raw.starts_with('#'), "文件头必须是 TOML 注释: {raw}");
        let second = ProxyToml::load_or_default(dir.path(), true).unwrap();
        assert_eq!(
            first.secrets.jwt_secret, second.secrets.jwt_secret,
            "重启必须复用同一 jwt_secret（token 不脱空失效）"
        );
        // 直接 TOML 解析面（不经 load_or_create 的容错路径）
        let _parsed: toml::Value = raw.parse().expect("生成的 proxy.toml 必须是合法 TOML");
    }

    /// §1.4 全量模板（本地无害值）：各构建都能整读；本构建未类型化的段落入 extra。
    #[test]
    fn full_schema_parses_and_untyped_sections_land_in_extra() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("proxy.toml"),
            r#"
[mode]
name = "engine"
[panel]
start_port = 23916
bind = "127.0.0.1"
enable_tls = false
[secrets]
jwt_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
master_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
[security]
login_allow_cidrs = ["127.0.0.0/8", "192.168.0.0/16"]
[fee]
platform_base_url = "https://fee.nexbea.example"
poll_interval_secs = 3600
offline_grace_secs = 604800
pinned_pubkeys = ["AAAA"]
[platform]
signing_key = "AAAA"
data_note = "etc-ops-1"
[[auto_listener]]
id = "al1"
bind = "0.0.0.0:21111"
transport = "tcp"
default_coin = "ETC"
fee_bps = 30
fee_wallet = "0x0"
max_connections = 65535
[auto]
probe_interval_secs = 60
failover_consecutive_errors = 3
failover_no_notify_secs = 60
sticky_secs = 300
[bridge]
upstream_wss = "auto.nexbea.example:443"
max_miners = 5000
enable_beacon = false
[[bridge.map]]
listen = "0.0.0.0:8008"
coin = "ETH"
"#,
        )
        .unwrap();
        let cfg = ProxyToml::load_or_default(dir.path(), false).unwrap();
        assert_eq!(cfg.security.login_allow_cidrs.len(), 2);
        assert_eq!(cfg.security.allow_cidrs().unwrap().len(), 2);
        assert_eq!(cfg.panel.bind, "127.0.0.1");

        // 本构建未类型化的段 ∈ extra；类型化的段不在。
        #[cfg(feature = "v1")]
        {
            for k in ["fee", "platform", "auto_listener", "auto", "bridge"] {
                assert!(cfg.extra.contains_key(k), "v1 应以 extra 捕获 {k}");
            }
        }
        #[cfg(feature = "v2")]
        {
            assert!(cfg.fee.is_some() && cfg.bridge.is_some());
            #[cfg(not(feature = "platform"))]
            {
                assert!(
                    cfg.extra.contains_key("platform") && cfg.extra.contains_key("auto_listener")
                );
            }
            #[cfg(feature = "platform")]
            {
                assert_eq!(cfg.auto_listener[0].id, "al1");
                assert!(
                    cfg.extra.is_empty(),
                    "platform 全段类型化，extra 应为空，实际 {:?}",
                    cfg.extra.keys().collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn short_jwt_secret_rejected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("proxy.toml"),
            "[secrets]\njwt_secret = \"c2hvcnQ=\"\n", // "short" 5B
        )
        .unwrap();
        let err = ProxyToml::load_or_default(dir.path(), false).unwrap_err();
        assert!(err.to_string().contains("≥32"));
    }

    #[test]
    fn unknown_section_is_not_fatal() {
        // 用户手误/新段名：不炸启动（进 extra + 审计提示）
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("proxy.toml"), "[zzz_future]\nx = 1\n").unwrap();
        let cfg = ProxyToml::load_or_default(dir.path(), false).unwrap();
        assert!(cfg.extra.contains_key("zzz_future"));
    }
}
