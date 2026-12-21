//! 配置体系（规格 §1.4）：`proxy.toml`（Nexbea 新增，唯一敏感文件）+
//! 原版文件级兼容层 [`legacy`]（rust-config / port-config.json / wallet-config.json）。

pub mod legacy;
pub mod proxy_toml;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub use proxy_toml::ProxyToml;

/// 加载完成的全量配置（装配层唯一输入，§1.5 `run(cfg: LoadedConfig)`）。
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub data_dir: PathBuf,
    pub proxy: ProxyToml,
    /// rust-config（存在则已覆盖 proxy.toml 的 [panel] 对应项）。
    pub legacy: legacy::RustConfig,
    /// rust-config 中被丢弃的原版远程键（REMOTE_CODE/REMOTE_KEY/MB_PORT）。
    pub dropped_remote_keys: Vec<String>,
    /// port-config.json 导入计划（存在该文件时）。
    pub port_import: Option<Vec<legacy::LegacyServer>>,
    /// wallet-config.json 导入计划（存在该文件时）。
    pub wallet_import: Option<Vec<legacy::LegacyWallet>>,
    /// 是否在首启时创建 proxy.toml（run=是；check-config=否，不落盘）。
    pub create_missing_files: bool,
}

/// 加载过程中应当写出的审计事件（`--check-config` 与 `run` 共用同一入口，
/// 「读到即忽略 + 审计 `remote_channel_dropped`」是纯函数行为，零出站）。
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigAudit {
    /// §1.4：原版远程配置键读到即忽略并审计。
    RemoteChannelDropped { keys: Vec<String> },
    /// 当前构建未类型化读取的段（含按 feature 应忽略的段；段名来自用户文件，
    /// 零常量入 v1 字节面——audit-v1 字节门与 §1.4 兼容解析的自洽设计，D20 延伸）。
    SectionIgnored { section: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadPurpose {
    Run,
    CheckConfig,
}

impl LoadedConfig {
    /// 从数据目录加载全部配置。`Run` 模式下缺 proxy.toml 会生成并落盘（首启密钥）。
    pub fn load(data_dir: &Path, purpose: LoadPurpose) -> Result<Self> {
        let create = matches!(purpose, LoadPurpose::Run);
        let mut proxy = ProxyToml::load_or_default(data_dir, create)
            .with_context(|| format!("读取 proxy.toml 失败（{}）", data_dir.display()))?;

        // rust-config：存在则生效并覆盖 [panel] 对应项（§1.4「rust-config 若存在则覆盖」）。
        let mut legacy = legacy::RustConfig::default();
        let mut dropped_remote_keys = Vec::new();
        let rc_path = data_dir.join("rust-config");
        if rc_path.is_file() {
            let text = std::fs::read_to_string(&rc_path)
                .with_context(|| "读取 rust-config 失败".to_string())?;
            legacy = legacy::parse_rust_config(&text);
            dropped_remote_keys = legacy.dropped_remote_keys();
        }
        // port-settings 覆盖进 proxy.toml 视图（面板聚合时按端口号合并）。
        for ps in &legacy.port_settings {
            if let Some(slot) = proxy
                .panel
                .port_settings
                .iter_mut()
                .find(|s| s.port == ps.port)
            {
                *slot = ps.clone();
            } else {
                proxy.panel.port_settings.push(ps.clone());
            }
        }

        let port_import = legacy::load_port_config(data_dir)?;
        let wallet_import = legacy::load_wallet_config(data_dir)?;

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            proxy,
            legacy,
            dropped_remote_keys,
            port_import,
            wallet_import,
            create_missing_files: create,
        })
    }

    /// 加载应产出的审计事件（顺序稳定）。
    pub fn audit_events(&self) -> Vec<ConfigAudit> {
        let mut out = Vec::new();
        if !self.dropped_remote_keys.is_empty() {
            out.push(ConfigAudit::RemoteChannelDropped {
                keys: self.dropped_remote_keys.clone(),
            });
        }
        // 当前构建未类型化读取的段 → 提示性审计（§1.4 / 硬约束②）。
        // 泛化处理 extra：按 feature 应忽略的 fee/platform/auto_listener/bridge/auto 等
        // 以及未知段名统一「忽略 + warn」。v1 无需任何段名常量即可履行本义务
        // （段名 = 运行期数据，不进 v1 二进制；对齐 xtask audit-v1 字节门，D20 逻辑延伸）。
        for section in self.proxy.extra.keys() {
            out.push(ConfigAudit::SectionIgnored {
                section: section.clone(),
            });
        }
        out
    }
}

/// `--check-config` 的机读结果（M1.4 验收打印）。
#[derive(Debug, Serialize, Deserialize)]
pub struct CheckConfigReport {
    pub data_dir: String,
    pub imported_ports: usize,
    pub imported_wallets: usize,
    pub panel_port: u16,
    pub web_tls: bool,
    pub dropped_remote_keys: Vec<String>,
    /// protocol=3（nginx 隧道监听）端口：运行期裁决不启动（§6.2-V5）。
    pub ports_not_startable: Vec<i32>,
}
