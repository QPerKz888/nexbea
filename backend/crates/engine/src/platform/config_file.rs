//! `fee_config.json`（§4.2；存储真源=数据目录文件；DB 只存历史快照与台账）。
//!
//! 写路径 = 临时文件 + fsync + `rename`（原子替换，任何读者看到的都是完整旧/新
//! 文件）；运行时生效副本 = `ArcSwap<FeeConfigFile>`（下发处理器零锁读）。
//! 校验失败**不落盘、不 bump version**（§4.3）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// 池匹配方式（§4.2；`same_as_user` 是唯一可靠路径——跨池约束 §3.2/D4；
/// `explicit` 仅「费率池与目标池同后端、job 兼容」的特殊场景，校验器要求
/// 二次确认 + 面板黄条）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PoolMatch {
    #[default]
    SameAsUser,
    Explicit,
}

/// 地址校验类别（§4.3 分支选择器）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoinCategory {
    #[default]
    Evm,
    Bech32,
    Base58,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinEntry {
    pub enabled: bool,
    pub fee_bps: u16,
    #[serde(default)]
    pub pool_match: PoolMatch,
    /// pool_match=explicit 时必填非空；host:port 或 stratum+ssl://host:port。
    #[serde(default)]
    pub explicit_pools: Vec<String>,
    pub wallet: String,
    /// 平台侧统一 worker 标记（对账/审计用；`^\.[A-Za-z0-9_]{0,15}$`）。
    #[serde(default = "default_suffix")]
    pub worker_suffix: String,
    #[serde(default)]
    pub category: CoinCategory,
}

fn default_suffix() -> String {
    ".nb".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeConfigFile {
    /// 整数，每次发布 +1；同时是下发体 version 字段。
    pub version: u64,
    /// UTC（RFC3339 文本——避免时区歧义，序列化稳定）。
    pub updated_at: String,
    /// 新上架币种默认档。
    pub default_fee_bps: u16,
    /// 键 = 大写币种符号。
    pub coins: BTreeMap<String, CoinEntry>,
}

impl FeeConfigFile {
    /// 首次启动示例配置（任务 3a.a「含示例配置」）：**enabled=false**——
    /// 示例钱包是占位地址，绝不允许未确认即对矿工生效；运营者经面板
    /// 编辑钱包 + 启用（手打确认句）后才进入下发。
    pub fn sample() -> Self {
        let mut coins = BTreeMap::new();
        coins.insert(
            "ETC".into(),
            CoinEntry {
                enabled: false,
                fee_bps: 10,
                pool_match: PoolMatch::SameAsUser,
                explicit_pools: Vec::new(),
                wallet: "0x0000000000000000000000000000000000000000".into(),
                worker_suffix: ".nb".into(),
                category: CoinCategory::Evm,
            },
        );
        Self {
            version: 1,
            updated_at: "1970-01-01T00:00:00Z".into(),
            default_fee_bps: 10,
            coins,
        }
    }

    pub fn file_name() -> &'static str {
        "fee_config.json"
    }

    pub fn path_in(data_dir: &Path) -> PathBuf {
        data_dir.join(Self::file_name())
    }

    /// 读取（不存在=Ok(None)；解析失败=Err——启动期由装配层决定回退示例）。
    pub fn load(data_dir: &Path) -> Result<Option<Self>> {
        let p = Self::path_in(data_dir);
        if !p.is_file() {
            return Ok(None);
        }
        let text =
            std::fs::read_to_string(&p).with_context(|| format!("读取 {} 失败", p.display()))?;
        let cfg: FeeConfigFile =
            serde_json::from_str(&text).with_context(|| format!("解析 {} 失败", p.display()))?;
        Ok(Some(cfg))
    }

    /// 原子落盘：tmp → fsync → rename（§4.2 尾注）。
    pub fn save_atomic(&self, data_dir: &Path) -> Result<()> {
        let p = Self::path_in(data_dir);
        let tmp = p.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(self)?;
        {
            let mut f =
                std::fs::File::create(&tmp).with_context(|| format!("创建 {tmp:?} 失败"))?;
            std::io::Write::write_all(&mut f, text.as_bytes())?;
            f.sync_all().ok();
        }
        std::fs::rename(&tmp, &p).with_context(|| format!("rename 到 {} 失败", p.display()))?;
        Ok(())
    }

    /// 下发体（§3.4 200 响应）：单币必要字段、**不泄全表**（§4.4）。
    /// 输出键序稳定（serde_json Map 保持插入序）⇒ 同输入同字节 = ETag/签名/
    /// 发送共用同一 Buffer 的前提（§4.4 尾注）。
    pub fn render_coin_body(&self, coin: &str) -> Option<Vec<u8>> {
        let e = self.coins.get(coin)?;
        if !e.enabled {
            return None;
        }
        let pool = match e.pool_match {
            PoolMatch::SameAsUser => "same_as_user".to_string(),
            PoolMatch::Explicit => e.explicit_pools.first().cloned().unwrap_or_default(),
        };
        let body = serde_json::json!({
            "coin": coin,
            "pool": pool,
            "wallet": e.wallet,
            "fee_bps": e.fee_bps,
            "worker_suffix": e.worker_suffix,
            "version": self.version,
            "updated_at": self.updated_at,
        });
        // 紧凑序列化（无缩进）——下发体小、签名对象=该字节。
        serde_json::to_vec(&body).ok()
    }

    /// ETag（§4.4：`W/"<version>-<coin>"`）。
    pub fn etag(version: u64, coin: &str) -> String {
        format!("W/\"{version}-{coin}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_roundtrips_and_saves_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = FeeConfigFile::sample();
        cfg.save_atomic(dir.path()).unwrap();
        let back = FeeConfigFile::load(dir.path()).unwrap().unwrap();
        assert_eq!(cfg, back);
        // tmp 不残留（rename 成功）
        assert!(!dir.path().join("fee_config.json.tmp").exists());
    }

    #[test]
    fn render_is_stable_bytes_and_respects_enabled() {
        let mut cfg = FeeConfigFile::sample();
        assert!(
            cfg.render_coin_body("ETC").is_none(),
            "enabled=false ⇒ 不下发（404）"
        );
        let e = cfg.coins.get_mut("ETC").unwrap();
        e.enabled = true;
        let b1 = cfg.render_coin_body("ETC").unwrap();
        let b2 = cfg.render_coin_body("ETC").unwrap();
        assert_eq!(b1, b2, "同输入同字节（ETag/签名一致性前提）");
        let v: serde_json::Value = serde_json::from_slice(&b1).unwrap();
        assert_eq!(v["pool"], "same_as_user");
        assert_eq!(v["version"], 1);
        assert!(cfg.render_coin_body("BTC").is_none(), "未上架 ⇒ None");
    }

    #[test]
    fn etag_format() {
        assert_eq!(FeeConfigFile::etag(42, "ETC"), "W/\"42-ETC\"");
    }
}
