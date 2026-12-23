//! 平台运营模式（§4；整目录 `#[cfg(feature="platform")]`）。
//!
//! D1：platform 不是独立程序——同一 engine 二进制 + 同一面板（「平台运营」Tab），
//! 复用既有 JWT/防爆破/审计栈，无第二套鉴权（§4.1）。
//!
//! 模块分工：
//! - [`config_file`]：`fee_config.json`（§4.2）原子写 + 稳定下发字节；
//! - [`validator`]：§4.3 校验表（error ⇒ 拒绝落盘，不 bump version）；
//! - [`sign`]：Ed25519 签名材料（私钥仅 proxy.toml `[platform]`）；
//! - [`publish`]：§4.6 发布流程（version 只增不减 + history 快照 + 统一审计）；
//! - [`pending`]：§4.4 未上架币聚合；
//! - [`ledger`]：§4.7 台账（auto_local + engine_report 幂等摄入）；
//! - [`tokens`]：§4.7 注册制 report_token（fee-report 基础准入，F6）；
//! - [`api`]：公开 `/v1/*`（免 JWT）+ 管理 `/api/nexbea/platform/*`（JWT+admin）。
//!
//! 生效副本 = `ArcSwap<FeeConfigFile>`：下发处理器零锁读、发布即换指针 ⇒
//! 「Tab 改动 → 下一次 If-None-Match 失配 → v2 客户端热生效」无重启窗口。

pub mod api;
pub mod config_file;
pub mod ledger;
pub mod pending;
pub mod publish;
pub mod sign;
pub mod tokens;
pub mod validator;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;

use crate::audit::{AuditEvent, AuditHandle, EventType, ResultKind};
use crate::config::proxy_toml::PlatformSection;
use crate::db::DbHandle;
use crate::security::ratelimit::{GovernorGate, ManualRateGate, RateGate};
use crate::security::Clock;

use config_file::FeeConfigFile;
use sign::SigningMaterial;

/// 未上架币上报独立桶（§4.4：60 req/min/IP，governor）；
/// fee-report 6/min/IP 用手动桶（测试可注时钟验证 429）。
pub const PENDING_PER_MINUTE: u32 = 60;
pub const REPORT_PER_MINUTE: u32 = 6;

/// platform 运行态（`AppState.platform`；仅 mode=platform 装配——
/// platform 构建的 engine/bridge 模式下该字段为 None，管理面回 403 如实
/// 说明「需以 mode=platform 运行」，路由表本身按 feature 存在=T2 快照口径）。
pub struct PlatformRuntime {
    pub data_dir: PathBuf,
    /// 生效副本（下发零锁读；发布 = `store`）。
    config: ArcSwap<FeeConfigFile>,
    pub signing: SigningMaterial,
    pub db: DbHandle,
    pub audit: AuditHandle,
    pub clock: Arc<dyn Clock>,
    pub pending_gate: Arc<dyn RateGate>,
    pub report_gate: Arc<dyn RateGate>,
    /// 磁盘文件解析/校验失败 ⇒ 内存退到示例（enabled=false=零下发）并置真，
    /// `/api/nexbea/platform/status` 与 warn 日志可见（面板修复入口始终可达，
    /// 坏文件不拦启动——启动即死等于把面板锁在门外）。
    pub degraded_file: bool,
}

impl PlatformRuntime {
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    pub fn current(&self) -> Arc<FeeConfigFile> {
        self.config.load_full()
    }

    pub fn store(&self, cfg: FeeConfigFile) {
        self.config.store(Arc::new(cfg));
    }

    /// 启动装配（app.rs/TestStack 唯一入口）。
    pub async fn bootstrap(
        data_dir: PathBuf,
        db: DbHandle,
        audit: AuditHandle,
        clock: Arc<dyn Clock>,
        section: Option<&PlatformSection>,
    ) -> Result<Arc<Self>> {
        let signing =
            SigningMaterial::load_or_generate(section.and_then(|s| s.signing_key.as_deref()))?;
        if signing.ephemeral {
            tracing::warn!(
                "[platform] [platform].signing_key 缺失 ⇒ 本次使用**临时**签名钥 \
                 (key_id={})：重启换钥会使 v2 端 pin 验签失败（GraceCached→Suspended，\
                 零误收但停收）。运营前把 seed 固化进 proxy.toml [platform].signing_key",
                signing.key_id
            );
        }
        // 配置文件：缺 ⇒ 示例落盘（enabled=false 零下发）；坏 ⇒ 内存示例 + degraded。
        let mut degraded_file = false;
        let mut cfg = match FeeConfigFile::load(&data_dir)? {
            Some(c) => c,
            None => {
                let s = FeeConfigFile::sample();
                s.save_atomic(&data_dir)?;
                s
            }
        };
        let issues = validator::validate_for_storage(&cfg);
        if issues.iter().any(|i| i.error) {
            degraded_file = true;
            tracing::error!(
                "[platform] fee_config.json 校验失败 ⇒ 生效副本退到示例（enabled=false，零下发）；\
                 修复入口=面板平台 Tab。errors={:?}",
                issues
                    .iter()
                    .filter(|i| i.error)
                    .map(|i| (&i.field, i.code))
                    .collect::<Vec<_>>()
            );
            let mut e = AuditEvent::new(
                clock.now_ms(),
                uuid::Uuid::now_v7().to_string(),
                EventType::ConfigRefresh,
                ResultKind::Denied,
            );
            e.reason = Some("fee_config_file_invalid_degraded_to_sample".into());
            e.severity = crate::audit::Severity::High;
            e.diff_after = Some(
                serde_json::json!({
                    "errors": issues.iter().filter(|i| i.error)
                        .map(|i| format!("{}:{}", i.field, i.code)).collect::<Vec<_>>()
                })
                .to_string(),
            );
            audit.emit(e).await;
            cfg = FeeConfigFile::sample();
        }
        let rt = Arc::new(Self {
            data_dir,
            config: ArcSwap::from_pointee(cfg.clone()),
            signing,
            db: db.clone(),
            audit: audit.clone(),
            clock: clock.clone(),
            // 生产 pending 桶=governor 独立实例 60/min/IP（§4.4；与登录共码
            // 不同桶不同配额）；report 桶=手动窗 6/min（测试可注时钟验证 429）
            pending_gate: Arc::new(GovernorGate::with_quota(
                PENDING_PER_MINUTE,
                PENDING_PER_MINUTE,
            )),
            report_gate: Arc::new(ManualRateGate::new(
                REPORT_PER_MINUTE,
                REPORT_PER_MINUTE,
                clock.clone(),
            )),
            degraded_file,
        });
        // 生效版本进历史基线（「任何生效版本都可被回滚引用」）。
        let now = clock.now_ms();
        let _ = db
            .send(move |conn| publish::ensure_history_baseline(conn, &cfg, now))
            .await?;
        Ok(rt)
    }

    /// 测试装配用：固定 seed（None=临时钥）。
    pub async fn for_test(
        data_dir: PathBuf,
        db: DbHandle,
        audit: AuditHandle,
        clock: Arc<dyn Clock>,
        seed: Option<&str>,
    ) -> Result<Arc<Self>> {
        Self::bootstrap(
            data_dir,
            db,
            audit,
            clock,
            seed.map(|s| PlatformSection {
                signing_key: Some(s.to_string()),
                data_note: None,
            })
            .as_ref(),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_vector_crosscheck() {
        // publish::now_rfc3339 与 chrono-free 算法自检（另一处钉的是 2001/闰日）
        assert_eq!(
            publish::now_rfc3339(1_735_689_600_000),
            "2025-01-01T00:00:00Z"
        );
    }
}
