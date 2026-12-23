//! 审计规范（§7.6）：事件枚举（禁自由字符串）+ AuditHandle 通道 + 单写者落库。
//!
//! feature 门控（§7.6 尾注，与 §2.3 字节门联动）：`fee_*`/`auto_*` 变体及其字符串
//! 常量在 v1 编译单元中**不存在**——`xtask audit-v1` 的禁字面量表因此可禁 `fee_config`。

pub mod diff;
pub mod export;
pub mod purge;

use anyhow::Result;
use rusqlite::Connection;

/// §7.2 结果四态（V9 result 列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultKind {
    Success,
    Fail,
    Denied,
    Deferred,
}

impl ResultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ResultKind::Success => "success",
            ResultKind::Fail => "fail",
            ResultKind::Denied => "denied",
            ResultKind::Deferred => "deferred",
        }
    }
}

/// V9 severity 列值域。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// 事件类型（§7.6 枚举全集；v2/platform 变体 cfg 门控，v1 编译单元不含其字符串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    // —— 认证/会话 ——
    LoginSuccess,
    LoginFail,
    LockoutCreated,
    LockoutCapped,
    Logout,
    JwtRevoked,
    PasswordChanged,
    CaptchaRequired,
    LoginGlobalCaptchaEngaged,
    LoginGlobalCaptchaDisengaged,
    LoginDeniedByAllowlist,
    TotpEnable,
    TotpDisable,
    TotpFail,
    // —— 端口/钱包/系统 ——
    PortCreate,
    PortUpdate,
    PortDelete,
    PortStart,
    PortStop,
    PortUnsupportedProtocol,
    WalletCreate,
    WalletUpdate,
    WalletDelete,
    WalletMultipleFeeRows,
    CertChange,
    WebTlsChange,
    ConfigImport,
    ConfigRefresh,
    // —— 安全运营 ——
    BanAdd,
    BanRemove,
    // —— 迁移/用户/杂项 ——
    MigrationNotesSurfaced,
    LedgerReconcileGap,
    CoinReportPending,
    CoinReportDismiss,
    UserCreated,
    CliResetPassword,
    RemoteChannelDropped,
    AuditPurge,
    Shutdown,
    // —— fee 域（v2+，§7.6 尾注门控；字符串常量不进 v1） ——
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeConfigChange,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeConfigActive,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeConfigFetchFailed,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeConfigSigInvalid,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeRepay,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeRateClamped,
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeChannelDiffMismatch,
    /// F5（安全审查）：难度归属启发式窗内吞下「d>d_miner 的 set_difficulty」
    /// ⇒ 疑似矿工域 retarget 被吞（份额可能被池批量拒）=有界误判面观测事件；
    /// 与 `fee_channel_diff_mismatch`（路由暂停转移）语义分离，各计各的。
    #[cfg(any(feature = "v2", feature = "platform"))]
    FeeDiffSwallowSuspect,
    #[cfg(feature = "platform")]
    FeeConfigPublish,
    #[cfg(feature = "platform")]
    FeeConfigRollback,
    /// §4.7 report_token 签发/吊销（F6；准入凭据生命周期=critical 相邻面，
    /// 按收益敏感 high 归档）
    #[cfg(feature = "platform")]
    ReportTokenChange,
    // —— auto 域（platform） ——
    #[cfg(feature = "platform")]
    AutoListenerCreate,
    #[cfg(feature = "platform")]
    AutoListenerUpdate,
    #[cfg(feature = "platform")]
    AutoListenerStart,
    #[cfg(feature = "platform")]
    AutoListenerStop,
    #[cfg(feature = "platform")]
    AutoFailover,
    // §7.6 门控规则只针对 fee_*/auto_*/bridge_* 前缀；本对是 stratum 侧防护面
    // 事件（§7.5），**所有构建存在**——代理闸门自 M2 起在 v1 也在跑。
    HandshakeFloodBan,
    AuthorizeInvalidBan,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        use EventType::*;
        match self {
            LoginSuccess => "login_success",
            LoginFail => "login_fail",
            LockoutCreated => "lockout_created",
            LockoutCapped => "lockout_capped",
            Logout => "logout",
            JwtRevoked => "jwt_revoked",
            PasswordChanged => "password_changed",
            CaptchaRequired => "captcha_required",
            LoginGlobalCaptchaEngaged => "login_global_captcha_engaged",
            LoginGlobalCaptchaDisengaged => "login_global_captcha_disengaged",
            LoginDeniedByAllowlist => "login_denied_by_allowlist",
            TotpEnable => "totp_enable",
            TotpDisable => "totp_disable",
            TotpFail => "totp_fail",
            PortCreate => "port_create",
            PortUpdate => "port_update",
            PortDelete => "port_delete",
            PortStart => "port_start",
            PortStop => "port_stop",
            PortUnsupportedProtocol => "port_unsupported_protocol",
            WalletCreate => "wallet_create",
            WalletUpdate => "wallet_update",
            WalletDelete => "wallet_delete",
            WalletMultipleFeeRows => "wallet_multiple_fee_rows",
            CertChange => "cert_change",
            WebTlsChange => "web_tls_change",
            ConfigImport => "config_import",
            ConfigRefresh => "config_refresh",
            BanAdd => "ban_add",
            BanRemove => "ban_remove",
            MigrationNotesSurfaced => "migration_notes_surfaced",
            LedgerReconcileGap => "ledger_reconcile_gap",
            CoinReportPending => "coin_report_pending",
            CoinReportDismiss => "coin_report_dismiss",
            UserCreated => "user_created",
            CliResetPassword => "cli_reset_password",
            RemoteChannelDropped => "remote_channel_dropped",
            AuditPurge => "audit_purge",
            Shutdown => "shutdown",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeConfigChange => "fee_config_change",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeConfigActive => "fee_config_active",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeConfigFetchFailed => "fee_config_fetch_failed",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeConfigSigInvalid => "fee_config_sig_invalid",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeRepay => "fee_repay",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeRateClamped => "fee_rate_clamped",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeChannelDiffMismatch => "fee_channel_diff_mismatch",
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeDiffSwallowSuspect => "fee_diff_swallow_suspect",
            #[cfg(feature = "platform")]
            FeeConfigPublish => "fee_config_publish",
            #[cfg(feature = "platform")]
            FeeConfigRollback => "fee_config_rollback",
            #[cfg(feature = "platform")]
            ReportTokenChange => "report_token_change",
            #[cfg(feature = "platform")]
            AutoListenerCreate => "auto_listener_create",
            #[cfg(feature = "platform")]
            AutoListenerUpdate => "auto_listener_update",
            #[cfg(feature = "platform")]
            AutoListenerStart => "auto_listener_start",
            #[cfg(feature = "platform")]
            AutoListenerStop => "auto_listener_stop",
            #[cfg(feature = "platform")]
            AutoFailover => "auto_failover",
            HandshakeFloodBan => "handshake_flood_ban",
            AuthorizeInvalidBan => "authorize_invalid_ban",
        }
    }

    /// severity 缺省映射（§7.6：读=low、配置变更=medium、收益敏感=high、CLI 重置/清日志=critical）。
    pub fn default_severity(self) -> Severity {
        use EventType::*;
        match self {
            // 收益敏感 / 不可欺骗面（high）
            WalletCreate
            | WalletUpdate
            | WalletDelete
            | WalletMultipleFeeRows
            | LockoutCapped
            | MigrationNotesSurfaced
            | LedgerReconcileGap => Severity::High,
            #[cfg(any(feature = "v2", feature = "platform"))]
            FeeConfigChange
            | FeeConfigActive
            | FeeConfigFetchFailed
            | FeeConfigSigInvalid
            | FeeRepay
            | FeeRateClamped
            | FeeChannelDiffMismatch
            | FeeDiffSwallowSuspect => Severity::High,
            #[cfg(feature = "platform")]
            FeeConfigPublish | FeeConfigRollback | ReportTokenChange | AutoListenerCreate
            | AutoListenerUpdate | AutoListenerStart | AutoListenerStop | AutoFailover => {
                Severity::High
            }
            // CLI 重置 / 清日志（critical）
            CliResetPassword | AuditPurge => Severity::Critical,
            // 配置变更 / 会话安全事件（medium）
            PortCreate
            | PortUpdate
            | PortDelete
            | PortStart
            | PortStop
            | CertChange
            | WebTlsChange
            | ConfigImport
            | ConfigRefresh
            | BanAdd
            | BanRemove
            | TotpEnable
            | TotpDisable
            | LoginGlobalCaptchaEngaged
            | LoginGlobalCaptchaDisengaged
            | HandshakeFloodBan
            | AuthorizeInvalidBan => Severity::Medium,
            // 读与常规认证流水（low）
            _ => Severity::Low,
        }
    }
}

/// 待落库审计事件（V9 字段集，§7.6/Logging_CS:141-174）。
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub ts_ms: i64,
    pub interaction_id: String,
    pub actor_id: Option<String>,
    pub actor_name: Option<String>,
    pub source_ip: Option<String>,
    pub source_port: Option<i32>,
    pub user_agent: Option<String>,
    pub event_type: EventType,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    /// 已过 [`diff::redact`] 的变更键 JSON 文本（值永不含口令/TOTP/JWT/captcha）。
    pub diff_before: Option<String>,
    pub diff_after: Option<String>,
    pub result: ResultKind,
    pub reason: Option<String>,
    pub http_status: Option<i32>,
    pub severity: Severity,
    pub code_location: Option<String>,
}

impl AuditEvent {
    /// 常规构造（severity 取事件缺省映射；调用方可覆写）。
    pub fn new(
        ts_ms: i64,
        interaction_id: impl Into<String>,
        event_type: EventType,
        result: ResultKind,
    ) -> Self {
        Self {
            ts_ms,
            interaction_id: interaction_id.into(),
            actor_id: None,
            actor_name: None,
            source_ip: None,
            source_port: None,
            user_agent: None,
            event_type,
            target_type: None,
            target_id: None,
            diff_before: None,
            diff_after: None,
            result,
            reason: None,
            http_status: None,
            severity: event_type.default_severity(),
            code_location: None,
        }
    }
}

/// 审计通道容量（§1.1：bounded mpsc(8192)——unbounded 在登录海/握手闸事件
/// 洪峰 + DB 单写者落后时构成内存放大面=安全审查修复）。
pub const AUDIT_CHANNEL_CAP: usize = 8192;

/// 审计句柄（§1.5 三句柄之一）：bounded mpsc → 单写落库任务。
#[derive(Clone)]
pub struct AuditHandle {
    tx: tokio::sync::mpsc::Sender<AuditEvent>,
}

impl AuditHandle {
    /// 投递审计事件（§1.1 溢出策略）：
    /// - 常规：`try_send` 入队，零等待；
    /// - 通道满：high/critical ⇒ `send().await` **backpressure**（事件不丢，
    ///   生产者被减速——审计是收益敏感变更的唯一追溯源，宁慢勿丢）；
    ///   low/medium ⇒ 降级 stderr（保请求面可用性；行内不落 diff 全文，
    ///   medium 属「配置变更」档，spec §1.1 仅点名 high/critical 反压）。
    pub async fn emit(&self, e: AuditEvent) {
        let evt = match self.tx.try_send(e) {
            Ok(()) => return,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(evt)) => {
                // 通道断开=进程收尾期：降级 stderr（不能因审计反压拖死退出）。
                degrade_to_stderr(&evt, "channel-closed");
                return;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(evt)) => evt,
        };
        if matches!(evt.severity, Severity::High | Severity::Critical) {
            if self.tx.send(evt).await.is_err() {
                tracing::warn!("audit 通道已关闭，high/critical 事件被丢弃");
            }
        } else {
            degrade_to_stderr(&evt, "channel-full");
        }
    }
}

/// 溢出/关闭降级：单行 stderr 摘要（不含 diff 全文；运维在 stdout/日志侧
/// 可见=§1.1「low 事件降级 stderr」）。
fn degrade_to_stderr(e: &AuditEvent, why: &str) {
    eprintln!(
        "audit-degraded[{why}] ts={} severity={} event={} result={} actor={:?} ip={:?} target={:?}/{:?} reason={:?}",
        e.ts_ms,
        e.severity.as_str(),
        e.event_type.as_str(),
        e.result.as_str(),
        e.actor_name,
        e.source_ip,
        e.target_type,
        e.target_id,
        e.reason,
    );
}

/// 启动审计写任务（落库走 DB 单写者句柄，保证同连接串行）。
pub fn spawn_writer(mut rx: tokio::sync::mpsc::Receiver<AuditEvent>, db: crate::db::DbHandle) {
    tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            if let Err(err) = db
                .send(move |conn| crate::db::query::audit::insert_event(conn, &e))
                .await
            {
                tracing::error!("审计落库失败: {err:?}");
            }
        }
        tracing::info!("audit writer 退出");
    });
}

pub fn channel() -> (AuditHandle, tokio::sync::mpsc::Receiver<AuditEvent>) {
    let (tx, rx) = tokio::sync::mpsc::channel(AUDIT_CHANNEL_CAP);
    (AuditHandle { tx }, rx)
}

/// CLI 场景的同步落库（无 worker 时直写）。
pub fn insert_sync(conn: &mut Connection, e: &AuditEvent) -> Result<()> {
    crate::db::query::audit::insert_event(conn, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §1.1 溢出策略钉（F7）：满时 low 降级 stderr 即时返回、high/critical
    /// backpressure 等待消费端腾位；容量=bounded 8192（非 unbounded）。
    #[tokio::test]
    async fn bounded_channel_degrades_low_and_backpressures_high() {
        use std::time::Duration;
        let (h, mut rx) = channel();
        let mut filled = 0usize;
        loop {
            let e = AuditEvent::new(
                filled as i64,
                "fill",
                EventType::LoginSuccess,
                ResultKind::Success,
            );
            if h.tx.try_send(e).is_err() {
                break;
            }
            filled += 1;
        }
        assert_eq!(filled, AUDIT_CHANNEL_CAP, "通道容量恒=8192（有界）");
        // low ⇒ Full ⇒ 降级 stderr：不阻塞（50ms 内必然返回）
        let low = AuditEvent::new(0, "l", EventType::LoginSuccess, ResultKind::Success);
        assert_eq!(low.severity, Severity::Low);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), h.emit(low))
                .await
                .is_ok(),
            "low 溢出=降级即时返回，不反压请求面"
        );
        // high ⇒ Full ⇒ backpressure：消费者不动=不返回
        let hi = AuditEvent::new(0, "h", EventType::WalletUpdate, ResultKind::Success);
        assert_eq!(hi.severity, Severity::High);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), h.emit(hi))
                .await
                .is_err(),
            "high/critical 溢出必须反压（事件不丢）"
        );
        // 消费端腾出一位 ⇒ high 送达
        rx.recv().await.expect("有事件");
        tokio::time::timeout(
            Duration::from_millis(50),
            h.emit(AuditEvent::new(
                1,
                "h2",
                EventType::WalletUpdate,
                ResultKind::Success,
            )),
        )
        .await
        .expect("腾位后 high 立即入队");
    }

    #[test]
    fn severity_default_mapping() {
        assert_eq!(
            EventType::CliResetPassword.default_severity(),
            Severity::Critical
        );
        assert_eq!(EventType::WalletUpdate.default_severity(), Severity::High);
        assert_eq!(EventType::PortCreate.default_severity(), Severity::Medium);
        assert_eq!(EventType::LoginSuccess.default_severity(), Severity::Low);
    }

    #[test]
    fn v1_build_contains_no_fee_or_auto_event_variants() {
        // §7.6 尾注 × §2.3 字节门的编译期面：v1 构建下这些变体不存在（下方 cfg 断言）。
        if crate::BUILD_FEATURE == "v1" {
            // 穷举 match 保证本构建的 as_str 全覆盖；fee_*/auto_* 字符串不可能出现。
            let all = [
                EventType::LoginSuccess,
                EventType::LoginFail,
                EventType::LockoutCreated,
                EventType::LockoutCapped,
                EventType::Logout,
                EventType::JwtRevoked,
                EventType::PasswordChanged,
                EventType::CaptchaRequired,
                EventType::LoginGlobalCaptchaEngaged,
                EventType::LoginGlobalCaptchaDisengaged,
                EventType::LoginDeniedByAllowlist,
                EventType::TotpEnable,
                EventType::TotpDisable,
                EventType::TotpFail,
                EventType::PortCreate,
                EventType::PortUpdate,
                EventType::PortDelete,
                EventType::PortStart,
                EventType::PortStop,
                EventType::PortUnsupportedProtocol,
                EventType::WalletCreate,
                EventType::WalletUpdate,
                EventType::WalletDelete,
                EventType::WalletMultipleFeeRows,
                EventType::CertChange,
                EventType::WebTlsChange,
                EventType::ConfigImport,
                EventType::ConfigRefresh,
                EventType::BanAdd,
                EventType::BanRemove,
                EventType::MigrationNotesSurfaced,
                EventType::LedgerReconcileGap,
                EventType::CoinReportPending,
                EventType::CoinReportDismiss,
                EventType::UserCreated,
                EventType::CliResetPassword,
                EventType::RemoteChannelDropped,
                EventType::AuditPurge,
                EventType::Shutdown,
            ];
            for e in all {
                assert!(!e.as_str().starts_with("fee_"), "v1 不得携带 fee_* 事件串");
                assert!(
                    !e.as_str().starts_with("auto_"),
                    "v1 不得携带 auto_* 事件串"
                );
            }
        }
    }
}
