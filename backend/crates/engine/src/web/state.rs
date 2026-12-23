//! `AppState`：面板请求面共享依赖（全部 Arc 化；构建于 app.rs 装配层）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::audit::AuditHandle;
use crate::db::DbHandle;
use crate::security::captcha::CaptchaStore;
use crate::security::jwt::JwtIssuer;
use crate::security::lockout::GlobalCaptchaGate;
use crate::security::ratelimit::RateGate;
use crate::security::Clock;
use crate::stats::StatsHandle;

#[derive(Clone)]
pub struct AppState {
    pub db: DbHandle,
    pub audit: AuditHandle,
    pub stats: StatsHandle,
    pub jwt: Arc<JwtIssuer>,
    pub captcha: Arc<CaptchaStore>,
    /// 参数表 #5：登录每 IP 令牌桶。
    pub login_gate: Arc<dyn RateGate>,
    /// 参数表 #13：changepassword 每用户 5/min。
    pub changepw_gate: Arc<dyn RateGate>,
    /// 参数表 #14：配置导入每 IP 5/min。
    pub import_gate: Arc<dyn RateGate>,
    pub clock: Arc<dyn Clock>,
    /// §8.2 日志族数据源：进程日志环形缓冲（web/logs.rs；全构建）。
    /// run=挂接全局 tracing subscriber；测试装配=空环（端点如实返回空尾）。
    pub logs: Arc<crate::web::logs::LogRing>,
    /// 数据目录（run/TestStack 装配解析；`POST /api/config/refresh`
    /// 只重读本目录下的本机文件，§8.2 零远端语义）。
    pub data_dir: Arc<std::path::PathBuf>,
    /// §7.2-④ 登录来源白名单（空=不限）。
    pub login_allow_cidrs: Arc<Vec<ipnet::IpNet>>,
    /// 参数表 #23：全局验证码升级门（滑窗在内存，跨重启无态=可接受：
    /// 重启本身已中断低慢爆破节奏；面板可见态由审计事件流承载）。
    pub global_captcha: Arc<Mutex<GlobalCaptchaGate>>,
    /// §7.3 空闲窗 last_seen[uid]（滑动续期，30min 无请求失效）。
    pub idle_sessions: Arc<Mutex<HashMap<String, i64>>>,
    /// login_denied_by_allowlist 审计去重（ip → 上次审计 ts_ms，§7.2-④「去重聚合」）。
    pub allowlist_audit_dedup: Arc<Mutex<HashMap<String, i64>>>,
    /// lockout_capped 审计去重（用户名 → 上次 ts；§7.2「每小时至多一条」）。
    pub lockout_capped_dedup: Arc<Mutex<HashMap<String, i64>>>,
    /// 实例 uuid（`GET /api/u/i`；每次启动新生成，与原版 u/i 心跳语义一致）。
    pub instance_id: uuid::Uuid,
    /// PORT_SETTINGS 合并视图（rust-config > proxy.toml；§8.5 setting 对象原样回显）。
    pub panel_settings: Arc<Vec<crate::config::legacy::PortSetting>>,
    /// 代理平面 supervisor（M2；None=面板-only 测试装配，热启停退化为 DB-only）。
    pub proxy: Option<Arc<crate::proxy::server::ProxySupervisor>>,
    /// 运行模式（§2.4 判定结果："engine"|"platform"|"bridge"；/api/nexbea/info 输出）。
    pub run_mode: &'static str,
    /// 面板 TLS 有效配置位（panel_settings DB 覆盖 ?? proxy.toml/ENABLE_WEB_TLS
    /// 合并值；= GET /api/web/tls 的 `enabled` 源）。
    pub panel_tls_enabled: bool,
    /// 本进程是否真的正以 TLS 服务（enabled **且** certs 表证书可用）。
    /// 与 `panel_tls_enabled` 分列=如实区分「配置开」与「正在 TLS」——
    /// 开关/证书改动重启生效，`active` 不谎报。
    pub panel_tls_active: bool,
    /// v2 fee 装配句柄（§3；披露/自证/补缴/暂停端点 + 代理平面共享）。
    /// v1 编译单元无本字段（fee 路由面在路由表上不存在=T2 负样本）。
    #[cfg(feature = "v2")]
    pub fee: Option<Arc<crate::fee::FeeAccess>>,
    /// platform 运行态句柄（§4；`/api/nexbea/platform/*` + 公开 `/v1/*` +
    /// auto 通道共享）。仅 platform 构建存在。
    #[cfg(feature = "platform")]
    pub platform: Option<Arc<crate::platform::PlatformRuntime>>,
    /// auto 通道运行态（§5；`/api/nexbea/auto/*` + 监听器生命周期 + 币种表。
    /// mode=platform 时装配；engine/bridge 模式=None）。仅 platform 构建存在。
    #[cfg(feature = "platform")]
    pub auto: Option<Arc<crate::auto::AutoRuntime>>,
    /// 桥运行态（§5.6；`/api/nexbea/bridge/*`。mode=bridge 时装配；
    /// engine/platform 模式=None→路由 404）。仅 v2+ 构建存在。
    #[cfg(feature = "v2")]
    pub bridge: Option<Arc<crate::bridge::BridgeRuntime>>,
    /// TOTP 保管箱（§7.2 #9：master_key=AES-256-GCM 根密钥，proxy.toml
    /// `[secrets]` 首启生成）。None=该实例无 master_key（老配置只读校验态）
    /// ⇒ TOTP 生命周期端点 503 如实报「未配置」，登录路径不受影响
    /// （无已启用用户可解密=不存在二次因子会话）。
    pub totp_vault: Option<Arc<crate::security::totp::TotpVault>>,
}

impl AppState {
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
}
