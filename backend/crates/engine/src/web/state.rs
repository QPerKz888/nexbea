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
    /// 面板 TLS 配置位（proxy.toml/ENABLE_WEB_TLS 合并值；M4.8 前监听器未实装，
    /// GET /api/web/tls 如实输出 enabled+active=false）。
    pub panel_tls_enabled: bool,
}

impl AppState {
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
}
