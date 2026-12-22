//! stratum 代理平面（§7.5 / 蓝本 §2，M2 落地）。
//!
//! - [`frame`]：stratum 行编解码（4096B 行闸）；
//! - [`connection`]：Tcp/Tls 行级抽象（原版三通道砍掉 KENC，蓝本 §6.6）；
//! - [`server`]：accept + bans/令牌桶/并发双闸 + 每端口 supervisor（热启停）；
//! - [`worker`]：会话状态机 `Init→Handshake→Authorized→Working→UpLost→Closing`
//!   （§7.5），**每下游会话 1:1 专属上游连接**（§7.5.1/D21），主备切换
//!   connect_mode2 语义（docs §B4），无效份额本地拒收（默认关，开启即计数
//!   可见 + 标准回执，蓝本 §6.3 无静默红线）；
//! - [`util`]：h-not-zero / low difficulty share 本地校验（M5 接币种解析器）。
//!
//! 运行期裁决（§6.2-V5）：protocol=3 端口不启动——app 装配层跳过 + error 文案 +
//! `port_unsupported_protocol` 审计（bootstrap 已裁决，start 路由二次拦截）。

pub mod connection;
pub mod frame;
pub mod server;
pub mod util;
pub mod worker;

use std::sync::Arc;

use crate::audit::AuditHandle;
use crate::db::DbHandle;
use crate::stats::StatsHandle;

/// 一个已启动监听端口的会话装配输入（从 `servers` 行 + `[proxy]` 段合成）。
#[derive(Clone)]
pub struct PortSpec {
    pub server_id: Arc<str>,
    pub port: u16,
    /// 下游监听协议：0=tcp 1=tls（值域 §6.2-V5；3 不启动）。
    pub protocol: i32,
    pub limit_connections: u32,
    pub pool_primary: String,
    pub primary_tls: bool,
    pub pool_backup: Option<String>,
    pub backup_tls: bool,
    /// 无效份额本地拦截开关（默认关，蓝本 §5.3；开启 ⇒ 拒收计数面板可见）。
    pub reject_invalid_shares: bool,
    /// `low difficulty share` dialect opt-in（默认关；见 [`util`] 模块头红线）。
    pub low_diff_check: bool,
}

/// 代理平面共享依赖（Arc 化，accept 循环逐会话 clone Arc）。
pub struct ProxyDeps {
    pub db: DbHandle,
    pub audit: AuditHandle,
    pub stats: StatsHandle,
    /// 池侧 TLS 客户端（验证常开；根库=webpki-roots+追加 CA）。
    pub tls_client: Arc<rustls::ClientConfig>,
    pub cfg: Arc<crate::config::proxy_toml::ProxySection>,
    /// v2 fee 装配句柄（§3；None=未启用抽水面 ⇒ 会话级 ShareRouter 永不构造，
    /// INV-1/T4/T10 短路自证）。v1 编译单元无本字段（§2.2 代码级隔离）。
    #[cfg(feature = "v2")]
    pub fee: Option<Arc<crate::fee::FeeAccess>>,
    /// 告警出站句柄（M4.8 webhook；全构建——掉线通知不是抽水面）。
    /// disabled() 句柄=零出站（测试/未装配面）。
    pub notify: Arc<crate::notify::NotifyHandle>,
}
