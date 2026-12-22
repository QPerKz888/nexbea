//! Nexbea engine —— 单一核心 crate（lib），代理 + 面板 + 平台运营模式。
//!
//! 规格 §1.2 / §2：三种发行角色共用这一个编译单元，能力面由 cargo feature 决定
//! （M4.7 起 default 清空，轨道必须显式点名，见 §2.1）：
//! - `v1`：零抽水审计构建（`--no-default-features --features v1`），`fee/ bridge/ platform/ auto/` 目录整体不进编译单元；
//! - `v2`：抽水（显式 fee 钱包）+ 开发费客户端 + bridge 角色；
//! - `platform`：v2 全部 + 平台运营（费率托管下发 + 台账 + 自动通道服务端）。

// —————————————————————————————— feature 互斥守卫（§2.1） ——————————————————————————————
#[cfg(all(feature = "v1", feature = "v2"))]
compile_error!(
    "v1 与 v2 互斥：v1 为零抽水审计构建，请用 --no-default-features --features v2 单独构建"
);

#[cfg(all(feature = "v1", feature = "platform"))]
compile_error!("v1 与 platform 互斥：platform 蕴含 v2，请用 --no-default-features --features platform 单独构建");

// 必须恰好选中一个发行轨道（M4.7 起 default 清空：防止空 feature 组合产出
// 无人审计的构建；轨道一律显式点名，审计构建 = --no-default-features --features v1）。
#[cfg(not(any(feature = "v1", feature = "v2", feature = "platform")))]
compile_error!("必须启用且仅启用 v1 / v2 / platform 之一（--features v1|v2|platform 显式点名轨道；零抽水审计构建 = --no-default-features --features v1）");

// —————————————————————————————— 模块树（§1.2 / §2.2） ——————————————————————————————
pub mod app;
pub mod audit;
pub mod config;
pub mod db;
pub mod http;
pub mod models;
pub mod notify;
pub mod proxy;
pub mod security;
pub mod stats;
pub mod web;

// —— 以下目录按 §2.2 以 cfg 整体隔离；v1 编译单元内不存在 nexbea::fee:: 等模块路径串 ——
#[cfg(feature = "platform")]
pub mod auto;
#[cfg(feature = "v2")]
pub mod bridge;
#[cfg(any(feature = "v2", feature = "platform"))]
pub mod fee;
#[cfg(feature = "platform")]
pub mod platform;

/// 构建轨道标签（审计 build_feature 字段与状态端点使用）。
pub const BUILD_FEATURE: &str = if cfg!(feature = "platform") {
    "platform"
} else if cfg!(feature = "v2") {
    "v2"
} else {
    "v1"
};

/// 运行模式（§2.4）：同一二进制内的 mode 判定，不满足 feature 要求则启动报错退出（不降级）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Engine,
    Platform,
    Bridge,
}

impl RunMode {
    /// 校验模式与编译 feature 的匹配（§2.4：不满足 → Err，禁止降级运行）。
    pub fn validate_against_build(self) -> Result<(), String> {
        match self {
            RunMode::Engine => Ok(()),
            RunMode::Platform if cfg!(feature = "platform") => Ok(()),
            RunMode::Platform => Err(
                "mode=platform 需要 platform 构建（--no-default-features --features platform）"
                    .into(),
            ),
            RunMode::Bridge if cfg!(feature = "v2") => Ok(()),
            RunMode::Bridge => {
                Err("mode=bridge 需要 v2 构建（--no-default-features --features v2）".into())
            }
        }
    }
}

/// 库级入口（§1.5）：三种 mode 共用，按 cfg.mode 分派。M1 实现 Engine 模式的
/// 面板+DB+认证平面；代理平面 M2 接入。
pub fn run(cfg: crate::config::LoadedConfig) -> anyhow::Result<()> {
    crate::app::run(cfg)
}
