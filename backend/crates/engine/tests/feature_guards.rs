//! M1.2 验收：`cargo test test_v1_v2_conflict_guard` + feature 轨道静态断言。
//!
//! v1×v2 互斥由 lib.rs 的 `compile_error!` 强制；单测无法在合法构建内直接触发，
//! 以子进程 `cargo check --features v1,v2` 断言其**必然编译失败**且报出约定文案。
//! 使用独立 target 目录避免与外层构建锁互踩。

use std::process::Command;

fn cargo_cmd() -> Command {
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(env!("CARGO_MANIFEST_DIR"));
    c
}

#[test]
fn test_v1_v2_conflict_guard() {
    let out = cargo_cmd()
        .args([
            "check",
            "--no-default-features",
            "--features",
            "v1,v2",
            "--message-format=short",
        ])
        .output()
        .expect("启动 cargo check 失败");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "v1+v2 混合构建必须失败（薛定谔的 v1 禁止存在）"
    );
    assert!(
        stderr.contains("v1 与 v2 互斥"),
        "compile_error 文案缺失，stderr 尾部: {}",
        stderr.chars().rev().take(600).collect::<String>()
    );
}

#[test]
fn test_v1_platform_conflict_guard() {
    let out = cargo_cmd()
        .args([
            "check",
            "--no-default-features",
            "--features",
            "v1,platform",
            "--message-format=short",
        ])
        .output()
        .expect("启动 cargo check 失败");
    assert!(
        !out.status.success(),
        "v1+platform 混合构建必须失败（platform 蕴含 v2）"
    );
}

#[test]
fn test_no_feature_build_fails() {
    let out = cargo_cmd()
        .args(["check", "--no-default-features", "--message-format=short"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "空 feature 组合必须失败（必须恰好一条发行轨道）"
    );
}

/// M4.7：default 已清空（cargo `--features` 只增不减，任何 default 都会被
/// `--features v2` 这类命令行隐式混入）——不点名轨道的裸构建必须失败，
/// 零抽水审计构建永不出自隐式默认。
#[test]
fn test_default_build_selects_no_track() {
    let out = cargo_cmd()
        .args(["check", "--message-format=short"])
        .output()
        .expect("启动 cargo check 失败");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "裸 cargo check（不点名轨道）必须失败：轨道须显式 v1/v2/platform 之一"
    );
    assert!(
        stderr.contains("必须启用且仅启用"),
        "compile_error 文案缺失，stderr 尾部: {}",
        stderr.chars().rev().take(600).collect::<String>()
    );
}

#[cfg(feature = "platform")]
#[test]
fn platform_build_implies_v2_module_presence() {
    // 编译期静态断言：platform 构建里 v2 语义（fee/bridge）与 platform/auto 模块必须同驻
    // （platform = ["v2"] 蕴含关系由 Cargo 保证，这里以类型引用证明可见性）。
    // platform ⇒ v2 的蕴含由 Cargo feature 图保证（platform = ["v2"]）；
    // 类型引用在编译期证明两域模块同驻。
    let _ = std::any::type_name::<nexbea::models::auto::RouteState>();
    let _ = std::any::type_name::<nexbea::models::fee::Rates>();
    let _ = nexbea::audit::EventType::AutoFailover.as_str();
    let _ = nexbea::audit::EventType::FeeConfigChange.as_str();
}

#[cfg(all(feature = "v2", not(feature = "platform")))]
#[test]
fn v2_build_sees_fee_but_not_platform_or_auto() {
    // v2（非 platform）轨道：fee 类型可见即证明 §2.2 隔离生效；
    // auto/platform 模块在本 cfg 下不存在——同文件引用它们会直接编译失败。
    let _ = std::any::type_name::<nexbea::models::fee::Rates>();
    let _ = nexbea::audit::EventType::FeeConfigChange.as_str();
}

#[test]
fn build_feature_label_matches_track() {
    let expected = if cfg!(feature = "platform") {
        "platform"
    } else if cfg!(feature = "v2") {
        "v2"
    } else {
        "v1"
    };
    assert_eq!(nexbea::BUILD_FEATURE, expected);
}

#[test]
fn run_mode_validation_against_build() {
    use nexbea::RunMode;
    assert!(RunMode::Engine.validate_against_build().is_ok());
    let plat = RunMode::Platform.validate_against_build();
    let bridge = RunMode::Bridge.validate_against_build();
    if cfg!(feature = "platform") {
        assert!(plat.is_ok());
        assert!(bridge.is_ok(), "platform 蕴含 v2 ⇒ bridge 合法");
    } else if cfg!(feature = "v2") {
        assert!(plat.is_err(), "v2 构建不得以 platform 模式运行（不降级）");
        assert!(bridge.is_ok());
    } else {
        assert!(plat.is_err());
        assert!(bridge.is_err());
    }
}
