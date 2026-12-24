//! xtask —— 本地任务（§1.2 / §2.3 / §11）：
//! - `cargo xtask check`     ：fmt + clippy -D warnings × 3 feature + test × 3 feature + xtask 自测
//! - `cargo xtask audit-v1`  ：V1 纯度审计（M1 落地字节门 + 符号可得性门；pdb 符号扫描全量在 M4.6）
//! - `cargo xtask repro`     ：SOURCE_DATE_EPOCH 双构建 sha256 对比（M4.6 完整化）
//! - `cargo xtask package-portable`：装配免部署包 `nexbea-portable/`（§5.6；发布工程化）

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

mod audit_v1;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let task = args.first().map(|s| s.as_str()).unwrap_or("check");
    match task {
        "check" => check(),
        "audit-v1" => audit_v1::run(),
        "audit-purge" => audit_purge(&args[1..]),
        "repro" => repro(),
        "package-portable" => package_portable(),
        other => bail!(
            "未知任务: {other}（可用: check | audit-v1 | audit-purge | repro | package-portable）"
        ),
    }
}

pub fn backend_dir() -> PathBuf {
    // xtask 运行于 workspace 根（cargo xtask 的 cwd）；兜底用 crate 清单相对路径。
    let cwd = std::env::current_dir().expect("cwd");
    if cwd.join("Cargo.toml").is_file() && cwd.join("crates").is_dir() {
        cwd
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .to_path_buf()
    }
}

fn cargo(dir: &Path, args: &[&str]) -> Result<()> {
    println!("$ cargo {}", args.join(" "));
    let status = Command::new(env!("CARGO"))
        .current_dir(dir)
        .args(args)
        .status()
        .context("启动 cargo 失败")?;
    if !status.success() {
        bail!("cargo {} 失败（exit {:?}）", args.join(" "), status.code());
    }
    Ok(())
}

/// M1.1 验收：`cargo xtask check` = fmt + clippy -D warnings + test（三 feature 轨道）。
fn check() -> Result<()> {
    let dir = backend_dir();
    let started = std::time::Instant::now();

    cargo(&dir, &["fmt", "--all", "--", "--check"])?;

    // clippy：v1 / v2 / platform 三条轨道 × engine（M4.7 起 default 清空，
    // 轨道一律显式点名）；xtask 自身单独轨道。
    cargo(
        &dir,
        &[
            "clippy",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "v1",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    cargo(
        &dir,
        &[
            "clippy",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "v2",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    cargo(
        &dir,
        &[
            "clippy",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "platform",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    cargo(
        &dir,
        &[
            "clippy",
            "-p",
            "xtask",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;

    // test 三轨道（§10：xtask check = cargo test v1/v2/platform 全量；
    // M4.7 起 default 清空，v1 轨道同样显式 --no-default-features --features v1）
    cargo(
        &dir,
        &[
            "test",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "v1",
        ],
    )?;
    cargo(
        &dir,
        &[
            "test",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "v2",
        ],
    )?;
    cargo(
        &dir,
        &[
            "test",
            "-p",
            "engine",
            "--no-default-features",
            "--features",
            "platform",
        ],
    )?;
    cargo(&dir, &["test", "-p", "xtask"])?;

    println!("xtask check 全绿，用时 {:.1?}", started.elapsed());
    Ok(())
}

/// `cargo xtask audit-purge [nexbea CLI 透传参数…]`：审计 180d 到期清理
/// （§6.2-V9）。**实体在 engine**（`nexbea audit-purge`，同一 open+migrate+留痕
/// 路径）——xtask 只做定位与转发，杜绝清理 SQL 的第二真相源。
fn audit_purge(extra: &[String]) -> Result<()> {
    let dir = backend_dir();
    println!(
        "$ cargo run --quiet --no-default-features --features v1 --bin nexbea -- audit-purge {}",
        extra.join(" ")
    );
    let status = Command::new(env!("CARGO"))
        .current_dir(&dir)
        .args([
            "run",
            "--quiet",
            "--no-default-features",
            "--features",
            "v1",
            "--bin",
            "nexbea",
            "--",
            "audit-purge",
        ])
        .args(extra)
        .status()?;
    if !status.success() {
        bail!("audit-purge 失败（exit {:?}）", status.code());
    }
    Ok(())
}

fn repro() -> Result<()> {
    // M4.6 完整实现（SOURCE_DATE_EPOCH + 双构建 sha256 相等 + rust-embed deterministic）。
    // M1：先固化流程面 —— 构建两次（M4.7 起轨道显式：v1 发行轨），比较 nexbea exe 哈希。
    let dir = backend_dir();
    std::env::set_var("SOURCE_DATE_EPOCH", "1735689600"); // 2025-01-01T00:00:00Z 固定值
    cargo(
        &dir,
        &[
            "build",
            "--release",
            "--no-default-features",
            "--features",
            "v1",
        ],
    )?;
    let exe = dir.join("target/release/nexbea.exe");
    if !exe.is_file() {
        bail!("未找到发行产物 {exe:?}（非 Windows 宿主请调整文件名）");
    }
    let h1 = sha256_file(&exe)?;
    // 强制第二次为**真重编译**（2026-12-23 M4.6 复核发现）：`cargo clean -p engine`
    // 在本机工具链布局下未清全 engine 的 rlib/fingerprint，第二次构建退化为
    // 仅重链接 ⇒ 旧实现验证的是链接确定性而非编译确定性。改为逐字节重写
    // lib.rs（内容零变化、mtime 更新）+ 删除产物 exe ⇒ cargo 必须重新 codegen
    // engine lib 并重新链接。链接期确定性由 `.cargo/config.toml` 的
    // `-Clink-arg=-Brepro`（cfg(windows)）保证：MSVC 链接器可复现模式
    // （TimeDateStamp=内容哈希、PDB GUID=确定性派生）——否则 debug=1 的
    // PE 每次链接随机化 24 字节（实测 2 次全量编译 diff 恰为
    // PE 时间戳 2B + 三处 CodeView 字段 6B + PDB GUID 16B）。
    std::fs::remove_file(&exe).ok();
    let librs = dir.join("crates/engine/src/lib.rs");
    let bytes = std::fs::read(&librs)?;
    std::fs::write(&librs, &bytes)?;
    cargo(
        &dir,
        &[
            "build",
            "--release",
            "--no-default-features",
            "--features",
            "v1",
        ],
    )?;
    let h2 = sha256_file(&exe)?;
    if h1 != h2 {
        bail!("repro 失败: 两次构建哈希不一致 {h1} != {h2}");
    }
    println!("repro ok: sha256={h1}");
    Ok(())
}

/// `cargo xtask package-portable`（§5.6 免部署 EXE 桥；任务「免部署版打包」）：
/// v2 轨道 release 构建 → 装配 `nexbea-portable/`（exe + 预置 proxy.toml +
/// 启动说明 + VERSION + SHA256SUMS）。前置：`npm run build:v2` 已产出
/// frontend/dist-v2（rust-embed 编译期输入，本任务不代理跑 npm）。
/// 模板单一真相源 = `release/portable/`（随仓库审计），产物目录不入库。
fn package_portable() -> Result<()> {
    let dir = backend_dir();
    let repo = dir
        .parent()
        .context("backend/ 必须位于仓库根内（package-portable 以仓库根定位模板与产物目录）")?
        .to_path_buf();
    let spa = repo.join("frontend").join("dist-v2").join("index.html");
    if !spa.is_file() {
        bail!(
            "缺前端产物 {}——先在 nexbea/frontend 执行 npm run build:v2（v2 exe 内嵌输入）",
            spa.display()
        );
    }
    cargo(
        &dir,
        &[
            "build",
            "--release",
            "--no-default-features",
            "--features",
            "v2",
        ],
    )?;
    let exe_name = if cfg!(windows) {
        "nexbea.exe"
    } else {
        "nexbea"
    };
    let exe = dir.join("target").join("release").join(exe_name);
    if !exe.is_file() {
        bail!("未找到发行产物 {exe:?}");
    }
    let out = repo.join("nexbea-portable");
    std::fs::create_dir_all(&out)?;
    let templates = repo.join("release").join("portable");
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    std::fs::copy(&exe, out.join(exe_name))?;
    files.push((exe_name.into(), out.join(exe_name)));
    for name in ["proxy.toml", "启动说明.md"] {
        let src = templates.join(name);
        if !src.is_file() {
            bail!("打包模板缺失: {}", src.display());
        }
        std::fs::copy(&src, out.join(name))?;
        files.push((name.into(), out.join(name)));
    }
    std::fs::write(
        out.join("VERSION"),
        format!("{}\n", env!("CARGO_PKG_VERSION")),
    )?;
    files.push(("VERSION".into(), out.join("VERSION")));
    let mut sums = String::new();
    for (name, path) in &files {
        sums.push_str(&format!("{}  {}\n", sha256_file(path)?, name));
    }
    std::fs::write(out.join("SHA256SUMS.txt"), sums)?;
    println!(
        "package-portable ok: {}（exe {} 字节，sha256={}）",
        out.display(),
        exe.metadata()?.len(),
        sha256_file(&exe)?
    );
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(hex(&h.finalize()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
