//! xtask —— 本地任务（§1.2 / §2.3 / §11）：
//! - `cargo xtask check`     ：fmt + clippy -D warnings × 3 feature + test × 3 feature + xtask 自测
//! - `cargo xtask audit-v1`  ：V1 纯度审计（M1 落地字节门 + 符号可得性门；pdb 符号扫描全量在 M4.6）
//! - `cargo xtask repro`     ：SOURCE_DATE_EPOCH 双构建 sha256 对比（M4.6 完整化）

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
        "repro" => repro(),
        other => bail!("未知任务: {other}（可用: check | audit-v1 | repro）"),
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

    // clippy：v1（default）/ v2 / platform 三条轨道 × engine；xtask 自身单独轨道。
    cargo(
        &dir,
        &[
            "clippy",
            "-p",
            "engine",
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

    // test 三轨道（§10：xtask check = cargo test v1/v2/platform 全量）
    cargo(&dir, &["test", "-p", "engine"])?;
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

fn repro() -> Result<()> {
    // M4.6 完整实现（SOURCE_DATE_EPOCH + 双构建 sha256 相等 + rust-embed deterministic）。
    // M1：先固化流程面 —— 构建两次（默认 v1），比较 nexbea exe 哈希。
    let dir = backend_dir();
    std::env::set_var("SOURCE_DATE_EPOCH", "1735689600"); // 2025-01-01T00:00:00Z 固定值
    cargo(&dir, &["build", "--release"])?;
    let exe = dir.join("target/release/nexbea.exe");
    if !exe.is_file() {
        bail!("未找到发行产物 {exe:?}（非 Windows 宿主请调整文件名）");
    }
    let h1 = sha256_file(&exe)?;
    cargo(&dir, &["clean", "-p", "engine"])?;
    cargo(&dir, &["build", "--release"])?;
    let h2 = sha256_file(&exe)?;
    if h1 != h2 {
        bail!("repro 失败: 两次构建哈希不一致 {h1} != {h2}");
    }
    println!("repro ok: sha256={h1}");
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
