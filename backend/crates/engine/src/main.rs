//! CLI 入口（§1.2 main.rs：run / reset-password / lock / audit-export / check-config；
//! bridge 子命令仅 v2 构建有实义，模式校验在 lib::RunMode::validate_against_build）。

// 包名 engine，lib 名 nexbea（§1.2 bin 目标）：CLI 代码统一按 `engine::` 路径书写。
use nexbea as engine;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "nexbea",
    version,
    about = "Nexbea — stratum proxy + panel (single binary, feature-gated editions)"
)]
struct Cli {
    /// 数据目录（默认=程序目录；等价 --data-dir 全局参数）。
    #[arg(long, global = true, default_value = ".")]
    data_dir: PathBuf,

    /// 只加载并校验配置/迁移/导入，打印导入统计后退出（M1.4 验收形态）。
    #[arg(long)]
    check_config: bool,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// 运行面板（默认子命令；代理平面 M2 起随进程启动）
    Run,
    /// 桥模式（v2 feature，§5.6）：免部署 EXE 桥 = 矿机 LAN 口 ⇄ 官方 auto wss
    Bridge {
        /// 首启向导（默认端口组/防火墙/矿机示例 → bridge.toml）
        #[arg(long)]
        wizard: bool,
        /// 配合 --wizard：非交互冒烟（只用默认值，不落盘不改防火墙）
        #[arg(long)]
        dry_run: bool,
    },
    /// 重设随机口令 + 清零锁定 + token_epoch+1（§7.1；critical 审计）
    ResetPassword {
        #[arg(long)]
        username: Option<String>,
    },
    /// 永久锁定账号（仅本机管理员可达的显式操作，§7.2/D17）
    Lock {
        #[arg(long)]
        username: Option<String>,
    },
    /// 导出审计 CSV（UTF-8 BOM；§8.3 导出面的 CLI 形态）
    AuditExport {
        #[arg(long, default_value = "audit-export.csv")]
        out: PathBuf,
    },
    /// 审计到期清理（§6.2-V9/参数表 #21：保留 ≥180 天；RENAME+重建路径，
    /// 全程在新表落 audit_purge critical 留痕。xtask audit-purge 的实体）
    AuditPurge {
        #[arg(long, default_value_t = 180)]
        retention_days: i64,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    engine::app::init_tracing();

    if cli.check_config {
        let report = engine::app::check_config(&cli.data_dir)?;
        // 验收行（M1.4：导入端口数=8）
        println!(
            "check-config ok: imported_ports={} imported_wallets={} panel_port={} web_tls={} dropped_remote_keys=[{}] protocol3_not_startable={:?}",
            report.imported_ports,
            report.imported_wallets,
            report.panel_port,
            report.web_tls,
            report.dropped_remote_keys.join(","),
            report.ports_not_startable,
        );
        return Ok(());
    }

    match cli.cmd {
        None | Some(Cmd::Run) => {
            let cfg = engine::config::LoadedConfig::load(
                &cli.data_dir,
                engine::config::LoadPurpose::Run,
            )?;
            engine::run(cfg)
        }
        Some(Cmd::Bridge {
            wizard: _wizard,
            dry_run: _dry_run,
        }) => {
            // §2.4：bridge 模式要求 v2 feature，不满足 → 报错退出不降级。
            engine::RunMode::Bridge
                .validate_against_build()
                .map_err(anyhow::Error::msg)?;
            #[cfg(feature = "v2")]
            {
                let (wizard, dry_run) = (_wizard, _dry_run);
                if wizard {
                    return engine::bridge::wizard::run(&cli.data_dir, dry_run);
                }
                let mut cfg = engine::config::LoadedConfig::load(
                    &cli.data_dir,
                    engine::config::LoadPurpose::Run,
                )?;
                // CLI 子命令优先于 [mode]（§2.4：--mode/子命令 > 配置文件）
                cfg.proxy.mode = Some(engine::config::proxy_toml::ModeSection {
                    name: "bridge".into(),
                });
                engine::run(cfg)
            }
            #[cfg(not(feature = "v2"))]
            anyhow::bail!("本构建无桥面"); // validate_against_build 已拦截，理论不可达
        }
        Some(Cmd::ResetPassword { username }) => reset_password(&cli.data_dir, username.as_deref()),
        Some(Cmd::Lock { username }) => lock_account(&cli.data_dir, username.as_deref()),
        Some(Cmd::AuditExport { out }) => audit_export(&cli.data_dir, &out),
        Some(Cmd::AuditPurge { retention_days }) => {
            let mut conn = open_migrated(&cli.data_dir)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_millis() as i64;
            let r = engine::audit::purge::purge(&mut conn, retention_days, now)?;
            println!(
                "audit-purge ok: 保留 {} 行 / 清除 {} 行（cutoff={}ms, 退场表={}）；留痕已写入新表",
                r.kept, r.purged, r.cutoff_ms, r.retired_table
            );
            Ok(())
        }
    }
}

fn open_migrated(data_dir: &std::path::Path) -> Result<rusqlite::Connection> {
    let mut conn = engine::db::open(data_dir)?;
    engine::db::migrate::run(&mut conn)?;
    Ok(conn)
}

fn resolve_user(
    conn: &rusqlite::Connection,
    username: Option<&str>,
) -> Result<engine::models::user::NexUser> {
    use engine::db::query::users as q;
    let u = match username {
        Some(name) => q::find_by_username(conn, name)?,
        None => {
            // 本期单管理员：缺省取最早创建行
            conn.query_row(
                "SELECT id,username,password_hash,role,token_epoch,totp_enabled,totp_secret_enc,totp_failed_streak,recovery_codes,must_change_password,failed_count,window_started_at_ms,lock_generation,locked_until_ms,created_at,updated_at FROM nexbea_users ORDER BY created_at ASC, rowid ASC LIMIT 1",
                [],
                |r| Ok(engine::models::user::NexUser {
                    id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?, role: r.get(3)?,
                    token_epoch: r.get(4)?, totp_enabled: r.get::<_, Option<i32>>(5)?.unwrap_or(0),
                    totp_secret_enc: r.get(6)?, totp_failed_streak: r.get(7)?, recovery_codes: r.get(8)?,
                    must_change_password: r.get(9)?, failed_count: r.get(10)?, window_started_at_ms: r.get(11)?,
                    lock_generation: r.get(12)?, locked_until_ms: r.get(13)?,
                    created_at: r.get(14)?, updated_at: r.get(15)?,
                }),
            )
            .ok()
        }
    }
    .ok_or_else(|| anyhow::anyhow!("账号不存在 / 无管理员账号"))?;
    Ok(u)
}

fn reset_password(data_dir: &std::path::Path, username: Option<&str>) -> Result<()> {
    let mut conn = open_migrated(data_dir)?;
    let user = resolve_user(&conn, username)?;
    let password = engine::security::argon::random_password();
    let hash = engine::security::argon::hash_password(&password)?;
    engine::db::query::users::cli_reset_password(&mut conn, &user.id, &hash)?;
    engine::db::query::users::bump_token_epoch(&mut conn, &user.id)?;
    let mut e = engine::audit::AuditEvent::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as i64,
        uuid::Uuid::now_v7().to_string(),
        engine::audit::EventType::CliResetPassword,
        engine::audit::ResultKind::Success,
    );
    e.actor_id = Some(user.id.clone());
    e.actor_name = Some(user.username.clone());
    e.reason = Some("cli".into());
    engine::audit::insert_sync(&mut conn, &e)?;
    // 只打印一次（§7.1）
    println!(
        "口令已重置, 账号/密码: {}/{}  ← 仅此一次显示，登录后必须修改",
        user.username, password
    );
    Ok(())
}

fn lock_account(data_dir: &std::path::Path, username: Option<&str>) -> Result<()> {
    let mut conn = open_migrated(data_dir)?;
    let user = resolve_user(&conn, username)?;
    engine::db::query::users::set_permanent_lock(&mut conn, &user.id)?;
    let mut e = engine::audit::AuditEvent::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as i64,
        uuid::Uuid::now_v7().to_string(),
        engine::audit::EventType::LockoutCreated,
        engine::audit::ResultKind::Success,
    );
    e.actor_id = Some(user.id.clone());
    e.actor_name = Some(user.username.clone());
    e.diff_after = Some(serde_json::json!({ "via": "cli", "permanent": true }).to_string());
    engine::audit::insert_sync(&mut conn, &e)?;
    println!(
        "账号 {} 已永久锁定（解锁走 reset-password 或面板操作）",
        user.username
    );
    Ok(())
}

fn audit_export(data_dir: &std::path::Path, out: &std::path::Path) -> Result<()> {
    use engine::audit::export::{row_to_csv, BOM, CSV_HEADER};
    use engine::models::audit::AuditRow;
    let conn = open_migrated(data_dir)?;
    let mut stmt = conn.prepare(
        "SELECT id,ts_ms,interaction_id,actor_id,actor_name,source_ip,source_port,user_agent,event_type,target_type,target_id,diff_before,diff_after,result,reason,http_status,severity,build_feature,app_name,app_version,code_location FROM audit_log ORDER BY id ASC",
    )?;
    let mut file = std::io::BufWriter::new(std::fs::File::create(out)?);
    use std::io::Write as _;
    writeln!(file, "{BOM}{CSV_HEADER}")?;
    let mut n = 0usize;
    for row in stmt.query_map([], |r| {
        Ok(AuditRow {
            id: r.get(0)?,
            ts_ms: r.get(1)?,
            interaction_id: r.get(2)?,
            actor_id: r.get(3)?,
            actor_name: r.get(4)?,
            source_ip: r.get(5)?,
            source_port: r.get(6)?,
            user_agent: r.get(7)?,
            event_type: r.get(8)?,
            target_type: r.get(9)?,
            target_id: r.get(10)?,
            diff_before: r.get(11)?,
            diff_after: r.get(12)?,
            result: r.get(13)?,
            reason: r.get(14)?,
            http_status: r.get(15)?,
            severity: r.get(16)?,
            build_feature: r.get(17)?,
            app_name: r.get(18)?,
            app_version: r.get(19)?,
            code_location: r.get(20)?,
        })
    })? {
        writeln!(file, "{}", row_to_csv(&row?))?;
        n += 1;
    }
    file.flush()?;
    println!("审计导出: {} 行 → {}", n, out.display());
    Ok(())
}
