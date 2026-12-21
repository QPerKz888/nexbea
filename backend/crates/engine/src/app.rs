//! 启动编排（§1.5 `config→db→security→panel→proxy→scheduler`；M1 = 面板+认证平面，
//! proxy/scheduler 平面 M2 接入）。

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};

use crate::audit::{self, AuditEvent, AuditHandle, EventType, ResultKind};
use crate::config::{legacy, ConfigAudit, LoadPurpose, LoadedConfig};
use crate::db::{self, DbHandle};
use crate::models::server::PROTOCOL3_ERROR;
use crate::security::argon;
use crate::security::captcha::CaptchaStore;
use crate::security::jwt::JwtIssuer;
use crate::security::lockout::GlobalCaptchaGate;
use crate::security::ratelimit::{GovernorGate, ManualRateGate, RateGate};
use crate::security::{Clock as _, SystemClock, TestClock};
use crate::stats::{StatsHandle, StatsStore};
use crate::web::{self, state::AppState};

/// CLI `check-config` 的报告（M1.4 验收：exit 0 + imported_ports=8 + REMOTE 审计）。
pub fn check_config(data_dir: &Path) -> Result<crate::config::CheckConfigReport> {
    let cfg = LoadedConfig::load(data_dir, LoadPurpose::CheckConfig)?;
    std::fs::create_dir_all(data_dir)?;
    let mut conn = db::open(data_dir)?;
    db::migrate::run(&mut conn)?;

    // 配置审计直接落库（CLI 无 worker 上下文；§1.4 remote_channel_dropped）
    for ev in cfg.audit_events() {
        let e = config_audit_event(&ev);
        audit::insert_sync(&mut conn, &e).with_context(|| "写入配置审计失败")?;
    }

    let mut imported_ports = 0usize;
    if let Some(rows) = &cfg.port_import {
        let total = rows.len();
        let report = db::query::servers::upsert_servers(&mut conn, rows)?;
        imported_ports = if report.imported == total {
            total
        } else {
            report.imported
        };
        if !report.skipped_port_conflict.is_empty() {
            tracing::warn!(
                "port-config 导入跳过端口冲突行: {:?}",
                report.skipped_port_conflict
            );
        }
    }
    let mut imported_wallets = 0usize;
    if let Some(wallets) = &cfg.wallet_import {
        let plan = legacy::plan_wallet_import(wallets);
        for w in &plan.rows {
            db::query::wallets::upsert_wallet(&mut conn, w)?;
        }
        for (m, d) in &plan.notes {
            db::query::wallets::insert_migration_note(&mut conn, m, d)?;
        }
        imported_wallets = plan.rows.len();
    }

    let servers = db::query::servers::list_servers(&conn)?;
    let ports_not_startable = servers
        .iter()
        .filter(|s| s.is_nginx_tunnel())
        .map(|s| s.port)
        .collect();

    Ok(crate::config::CheckConfigReport {
        data_dir: data_dir.display().to_string(),
        imported_ports,
        imported_wallets,
        panel_port: cfg.legacy.start_port.unwrap_or(cfg.proxy.panel.start_port),
        web_tls: cfg.legacy.enable_web_tls || cfg.proxy.panel.enable_tls,
        dropped_remote_keys: cfg.dropped_remote_keys.clone(),
        ports_not_startable,
    })
}

fn config_audit_event(ev: &ConfigAudit) -> AuditEvent {
    match ev {
        ConfigAudit::RemoteChannelDropped { keys } => {
            let mut e = AuditEvent::new(
                now_ms(),
                uuid::Uuid::now_v7().to_string(),
                EventType::RemoteChannelDropped,
                ResultKind::Success,
            );
            e.reason = Some(format!(
                "ignored without any outbound request: {}",
                keys.join(",")
            ));
            e.diff_after = Some(crate::audit::diff::redacted_json(&serde_json::json!({
                "dropped_keys": keys, "outbound": 0
            })));
            e
        }
        ConfigAudit::SectionIgnored { section } => {
            let mut e = AuditEvent::new(
                now_ms(),
                uuid::Uuid::now_v7().to_string(),
                EventType::ConfigRefresh,
                ResultKind::Denied,
            );
            e.reason = Some(format!(
                "section [{section}] ignored in build {}",
                crate::BUILD_FEATURE
            ));
            e.severity = crate::audit::Severity::Low;
            e
        }
    }
}

/// 装配 + 运行面板（Engine 模式；阻塞至进程退出）。
pub fn run(cfg: LoadedConfig) -> Result<()> {
    cfg.run_mode()?
        .validate_against_build()
        .map_err(anyhow::Error::msg)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_async(cfg))
}

impl LoadedConfig {
    /// `[mode]` / 默认 = Engine（§2.4）。
    pub fn run_mode(&self) -> Result<crate::RunMode> {
        match self.proxy.mode.as_ref().map(|m| m.name.as_str()) {
            None | Some("engine") => Ok(crate::RunMode::Engine),
            Some("platform") => Ok(crate::RunMode::Platform),
            Some("bridge") => Ok(crate::RunMode::Bridge),
            Some(other) => anyhow::bail!("未知 mode: {other}"),
        }
    }
}

async fn run_async(cfg: LoadedConfig) -> Result<()> {
    init_tracing();
    crate::proxy::connection::ensure_crypto_provider();
    std::fs::create_dir_all(&cfg.data_dir)?;

    // —— 1. db：打开 + 迁移（refinery V1–V17）——
    let mut conn = db::open(&cfg.data_dir)?;
    db::migrate::run(&mut conn)?;
    let db = db::spawn_worker(conn);

    // —— 2. 审计通道 ——
    let (audit_handle, rx) = audit::channel();
    audit::spawn_writer(rx, db.clone());

    // 配置审计事件（remote_channel_dropped / 段忽略）
    for ev in cfg.audit_events() {
        let mut e = config_audit_event(&ev);
        e.ts_ms = now_ms();
        audit_handle.emit(e);
    }

    // —— 3. 首启编排 ——
    bootstrap(&db, &audit_handle, &cfg).await?;

    // —— 4. security 装配 ——
    let clock: Arc<dyn crate::security::Clock> = Arc::new(SystemClock);
    let jwt_secret = cfg
        .proxy
        .secrets
        .jwt_secret
        .clone()
        .context("jwt_secret 缺失（首启应已生成）")?;
    let secret_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &jwt_secret)?;
    let stats = StatsHandle(StatsStore::new());

    // —— 4b. 代理平面依赖（M2）——
    let proxy_section = Arc::new(cfg.proxy.proxy.clone());
    let extra_ca = load_extra_ca(&cfg.data_dir, proxy_section.tls_ca_pem.as_deref())?;
    let tls_client = crate::proxy::connection::pool_client_config(extra_ca.as_deref())?;
    let proxy_deps = Arc::new(crate::proxy::ProxyDeps {
        db: db.clone(),
        audit: audit_handle.clone(),
        stats: stats.clone(),
        tls_client,
        cfg: proxy_section.clone(),
    });
    let supervisor = crate::proxy::server::ProxySupervisor::new(proxy_deps);

    let state = AppState {
        db: db.clone(),
        audit: audit_handle.clone(),
        stats: stats.clone(),
        jwt: Arc::new(JwtIssuer::new(secret_bytes)),
        captcha: Arc::new(CaptchaStore::new(clock.clone())),
        login_gate: build_login_gate(clock.clone()),
        changepw_gate: build_changepw_gate(clock.clone()),
        import_gate: build_import_gate(clock.clone()),
        clock,
        login_allow_cidrs: Arc::new(cfg.proxy.security.allow_cidrs()?),
        global_captcha: Arc::new(Mutex::new(GlobalCaptchaGate::default())),
        idle_sessions: Arc::new(Mutex::new(Default::default())),
        allowlist_audit_dedup: Arc::new(Mutex::new(Default::default())),
        lockout_capped_dedup: Arc::new(Mutex::new(Default::default())),
        instance_id: uuid::Uuid::now_v7(),
        panel_settings: Arc::new(cfg.proxy.panel.port_settings.clone()),
        proxy: Some(supervisor.clone()),
        // §2.4 模式 + 面板 TLS 配置位（M3 经 /api/nexbea/info 与 /api/web/tls 只读输出；
        // 合并语义与 check_config 一致：legacy ENABLE_WEB_TLS=1 或 proxy.toml enable_tls=true）。
        run_mode: match cfg.run_mode()? {
            crate::RunMode::Engine => "engine",
            crate::RunMode::Platform => "platform",
            crate::RunMode::Bridge => "bridge",
        },
        panel_tls_enabled: cfg.legacy.enable_web_tls || cfg.proxy.panel.enable_tls,
    };
    GovernorGate::spawn_retain_task(Arc::new(GovernorGate::new()));

    // —— 4c. 拉起 status=2 端口（docs §B2-4；protocol=3 已被 bootstrap 裁决为 0，
    // 双保险再过滤一次；bind 失败/缺证书=面板可见 error，不阻断其余端口）——
    start_running_ports(&db, &supervisor).await;

    // —— 4d. scheduler（M2.5：30s sys_stats / 15min stats+nc / 45–60min currency / bans GC）——
    let (sched_stop, sched_rx) = tokio::sync::watch::channel(false);
    let scheduler = crate::stats::Scheduler::new(
        db.clone(),
        stats.clone(),
        crate::stats::SchedulerIntervals::default(),
        state.instance_id.to_string(),
    );
    scheduler.spawn(sched_rx);
    let _ = sched_stop; // 进程退出即止（M4 优雅停机接线 shutdown 审计）

    // —— 5. 面板监听 ——
    let port = cfg.legacy.start_port.unwrap_or(cfg.proxy.panel.start_port);
    let bind: std::net::IpAddr = cfg.proxy.panel.bind.parse().context("panel.bind 非法")?;
    let router = web::router::build(state);
    let listener = tokio::net::TcpListener::bind((bind, port)).await?;
    // 原版运维习惯（docs §B2-4：`web访问端口【23916】开启`），修复点=口令不再入 stdout。
    println!(
        "web访问端口【{port}】开启 (build={}, mode=engine)",
        crate::BUILD_FEATURE
    );
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .context("面板监听异常退出")?;
    Ok(())
}

/// `[proxy] tls_ca_pem`（相对 data-dir 或绝对路径）读取；缺文件=启动失败
/// （配置意图=验证内网池，静默回退到公共根库会让池侧 TLS 悄悄验不过/或误验，
/// 两种都不可接受）。
fn load_extra_ca(data_dir: &Path, p: Option<&str>) -> Result<Option<Vec<u8>>> {
    match p {
        None => Ok(None),
        Some(path) => {
            let pp = std::path::Path::new(path);
            let full = if pp.is_absolute() {
                pp.to_path_buf()
            } else {
                data_dir.join(pp)
            };
            let bytes = std::fs::read(&full)
                .with_context(|| format!("读取 [proxy] tls_ca_pem 失败: {}", full.display()))?;
            Ok(Some(bytes))
        }
    }
}

/// 启动编排的端口面（run 与 e2e 装配共用）。
pub async fn start_running_ports(
    db: &DbHandle,
    supervisor: &Arc<crate::proxy::server::ProxySupervisor>,
) {
    let rows = match db
        .send(|conn| crate::db::query::servers::list_startable(conn))
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("读取 status=2 端口失败: {e:#}");
            return;
        }
    };
    for row in rows {
        if row.is_nginx_tunnel() {
            continue; // §6.2-V5 双保险
        }
        let spec = match crate::web::api::ports::port_spec_for_public(
            &row,
            supervisor.cfg().reject_invalid_shares,
            supervisor.cfg().low_diff_check,
        ) {
            Some(s) => s,
            None => {
                let msg = "pool_address empty; port not startable".to_string();
                let id = row.id.clone();
                let _ = db
                    .send(move |conn| {
                        crate::db::query::servers::set_status(conn, &id, 0, Some(&msg))
                    })
                    .await;
                tracing::warn!(
                    "端口 {} (id={}) 缺 pool_address，已置停并写明原因",
                    row.port,
                    row.id
                );
                continue;
            }
        };
        match supervisor.start(spec).await {
            Ok(addr) => tracing::info!("代理端口已监听 {} (pool={})", addr, row.port),
            Err(e) => {
                let msg = format!("port start failed: {e}");
                let id = row.id.clone();
                let m = msg.clone();
                let _ = db
                    .send(move |conn| crate::db::query::servers::set_status(conn, &id, 0, Some(&m)))
                    .await;
                tracing::warn!("端口 {} 启动失败（面板 error 可见）: {msg}", row.port);
            }
        }
    }
}

/// 生产登录桶 = governor（规格选型，参数表 #5/#6）。
fn build_login_gate(_clock: Arc<dyn crate::security::Clock>) -> Arc<dyn RateGate> {
    Arc::new(GovernorGate::new())
}
fn build_changepw_gate(clock: Arc<dyn crate::security::Clock>) -> Arc<dyn RateGate> {
    Arc::new(ManualRateGate::new(
        crate::security::ratelimit::CHANGEPW_PER_MINUTE,
        crate::security::ratelimit::CHANGEPW_PER_MINUTE,
        clock,
    ))
}
fn build_import_gate(clock: Arc<dyn crate::security::Clock>) -> Arc<dyn RateGate> {
    Arc::new(ManualRateGate::new(
        crate::security::ratelimit::IMPORT_PER_MINUTE,
        crate::security::ratelimit::IMPORT_PER_MINUTE,
        clock,
    ))
}

/// 首启/导入编排（docs §B2 顺序；修复原版缺陷：口令**只打印一次**且强制改密，
/// 导入零自动恢复抽水，protocol=3 端口可见地停转）。
pub async fn bootstrap(db: &DbHandle, audit: &AuditHandle, cfg: &LoadedConfig) -> Result<()> {
    // (a) users 为空 → 生成随机账号口令（§7.1；只打印一次，must_change_password=1）
    let seeded = db
        .send(|conn| {
            if db_query_count(conn)? > 0 {
                return Ok(None);
            }
            let username = argon::random_username();
            let password = argon::random_password();
            let hash = argon::hash_password(&password)?;
            let id = uuid::Uuid::now_v7().to_string();
            crate::db::query::users::insert_admin(conn, &id, &username, &hash)?;
            Ok(Some((id, username, password)))
        })
        .await?;
    if let Some((id, username, password)) = seeded {
        println!("用户创建成功, 账号/密码: {username}/{password}  ← 仅此一次显示，登录后必须修改（§7.1）");
        let mut e = AuditEvent::new(
            now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::UserCreated,
            ResultKind::Success,
        );
        e.actor_id = Some(id);
        e.actor_name = Some(username);
        e.reason = Some("first_boot_random_password_printed_once".into());
        audit.emit(e);
    }

    // (b) migration_notes 首启上抛（§6.2-V6：红色横幅数据源 + 审计一次）
    let notes = db
        .send(|conn| crate::db::query::wallets::unsurfaced_notes(conn))
        .await?;
    if !notes.is_empty() {
        db.send(|conn| crate::db::query::wallets::mark_notes_surfaced(conn).map(|_| ()))
            .await?;
        let mut e = AuditEvent::new(
            now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::MigrationNotesSurfaced,
            ResultKind::Success,
        );
        e.diff_after = Some(serde_json::json!({ "count": notes.len(), "details": notes.iter().map(|n| &n.detail).collect::<Vec<_>>() }).to_string());
        audit.emit(e);
        tracing::warn!(
            "从原版导入 {} 条历史费率行，已全部禁用；如需继续抽水请逐条确认启用（§6.2-V6）",
            notes.len()
        );
    }

    // (c) port-config / wallet-config 导入（存在则导入，§B2-3：DB 为准、文件为载体）
    if let Some(rows) = &cfg.port_import {
        let rows = rows.clone();
        let report = db
            .send(move |conn| crate::db::query::servers::upsert_servers(conn, &rows))
            .await?;
        let mut e = AuditEvent::new(
            now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::ConfigImport,
            ResultKind::Success,
        );
        e.target_type = Some("port-config".into());
        e.diff_after = Some(serde_json::json!({ "imported": report.imported, "skipped": report.skipped_port_conflict }).to_string());
        audit.emit(e);
        tracing::info!("端口配置导入: {} 行", report.imported);
    }
    if let Some(wallets) = &cfg.wallet_import {
        let plan = legacy::plan_wallet_import(wallets);
        let count = plan.rows.len();
        db.send(move |conn| {
            for w in &plan.rows {
                crate::db::query::wallets::upsert_wallet(conn, w)?;
            }
            for (m, d) in &plan.notes {
                crate::db::query::wallets::insert_migration_note(conn, m, d)?;
            }
            Ok(())
        })
        .await?;
        let mut e = AuditEvent::new(
            now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::ConfigImport,
            ResultKind::Success,
        );
        e.target_type = Some("wallet-config".into());
        e.diff_after = Some(
            serde_json::json!({ "imported": count, "policy": "clamp+disable (V6)" }).to_string(),
        );
        audit.emit(e);
    }

    // (d) §6.2-V5 运行期裁决：protocol=3 端口不启动——status 置 0 + error 固定文案 +
    // 审计 port_unsupported_protocol（M2 起对「每次启动」执行；此处完成数据面裁决）。
    let tunnels = db
        .send(|conn| {
            let rows = crate::db::query::servers::list_servers(conn)?;
            let ids: Vec<String> = rows
                .iter()
                .filter(|s| s.is_nginx_tunnel() && s.status != 0)
                .map(|s| s.id.clone())
                .collect();
            for id in &ids {
                crate::db::query::servers::set_status(conn, id, 0, Some(PROTOCOL3_ERROR))?;
            }
            Ok(rows
                .iter()
                .filter(|s| s.is_nginx_tunnel())
                .map(|s| (s.id.clone(), s.port))
                .collect::<Vec<_>>())
        })
        .await?;
    for (id, port) in tunnels {
        let mut e = AuditEvent::new(
            now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::PortUnsupportedProtocol,
            ResultKind::Denied,
        );
        e.target_type = Some("server".into());
        e.target_id = Some(id);
        e.reason = Some(PROTOCOL3_ERROR.into());
        e.diff_after = Some(serde_json::json!({ "port": port, "protocol": 3 }).to_string());
        e.severity = crate::audit::Severity::Low;
        audit.emit(e);
    }
    Ok(())
}

fn db_query_count(conn: &rusqlite::Connection) -> anyhow::Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM nexbea_users", [], |r| r.get(0))?)
}

pub(crate) fn now_ms() -> i64 {
    SystemClock.now_ms()
}

pub fn init_tracing() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let fmt = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "engine=info,nexbea=info,tower_http=info".into());
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(fmt)
        .try_init();
}

/// 测试装配复用：给定临时数据目录构建一个可注入时钟/桶的 AppState + 句柄集
/// （tests/common 通过 pub API 组装，这里提供便捷函数——不改变生产路径语义）。
pub struct TestStack {
    pub state: AppState,
    pub db: DbHandle,
    pub audit: AuditHandle,
    pub clock: Arc<TestClock>,
}

impl TestStack {
    /// 内存/临时目录 DB + TestClock + ManualRateGate（T8 快进语义）。
    pub async fn build(data_dir: &Path, start_ms: i64) -> Result<Self> {
        let mut conn = db::open(data_dir)?;
        db::migrate::run(&mut conn)?;
        let db = db::spawn_worker(conn);
        let (audit_handle, rx) = audit::channel();
        audit::spawn_writer(rx, db.clone());
        let clock = TestClock::new(start_ms);
        let gate_clock: Arc<dyn crate::security::Clock> = clock.clone();
        let state = AppState {
            db: db.clone(),
            audit: audit_handle.clone(),
            stats: StatsHandle(StatsStore::new()),
            jwt: Arc::new(JwtIssuer::new(vec![7u8; 32])),
            captcha: Arc::new(CaptchaStore::new(gate_clock.clone())),
            login_gate: Arc::new(ManualRateGate::new(
                crate::security::ratelimit::LOGIN_PER_MINUTE,
                crate::security::ratelimit::LOGIN_BURST,
                gate_clock.clone(),
            )),
            changepw_gate: Arc::new(ManualRateGate::new(
                crate::security::ratelimit::CHANGEPW_PER_MINUTE,
                crate::security::ratelimit::CHANGEPW_PER_MINUTE,
                gate_clock.clone(),
            )),
            import_gate: Arc::new(ManualRateGate::new(
                crate::security::ratelimit::IMPORT_PER_MINUTE,
                crate::security::ratelimit::IMPORT_PER_MINUTE,
                gate_clock.clone(),
            )),
            clock: gate_clock,
            login_allow_cidrs: Arc::new(Vec::new()),
            global_captcha: Arc::new(Mutex::new(GlobalCaptchaGate::default())),
            idle_sessions: Arc::new(Mutex::new(Default::default())),
            allowlist_audit_dedup: Arc::new(Mutex::new(Default::default())),
            lockout_capped_dedup: Arc::new(Mutex::new(Default::default())),
            instance_id: uuid::Uuid::now_v7(),
            panel_settings: Arc::new(Vec::new()),
            proxy: None,
            run_mode: "engine",
            panel_tls_enabled: false,
        };
        Ok(Self {
            state,
            db,
            audit: audit_handle,
            clock,
        })
    }

    /// M2 测试装配：给栈挂上代理 supervisor（e2e/failover/守恒测试入口）。
    /// 与生产路径同源：ProxyDeps + ProxySupervisor + [proxy] 段覆盖参数。
    pub fn attach_proxy(
        &mut self,
        section: crate::config::proxy_toml::ProxySection,
        extra_ca_pem: Option<&[u8]>,
    ) -> Arc<crate::proxy::server::ProxySupervisor> {
        let tls_client =
            crate::proxy::connection::pool_client_config(extra_ca_pem).expect("tls client config");
        let deps = Arc::new(crate::proxy::ProxyDeps {
            db: self.db.clone(),
            audit: self.audit.clone(),
            stats: self.state.stats.clone(),
            tls_client,
            cfg: Arc::new(section),
        });
        let sup = crate::proxy::server::ProxySupervisor::new(deps);
        self.state.proxy = Some(sup.clone());
        sup
    }
}
