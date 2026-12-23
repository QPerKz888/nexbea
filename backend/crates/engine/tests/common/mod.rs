//! 集成测试公共设施（§10 约定）：夹具路径常量、测试装配（TestClock +
//! ManualRateGate + 临时库 + 真实 Router）、tower oneshot 请求构造（ConnectInfo 源 IP）。

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{HeaderName, HeaderValue, Method, Request};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;

use nexbea::app::TestStack;
use nexbea::security::argon;
use nexbea::security::Clock as _;
use nexbea::security::TestClock;
use nexbea::web::{router, state::AppState};

pub mod mock_miner;
pub mod mock_pool;

pub const T0_MS: i64 = 1_735_689_600_000; // 2025-01-01T00:00:00Z

/// 代理平面测试栈：TestStack + supervisor + 一个已登记（未启动）的 servers 行。
/// 端口一律绑 127.0.0.1:0（临时口），由 supervisor 回填真实 addr。
pub struct ProxyTestApp {
    pub app: TestApp,
    pub supervisor: std::sync::Arc<nexbea::proxy::server::ProxySupervisor>,
}

impl ProxyTestApp {
    /// 建栈 + 挂代理（reject/low_diff 由参数决定，其余走 §7.5 默认值）。
    pub async fn with_proxy(reject_invalid_shares: bool, low_diff_check: bool) -> Self {
        Self::with_proxy_ca(reject_invalid_shares, low_diff_check, None).await
    }

    /// 完全自定义 [proxy] 段（T12 闸参数组用）。
    pub async fn with_section(section: nexbea::config::proxy_toml::ProxySection) -> Self {
        Self::with_section_ca(section, None).await
    }

    /// extra_ca_pem=Some ⇒ 池侧 TLS 信任该自签根（connect_mode=1 测试）。
    pub async fn with_proxy_ca(
        reject_invalid_shares: bool,
        low_diff_check: bool,
        extra_ca_pem: Option<&[u8]>,
    ) -> Self {
        let section = nexbea::config::proxy_toml::ProxySection {
            bind: "127.0.0.1".into(),
            reject_invalid_shares,
            low_diff_check,
            handshake_timeout_secs: 3,
            subscribe_per_min: 3,
            per_ip_conns: 64,
            accept_per_sec: 1,
            accept_burst: 8,
            tls_ca_pem: None,
            softban_window_ms: 600_000,
            authorize_invalid_ban_ms: 900_000,
            flood_ban_secs: 600_000,
        };
        Self::with_section_ca(section, extra_ca_pem).await
    }

    /// v2：代理平面 + fee 句柄一体装配（T6/T16；返回 (app, fee access)）。
    /// 不 spawn 拉取 loop——测试手动驱动 `poll_coin`/tick，语义确定性。
    #[cfg(feature = "v2")]
    pub async fn with_proxy_and_fee(
        reject_invalid_shares: bool,
        low_diff_check: bool,
        runtime: nexbea::fee::FeeRuntimeConfig,
    ) -> (Self, std::sync::Arc<nexbea::fee::FeeAccess>) {
        let mut app = TestApp::new().await;
        let access = app.attach_fee(runtime).await;
        let section = nexbea::config::proxy_toml::ProxySection {
            bind: "127.0.0.1".into(),
            reject_invalid_shares,
            low_diff_check,
            handshake_timeout_secs: 3,
            subscribe_per_min: 3,
            per_ip_conns: 64,
            accept_per_sec: 1000,
            accept_burst: 2000,
            tls_ca_pem: None,
            softban_window_ms: 600_000,
            authorize_invalid_ban_ms: 900_000,
            flood_ban_secs: 600_000,
        };
        let tls_client = nexbea::proxy::connection::pool_client_config(None).unwrap();
        let deps = std::sync::Arc::new(nexbea::proxy::ProxyDeps {
            db: app.state.db.clone(),
            audit: app.state.audit.clone(),
            stats: app.state.stats.clone(),
            tls_client,
            cfg: std::sync::Arc::new(section),
            fee: Some(access.clone()),
            notify: nexbea::notify::NotifyHandle::disabled(),
        });
        let sup = nexbea::proxy::server::ProxySupervisor::new(deps);
        app.state.proxy = Some(sup.clone());
        app.router = router::build(app.state.clone());
        (
            Self {
                app,
                supervisor: sup,
            },
            access,
        )
    }

    pub async fn with_section_ca(
        section: nexbea::config::proxy_toml::ProxySection,
        extra_ca_pem: Option<&[u8]>,
    ) -> Self {
        let app = TestApp::new().await;
        let mut stack_app = app;
        let tls_client = nexbea::proxy::connection::pool_client_config(extra_ca_pem).unwrap();
        let deps = std::sync::Arc::new(nexbea::proxy::ProxyDeps {
            db: stack_app.state.db.clone(),
            audit: stack_app.state.audit.clone(),
            stats: stack_app.state.stats.clone(),
            tls_client,
            cfg: std::sync::Arc::new(section),
            // 若测试先 attach_fee 到 state，代理平面复用同一 fee 句柄（T6/T16）。
            #[cfg(feature = "v2")]
            fee: stack_app.state.fee.clone(),
            notify: nexbea::notify::NotifyHandle::disabled(),
        });
        let sup = nexbea::proxy::server::ProxySupervisor::new(deps);
        let mut st = stack_app.state.clone();
        st.proxy = Some(sup.clone());
        stack_app.state = st;
        stack_app.router = router::build(stack_app.state.clone());
        Self {
            app: stack_app,
            supervisor: sup,
        }
    }

    /// 登记一个 servers 行并启动监听，返回 (id, 监听地址)。
    pub async fn start_port(
        &self,
        row: nexbea::models::server::ServerRow,
    ) -> (String, std::net::SocketAddr) {
        let id = row.id.clone();
        let db = self.app.state.db.clone();
        let r = row.clone();
        db.send(move |conn| nexbea::db::query::servers::insert_server(conn, &r))
            .await
            .unwrap();
        let spec = std::sync::Arc::new(nexbea::proxy::PortSpec {
            server_id: std::sync::Arc::from(row.id.as_str()),
            port: 0, // 临时口
            protocol: row.protocol,
            limit_connections: row.limit_connections.max(1) as u32,
            pool_primary: row.pool_address.clone().unwrap(),
            primary_tls: row.connect_mode == 1,
            pool_backup: row.pool_address2.clone().filter(|s| !s.trim().is_empty()),
            backup_tls: row.connect_mode2 == 1,
            reject_invalid_shares: self.supervisor.cfg().reject_invalid_shares,
            low_diff_check: self.supervisor.cfg().low_diff_check,
        });
        let addr = self.supervisor.start(spec).await.expect("proxy port start");
        (id, addr)
    }
}

/// 便捷：造一个 servers 行（pool=主地址，可选备；protocol/connect_mode 参数化）。
pub fn server_row(
    id: &str,
    pool_primary: String,
    pool_backup: Option<String>,
    protocol: i32,
    connect_mode: i32,
    connect_mode2: i32,
) -> nexbea::models::server::ServerRow {
    nexbea::models::server::ServerRow {
        id: id.to_string(),
        port: 0,
        name: Some(format!("test-{id}")),
        currency: Some("ETC".into()),
        category: None,
        protocol,
        limit_connections: 65535,
        pool_address: Some(pool_primary),
        pool_address2: pool_backup,
        connect_mode,
        connect_mode2,
        mode: 0,
        status: 2,
        error: None,
        nc: 0,
        created_at: String::new(),
        updated_at: String::new(),
    }
}

/// 仓库夹具（规格 §1.2：集成测试直接读仓库夹具，路径常量不复制——
/// 需要写入的场景一律先复制进 tempdir）。
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../server-snapshot/rustminersystem")
}

pub fn fixture_db_backup() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../../server-snapshot/extra/db-backup/0.d1.backup")
}

/// 测试装配体（tempdir 保活至测试结束）。
pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    pub clock: Arc<TestClock>,
    _tmp: tempfile::TempDir,
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_cidrs(&[]).await
    }

    pub async fn with_cidrs(cidrs: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let stack = TestStack::build(tmp.path(), T0_MS).await.unwrap();
        let mut state = stack.state;
        state.login_allow_cidrs =
            Arc::new(cidrs.iter().map(|c| c.parse().expect("cidr")).collect());
        state.panel_settings = Arc::new(
            nexbea::config::legacy::parse_rust_config(
                &std::fs::read_to_string(fixtures_dir().join("rust-config")).unwrap(),
            )
            .port_settings,
        );
        let clock = stack.clock.clone();
        let router = router::build(state.clone());
        Self {
            state,
            router,
            clock,
            _tmp: tmp,
        }
    }

    /// 播种管理员（must_change=0，绕开首启打印路径）。
    pub async fn seed_admin(&self, username: &str, password: &str) -> String {
        let hash = argon::hash_password(password).unwrap();
        let uname = username.to_string();
        self.state
            .db
            .send(move |conn| {
                let id = uuid::Uuid::now_v7().to_string();
                nexbea::db::query::users::insert_admin(conn, &id, &uname, &hash)?;
                // 测试种子不做强制改密（首启强制改密路径由独立断言覆盖）
                conn.execute(
                    "UPDATE nexbea_users SET must_change_password = 0 WHERE id = ?1",
                    rusqlite::params![id],
                )?;
                Ok(id)
            })
            .await
            .unwrap()
    }

    pub async fn admin_row(&self, username: &str) -> nexbea::models::user::NexUser {
        let uname = username.to_string();
        self.state
            .db
            .send(move |conn| {
                Ok(
                    nexbea::db::query::users::find_by_username(conn, &uname)?
                        .expect("seeded admin"),
                )
            })
            .await
            .unwrap()
    }

    /// 直发合法 JWT（已认证路由测试；同步登记空闲窗）。
    pub fn token_for(&self, uid: &str, username: &str, ep: i64) -> String {
        let t = self
            .state
            .jwt
            .issue(uid, username, "admin", ep, self.clock.now_ms())
            .unwrap();
        self.state
            .idle_sessions
            .lock()
            .unwrap()
            .insert(uid.to_string(), self.clock.now_ms());
        t
    }

    /// 验证码辅助：经 CaptchaStore 测试面拿答案（走真实验证码对象与 TTL/单次消费语义）。
    pub fn issue_captcha(&self) -> (String, String) {
        let (id, _png, answer) = self.state.captcha.issue_with_answer();
        (id, answer)
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: &str,
        token: Option<&str>,
        ip: &str,
    ) -> Resp {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("user-agent", "nexbea-test")
            .body(Body::from(body.to_string()))
            .unwrap();
        if let Some(t) = token {
            req.headers_mut().insert(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {t}")).unwrap(),
            );
        }
        let peer = format!("{ip}:12345")
            .parse::<std::net::SocketAddr>()
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = self.router.clone().oneshot(req).await.unwrap();
        Resp::from_response(resp).await
    }

    pub async fn post(&self, path: &str, body: &str, ip: &str) -> Resp {
        self.call(Method::POST, path, body, None, ip).await
    }
    pub async fn get(&self, path: &str, ip: &str) -> Resp {
        self.call(Method::GET, path, "", None, ip).await
    }
    /// 附带额外请求头（If-None-Match 等条件请求面）。
    pub async fn call_with_headers(
        &self,
        method: Method,
        path: &str,
        body: &str,
        token: Option<&str>,
        ip: &str,
        headers: &[(&str, String)],
    ) -> Resp {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("user-agent", "nexbea-test")
            .body(Body::from(body.to_string()))
            .unwrap();
        if let Some(t) = token {
            req.headers_mut().insert(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {t}")).unwrap(),
            );
        }
        for (k, v) in headers {
            req.headers_mut().insert(
                HeaderName::from_lowercase(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        let peer = format!("{ip}:12345")
            .parse::<std::net::SocketAddr>()
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        let resp = self.router.clone().oneshot(req).await.unwrap();
        Resp::from_response(resp).await
    }
    pub async fn put_authorized(&self, path: &str, body: &str, token: &str, ip: &str) -> Resp {
        self.call(Method::PUT, path, body, Some(token), ip).await
    }
    pub async fn delete_authorized(&self, path: &str, token: &str, ip: &str) -> Resp {
        self.call(Method::DELETE, path, "", Some(token), ip).await
    }
    pub async fn get_authorized(&self, path: &str, token: &str, ip: &str) -> Resp {
        self.call(Method::GET, path, "", Some(token), ip).await
    }
    pub async fn post_authorized(&self, path: &str, body: &str, token: &str, ip: &str) -> Resp {
        self.call(Method::POST, path, body, Some(token), ip).await
    }

    /// 等待异步审计/DB 通道排空：投递一个哨兵命令并等待（同一单写者串行 ⇒ 之前作业已落库）。
    pub async fn flush_db(&self) {
        self.state
            .db
            .send(|conn| Ok(conn.query_row("SELECT 1", [], |r| r.get::<_, i32>(0))?))
            .await
            .unwrap();
    }

    /// 轮询等待某审计事件达到期望条数（audit→db 两段异步通道的确定性等待）。
    pub async fn wait_for_audit_count(&self, event_type: &str, expected: i64) {
        let ev = event_type.to_string();
        for _ in 0..400 {
            let got = self
                .state
                .db
                .send({
                    let ev = ev.clone();
                    move |conn| nexbea::db::query::audit::count_by_event(conn, &ev)
                })
                .await
                .unwrap();
            if got >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("等待审计 {event_type} ≥{expected} 超时");
    }

    /// 轮询等待 login_attempts 达到期望条数（audit/attempts 都是异步投递）。
    pub async fn attempts(&self) -> Vec<(i64, String, String, String)> {
        self.state
            .db
            .send(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT ts_ms, username, source_ip, outcome FROM login_attempts ORDER BY id ASC",
                )?;
                let out = stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(out)
            })
            .await
            .unwrap()
    }

    pub async fn wait_for_attempts(&self, expected: usize) {
        for _ in 0..400 {
            if self.attempts().await.len() >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("等待 login_attempts ≥{expected} 超时");
    }

    pub async fn wait_for_attempts_of(&self, username: &str, expected: usize) {
        for _ in 0..400 {
            let rows = self.attempts().await;
            if rows.iter().filter(|(_, u, _, _)| u == username).count() >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("等待 {username} 的 login_attempts ≥{expected} 超时");
    }

    pub async fn audit_count(&self, event_type: &str) -> i64 {
        let ev = event_type.to_string();
        self.state
            .db
            .send(move |conn| nexbea::db::query::audit::count_by_event(conn, &ev))
            .await
            .unwrap()
    }
}

#[cfg(feature = "v2")]
impl TestApp {
    /// 挂 fee 句柄并重建 router（T7/T19 面板面；不 spawn loop，手动驱动）。
    pub async fn attach_fee(
        &mut self,
        runtime: nexbea::fee::FeeRuntimeConfig,
    ) -> std::sync::Arc<nexbea::fee::FeeAccess> {
        let access = nexbea::fee::FeeAccess::new(
            self.state.db.clone(),
            self.state.audit.clone(),
            self.state.stats.clone(),
            self.clock.clone() as std::sync::Arc<dyn nexbea::security::Clock>,
            runtime,
            nexbea::proxy::connection::pool_client_config(None).unwrap(),
            format!("test-{}", &uuid::Uuid::now_v7().simple().to_string()[..8]),
        );
        access.bootstrap_load().await;
        self.state.fee = Some(access.clone());
        self.router = router::build(self.state.clone());
        access
    }

    /// 播种 wallets 行（T6 INV-1 触发门用；走生产 upsert 路径）。
    pub async fn seed_wallet(&self, w: &nexbea::models::wallet::WalletRow) {
        let w = w.clone();
        self.state
            .db
            .send(move |conn| nexbea::db::query::wallets::upsert_wallet(conn, &w))
            .await
            .unwrap();
    }

    /// M4.5 测试装配：挂上桥运行态（§5.6 迷你面板面；TestClock 不推=退避
    /// 窗恒放行；不自动 start——测试自备上游后 `rt.start()`）。
    pub fn attach_bridge(
        &mut self,
        cfg: nexbea::bridge::BridgeConfig,
    ) -> anyhow::Result<Arc<nexbea::bridge::BridgeRuntime>> {
        let tls = nexbea::proxy::connection::pool_client_config(None)?;
        let rt = nexbea::bridge::BridgeRuntime::new(
            self._tmp.path().to_path_buf(),
            cfg,
            self.clock.clone() as Arc<dyn nexbea::security::Clock>,
            tls,
        );
        self.state.bridge = Some(rt.clone());
        self.router = router::build(self.state.clone());
        Ok(rt)
    }
}

#[cfg(feature = "platform")]
impl TestApp {
    /// 挂平台运营面（fee_config.json 落本实例 tempdir；seed=Some ⇒ 固定签名钥，
    /// 测试可自 pin 公钥做「平台签→v2 验」闭环）。重建 router 使
    /// `/api/nexbea/platform/*` 与公开 `/v1/*` 生效。
    pub async fn attach_platform(
        &mut self,
        seed: Option<&str>,
    ) -> Arc<nexbea::platform::PlatformRuntime> {
        let rt = nexbea::platform::PlatformRuntime::for_test(
            self._tmp.path().to_path_buf(),
            self.state.db.clone(),
            self.state.audit.clone(),
            self.clock.clone() as Arc<dyn nexbea::security::Clock>,
            seed,
        )
        .await
        .unwrap();
        self.state.platform = Some(rt.clone());
        self.router = router::build(self.state.clone());
        rt
    }

    /// 挂 auto 通道运行态（M4.4；**不**自动 start 任何监听器、不播种配置段、
    /// 不 spawn 探测循环——测试经 API/DB 建行后显式 start；ws keepalive 与
    /// Draining 宽限经返回值调小）。重建 router 使 `/api/nexbea/auto/*` 生效。
    /// 前置：先 `attach_fee`（fee 句柄进 ProxyDeps）与 `attach_platform`
    /// （币种表源）；两者缺位时 auto 照常工作（纯转发/空币种表=规则 5 兜底）。
    pub fn attach_auto(
        &mut self,
        tuning: nexbea::auto::AutoTuning,
    ) -> Arc<nexbea::auto::AutoRuntime> {
        let tls_client = nexbea::proxy::connection::pool_client_config(None).unwrap();
        let deps = Arc::new(nexbea::proxy::ProxyDeps {
            db: self.state.db.clone(),
            audit: self.state.audit.clone(),
            stats: self.state.stats.clone(),
            tls_client,
            cfg: Arc::new(nexbea::config::proxy_toml::ProxySection {
                handshake_timeout_secs: 5,
                ..Default::default()
            }),
            fee: self.state.fee.clone(),
            notify: nexbea::notify::NotifyHandle::disabled(),
        });
        let rt = nexbea::auto::AutoRuntime::new(
            deps,
            self.clock.clone() as Arc<dyn nexbea::security::Clock>,
            tuning,
            self.state.platform.clone(),
        );
        self.state.auto = Some(rt.clone());
        self.router = router::build(self.state.clone());
        rt
    }

    /// 播种 auto_listeners 行（DB 直写，绕开面板校验=夹具最小化；面板 CRUD
    /// 自身由 api 用例覆盖）。
    pub async fn seed_listener(
        &self,
        id: &str,
        bind: &str,
        transport: &str,
        fee_bps: i64,
        fee_wallet: Option<&str>,
        default_coin: Option<&str>,
    ) {
        let (id, bind, transport) = (id.to_string(), bind.to_string(), transport.to_string());
        let fw = fee_wallet.map(|w| w.to_string());
        let dc = default_coin.map(|c| c.to_string());
        let now = self.clock.now_ms();
        self.state
            .db
            .send(move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO auto_listeners(id, bind, transport, default_coin, fee_bps, fee_wallet, max_connections, desired_enabled, state, updated_at_ms)
                     VALUES(?1,?2,?3,?4,?5,?6,65535,0,'stopped',?7)",
                    rusqlite::params![id, bind, transport, dc, fee_bps, fw, now],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }

    /// 播种调度路由行（走 auto::routes::insert 生产同款打分）。
    pub async fn seed_route(
        &self,
        listener_id: &str,
        coin: &str,
        pool: &str,
        protocol: i64,
        fee_bps: i64,
        priority: i64,
    ) -> i64 {
        let (lid, coin, pool) = (listener_id.to_string(), coin.to_string(), pool.to_string());
        let w = self
            .state
            .auto
            .as_ref()
            .expect("attach_auto first")
            .tuning
            .weights;
        let now = self.clock.now_ms();
        self.state
            .db
            .send(move |conn| {
                nexbea::auto::routes::insert(
                    conn, &lid, &coin, &pool, protocol, fee_bps, priority, &w, now,
                )
            })
            .await
            .unwrap()
    }
}

/// 便捷：造 wallets 行（fee_bps/enabled 参数化；其余空观测位）。
pub fn wallet_row(
    id: &str,
    server_id: &str,
    addr: &str,
    fee_bps: i32,
    enabled: i32,
) -> nexbea::models::wallet::WalletRow {
    nexbea::models::wallet::WalletRow {
        id: id.to_string(),
        server_id: server_id.to_string(),
        addr: addr.to_string(),
        device: String::new(),
        pool_address: String::new(),
        pool_protocol: 0,
        fee_bps,
        enabled,
        note: None,
        status: 0,
        error: None,
        created_at: None,
        updated_at: None,
    }
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    async fn from_response(resp: axum::response::Response) -> Self {
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        Self {
            status,
            headers,
            body: body.to_vec(),
        }
    }

    pub fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
    pub fn retry_after(&self) -> Option<i64> {
        self.header("retry-after").and_then(|v| v.parse().ok())
    }
    pub fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    pub fn header_name_type(&self, n: &HeaderName) -> Option<String> {
        self.header(n.as_str())
    }
}
