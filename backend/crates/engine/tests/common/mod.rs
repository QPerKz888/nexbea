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
            softban_secs: 600_000,
            flood_ban_secs: 600_000,
        };
        Self::with_section_ca(section, extra_ca_pem).await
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
    pub async fn get_authorized(&self, path: &str, token: &str, ip: &str) -> Resp {
        self.call(Method::GET, path, "", Some(token), ip).await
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
