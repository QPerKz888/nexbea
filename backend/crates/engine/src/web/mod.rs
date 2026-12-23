//! web 平面（axum；§1.2 `web/`）。
//! 中间件顺序（§1.5）：TraceId(interaction_id) → RateLimit(login/import) → JwtVerify → RoleGate → handler。

pub mod api;
pub mod auth;
pub mod embed;
pub mod error;
/// 进程日志环形缓冲（§8.2 日志族数据源；tracing Layer，全构建）。
pub mod logs;
pub mod payload;
pub mod router;
pub mod state;

pub use state::AppState;
