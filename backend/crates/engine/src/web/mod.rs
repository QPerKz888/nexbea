//! web 平面（axum；§1.2 `web/`）。
//! 中间件顺序（§1.5）：TraceId(interaction_id) → RateLimit(login/import) → JwtVerify → RoleGate → handler。

pub mod api;
pub mod auth;
pub mod embed;
pub mod error;
pub mod payload;
pub mod router;
pub mod state;

pub use state::AppState;
