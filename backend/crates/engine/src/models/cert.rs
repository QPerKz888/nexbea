//! `certs` 表模型（面板 TLS 证书；自签生成保留原版行为，路由 M2+ 接入）。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct CertRow {
    pub id: String,
    pub pem: Option<String>,
    pub key: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}
