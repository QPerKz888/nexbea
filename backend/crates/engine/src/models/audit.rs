//! 审计行模型（V9 audit_log 逐列；查询/导出面用）。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts_ms: i64,
    pub interaction_id: String,
    pub actor_id: Option<String>,
    pub actor_name: Option<String>,
    pub source_ip: Option<String>,
    pub source_port: Option<i32>,
    pub user_agent: Option<String>,
    pub event_type: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub diff_before: Option<String>,
    pub diff_after: Option<String>,
    pub result: String,
    pub reason: Option<String>,
    pub http_status: Option<i32>,
    pub severity: String,
    pub build_feature: String,
    pub app_name: String,
    pub app_version: String,
    pub code_location: Option<String>,
}

/// `migration_notes` 未上抛行（§6.2-V6：首启聚合上抛面板 + 审计一次）。
#[derive(Debug, Clone, Serialize)]
pub struct MigrationNote {
    pub id: i64,
    pub migration: String,
    pub detail: String,
}
