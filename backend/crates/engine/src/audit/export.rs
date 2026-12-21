//! 审计 CSV 导出（§8.3：流式 CSV + UTF-8 BOM + Content-Disposition 文件名含时间戳）。
//!
//! M1 = CSV 行生成器（含引号转义），HTTP 流式端点 M4.7 接入。

use crate::models::audit::AuditRow;

pub const CSV_HEADER: &str = "id,ts_ms,interaction_id,actor_id,actor_name,source_ip,source_port,user_agent,\
event_type,target_type,target_id,diff_before,diff_after,result,reason,http_status,severity,build_feature,\
app_name,app_version,code_location";

pub const BOM: &str = "\u{feff}";

fn esc(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn row_to_csv(r: &AuditRow) -> String {
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    let opti = |v: &Option<i32>| v.map(|x| x.to_string()).unwrap_or_default();
    [
        r.id.to_string(),
        r.ts_ms.to_string(),
        esc(&r.interaction_id),
        opt(&r.actor_id),
        opt(&r.actor_name),
        opt(&r.source_ip),
        opti(&r.source_port),
        esc(&opt(&r.user_agent)),
        esc(&r.event_type),
        opt(&r.target_type),
        esc(&opt(&r.target_id)),
        esc(&opt(&r.diff_before)),
        esc(&opt(&r.diff_after)),
        esc(&r.result),
        esc(&opt(&r.reason)),
        opti(&r.http_status),
        esc(&r.severity),
        esc(&r.build_feature),
        esc(&r.app_name),
        esc(&r.app_version),
        esc(&opt(&r.code_location)),
    ]
    .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> AuditRow {
        AuditRow {
            id: 1,
            ts_ms: 1700000000000,
            interaction_id: "uuid-1".into(),
            actor_id: None,
            actor_name: None,
            source_ip: Some("127.0.0.1".into()),
            source_port: None,
            user_agent: Some("UA, with \"comma\"".into()),
            event_type: "login_fail".into(),
            target_type: None,
            target_id: None,
            diff_before: None,
            diff_after: None,
            result: "fail".into(),
            reason: Some("line1\nline2".into()),
            http_status: Some(401),
            severity: "low".into(),
            build_feature: "v1".into(),
            app_name: "nexbea".into(),
            app_version: "0.1.0".into(),
            code_location: None,
        }
    }

    #[test]
    fn csv_escapes_quotes_commas_and_newlines() {
        let line = row_to_csv(&row());
        assert!(line.contains("\"UA, with \"\"comma\"\"\""));
        assert!(line.contains("\"line1\nline2\""));
        assert!(line.starts_with("1,1700000000000,"));
    }
}
