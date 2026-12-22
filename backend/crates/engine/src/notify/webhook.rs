//! 通用 webhook 告警投递（M4.8；§8.2 warning 族去向）。
//!
//! 事件流：业务面（worker 会话收尾=端口归零）经 [`NotifyHandle`] **非阻塞**
//! 入队 → 后台任务：每条事件实时读 `panel_settings.webhook_url`（空=丢弃，
//! 改配置零重启生效）→ POST JSON（ServerChan/ntfy 通用 `text/title/body`
//! 三件套 + 结构化字段）→ 失败仅 warn + 计数（告警永不反拨业务面）。
//! 抑制窗：同键事件 60s 内只发一条（抖动风暴防线）；URL 仅 http/https。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::mpsc;

use crate::db::DbHandle;

#[derive(Debug, Clone)]
pub enum NotifyEvt {
    /// 端口在线数归零（该端口最后一条矿机会话结束）。
    PortOffline { server_id: String, label: String },
}

impl NotifyEvt {
    pub fn key(&self) -> String {
        match self {
            NotifyEvt::PortOffline { server_id, .. } => format!("port_offline:{server_id}"),
        }
    }
    fn payload(&self, ts_ms: i64) -> serde_json::Value {
        match self {
            NotifyEvt::PortOffline { server_id, label } => json!({
                "source": "nexbea",
                "event": "port_offline",
                "server_id": server_id,
                "label": label,
                "ts_ms": ts_ms,
                // 通用字段（ServerChan/ntfy/DingTalk-robot-text 皆可直接取用）
                "title": "Nexbea：矿机端口掉线",
                "text": format!("端口 {server_id}（{label}）在线数归零，请检查矿机/上游"),
                "body": format!("port_offline server={server_id} label={label}"),
            }),
        }
    }
}

/// 业务面句柄（ProxyDeps 内共享）；`disabled()`=全 no-op（测试/未装配）。
pub struct NotifyHandle {
    tx: Option<mpsc::UnboundedSender<NotifyEvt>>,
}

impl NotifyHandle {
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self { tx: None })
    }
    pub fn port_offline(&self, server_id: &str, label: &str) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(NotifyEvt::PortOffline {
                server_id: server_id.to_string(),
                label: label.to_string(),
            });
        }
    }
}

pub fn channel() -> (Arc<NotifyHandle>, mpsc::UnboundedReceiver<NotifyEvt>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Arc::new(NotifyHandle { tx: Some(tx) }), rx)
}

/// 投递后台任务（进程生命周期）。tls=None 时 https 目标如实失败（v1 也可
/// 用 webhook：调用方传 pool_client_config 的共享信任栈）。
pub fn spawn_webhook(
    db: DbHandle,
    tls: Arc<rustls::ClientConfig>,
    mut rx: mpsc::UnboundedReceiver<NotifyEvt>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut suppress: HashMap<String, Instant> = HashMap::new();
        while let Some(ev) = rx.recv().await {
            // 抑制窗（60s/键）
            if let Some(t) = suppress.get(&ev.key()) {
                if t.elapsed() < std::time::Duration::from_secs(60) {
                    continue;
                }
            }
            suppress.insert(ev.key(), Instant::now());
            if suppress.len() > 512 {
                suppress.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(60));
            }
            let url = match db
                .clone()
                .send(|conn| crate::db::query::settings::get(conn, "webhook_url"))
                .await
            {
                Ok(Some(u)) if !u.trim().is_empty() => u.trim().to_string(),
                _ => continue, // 未配置=零出站（默认关）
            };
            if !url.starts_with("http://") && !url.starts_with("https://") {
                tracing::warn!("[notify] webhook_url 非 http(s)，跳过: {url}");
                continue;
            }
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or_default();
            let body = ev.payload(ts_ms).to_string();
            let res = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::http::request(
                    &url,
                    "POST",
                    &[("content-type", "application/json".to_string())],
                    Some(body.as_bytes()),
                    Some(tls.clone()),
                    std::time::Duration::from_secs(5),
                ),
            )
            .await;
            match res {
                Ok(Ok(r)) if (200..300).contains(&r.status) => {
                    tracing::debug!("[notify] webhook 投递 ok ({})", r.status)
                }
                Ok(Ok(r)) => tracing::warn!("[notify] webhook 返回 {}", r.status),
                Ok(Err(e)) => tracing::warn!("[notify] webhook 投递失败: {e:#}"),
                Err(_) => tracing::warn!("[notify] webhook 投递超时"),
            }
        }
        tracing::info!("notify webhook 任务退出");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_handle_is_noop() {
        let h = NotifyHandle::disabled();
        h.port_offline("s1", "eth-main"); // 不 panic、无通道
    }

    #[test]
    fn payload_has_compat_and_structured_fields() {
        let p = NotifyEvt::PortOffline {
            server_id: "s1".into(),
            label: "eth-main".into(),
        }
        .payload(42);
        assert_eq!(p["event"], "port_offline");
        assert_eq!(p["ts_ms"], 42);
        assert!(p["text"].as_str().unwrap().contains("s1"));
        assert!(p["title"].is_string() && p["body"].is_string());
    }
}
