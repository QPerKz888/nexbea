//! 告警出站（§8.2 `/api/warning/setting` 去向=本地通用 webhook，M4.8）：
//!
//! 原版 ServerChan 推送（sc.ftqq.com 硬编码出站）=红线删除；替代=**用户自填
//! URL 的通用 webhook**（空=完全零出站，默认关）。事件经 [`NotifyHandle`]
//! 非阻塞入队，后台任务逐条 POST（ServerChan/ntfy 通用字段 `text/title/body`
//! 兼容 + 结构化字段），失败仅 warn（告警面永不反拨业务面）。

pub mod webhook;

pub use webhook::{channel, spawn_webhook, NotifyEvt, NotifyHandle};
