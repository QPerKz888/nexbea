//! `StatsStore`（§1.5 三句柄之一）：端口实时态宿主（M1 空壳）。
//!
//! 短键方言（thh=目标算力、f_h=抽取算力、phh=池端算力、rr=骰子位）**M1 不产生任何
//! 非零路由值**：v1 恒 f_h=0（§8.5），v2 的路由速率由 `nexbea::fee`（M4）经同句柄写入。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::models::stats::PortStat;

#[derive(Default)]
pub struct StatsStore {
    ports: RwLock<HashMap<String, PortStat>>,
}

impl StatsStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn snapshot(&self, server_id: &str) -> PortStat {
        self.ports
            .read()
            .unwrap()
            .get(server_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set(&self, server_id: &str, stat: PortStat) {
        self.ports
            .write()
            .unwrap()
            .insert(server_id.to_string(), stat);
    }

    pub fn remove(&self, server_id: &str) {
        self.ports.write().unwrap().remove(server_id);
    }
}

/// `StatsHandle(Arc<stats::Store>)`（§1.5）。
#[derive(Clone)]
pub struct StatsHandle(pub Arc<StatsStore>);
