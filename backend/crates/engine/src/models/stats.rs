//! 实时统计短键方言（§8.5 stat 对象；内存 store 出，M2 填数据源）。

use serde::Serialize;

/// `GET /api/ports` 的 stat 子对象（键序=§8.6 示例；`f_h` v1 恒 0——v1 无路由能力）。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PortStat {
    pub online: i32,
    pub offline: i32,
    pub delay: i32,
    pub thh: f64,
    pub s_thh: f64,
    pub f_h: f64,
    pub phh: f64,
    pub conn: i32,
}

impl Default for PortStat {
    fn default() -> Self {
        Self {
            online: 0,
            offline: 0,
            delay: 0,
            thh: 0.0,
            s_thh: 0.0,
            f_h: 0.0,
            phh: 0.0,
            conn: 0,
        }
    }
}

/// `GET /api/port/{id}/workers` 行（§8.5 workers 方言；M1 空壳：无会话即空数组。
/// `rr` 恒 0 = D3 决策的字段面（确定性累加器，无骰子）；`nexbea_*` 键在 v1 恒 0）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct WorkerWire {
    pub id: String,
    pub sid: String,
    pub server_id: String,
    pub wallet: String,
    pub ua: String,
    pub wn: i64,
    pub delay: f64,
    pub dly: f64,
    pub r: f64,
    pub succ: i64,
    pub fail: i64,
    pub f: f64,
    pub thh: f64,
    pub s_thh: f64,
    pub phh: f64,
    pub s_phh: f64,
    pub rr: i32,
    pub ct: bool,
    pub dc: i64,
    pub pl: i64,
    pub ca: i64,
    pub status: i64,
    pub online: bool,
    pub offline: bool,
    pub nexbea_user_fee_bps: i32,
    pub nexbea_dev_fee_bps: i32,
    pub nexbea_routed_user: i64,
    pub nexbea_routed_dev: i64,
    pub nexbea_routed_accepted: i64,
}
