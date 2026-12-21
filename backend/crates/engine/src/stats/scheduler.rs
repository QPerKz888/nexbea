//! 定时采样（docs §B3 scheduler 的 Nexbea 子集，M2.5）：
//! - **30s** sys_stats 采样（cpu/mem；V4 表；120min 清理）；
//! - **15min** stats 全局快照（在线/离线/延迟）+ `servers.nc` 持久化；
//! - **45–60min** currency_stats（按币种聚合在线/离线）；
//! - **5min** bans GC（§6.2-V12 到期置 active=0；`security/bans::gc_expired`）。
//!
//! 间隔全部可注入（tokio::time::pause 的确定性单测；生产值=原版同参）。
//! 远程拉配/ServerChan 推送任务**不做**（红线：无出站、无远程配置路径）。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::db::DbHandle;
use crate::security::bans as bans_gc;
use crate::stats::StatsHandle;

#[derive(Debug, Clone)]
pub struct SchedulerIntervals {
    pub sys_sample: Duration,
    pub stats_sample: Duration,
    pub currency_sample: Duration,
    pub bans_gc: Duration,
}

impl Default for SchedulerIntervals {
    fn default() -> Self {
        Self {
            sys_sample: Duration::from_secs(30),
            stats_sample: Duration::from_secs(15 * 60),
            currency_sample: Duration::from_secs(50 * 60),
            bans_gc: Duration::from_secs(5 * 60),
        }
    }
}

pub struct Scheduler {
    db: DbHandle,
    stats: StatsHandle,
    intervals: SchedulerIntervals,
    instance_tag: String,
}

impl Scheduler {
    pub fn new(
        db: DbHandle,
        stats: StatsHandle,
        intervals: SchedulerIntervals,
        instance_tag: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            stats,
            intervals,
            instance_tag,
        })
    }

    /// 每 tick 同步一次（测试可循环手调；生产走 spawn）。
    pub async fn tick_sys(&self) {
        let (cpu, mem) = sample_cpu_mem();
        let tag = self.instance_tag.clone();
        let db = self.db.clone();
        let _ = db
            .send(move |conn| {
                crate::db::query::servers::insert_sys_stat(conn, cpu, mem, &tag)?;
                crate::db::query::servers::prune_stats_tables(conn)?;
                Ok(())
            })
            .await;
    }

    pub async fn tick_stats(&self) {
        let store = self.stats.0.clone();
        let (online, offline, delay) = store.totals();
        let db = self.db.clone();
        let _ = db
            .send(move |conn| {
                crate::db::query::servers::insert_stat_row(conn, online, offline, delay as i32)?;
                // nc 持久化（每启动端口实时连接数快照）
                for sid in store.port_ids() {
                    if let Some(rt) = store.port(&sid) {
                        let _ = crate::db::query::servers::set_nc(conn, &sid, rt.conn());
                    }
                }
                Ok(())
            })
            .await;
    }

    pub async fn tick_currency(&self) {
        let store = self.stats.0.clone();
        let db = self.db.clone();
        let tag = self.instance_tag.clone();
        let _ = db
            .send(move |conn| {
                let curs = crate::db::query::servers::list_currencies(conn)?;
                let mut agg: HashMap<String, (i32, i32)> = HashMap::new();
                for (sid, cur) in curs {
                    let cur = cur.unwrap_or_else(|| "UNKNOWN".to_string());
                    let (o, f) = agg.entry(cur).or_insert((0, 0));
                    if let Some(rt) = store.port(&sid) {
                        *o += rt.online.load(std::sync::atomic::Ordering::Relaxed) as i32;
                        *f += rt.offline.load(std::sync::atomic::Ordering::Relaxed) as i32;
                    }
                }
                for (cr, (o, f)) in agg {
                    crate::db::query::servers::insert_currency_stat(conn, o, f, &cr, &tag)?;
                }
                Ok(())
            })
            .await;
    }

    pub async fn tick_bans_gc(&self) {
        let db = self.db.clone();
        let now = crate::app::now_ms();
        let _ = db
            .send(move |conn: &mut rusqlite::Connection| {
                let n = bans_gc::gc_expired(conn, now)?;
                Ok(n)
            })
            .await;
    }

    /// 生产循环（stop=true 退出；句柄由 app 持有）。
    pub fn spawn(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let iv = self.intervals.clone();
        tokio::spawn(async move {
            let mut sys = tokio::time::interval(iv.sys_sample);
            let mut stats_t = tokio::time::interval(iv.stats_sample);
            let mut cur = tokio::time::interval(iv.currency_sample);
            let mut gc = tokio::time::interval(iv.bans_gc);
            for t in [&mut sys, &mut stats_t, &mut cur, &mut gc] {
                t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                t.reset();
            }
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed(), if *stop.borrow() => break,
                    _ = sys.tick() => self.tick_sys().await,
                    _ = stats_t.tick() => self.tick_stats().await,
                    _ = cur.tick() => self.tick_currency().await,
                    _ = gc.tick() => self.tick_bans_gc().await,
                }
            }
        });
    }
}

/// 轻量系统采样：RSS 用 sysinfo（规格 §1.3 工具行）；cpu=进程 CPU% 采样。
/// 首 tick 前 sysinfo 需要两次 refresh 才有 cpu 值——首轮报 0，如实。
fn sample_cpu_mem() -> (f64, f64) {
    use sysinfo::{ProcessesToUpdate, System};
    static SYS: std::sync::OnceLock<std::sync::Mutex<System>> = std::sync::OnceLock::new();
    let mut sys = SYS
        .get_or_init(|| {
            let mut s = System::new_all();
            s.refresh_processes(ProcessesToUpdate::All, true);
            std::sync::Mutex::new(s)
        })
        .lock()
        .unwrap();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let pid = sysinfo::Pid::from_u32(std::process::id());
    let mut mem_mb = 0.0;
    let mut cpu = 0.0;
    if let Some(p) = sys.process(pid) {
        mem_mb = p.memory() as f64 / (1024.0 * 1024.0);
        cpu = p.cpu_usage() as f64;
    }
    (cpu, mem_mb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::StatsStore;

    /// 行增长节奏（M2.5 验收「单测断言行数增长节奏」）：
    /// 手调 tick ×N ⇒ sys_stats=3 / stats=2 / currency 行存在 / 到期 ban 被 GC。
    #[tokio::test(flavor = "multi_thread")]
    async fn cadence_rows_grow_per_tick() {
        let tmp = tempfile::tempdir().unwrap();
        let mut conn = crate::db::open(tmp.path()).unwrap();
        crate::db::migrate::run(&mut conn).unwrap();
        let db = crate::db::spawn_worker(conn);
        let stats = StatsHandle(StatsStore::new());
        // 造一个启动端口 + 一条到期 ban
        db.send(|conn| {
            conn.execute(
                "INSERT INTO servers (id,port,protocol,limit_connections,pool_address,status)
                 VALUES ('s1', 31111, 0, 100, 'p:1', 2)",
                [],
            )?;
            conn.execute(
                "INSERT INTO bans (ip, port, reason, kind, hits, created_at_ms, expires_at_ms, active)
                 VALUES ('9.9.9.9', NULL, 'handshake_flood', 'auto', 1, 0, 1, 1)",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let sched = Scheduler::new(
            db.clone(),
            stats.clone(),
            SchedulerIntervals::default(),
            "test".into(),
        );
        for _ in 0..3 {
            sched.tick_sys().await;
        }
        for _ in 0..2 {
            sched.tick_stats().await;
        }
        sched.tick_currency().await;
        sched.tick_bans_gc().await;
        let (n_sys, n_stats, n_cur, ban_active) = db
            .send(|conn| {
                let n_sys: i64 =
                    conn.query_row("SELECT COUNT(*) FROM sys_stats", [], |r| r.get(0))?;
                let n_stats: i64 =
                    conn.query_row("SELECT COUNT(*) FROM stats", [], |r| r.get(0))?;
                let n_cur: i64 =
                    conn.query_row("SELECT COUNT(*) FROM currency_stats", [], |r| r.get(0))?;
                let ba: i64 =
                    conn.query_row("SELECT active FROM bans WHERE ip='9.9.9.9'", [], |r| {
                        r.get(0)
                    })?;
                Ok((n_sys, n_stats, n_cur, ba))
            })
            .await
            .unwrap();
        assert_eq!(n_sys, 3, "30s 采样 tick 行数");
        assert_eq!(n_stats, 2, "15min 快照 tick 行数");
        assert_eq!(n_cur, 1, "币种聚合行（UNKNOWN 组）");
        assert_eq!(ban_active, 0, "到期 ban 置 inactive");
    }
}
