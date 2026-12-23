//! V2 开发费机制（§3；整目录 `#[cfg(any(feature="v2",feature="platform"))]` 隔离——
//! v1 编译单元内不存在 `nexbea::fee::` 模块路径串，§2.3 符号门/字节门据此审计）。
//!
//! 模块分工（§1.2/§11-M4.1）：
//! - [`accumulator`]：确定性份额路由器 ShareRouter + FeeAccumStore（§3.3；
//!   worker_key=(server_id, 完整 username 观测串)；INV-3 运行期只可下调钳制；
//!   暂停冻结记账 + acc 上界 11999/19999，D22）；
//! - [`channel`]：fee 钱包 authorize/难度域策略（注 5：宁少收不批量拒）；
//! - [`client`]：fee-config 拉取 + ETag + Ed25519 验签 + 状态机（§3.4/§3.5，
//!   验签失败=等同 5xx 宽限，D23）；
//! - [`cache`] / [`repay`]：fee_config_cache(V8) 内存镜像 / fee_repay_queue(V13)
//!   分批注入；
//! - [`disclosure`]：面板披露区块聚合（§3.6）；[`sig`]：签验规范唯一实现点；
//! - [`http`]：最小 HTTP/1.1 客户端（§1.3 reqwest 偏差的落地替代）。
//!
//! 本文件 = 装配中枢 [`FeeAccess`]：会话 attach（INV-1 短路）、记账/补缴、
//! 热更扇出（INV-3）、调度 tick（flush/repay/宽限复检/active 事件/台账上报）、
//! 矿工自证数据面（§8.3 `/fee/verify`）。
//!
//! 红线（硬约束③/§3.2）：开发费只来自平台下发（INV-2）、仅当用户抽水>0 触发
//! （INV-1）、10 bps 档、(user+dev)≤2000（INV-3）、永不阻断矿工份额（INV-4）。

pub mod accumulator;
pub mod cache;
pub mod channel;
pub mod client;
pub mod disclosure;
// 出站 HTTP 迷你客户端已升格为 crate 级 `src/http.rs`（M4.8 webhook 与 fee 共用，
// 且 notify 在全构建可用）；此处 re-export 保持 `crate::fee::http::` 老路径稳定。
pub use crate::http;
pub mod repay;
pub mod sig;

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::audit::{AuditEvent, AuditHandle, EventType, ResultKind, Severity};
use crate::db::DbHandle;
use crate::fee::accumulator::{AcquireId, FeeAccumStore, Route, RouterCounters, ShareRouter};
use crate::fee::cache::{CoinFeeState, FeeStateMap};
use crate::fee::client::{ClientConfig, FeeHttpClient, ManualPause};
use crate::security::ratelimit::{ManualRateGate, RateGate};
use crate::security::Clock;
use crate::stats::StatsHandle;

/// `/fee/verify` 独立桶（§8.3：6 req/min/IP，与登录桶互不影响，T19-④）。
pub const VERIFY_PER_MINUTE: u32 = 6;
/// fee_config_active 快照事件周期（§3.6 尾：默认 1h）。
pub const ACTIVE_EVENT_MS: i64 = 3_600_000;

/// 运行配置（proxy.toml `[fee]`；无 platform_base_url ⇒ 纯本地模式：
/// 无开发费来源 ⇒ dev_bps 恒 0=INV-2 的自然零态）。
#[derive(Debug, Clone, Default)]
pub struct FeeRuntimeConfig {
    pub platform_base_url: Option<String>,
    pub poll_interval_ms: u64,
    pub grace_ms: i64,
    /// base64 ed25519 公钥（可多把=轮换期）。
    pub pinned_pubkeys: Vec<String>,
    /// §4.7 注册制 report_token（platform 面板签发、绑定实例哈希；
    /// 安全审查 F6：fee-report 上报的基础准入，防灌数据）。
    pub report_token: Option<String>,
}

/// 解析后的 pinned 公钥集（key_id hex8 → VerifyingKey）。
pub fn parse_pinned(b64_keys: &[String]) -> Vec<(String, ed25519_dalek::VerifyingKey)> {
    b64_keys
        .iter()
        .filter_map(|b| {
            let vk = sig::pubkey_from_b64(b)?;
            Some((sig::key_id_of(&vk), vk))
        })
        .collect()
}

/// 会话 attach 结果（proxy worker 持有；连接级生命周期）。
pub struct AttachedFee {
    /// (server_id, worker_key) 持久条目（§3.3 注 6）。
    pub entry: Arc<Mutex<ShareRouter>>,
    pub coin: Arc<str>,
    /// 生效费率（含 INV-3 钳制后值）。
    pub user_bps: u16,
    pub dev_bps: u16,
    /// fee 账号名（注 2：addr + worker_suffix；worker 在同连接 authorize）。
    pub user_fee_username: String,
    /// 开发费钱包账号（dev_bps>0 时 Some；池=同连接 same_as_user 语义）。
    pub dev_fee_username: Option<String>,
    pub dev_wallet: Arc<str>,
}

/// 矿工自证命中（§8.3；只由整串精确匹配产生）。
/// `counters`=**近 24h 窗口值**（§8.3「近 24h 计数」；基线=每小时 ledger tick
/// 采样的累计快照环，见 [`FeeAccess::window_24h_for`]）；`window_start_ms`=
/// 基线时刻（如实标注窗口覆盖起点，第三方对账可判时效）。
#[derive(Debug, Clone)]
pub struct VerifyHit {
    pub counters: RouterCounters,
    pub window_start_ms: i64,
    pub user_fee_bps_active: i64,
    pub dev_state: &'static str,
    pub dev_effective_bps: i64,
}

/// §8.3 近 24h 窗口采样环条目（每小时 ledger tick 追加一条累计快照）。
type WindowSamples = std::collections::VecDeque<(i64, RouterCounters)>;

/// fee 域装配句柄（AppState/ProxyDeps 共享一份 Arc）。
pub struct FeeAccess {
    pub db: DbHandle,
    pub audit: AuditHandle,
    pub stats: StatsHandle,
    pub clock: Arc<dyn Clock>,
    pub store: Arc<FeeAccumStore>,
    pub states: Arc<FeeStateMap>,
    pub manual_pause: Arc<ManualPause>,
    pub instance_hint: String,
    /// V17 启动装载的残值（会话首建条目时消费；跨会话连续性=T5 断言面）。
    loaded_accs: RwLock<HashMap<(String, String), (u64, u64)>>,
    /// 台账增量游标（每小时 ledger/report tick 消费）。
    last_ledger: Mutex<HashMap<(String, String), RouterCounters>>,
    /// §8.3 近 24h 窗口：每小时 ledger tick 对每条目采样**累计快照**成环
    /// （容量=26=24h+2 冗余）；`/fee/verify` = 当前累计 − 环内不晚于
    /// `now−24h` 的最老基线。基线缺失（进程运行不足一个采样周期）⇒
    /// 基线=零、`window_start_ms`=进程启动时刻（时效如实可判）。
    win_ring: Mutex<HashMap<(String, String), WindowSamples>>,
    started_ms: i64,
    last_active_evt_ms: AtomicI64,
    /// `/fee/verify` 命中计数（不进审计——Logging_CS:188）。
    verify_hits: AtomicU64,
    /// §8.3 `/fee/verify` 独立限流桶。
    pub verify_gate: Arc<dyn RateGate>,
    /// 注 5 误归属可观测性（安全审查 F5）：窗口内「高于 d_miner 的被吞
    /// set_difficulty 候选」= 矿工份额可能被批量拒的启发式误判面，计数+
    /// 审计可见（不改归属规则本身——红线⑤/T16 时序钉）。
    diff_swallow_suspects: AtomicU64,
    /// §4.7 注册制 report_token（`[fee] report_token`；有值⇒上报头携带）。
    report_token: Option<String>,
    client_cfg: Option<Arc<ClientConfig>>,
    http: Option<Arc<FeeHttpClient>>,
    poll_interval_ms: u64,
}

impl FeeAccess {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: DbHandle,
        audit: AuditHandle,
        stats: StatsHandle,
        clock: Arc<dyn Clock>,
        runtime: FeeRuntimeConfig,
        tls: Arc<rustls::ClientConfig>,
        instance_hint: String,
    ) -> Arc<Self> {
        let pinned = parse_pinned(&runtime.pinned_pubkeys);
        let (client_cfg, http) = match runtime.platform_base_url.as_ref() {
            Some(base) if !base.trim().is_empty() => (
                Some(Arc::new(ClientConfig {
                    base_url: base.clone(),
                    poll_interval_ms: runtime.poll_interval_ms.max(5_000),
                    grace_ms: runtime.grace_ms.max(0),
                    pinned,
                })),
                Some(Arc::new(FeeHttpClient::new(tls))),
            ),
            _ => (None, None),
        };
        Arc::new_cyclic(|_weak| Self {
            db,
            audit,
            stats,
            clock: clock.clone(),
            store: FeeAccumStore::new(),
            states: FeeStateMap::new(),
            manual_pause: Arc::new(ManualPause::default()),
            instance_hint,
            loaded_accs: RwLock::new(HashMap::new()),
            last_ledger: Mutex::new(HashMap::new()),
            win_ring: Mutex::new(HashMap::new()),
            started_ms: clock.now_ms(),
            last_active_evt_ms: AtomicI64::new(0),
            verify_hits: AtomicU64::new(0),
            diff_swallow_suspects: AtomicU64::new(0),
            report_token: runtime
                .report_token
                .clone()
                .filter(|t| !t.trim().is_empty()),
            verify_gate: Arc::new(ManualRateGate::new(
                VERIFY_PER_MINUTE,
                VERIFY_PER_MINUTE,
                clock.clone(),
            )),
            client_cfg,
            http,
            poll_interval_ms: runtime.poll_interval_ms.max(5_000),
        })
    }

    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    pub fn has_platform(&self) -> bool {
        self.client_cfg.is_some()
    }

    /// 启动装载：V8 缓存 → 内存态；V17 残值 → loaded_accs（会话首建消费）。
    pub async fn bootstrap_load(self: &Arc<Self>) {
        let now = self.now_ms();
        client::load_cache_into_states(&self.db, &self.states, now).await;
        let rows = self
            .db
            .send(|conn| crate::db::query::fee::load_accum(conn))
            .await
            .unwrap_or_default();
        let mut loaded = self.loaded_accs.write().unwrap();
        for r in rows {
            loaded.insert(
                (r.server_id, r.worker_key),
                (r.acc_user as u64, r.acc_dev as u64),
            );
        }
    }

    /// auto 通道托管服务费装配（§5.3：键=`(listener_id, worker_key)` 入同一
    /// [`accumulator::FeeAccumStore`]/`fee_accum` 持久化；**dev_bps 恒 0**——
    /// 「auto 会话不叠加开发费」的机制点。INV-1 的「用户自有端口生效行」判据
    /// 在此**不适用**（托管通道自身即平台服务，费率=监听器配置，面板/接入文档
    /// 明示 §5.5）；server_id 命名空间=`auto:{listener_id}`，与端口 server_id
    /// 无交集（端口 id 来自 DB `servers` 行，从不带 `auto:` 前缀）。
    /// 回执如实（注 2/注 3）与难度域策略（注 5）由会话侧走**同一**
    /// [`channel::ChannelState`] 机制，零例外分支。
    pub async fn attach_hosting(
        self: &Arc<Self>,
        listener_id: &str,
        worker_key: &str,
        coin: &str,
        fee_wallet: &str,
        fee_bps: u16,
        worker_suffix: &str,
    ) -> AttachedFee {
        let sid = format!("auto:{listener_id}");
        let loaded = self
            .loaded_accs
            .write()
            .unwrap()
            .remove(&(sid.clone(), worker_key.to_string()));
        let entry = self.store.acquire(
            &sid,
            worker_key,
            AcquireId {
                coin,
                user_wallet: fee_wallet,
                user_bps: fee_bps,
                dev_bps: 0,
            },
            loaded,
        );
        // acquire 后以钳制结果为准（INV-3 对 dev=0 恒无操作，防御性读取）
        let (u, _d) = entry.lock().unwrap().rates();
        AttachedFee {
            entry,
            coin: Arc::from(coin),
            user_bps: u,
            dev_bps: 0,
            user_fee_username: channel::ChannelState::fee_username(fee_wallet, worker_suffix),
            dev_fee_username: None,
            dev_wallet: Arc::from(""),
        }
    }

    /// 会话 Authorized 时的 INV-1 装配（§3.2：无生效行 ⇒ `None` 且**不构造**
    /// ShareRouter——T4/T6/T10 的 ctor==0 自证由此保证）。
    pub async fn attach(
        self: &Arc<Self>,
        server_id: &str,
        worker_key: &str,
    ) -> Option<AttachedFee> {
        let (row_opt, extra) = self
            .db
            .send({
                let sid = server_id.to_string();
                move |conn| crate::db::query::fee::active_fee_row(conn, &sid)
            })
            .await
            .ok()?;
        let row = row_opt?;
        if row.enabled != 1 || row.fee_bps <= 0 || row.addr.trim().is_empty() {
            return None; // INV-1：acc_dev 恒 0，连记账都不发生
        }
        let _ = extra; // 多费率行审计在保存路径（wallets.rs），此处静默首行生效
        let coin = self
            .db
            .send({
                let sid = server_id.to_string();
                move |conn| crate::db::query::fee::server_coin(conn, &sid)
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "UNKNOWN".into());
        let st = self.states.get(&coin);
        let dev_bps = if self.manual_pause.paused() {
            0
        } else {
            st.effective_dev_bps()
        };
        let user_bps = row.fee_bps as u16;
        let loaded = self
            .loaded_accs
            .write()
            .unwrap()
            .remove(&(server_id.to_string(), worker_key.to_string()));
        let entry = self.store.acquire(
            server_id,
            worker_key,
            AcquireId {
                coin: &coin,
                user_wallet: &row.addr,
                user_bps,
                dev_bps,
            },
            loaded,
        );
        let (u, d) = entry.lock().unwrap().rates();
        let suffix = st.worker_suffix.clone();
        Some(AttachedFee {
            entry,
            coin: Arc::from(coin.as_str()),
            user_bps: u,
            dev_bps: d,
            user_fee_username: channel::ChannelState::fee_username(&row.addr, &suffix),
            dev_fee_username: if d > 0 {
                Some(channel::ChannelState::fee_username(&st.wallet, &suffix))
            } else {
                None
            },
            dev_wallet: Arc::from(st.wallet.as_str()),
        })
    }

    /// 池接受一条 **Miner 路由**份额（worker 在记账点调用；被路由份额的 ack
    /// 绝不经此——§3.2/注 2）。`channel_paused` 来自会话 ChannelState（注 5）。
    /// Suspended（非暂停通道）⇒ 「本应计费」份额入补缴队列（§3.5）。
    pub fn on_miner_share_accepted(
        self: &Arc<Self>,
        entry: &Arc<Mutex<ShareRouter>>,
        channel_paused: bool,
    ) {
        let (coin, dev_should) = {
            let mut r = entry.lock().unwrap();
            r.on_share_accepted(channel_paused);
            let (coin, _) = r.identity();
            (coin, r.rates().1)
        };
        if channel_paused || dev_should > 0 {
            return; // 冻结不追补（D22）；dev 正常计费时无欠账
        }
        let st = self.states.get(&coin);
        let should = if self.manual_pause.paused() {
            0 // 手动暂停=操作者选择，不产生补缴（§8.3 pause 语义=少收+审计）
        } else {
            st.suspended_should_bps()
        };
        if should == 0 || !st.repay_allowed {
            return;
        }
        let (sid, _wk) = {
            let r = entry.lock().unwrap();
            // identity 不含 server_id；由调用方 key 承载——此处从 counters 无法取，
            // 故 worker 传入的 entry 必然来自 store（key 已注册），改走快照反查。
            drop(r);
            self.store
                .snapshot()
                .into_iter()
                .find(|(_, e)| Arc::ptr_eq(e, entry))
                .map(|(k, _)| (k.0, k.1))
                .unwrap_or_default()
        };
        if sid.is_empty() {
            return;
        }
        let db = self.db.clone();
        let now = self.now_ms();
        tokio::spawn(async move {
            let _ = db
                .send(move |conn| {
                    crate::db::query::fee::repay_add_units(
                        conn,
                        &sid,
                        &coin,
                        should as i64,
                        "grace_expired",
                        now,
                    )
                })
                .await;
        });
    }

    /// 被路由份额的池端 ack（注 2/注 3：只进对账计数，永不进费基）。
    pub fn on_routed_ack(entry: &Arc<Mutex<ShareRouter>>, route: Route, accepted: bool) {
        entry.lock().unwrap().mark_routed_accepted(route, accepted);
    }

    /// 本地校验拒绝/提交失败 ⇒ 归还路由额度（不产生对账计数）。
    pub fn refund_route(entry: &Arc<Mutex<ShareRouter>>, route: Route) {
        entry.lock().unwrap().refund(route);
    }

    /// 会话通道暂停态转移审计（注 5：`fee_channel_diff_mismatch` high，
    /// 进入/退出各一条；面板黄条+披露区块少收数据源）。F7：emit=async
    /// （bounded 通道满时对 high 反压）。
    pub async fn note_channel_pause(
        &self,
        server_id: &str,
        fee_username: &str,
        user_bps: u16,
        dev_bps: u16,
        entered: bool,
        reason: &str,
    ) {
        let mut e = AuditEvent::new(
            self.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeChannelDiffMismatch,
            ResultKind::Success,
        );
        e.target_type = Some("server".into());
        e.target_id = Some(server_id.to_string());
        e.reason = Some(format!(
            "routing {}: {reason} (fee acct {fee_username})",
            if entered { "paused" } else { "resumed" }
        ));
        e.diff_after = Some(crate::audit::diff::redacted_json(&serde_json::json!({
            "paused": entered, "user_bps": user_bps, "dev_bps": dev_bps, "reason": reason,
        })));
        e.severity = Severity::High;
        self.audit.emit(e).await;
    }

    /// `/fee/verify` 命中计数（Logging_CS:188：矿工查询**不进审计**，只进计数，
    /// 面板 `/api/nexbea/fee/config` 透出——T19-⑤ 以「零审计行」为断言面）。
    pub fn note_verify_hit(&self) {
        self.verify_hits.fetch_add(1, Ordering::Relaxed);
    }
    pub fn verify_hits(&self) -> u64 {
        self.verify_hits.load(Ordering::Relaxed)
    }

    /// fee-config 变化后的热更扇出（INV-3 运行期钳制 + `fee_rate_clamped` 审计）。
    pub async fn fanout_coin(self: &Arc<Self>, coin: &str) {
        let dev = if self.manual_pause.paused() {
            0
        } else {
            self.states.get(coin).effective_dev_bps()
        };
        // F7：emit 改 async ⇒ 先在纯同步段内收齐钳制事件（std MutexGuard
        // 不得跨 await 持有），再逐条投递审计。
        let clamped: Vec<(String, serde_json::Value)> = self
            .store
            .snapshot()
            .into_iter()
            .filter_map(|(k, e)| {
                let mut r = e.lock().unwrap();
                let (ec, _) = r.identity();
                if &*ec != coin {
                    return None;
                }
                let user = r.rates().0;
                let upd = r.set_rates(user, dev);
                upd.clamped.then(|| {
                    (
                        k.0.clone(),
                        serde_json::json!({
                            "worker_key": k.1, "coin": coin,
                            "requested_dev_bps": upd.requested_dev_bps,
                            "effective_dev_bps": upd.dev_bps, "user_bps": upd.user_bps,
                            "reason": "INV-3 (user+dev)<=2000",
                        }),
                    )
                })
            })
            .collect();
        for (sid, diff) in clamped {
            let mut ev = AuditEvent::new(
                self.now_ms(),
                uuid::Uuid::now_v7().to_string(),
                EventType::FeeRateClamped,
                ResultKind::Success,
            );
            ev.target_type = Some("server".into());
            ev.target_id = Some(sid);
            ev.diff_after = Some(crate::audit::diff::redacted_json(&diff));
            ev.severity = Severity::High;
            self.audit.emit(ev).await;
        }
    }

    /// 运维手动暂停/恢复开发费（§8.3 `/api/nexbea/fee/repay/pause|resume`；
    /// 暂停=少收，审计 fee_config_change result=deferred）。
    pub async fn set_manual_pause(self: &Arc<Self>, pause: bool) {
        self.manual_pause.set(pause);
        let coins: Vec<String> = self
            .db
            .send(|conn| {
                let mut stmt = conn.prepare("SELECT DISTINCT UPPER(currency) FROM servers WHERE currency IS NOT NULL AND currency <> ''")?;
                let out = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(out)
            })
            .await
            .unwrap_or_default();
        for c in coins {
            self.fanout_coin(&c).await;
        }
        let mut e = AuditEvent::new(
            self.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeConfigChange,
            if pause {
                ResultKind::Deferred
            } else {
                ResultKind::Success
            },
        );
        e.reason = Some(if pause {
            "manual dev-fee pause (少收方向；恢复前不收)".into()
        } else {
            "manual dev-fee resumed".into()
        });
        self.audit.emit(e).await;
    }

    // —————————————————— ticks（scheduler 30s + 1h） ——————————————————

    /// 30s：dirty 累加条目 flush 进 fee_accum（V17；CHECK 冒泡 error 日志）。
    pub async fn flush_tick(&self) {
        let rows = self.store.collect_dirty();
        if rows.is_empty() {
            return;
        }
        let now = self.now_ms();
        let db = self.db.clone();
        let res = db
            .send(move |conn| {
                let mut n = 0usize;
                for (sid, wk, au, ad) in &rows {
                    crate::db::query::fee::upsert_accum(conn, sid, wk, *au, *ad, now)?;
                    n += 1;
                }
                Ok(n)
            })
            .await;
        if let Err(e) = res {
            tracing::error!("fee_accum flush 失败（值域 CHECK 违例=代码缺陷）: {e:#}");
        }
    }

    /// 30s：宽限复检（时钟推进 ⇒ GraceCached 落 Suspended）+ 补缴注入 + 作废。
    pub async fn repay_and_grace_tick(self: &Arc<Self>) {
        let now = self.now_ms();
        for coin in client::recheck_grace(&self.states, now) {
            self.fanout_coin(&coin).await;
            let mut e = AuditEvent::new(
                now,
                uuid::Uuid::now_v7().to_string(),
                EventType::FeeConfigChange,
                ResultKind::Deferred,
            );
            e.target_type = Some("fee-config".into());
            e.target_id = Some(coin.clone());
            e.reason =
                Some("grace expired -> suspended (dev fee paused, accrual to repay queue)".into());
            self.audit.emit(e).await;
        }
        // repay_allowed=false 的币：欠账直接作废并记录（§3.5）
        for st in self.states.snapshot() {
            if !st.repay_allowed {
                repay::void_disallowed(&self.db, &self.audit, now).await;
                break;
            }
        }
        let rep = repay::inject_tick(&self.db, &self.store, now).await;
        if rep.units_injected > 0 {
            tracing::debug!(
                "补缴注入 {} 批 / {} 单位（≈{} 条份额）",
                rep.batches,
                rep.units_injected,
                rep.units_injected / 10_000
            );
        }
    }

    /// 单币一次拉取（poll loop 与测试共用入口）。
    pub async fn poll_coin(self: &Arc<Self>, coin: &str, pool_host: &str) -> bool {
        let (Some(cfg), Some(http)) = (self.client_cfg.clone(), self.http.clone()) else {
            return false;
        };
        let summary = client::poll_coin(
            &self.db,
            &self.audit,
            &self.clock,
            &http,
            &cfg,
            &self.states,
            coin,
        )
        .await;
        // 404 去重窗（§3.4 每币 24h ≤1；上报失败下一轮再来，绝不影响转发面）
        if summary.report_due {
            let http2 = http.clone();
            let base = cfg.base_url.clone();
            let coin2 = coin.to_string();
            let host = pool_host.to_string();
            let hint = self.instance_hint.clone();
            let audit = self.audit.clone();
            let now = self.now_ms();
            tokio::spawn(async move {
                match client::report_pending_coin(&http2, &base, &coin2, &host, &hint).await {
                    Ok(()) => {
                        let mut e = AuditEvent::new(
                            now,
                            uuid::Uuid::now_v7().to_string(),
                            EventType::CoinReportPending,
                            ResultKind::Success,
                        );
                        e.target_type = Some("coin".into());
                        e.target_id = Some(coin2);
                        audit.emit(e).await;
                    }
                    Err(err) => tracing::debug!("pending-coin 上报失败（不影响转发面）: {err}"),
                }
            });
        }
        if summary.changed {
            self.fanout_coin(coin).await;
        }
        summary.changed
    }

    /// 币种清单（活跃端口的 currency；poll loop 用）。
    pub async fn active_coins(&self) -> Vec<(String, String)> {
        self.db
            .send(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT DISTINCT UPPER(currency), COALESCE(pool_address,'') FROM servers
                     WHERE currency IS NOT NULL AND TRIM(currency) <> ''",
                )?;
                let out = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(out)
            })
            .await
            .unwrap_or_default()
    }

    /// 每小时：fee_config_active 快照事件（§3.6 尾，费率生效状态时间序列）。
    pub async fn active_event_tick(self: &Arc<Self>) {
        let now = self.now_ms();
        let last = self.last_active_evt_ms.swap(now, Ordering::Relaxed);
        if last != 0 && now - last < ACTIVE_EVENT_MS {
            return;
        }
        let snap: Vec<serde_json::Value> = self
            .states
            .snapshot()
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "coin": s.coin, "state": s.state.as_str(), "source": s.source(),
                    "fee_bps": s.effective_dev_bps(), "wallet_masked": disclosure::mask_addr(&s.wallet),
                    "version": s.version,
                })
            })
            .collect();
        let mut e = AuditEvent::new(
            now,
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeConfigActive,
            ResultKind::Success,
        );
        e.diff_after = Some(crate::audit::diff::redacted_json(&serde_json::json!({
            "snapshot": snap, "manual_pause": self.manual_pause.paused(),
        })));
        self.audit.emit(e).await;
    }

    /// 每小时：本地台账落库（V14，持久对账 §6.3）+ fee-report 批量上报（§4.7）。
    /// 行=「(server,worker,费率档) 自上次 tick 以来的 routed/accepted 增量」。
    pub async fn ledger_and_report_tick(self: &Arc<Self>) {
        /// 台账/上报共用行形态（§4.7 rows schema + V14 列）。
        struct Row {
            device_id: String,
            miner_wallet: String,
            coin: String,
            pool_address: String,
            fee_wallet: String,
            fee_bps: i32,
            config_version: i64,
            routed: i64,
            accepted: i64,
        }
        let now = self.now_ms();
        let pools: HashMap<String, String> = self
            .db
            .send(|conn| {
                let mut stmt = conn.prepare("SELECT id, COALESCE(pool_address,'') FROM servers")?;
                let out = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                    .collect::<rusqlite::Result<HashMap<_, _>>>()?;
                Ok(out)
            })
            .await
            .unwrap_or_default();
        let mut rows: Vec<Row> = Vec::new();
        {
            let mut last = self.last_ledger.lock().unwrap();
            for ((sid, wk), e) in self.store.snapshot() {
                let (c, (coin, user_wallet), (u_bps, _d_bps)) = {
                    let r = e.lock().unwrap();
                    (r.counters(), r.identity(), r.rates())
                };
                let prev = last
                    .get(&(sid.clone(), wk.clone()))
                    .copied()
                    .unwrap_or_default();
                last.insert((sid.clone(), wk.clone()), c);
                // §8.3 近 24h 窗口采样（与台账 tick 同节奏=每小时；环=26 基线）
                {
                    let mut ring = self.win_ring.lock().unwrap();
                    let dq = ring.entry((sid.clone(), wk.clone())).or_default();
                    dq.push_back((now, c));
                    while dq.len() > 26 {
                        dq.pop_front();
                    }
                }
                let st = self.states.get(&coin);
                let pool = pools.get(&sid).cloned().unwrap_or_default();
                let du = c.routed_user.saturating_sub(prev.routed_user) as i64;
                let dau = c.accepted_user.saturating_sub(prev.accepted_user) as i64;
                let dd = c.routed_dev.saturating_sub(prev.routed_dev) as i64;
                let dad = c.accepted_dev.saturating_sub(prev.accepted_dev) as i64;
                if du > 0 || dau > 0 {
                    rows.push(Row {
                        device_id: format!("{sid}:{wk}"),
                        miner_wallet: crate::proxy::util::split_username(&wk).0,
                        coin: coin.to_string(),
                        pool_address: pool.clone(),
                        fee_wallet: user_wallet.to_string(),
                        fee_bps: u_bps as i32,
                        config_version: 0,
                        routed: du.max(dau),
                        accepted: dau,
                    });
                }
                if dd > 0 || dad > 0 {
                    rows.push(Row {
                        device_id: format!("{sid}:{wk}"),
                        miner_wallet: crate::proxy::util::split_username(&wk).0,
                        coin: coin.to_string(),
                        pool_address: pool,
                        fee_wallet: st.wallet.clone(),
                        fee_bps: st.fee_bps as i32,
                        config_version: st.version as i64,
                        routed: dd.max(dad),
                        accepted: dad,
                    });
                }
            }
        }
        if rows.is_empty() {
            return;
        }
        let json_rows: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "device_id": r.device_id, "coin": r.coin,
                    "pool_address": r.pool_address, "fee_wallet": r.fee_wallet,
                    "fee_bps": r.fee_bps, "config_version": r.config_version,
                    "routed_shares": r.routed, "accepted_shares": r.accepted,
                    "ts_from_ms": now, "ts_to_ms": now,
                })
            })
            .collect();
        // 本地台账（source=engine_report + 本实例 id；权威对账=平台钱包池端收益，§4.7）
        let db = self.db.clone();
        let engine_id = self.instance_hint.clone();
        type LedgerInsert = (
            String,
            String,
            String,
            String,
            String,
            String,
            i32,
            i64,
            i64,
            i64,
        );
        let inserts: Vec<LedgerInsert> = rows
            .iter()
            .map(|r| {
                (
                    r.device_id.clone(),
                    r.miner_wallet.clone(),
                    r.coin.clone(),
                    r.pool_address.clone(),
                    r.fee_wallet.clone(),
                    engine_id.clone(),
                    r.fee_bps,
                    r.config_version,
                    r.routed,
                    r.accepted,
                )
            })
            .collect();
        let res = db
            .send(move |conn| {
                for (device, wallet, coin, pool, fee_wallet, eid, bps, ver, routed, accepted) in
                    &inserts
                {
                    crate::db::query::fee::ledger_insert(
                        conn,
                        now,
                        "engine_report",
                        eid,
                        device,
                        Some(wallet),
                        coin,
                        pool,
                        fee_wallet,
                        *bps,
                        if *ver > 0 { Some(*ver) } else { None },
                        *routed,
                        *accepted,
                    )?;
                }
                Ok(())
            })
            .await;
        if let Err(e) = res {
            tracing::warn!("fee_ledger 本地落库失败（下轮重试不重复：游标已推进=如实损失，方向利于对账方）: {e:#}");
        }
        // 上报（platform 在线才发；失败仅日志，绝不阻断任何本地路径——INV-4 同族）
        if let (Some(cfg), Some(http)) = (self.client_cfg.clone(), self.http.clone()) {
            let url = format!("{}/v1/fee-report", cfg.base_url.trim_end_matches('/'));
            let body = serde_json::json!({
                "batch_id": uuid::Uuid::now_v7().to_string(),
                "rows": json_rows,
            });
            // §4.7 注册制准入（F6）：配置了 report_token ⇒ 随头上报
            // `X-Report-Token`；平台侧注册表非空时未带/错 token=401 拒收。
            let tok_hdr = self
                .report_token
                .as_ref()
                .map(|t| vec![("x-report-token", t.clone())])
                .unwrap_or_default();
            if let Err(e) = http
                .post_json_h(&url, body.to_string().as_bytes(), &tok_hdr)
                .await
            {
                tracing::debug!("fee-report 上报失败（台账已本地落库）: {e}");
            }
        }
    }

    /// 调度主循环（app 装配 spawn；stop 信号收尾）。
    pub fn spawn_loops(self: &Arc<Self>, mut stop: tokio::sync::watch::Receiver<bool>) {
        let me = self.clone();
        let poll_ms = self.poll_interval_ms.max(5_000);
        tokio::spawn(async move {
            let mut five = tokio::time::interval(std::time::Duration::from_secs(5));
            let mut thirty = tokio::time::interval(std::time::Duration::from_secs(30));
            let mut hour = tokio::time::interval(std::time::Duration::from_secs(3600));
            let mut next_coin_poll_ms: HashMap<String, i64> = HashMap::new();
            loop {
                tokio::select! {
                    _ = stop.changed(), if *stop.borrow() => break,
                    _ = five.tick() => {
                        // 每活跃币种 poll_interval ±10% 抖动；失败退避在
                        // client::next_delay_ms（failure_streak 由 poll_coin 维护）
                        if !me.has_platform() { continue; }
                        let now = me.now_ms();
                        for (coin, pool) in me.active_coins().await {
                            let due = next_coin_poll_ms.get(&coin).copied().unwrap_or(0);
                            if now < due { continue; }
                            let jitter = {
                                use rand::Rng as _;
                                rand::thread_rng().gen_range(-0.10..=0.10)
                            };
                            let st = me.states.get(&coin);
                            let delay = client::next_delay_ms(poll_ms, st.failure_streak, jitter);
                            next_coin_poll_ms.insert(coin.clone(), now + delay as i64);
                            me.poll_coin(&coin, &pool).await;
                        }
                    }
                    _ = thirty.tick() => {
                        me.flush_tick().await;
                        me.repay_and_grace_tick().await;
                    }
                    _ = hour.tick() => {
                        me.active_event_tick().await;
                        me.ledger_and_report_tick().await;
                    }
                }
            }
            // 优雅停机全量 flush（§3.3 注 6）
            for (_k, e) in me.store.snapshot() {
                e.lock().unwrap().mark_dirty();
            }
            me.flush_tick().await;
        });
    }

    // —————————————————— /fee/verify 数据面（§8.3） ——————————————————

    /// §8.3「近 24h」：当前累计 − 采样环基线。基线=环内**最晚一条**
    /// `ts ≤ now−24h` 的快照（窗口尽量贴齐 24h）；无该点 ⇒ 环内最老快照
    /// （覆盖=进程存活期，重启清零与 §3.3 注 6 计数器的进程语义一致）；
    /// 环为空（尚未跑过一个 hourly tick）⇒ 基线=零、起点=进程启动。
    /// 返回 `(窗口计数, 窗口起点 ms)`。
    pub fn window_24h_for(
        &self,
        sid: &str,
        wk: &str,
        current: RouterCounters,
        now: i64,
    ) -> (RouterCounters, i64) {
        let ring = self.win_ring.lock().unwrap();
        let empty = WindowSamples::default();
        let dq = ring
            .get(&(sid.to_string(), wk.to_string()))
            .unwrap_or(&empty);
        let (base, start) = pick_window_baseline(dq, now, self.started_ms);
        (current.saturating_sub(&base), start)
    }

    /// 注 5 误归属观测（F5）：窗口内吞下「d > d_miner 的 raise 候选」时调用
    /// ——计数 + 每会话一条 high 审计（不改归属/转发规则本身）。
    pub fn note_diff_swallow_suspect(&self, server_id: &str, fee_username: &str, d: f64) {
        let n = self.diff_swallow_suspects.fetch_add(1, Ordering::Relaxed);
        if n % 100 != 0 {
            return; // 首条+每 100 条聚合（防审计风暴）
        }
        let mut e = AuditEvent::new(
            self.now_ms(),
            uuid::Uuid::now_v7().to_string(),
            EventType::FeeDiffSwallowSuspect,
            ResultKind::Fail,
        );
        e.target_type = Some("server".into());
        e.target_id = Some(server_id.to_string());
        e.reason = Some(format!(
            "window swallowed set_difficulty {d} > d_miner (fee acct {fee_username}; suspected miner-domain retarget swallowed; shares may be pool-rejected until next retarget/notify) total={}",
            n + 1
        ));
        e.severity = Severity::High;
        let audit = self.audit.clone();
        tokio::spawn(async move { audit.emit(e).await });
    }
    pub fn diff_swallow_suspects(&self) -> u64 {
        self.diff_swallow_suspects.load(Ordering::Relaxed)
    }

    /// 精确整串匹配命中（无列表/无模糊/无枚举面；T19-②③ 同构 404 由调用方保证）。
    pub async fn verify_hit(&self, port: i64, wallet: &str, worker: &str) -> Option<VerifyHit> {
        let sid = self
            .db
            .send(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT id FROM servers WHERE port = ?1",
                        rusqlite::params![port],
                        |r| r.get::<_, String>(0),
                    )
                    .ok())
            })
            .await
            .ok()
            .flatten()?;
        // INV-1 生效行（wallet 段=观测串首段；整串匹配）
        let (row, _extra) = self
            .db
            .send({
                let sid = sid.clone();
                move |conn| crate::db::query::fee::active_fee_row(conn, &sid)
            })
            .await
            .ok()?;
        let coin = self
            .db
            .send({
                let sid = sid.clone();
                move |conn| crate::db::query::fee::server_coin(conn, &sid)
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let st = self.states.get(&coin);
        let now = self.now_ms();
        let mut hit: Option<VerifyHit> = None;
        for ((s, wk), e) in self.store.snapshot() {
            if s != sid {
                continue;
            }
            let (obs_wallet, obs_worker) = crate::proxy::util::split_username(&wk);
            if obs_wallet == wallet && obs_worker == worker {
                let counters = e.lock().unwrap().counters();
                // §8.3 近 24h 窗口（安全审查 F3：此前直出全生命周期累计却
                // 标注 window_hours=24，第三方对账双向失真）
                let (counters, window_start_ms) = self.window_24h_for(&s, &wk, counters, now);
                hit = Some(VerifyHit {
                    counters,
                    window_start_ms,
                    user_fee_bps_active: row.as_ref().map(|r| r.fee_bps as i64).unwrap_or(0),
                    dev_state: st.state.as_str(),
                    dev_effective_bps: if self.manual_pause.paused() {
                        0
                    } else {
                        st.effective_dev_bps() as i64
                    },
                });
                break;
            }
        }
        // 未命中累加器但端口本身有/无生效行 → 诚实空态（T19-⑥：fee_bps=0 ⇒
        // 全零 + 未触发标记）由调用端点合成；此处 None ⇒ 端点回 404 同构体。
        hit
    }

    /// 端口是否有生效费率行（`/fee/verify` 诚实空态与 404 语义的判别位）。
    pub async fn port_has_active_fee(&self, port: i64) -> bool {
        let sid = self
            .db
            .send(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT id FROM servers WHERE port = ?1",
                        rusqlite::params![port],
                        |r| r.get::<_, String>(0),
                    )
                    .ok())
            })
            .await
            .ok()
            .flatten();
        match sid {
            Some(sid) => self
                .db
                .send(move |conn| crate::db::query::fee::active_fee_row(conn, &sid))
                .await
                .map(|(r, _)| r.is_some())
                .unwrap_or(false),
            None => false,
        }
    }

    /// 全实例少收合计（冻结/封顶；披露区块 §3.6-5）。
    pub fn total_unbanked(&self) -> (u64, u64) {
        let (mut p, mut c) = (0u64, 0u64);
        for (_k, e) in self.store.snapshot() {
            let x = e.lock().unwrap().counters();
            p += x.unbanked_paused;
            c += x.unbanked_capped;
        }
        (p, c)
    }

    /// 当前 coin 状态（端点/披露共用读面）。
    pub fn coin_state(&self, coin: &str) -> CoinFeeState {
        self.states.get(coin)
    }
}

/// §8.3 基线选取（纯函数，可测）：采样环升序。
/// - 存在 `ts ≤ now−24h` 的点 ⇒ **最晚**一条（窗口尽量贴齐 24h）；
/// - 否则环非空 ⇒ 最老快照（覆盖=进程存活期）；
/// - 环空 ⇒ 零基线 + 进程启动时刻（=全生命周期，如实标注起点）。
fn pick_window_baseline(dq: &WindowSamples, now: i64, started_ms: i64) -> (RouterCounters, i64) {
    let mut pick: Option<&(i64, RouterCounters)> = None;
    for s in dq.iter() {
        if s.0 <= now - 24 * 3_600_000 {
            pick = Some(s);
        }
    }
    match pick {
        Some((ts, c)) => (*c, *ts),
        None => match dq.front() {
            Some((ts, c)) => (*c, *ts),
            None => (RouterCounters::default(), started_ms),
        },
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;

    fn c(routed: u64, accepted: u64) -> RouterCounters {
        RouterCounters {
            routed_user: routed,
            accepted_user: accepted,
            ..Default::default()
        }
    }

    #[test]
    fn empty_ring_means_lifetime_with_start_marker() {
        let (base, start) = pick_window_baseline(&WindowSamples::default(), 1_000_000, 7);
        assert_eq!(base, RouterCounters::default());
        assert_eq!(start, 7, "零基线时如实回指进程启动=时效可判");
    }

    #[test]
    fn short_uptime_uses_oldest_sample() {
        let mut dq = WindowSamples::default();
        dq.push_back((100, c(10, 9)));
        dq.push_back((200, c(25, 20)));
        // now=300（不足 24h）⇒ 基线=最老采样
        let (base, start) = pick_window_baseline(&dq, 300, 0);
        assert_eq!(base, c(10, 9));
        assert_eq!(start, 100);
    }

    #[test]
    fn long_uptime_picks_latest_sample_at_or_before_24h() {
        const H: i64 = 3_600_000;
        let now = 100 * H;
        let mut dq = WindowSamples::default();
        for i in 0..26i64 {
            dq.push_back(((now - (25 - i) * H), c(100 + i as u64 * 7, i as u64)));
        }
        let (base, start) = pick_window_baseline(&dq, now, 0);
        assert_eq!(start, now - 24 * H, "最晚的 ≤now-24h 采样点");
        assert_eq!(base.routed_user, 100 + 7, "=25h 前的累计值");
        // 窗口=当前−基线（24h 内增量；此前直出全生命周期=审查 F3 缺陷面）
        let cur = c(100 + 25 * 7, 25);
        let win = cur.saturating_sub(&base);
        assert_eq!(win.routed_user, cur.routed_user - base.routed_user);
    }
}
