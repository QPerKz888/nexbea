//! 锁定状态机与防爆破参数（§7.2 参数表——**全工程单点定义**；`[security]` 可后续覆盖，
//! M1 以本表为生效值，面板 `/api/nexbea/security/params` 只读展示同源数据）。
//!
//! 双轨（D17）：账号锁定（本文件纯函数）× IP 防御（login.rs/ip_buckets + ratelimit）。
//! 自动锁定升档封顶 g3=60min；永久锁仅 CLI/面板口令操作可达（`users::set_permanent_lock`）。

use std::collections::VecDeque;

/// §7.2 参数表账号侧常量。
#[derive(Debug, Clone, Copy)]
pub struct LockoutParams {
    /// #3 锁定阈值：5 败 / 15min 窗。
    pub threshold: i64,
    pub window_ms: i64,
    /// #4 指数档位 15m→30m→60m；自动升档封顶 g3（generation≥3 恒 60min）。
    pub durations_ms: [i64; 3],
    /// 自动封顶档位；之后 generation 仅展示用。
    pub capped_generation: i32,
}

impl Default for LockoutParams {
    fn default() -> Self {
        Self {
            threshold: 5,
            window_ms: 15 * 60 * 1000,
            durations_ms: [15 * 60 * 1000, 30 * 60 * 1000, 60 * 60 * 1000],
            capped_generation: 3,
        }
    }
}

/// 账号锁定状态（nexbea_users 行的子集投影，纯数据便于单测）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserLockState {
    pub failed_count: i64,
    pub window_started_at_ms: Option<i64>,
    pub lock_generation: i32,
    /// 编码约定见 models/user.rs：None=无锁；Some(>0)=到期；Some(MIN)=永久。
    pub locked_until_ms: Option<i64>,
}

/// 一次失败后的迁移结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureTransition {
    pub state: UserLockState,
    /// 本次失败触发进入锁定（面板 423 + 审计 lockout_created{generation,until,via="auto"}）。
    pub entered_lock: Option<LockEntered>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockEntered {
    pub generation: i32,
    pub until_ms: i64,
    /// 已处封顶档（g3 之后再触发）→ 审计 lockout_capped（high，每小时至多一条由调用方去重）。
    pub capped: bool,
}

/// 失败事件处理（**纯函数**：状态进、状态出；落库在 users::write_lock_state）。
pub fn on_failure(prev: &UserLockState, now_ms: i64, p: &LockoutParams) -> FailureTransition {
    let mut s = prev.clone();

    // 锁定期内继续失败：不重置、不回显差异（同构 401/423，§7.2 Locked 自环）。
    if is_locked(prev, now_ms) {
        return FailureTransition {
            state: s,
            entered_lock: None,
        };
    }

    // 到期自然解锁 → Counting（窗口重开）。
    if let Some(until) = prev.locked_until_ms {
        if until != crate::models::user::PERMANENT_LOCK_SENTINEL && until <= now_ms {
            s.failed_count = 0;
            s.window_started_at_ms = None;
            s.locked_until_ms = None; // 解锁哨兵化：写 0 以区分永久锁（见 models/user.rs）
        }
    }

    // 15min 观察窗：窗口起点为空或已过期 → 重开窗口。
    let window_open = match s.window_started_at_ms {
        Some(start) => now_ms - start < p.window_ms,
        None => false,
    };
    if !window_open {
        s.window_started_at_ms = Some(now_ms);
        s.failed_count = 0;
    }
    s.failed_count += 1;

    let mut entered = None;
    if s.failed_count >= p.threshold {
        s.lock_generation += 1;
        let idx = (s.lock_generation.min(p.capped_generation) as usize)
            .saturating_sub(1)
            .min(2);
        let duration = p.durations_ms[idx];
        let until = now_ms + duration;
        s.locked_until_ms = Some(until);
        s.failed_count = 0;
        s.window_started_at_ms = None;
        entered = Some(LockEntered {
            generation: s.lock_generation,
            until_ms: until,
            capped: s.lock_generation > p.capped_generation,
        });
    }
    FailureTransition {
        state: s,
        entered_lock: entered,
    }
}

/// 登录成功销毁账号位（§7.2-①）。
pub fn on_success() -> UserLockState {
    UserLockState::default()
}

/// 当前是否锁定（永久锁哨兵恒 true；到期视为未锁）。
pub fn is_locked(s: &UserLockState, now_ms: i64) -> bool {
    match s.locked_until_ms {
        None => false,
        Some(until) => until == crate::models::user::PERMANENT_LOCK_SENTINEL || until > now_ms,
    }
}

/// 423 的 Retry-After 秒数。
pub fn retry_after_secs(s: &UserLockState, now_ms: i64) -> i64 {
    match s.locked_until_ms {
        Some(until) if until != crate::models::user::PERMANENT_LOCK_SENTINEL && until > now_ms => {
            ((until - now_ms) / 1000).max(1)
        }
        _ => 0,
    }
}

// ———————————————————————— 全局验证码升级门（§7.2-③） ————————————————————————

/// 参数表 #23：失败速率 ≥60 次/分 全员强制 captcha；<30 次/分解除。
#[derive(Debug, Clone, Copy)]
pub struct GlobalCaptchaParams {
    pub window_ms: i64,
    pub engage_per_window: usize,
    pub disengage_below_per_window: usize,
}

impl Default for GlobalCaptchaParams {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            engage_per_window: 60,
            disengage_below_per_window: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalGateEvent {
    Engaged,
    Disengaged,
}

/// 滑窗计数 + 迟滞（单管理员正常使用不可能触发该速率，§7.2-③）。
#[derive(Default)]
pub struct GlobalCaptchaGate {
    failures: VecDeque<i64>,
    engaged: bool,
}

impl GlobalCaptchaGate {
    pub fn is_engaged(&self) -> bool {
        self.engaged
    }

    /// 记录一次失败并评估迟滞；返回状态翻转事件（调用方出审计）。
    pub fn record_failure(
        &mut self,
        now_ms: i64,
        p: &GlobalCaptchaParams,
    ) -> Option<GlobalGateEvent> {
        self.failures.push_back(now_ms);
        self.prune(now_ms, p);
        let rate = self.failures.len();
        if !self.engaged && rate >= p.engage_per_window {
            self.engaged = true;
            return Some(GlobalGateEvent::Engaged);
        }
        if self.engaged && rate < p.disengage_below_per_window {
            self.engaged = false;
            return Some(GlobalGateEvent::Disengaged);
        }
        None
    }

    /// 每次评估都要调用（解除条件可能在无新失败时满足；登录入口顺带调用）。
    pub fn evaluate(&mut self, now_ms: i64, p: &GlobalCaptchaParams) -> Option<GlobalGateEvent> {
        self.prune(now_ms, p);
        let rate = self.failures.len();
        if self.engaged && rate < p.disengage_below_per_window {
            self.engaged = false;
            return Some(GlobalGateEvent::Disengaged);
        }
        None
    }

    fn prune(&mut self, now_ms: i64, p: &GlobalCaptchaParams) {
        while let Some(&front) = self.failures.front() {
            if now_ms - front >= p.window_ms {
                self.failures.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_15min() {
        let p = LockoutParams::default();
        let mut s = UserLockState::default();
        let t0 = 1_700_000_000_000i64;
        for i in 1..5 {
            let t = on_failure(&s, t0 + i, &p);
            assert!(t.entered_lock.is_none(), "第 {i} 败不锁");
            s = t.state;
        }
        let t5 = on_failure(&s, t0 + 5, &p);
        let e = t5.entered_lock.clone().expect("第 5 败进入锁定");
        assert_eq!(e.generation, 1);
        assert_eq!(e.until_ms - (t0 + 5), 15 * 60 * 1000);
        assert!(!e.capped);
        assert!(is_locked(&t5.state, t0 + 6));
        assert_eq!(retry_after_secs(&t5.state, t0 + 6), 15 * 60 - 1);
    }

    #[test]
    fn locked_window_failures_do_not_change_state() {
        let p = LockoutParams::default();
        let mut s = UserLockState::default();
        let t0 = 0i64;
        for i in 0..5 {
            s = on_failure(&s, t0 + i, &p).state;
        }
        let before = s.clone();
        for i in 0..3 {
            let t = on_failure(&s, t0 + 100 + i, &p);
            assert!(t.entered_lock.is_none());
            assert_eq!(t.state, before, "锁定期内计数不重置、状态不变");
        }
    }

    #[test]
    fn exponential_then_capped_at_60min_never_permanent() {
        let p = LockoutParams::default();
        let t0 = 0i64;
        let mut clock = t0;
        let mut s = UserLockState::default();
        let mut expect = vec![
            15 * 60 * 1000,
            30 * 60 * 1000,
            60 * 60 * 1000,
            60 * 60 * 1000,
            60 * 60 * 1000,
        ];
        for (gen, exp) in expect.drain(..).enumerate() {
            // 跑满一个锁定周期：先 5 败进锁，再快进过期后下一轮
            for i in 0..5 {
                let t = on_failure(&s, clock + i, &p);
                s = t.state;
                if let Some(e) = &t.entered_lock {
                    assert_eq!(e.generation, (gen + 1) as i32);
                    assert_eq!(e.until_ms - (clock + i), exp);
                    assert_eq!(e.capped, gen + 1 > p.capped_generation as usize);
                    // T8-④：自动路径 locked_until_ms 恒为有限到期值（非 NULL、非永久哨兵）
                    assert_eq!(s.locked_until_ms, Some(e.until_ms));
                    assert_ne!(e.until_ms, crate::models::user::PERMANENT_LOCK_SENTINEL);
                }
            }
            // 快进到锁过期
            clock = s.locked_until_ms.unwrap() + 1;
            // 过期后首次失败 = 解锁 + 重开窗口计 1
            let t = on_failure(&s, clock, &p);
            s = t.state;
            assert_eq!(s.failed_count, 1);
            assert!(!is_locked(&s, clock));
            clock += 10;
        }
    }

    #[test]
    fn window_expiry_resets_count() {
        let p = LockoutParams::default();
        let mut s = UserLockState::default();
        for i in 0..4 {
            s = on_failure(&s, i, &p).state;
        }
        assert_eq!(s.failed_count, 4);
        // 15min 之后再失败 → 窗口重开，只计 1
        let t = on_failure(&s, p.window_ms + 1, &p);
        assert_eq!(t.state.failed_count, 1);
        assert!(!is_locked(&t.state, p.window_ms + 2));
    }

    #[test]
    fn global_gate_hysteresis() {
        let gp = GlobalCaptchaParams::default();
        let mut g = GlobalCaptchaGate::default();
        assert_eq!(g.record_failure(0, &gp), None, "第 1 条不触发");
        for i in 1..59 {
            assert_eq!(
                g.record_failure(i, &gp),
                None,
                "第 {i} 条（共 {}）不触发",
                i + 1
            );
        }
        // 第 60 条达到 ≥60/min ⇒ 激活
        assert_eq!(g.record_failure(59, &gp), Some(GlobalGateEvent::Engaged));
        assert!(g.is_engaged());
        // 快进 61s：窗内计数排空 <30 → 解除
        assert_eq!(g.evaluate(61_000, &gp), Some(GlobalGateEvent::Disengaged));
        assert!(!g.is_engaged());
    }

    #[test]
    fn permanent_lock_only_via_explicit_write() {
        // on_failure 永远不产出永久锁哨兵；仅 set_permanent_lock（CLI/面板）写入。
        let p = LockoutParams::default();
        let mut s = UserLockState::default();
        let mut clock = 0i64;
        for _round in 0..10 {
            for i in 0..5 {
                s = on_failure(&s, clock + i, &p).state;
            }
            clock = s.locked_until_ms.unwrap() + 1;
            s = on_failure(&s, clock, &p).state;
            clock += 100;
        }
        assert_ne!(
            s.locked_until_ms,
            Some(crate::models::user::PERMANENT_LOCK_SENTINEL)
        );
    }
}
