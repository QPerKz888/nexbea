//! 份额本地校验（对应原版 `util.rs` 的 `h-not-zero` / `low difficulty share`，
//! 蓝本 §6.3 / 规格 §10-T18）。
//!
//! **诚实边界（必读）**：逐算法的完整份额哈希复算（ethash/kawpow/randomx…）
//! 属于币种解析器目录 = 蓝本 §8 **M5** 范畴，M2 不做、不猜。本模块只做
//! **与算法无关、且不会把有效份额误杀**的两类本地判定：
//!
//! 1. `h-not-zero`：submit 的 nonce 段为全零（任何币种的 trivially-invalid
//!    份额；原版 util 同名判据）。
//! 2. `low difficulty share`：仅当 submit 帧自带可解析的 pow-hash（hex，
//!    ≥32 字符）且会话已知当前难度时，比较 hash 前导零位与难度对应位阈值；
//!    **hash 不可得 ⇒ 不判**（交给池；宁漏不错杀——错杀=吞矿工收益，红线）。
//!
//! 判定结果只用于**本地拒收开关开启**时的拒收；开关默认**关**（蓝本 §5.3
//! 「无效份额本地拦截开关保持默认关」；开启后面板可见 + 计数 + 标准回执，
//! 无任何静默路径）。

/// 本地拒收原因（回执 error[2] 数据段；与原版 util 字符串同名）。
pub const REASON_H_NOT_ZERO: &str = "h-not-zero";
pub const REASON_LOW_DIFF: &str = "low difficulty share";

/// 标准 stratum v1 submit 参数序：`[workerName, jobId, extraNonce2, nTime, nonce]`
/// （部分币种 6 段=NiceHash 系 `[...,nonce,nonceEx]`）。nonce 取第 5 段；
/// 段数不足取末段（宽容读取，仅用于校验不改写）。
pub fn submit_nonce(params: &[String]) -> Option<&str> {
    if params.is_empty() {
        return None;
    }
    Some(if params.len() >= 5 {
        &params[4]
    } else {
        params.last()?
    })
}

/// 去掉 `0x` 前缀并小写归一。
fn normalize_hex(s: &str) -> String {
    s.trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase()
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// `h-not-zero`：nonce 归一后全为 '0'（或空）⇒ 无效（原版判据：0 nonce 份额
/// 任何池都拒，转发只浪费上游配额并留池端处罚面）。
pub fn nonce_is_zero(nonce_hex: &str) -> bool {
    let h = normalize_hex(nonce_hex);
    h.is_empty() || h.chars().all(|c| c == '0')
}

/// 难度 → 目标前导零位数（池端「diff1=2^32 目标」业界惯例的代理侧近似：
/// `bits = log2(d) + 32`；只用于「自带 hash」帧的**下界**判定，
/// 阈值 ±1 位偏差只会让本地拒收更保守——见模块头的错杀红线说明）。
pub fn difficulty_to_leading_zero_bits(difficulty: f64) -> Option<u32> {
    if !difficulty.is_finite() || difficulty <= 0.0 {
        return None;
    }
    let bits = difficulty.log2() + 32.0;
    Some(bits.floor() as u32)
}

/// 前导零位数（256-bit 大端 hex 串；非 hex/长度不足 ⇒ None=不可判）。
pub fn leading_zero_bits_of_hash(hash_hex: &str) -> Option<u32> {
    let h = normalize_hex(hash_hex);
    if !is_hex(&h) || h.len() < 64 {
        return None;
    }
    let h = &h[..64.min(h.len())]; // 前 256 bit
    let mut bits = 0u32;
    for c in h.chars() {
        let v = c.to_digit(16).expect("hex checked");
        if v == 0 {
            bits += 4;
            continue;
        }
        // 该 nibble 内的零位：0..3
        bits += match v {
            1 => 3,
            2 | 3 => 2,
            4..=7 => 1,
            _ => 0,
        };
        break;
    }
    Some(bits)
}

/// 综合本地校验：`Some(reason)`=本地拒收；`None`=放行（含「不可判」）。
///
/// `current_difficulty=None`（池尚未推 set_difficulty）⇒ 低难度判定跳过。
/// `low_diff_check=false`（**默认**）⇒ 低难度判定整体跳过：自带长 hex 段可能
/// 是 mixHash（ethash 系，值本身无前置零要求）——对它做前导零比较=误杀有效
/// 份额，触碰「错杀=吞矿工收益」红线。逐币种安全启用矩阵=币种解析器目录
/// （蓝本 §8 M5）交付面；在此之前仅对**明示选定 dialect** 的端口开启
/// （`[proxy] low_diff_check=true`）。`h-not-zero` 对任何币种都安全，恒启用。
pub fn check_submit_invalid(
    params: &[String],
    current_difficulty: Option<f64>,
    low_diff_check: bool,
) -> Option<&'static str> {
    let nonce = submit_nonce(params)?;
    if nonce_is_zero(nonce) {
        return Some(REASON_H_NOT_ZERO);
    }
    if !low_diff_check {
        return None;
    }
    // 低难度（opt-in dialect）：扫描非 nonce 的长 hex 段（powHash 提交形态）
    if let Some(d) = current_difficulty {
        if let Some(need) = difficulty_to_leading_zero_bits(d) {
            for (i, p) in params.iter().enumerate() {
                if i == 4 && params.len() >= 5 {
                    continue; // nonce 段不参与 hash 判定
                }
                if let Some(bits) = leading_zero_bits_of_hash(p) {
                    if bits < need {
                        return Some(REASON_LOW_DIFF);
                    }
                }
            }
        }
    }
    None
}

/// authorize username 方言（§8.5 wallet 段）：`wallet.device` / `wallet/device`
/// → 取首段为钱包观测值；worker_key=全 username（§3.3 行级键）。
/// 返回 (wallet, device)。
pub fn split_username(username: &str) -> (String, String) {
    let idx = username.find(['.', '/']).unwrap_or(username.len());
    let (w, rest) = username.split_at(idx);
    (
        w.to_string(),
        rest.trim_start_matches(['.', '/']).to_string(),
    )
}

/// authorize 输入面校验（§7.5「钱包格式按币种类别表校验」的 M2 档=保守面：
/// 非空、≤255B、仅可见 ASCII——币种类别表=§4.3 validator 全量接入在 platform。
/// 这里拒绝的是**结构非法**输入（洪泛/fuzz 面），不会误杀任何真实钱包字符集：
/// EVM/kt/bch/ltc/kas 等地址字符 ⊆ 可见 ASCII）。
pub fn username_structure_ok(username: &str) -> bool {
    !username.is_empty()
        && username.len() <= 255
        && username.chars().all(|c| c >= ' ' && c != '\x7f')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn h_not_zero_matrix() {
        assert!(nonce_is_zero("0"));
        assert!(nonce_is_zero("00000000"));
        assert!(nonce_is_zero("0x00000000"));
        assert!(!nonce_is_zero("deadbeef"));
        let bad = p(&["w.d", "job1", "08", "6543ab", "00000000"]);
        assert_eq!(
            check_submit_invalid(&bad, None, false),
            Some(REASON_H_NOT_ZERO)
        );
        let good = p(&["w.d", "job1", "08", "6543ab", "aabbccdd"]);
        assert_eq!(check_submit_invalid(&good, None, false), None);
    }

    #[test]
    fn low_difficulty_only_when_hash_present_and_diff_known() {
        // 夹具难度语义：diff=4 → 需 ≥34 前导零位。低难度份额=前导零不足的高位 hash。
        // 前导 nibble=1 ⇒ 仅 3 个前导零位 < 34 ⇒ 判定为 low difficulty share。
        let weak_hash = format!("{}{}", "1", "f".repeat(63));
        let with_weak = p(&["w.d", "job1", "08", "6543ab", "aabbccdd", &weak_hash]);
        // opt-in 关闭（默认）⇒ 不判（mixHash 误杀红线）
        assert_eq!(check_submit_invalid(&with_weak, Some(4.0), false), None);
        // opt-in 开启 ⇒ 拒
        assert_eq!(
            check_submit_invalid(&with_weak, Some(4.0), true),
            Some(REASON_LOW_DIFF)
        );
        // 难度未知 ⇒ 不判（宁漏不错杀）
        assert_eq!(check_submit_invalid(&with_weak, None, true), None);
        // 达标 hash（前导 16 个零 nibble=64 零位 ≥ 34）⇒ 放行
        let good_hash = format!("{}{}{}", "0".repeat(16), "f".repeat(47), "f");
        let with_good = p(&["w.d", "job1", "08", "6543ab", "aabbccdd", &good_hash]);
        assert_eq!(check_submit_invalid(&with_good, Some(4.0), true), None);
        // 全零 hash=最高难度，任何合理难度都放行（回归：别把最强份额误杀）
        let zero_hash = "0".repeat(64);
        let with_zero = p(&["w.d", "job1", "08", "6543ab", "aabbccdd", &zero_hash]);
        assert_eq!(check_submit_invalid(&with_zero, Some(4096.0), true), None);
        // 无 hash 段的普通 5 段 submit ⇒ 不判（错杀红线：nonce/ntime 段不参与）
        let plain = p(&["w.d", "job1", "08", "6543ab", "aabbccdd"]);
        assert_eq!(check_submit_invalid(&plain, Some(8192.0), true), None);
    }

    #[test]
    fn difficulty_bits_monotonic() {
        assert_eq!(difficulty_to_leading_zero_bits(1.0), Some(32));
        assert_eq!(difficulty_to_leading_zero_bits(2.0), Some(33));
        assert_eq!(difficulty_to_leading_zero_bits(16.0), Some(36));
        assert_eq!(difficulty_to_leading_zero_bits(4096.0), Some(44));
        assert_eq!(difficulty_to_leading_zero_bits(0.0), None);
    }

    #[test]
    fn username_split_and_structure() {
        assert_eq!(split_username("0xABC.w1"), ("0xABC".into(), "w1".into()));
        assert_eq!(split_username("0xABC/w1"), ("0xABC".into(), "w1".into()));
        assert_eq!(split_username("solo"), ("solo".into(), "".into()));
        assert!(username_structure_ok(
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE rig1"
        ));
        assert!(!username_structure_ok(""));
        assert!(!username_structure_ok("has\ttab"));
        assert!(!username_structure_ok(&"x".repeat(256)));
    }
}
