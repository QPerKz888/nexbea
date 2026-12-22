//! 校验器（§4.3）——**校验失败不落盘**（`validate_for_storage` 任一 error ⇒
//! 整文件拒绝、不 bump version；API 回 400 + 逐字段 issues[]）。
//!
//! | 类别   | 规则 |
//! |---|---|
//! | evm    | `^0x[0-9a-fA-F]{40}$`；混合大小写时校验 EIP-55（KECCAK-256）checksum，全小写/全大写放行并 warn |
//! | bech32 | BIP-173/350：hrp 白名单、charset、bech32/bech32m checksum |
//! | base58 | Base58Check：字符集 + 4B checksum（双 SHA-256）；长度 26–50；RVN 前缀 / LTC `L/M/T` |
//! | other  | 类别表兜底 `{min_len,max_len,charset}` 逐币登记（高频币见 CATALOG） |
//! | 池地址 | `host:port`（域名/IPv4/IPv6 括号式，1–65535）或 `stratum+tcp://`/`stratum+ssl://` 前缀（夹具两种写法都兼容） |
//! | suffix | `^\.[A-Za-z0-9_]{0,15}$` |

use super::config_file::{CoinCategory, CoinEntry, FeeConfigFile, PoolMatch};

/// 校验问题（error ⇒ 拒绝落盘；warn ⇒ 放行 + 面板提示）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ValidationIssue {
    /// 定位键，如 `coins.KAS.wallet` / `coins.X.pools[0]`。
    pub field: String,
    pub code: &'static str,
    pub message: String,
    pub error: bool,
}

impl ValidationIssue {
    fn err(field: &str, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            code,
            message: message.into(),
            error: true,
        }
    }
    fn warn(field: &str, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            code,
            message: message.into(),
            error: false,
        }
    }
}

/// `other` 类别兜底表（M4 内置高频币；M5 随币种目录扩充——§12.2-2）。
struct OtherSpec {
    min_len: usize,
    max_len: usize,
    charset: &'static [u8],
}

fn other_spec(coin: &str) -> Option<OtherSpec> {
    // 常用字符集构件（base58 字母表 / base32 大写字母表）
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const B32: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV"; // XMR base58 实际用 B58；CFX/ERG 用别的
    match coin {
        "XMR" => Some(OtherSpec {
            min_len: 95,
            max_len: 106,
            charset: B58,
        }),
        "KAS" => Some(OtherSpec {
            min_len: 60,
            max_len: 70,
            charset: B58,
        }),
        "ETC" | "ETH" | "ETHW" => None, // 走 evm 分支
        "CFX" => Some(OtherSpec {
            min_len: 40,
            max_len: 46,
            charset: b"CDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        }),
        "ERG" => Some(OtherSpec {
            min_len: 48,
            max_len: 64,
            charset: B32,
        }),
        "ZEC" => Some(OtherSpec {
            min_len: 95,
            max_len: 128,
            charset: B58,
        }),
        "DASH" => Some(OtherSpec {
            min_len: 33,
            max_len: 35,
            charset: B58,
        }),
        _ => None,
    }
}

/// bech32 hrp 白名单（§4.3「bc/ltc/tb + 按币配置」；主网+常见测试网）。
fn bech32_hrp_ok(coin: &str, hrp: &str) -> bool {
    let allowed: &[&str] = match coin {
        "BTC" => &["bc", "tb", "bcrt"],
        "LTC" => &["ltc", "tltc"],
        _ => &[], // 其它币未登记 ⇒ 拒绝（宁缺勿错）
    };
    allowed.contains(&hrp)
}

// —————————————————————————— 校验入口 ——————————————————————————

/// 写路径统一入口（§4.3）：整文件校验；任一 error ⇒ 调用方拒绝保存。
pub fn validate_for_storage(f: &FeeConfigFile) -> Vec<ValidationIssue> {
    let mut out = Vec::new();
    if f.default_fee_bps > 2000 {
        out.push(ValidationIssue::err(
            "default_fee_bps",
            "range",
            "必须 ≤ 2000（INV-3）",
        ));
    }
    for (coin, e) in &f.coins {
        coin_validate(coin, e, &mut out);
    }
    out
}

fn coin_validate(coin: &str, e: &CoinEntry, out: &mut Vec<ValidationIssue>) {
    let field = |sub: &str| format!("coins.{coin}.{sub}");
    // 费率
    if e.fee_bps > 2000 {
        out.push(ValidationIssue::err(
            &field("fee_bps"),
            "range",
            "必须 ≤ 2000（INV-3 上限 20%）",
        ));
    }
    // worker_suffix
    if !valid_suffix(&e.worker_suffix) {
        out.push(ValidationIssue::err(
            &field("worker_suffix"),
            "suffix",
            "必须匹配 ^\\.[A-Za-z0-9_]{0,15}$",
        ));
    }
    // 钱包地址
    validate_wallet(coin, e.category, &e.wallet, &field("wallet"), out);
    // 池
    match e.pool_match {
        PoolMatch::SameAsUser => {}
        PoolMatch::Explicit => {
            if e.explicit_pools.is_empty() {
                out.push(ValidationIssue::err(
                    &field("explicit_pools"),
                    "required",
                    "pool_match=explicit 时必须非空",
                ));
            }
            for (i, p) in e.explicit_pools.iter().enumerate() {
                if validate_pool(p).is_none() {
                    out.push(ValidationIssue::err(
                        &field(&format!("pools[{i}]")),
                        "pool_addr",
                        format!("非法池地址: {p}"),
                    ));
                }
            }
            // explicit 的 job 兼容风险 ⇒ warn（面板黄条 + 保存需二次确认，D4）
            out.push(ValidationIssue::warn(
                &field("pool_match"),
                "explicit_job_compat",
                "explicit 池与目标池非同后端时份额物理不可重放（job/nonce 绑定同池），需确认 job 兼容",
            ));
        }
    }
}

fn valid_suffix(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 || bytes[0] != b'.' {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// 钱包地址按类别校验（§4.3 表）。
pub fn validate_wallet(
    coin: &str,
    category: CoinCategory,
    addr: &str,
    field: &str,
    out: &mut Vec<ValidationIssue>,
) {
    match category {
        CoinCategory::Evm => {
            if !evm_shape(addr) {
                out.push(ValidationIssue::err(
                    field,
                    "evm_shape",
                    "必须匹配 ^0x[0-9a-fA-F]{40}$",
                ));
                return;
            }
            match eip55_check(addr) {
                Eip55::Match => {}
                Eip55::Uniform => out.push(ValidationIssue::warn(
                    field,
                    "evm_lowercase",
                    "全小写/全大写地址不携带 checksum 信息，建议使用 EIP-55 混合大小写",
                )),
                Eip55::Mismatch => out.push(ValidationIssue::err(
                    field,
                    "evm_checksum",
                    "EIP-55 混合大小写校验失败（KECCAK-256）",
                )),
            }
        }
        CoinCategory::Bech32 => {
            if bech32_hrp_ok(coin, hrp_of(addr)) && bech32_check(addr).is_some() {
                // hrp 白名单命中且 checksum 合法（bech32/bech32m 均可）
            } else if bech32_hrp_ok(coin, hrp_of(addr)) {
                out.push(ValidationIssue::err(
                    field,
                    "bech32_checksum",
                    "bech32/bech32m checksum 校验失败",
                ));
            } else {
                out.push(ValidationIssue::err(
                    field,
                    "bech32_hrp",
                    format!("hrp 不在 {coin} 白名单内或地址结构非法"),
                ));
            }
        }
        CoinCategory::Base58 => {
            if !(26..=50).contains(&addr.len()) {
                out.push(ValidationIssue::err(field, "base58_len", "长度必须 26–50"));
            } else if !base58check_ok(addr) {
                out.push(ValidationIssue::err(
                    field,
                    "base58_checksum",
                    "Base58Check 校验失败（字符集或 4B checksum）",
                ));
            } else {
                let prefix_ok = match coin {
                    "RVN" => addr.starts_with('R'),
                    "LTC" => matches!(addr.chars().next(), Some('L') | Some('M') | Some('T')),
                    // 未登记前缀表的币：checksum 通过即可（前缀核验=币种目录扩充项）
                    _ => true,
                };
                if !prefix_ok {
                    out.push(ValidationIssue::err(
                        field,
                        "base58_prefix",
                        format!("{coin} 主网前缀不匹配"),
                    ));
                }
            }
        }
        CoinCategory::Other => match other_spec(coin) {
            Some(spec) => {
                let b = addr.as_bytes();
                if b.len() < spec.min_len || b.len() > spec.max_len {
                    out.push(ValidationIssue::err(
                        field,
                        "other_len",
                        format!("长度须在 {}–{}", spec.min_len, spec.max_len),
                    ));
                }
                if !b.iter().all(|c| spec.charset.contains(c)) {
                    out.push(ValidationIssue::err(field, "other_charset", "字符集不合法"));
                }
            }
            None => out.push(ValidationIssue::err(
                field,
                "other_unknown",
                format!("category=other 且 {coin} 未在类别表登记（先登记或改类别）"),
            )),
        },
    }
}

fn evm_shape(addr: &str) -> bool {
    let b = addr.as_bytes();
    b.len() == 42
        && b[0] == b'0'
        && (b[1] | 0x20) == b'x'
        && b[2..].iter().all(|c| c.is_ascii_hexdigit())
}

enum Eip55 {
    Match,
    Uniform,
    Mismatch,
}

/// EIP-55 校验：混合大小写 ⇒ KECCAK-256(小写 hex) 的每个 nibble ≥8 ⇒ 该字母须大写。
fn eip55_check(addr: &str) -> Eip55 {
    let hex = &addr[2..];
    let has_lower = hex
        .chars()
        .any(|c| c.is_ascii_lowercase() && c.is_ascii_alphabetic());
    let has_upper = hex.chars().any(|c| c.is_ascii_uppercase());
    if !has_lower || !has_upper {
        return Eip55::Uniform; // 全小写或全大写 ⇒ 无 checksum 语义
    }
    use tiny_keccak::{Hasher, Keccak};
    let mut k = Keccak::v256();
    let mut digest = [0u8; 32];
    k.update(hex.to_lowercase().as_bytes());
    k.finalize(&mut digest);
    for (i, c) in hex.char_indices() {
        if !c.is_ascii_alphabetic() {
            continue;
        }
        let byte = digest[i / 2];
        let nibble = if i % 2 == 0 { byte >> 4 } else { byte & 0xF };
        let should_upper = nibble >= 8;
        if should_upper != c.is_ascii_uppercase() {
            return Eip55::Mismatch;
        }
    }
    Eip55::Match
}

fn hrp_of(addr: &str) -> &str {
    match addr.rfind('1') {
        Some(i) if i > 0 => &addr[..i],
        _ => "",
    }
}

/// bech32/bech32m checksum 校验（BIP-173/350）；返回校验类型（Ok）或 None。
fn bech32_check(addr: &str) -> Option<&'static str> {
    // charset 总检查（hrp 小写字母数字、data 段 charset 表）
    let (_, data_part) = addr.rsplit_once('1')?;
    if data_part.len() < 6 {
        return None;
    }
    if !data_part
        .chars()
        .all(|c| "qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(c.to_ascii_lowercase()))
    {
        return None;
    }
    bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(addr)
        .map(|_| "bech32")
        .ok()
        .or_else(|| {
            bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32m>(addr)
                .map(|_| "bech32m")
                .ok()
        })
}

/// Base58Check：解码 + 尾 4B 双 SHA-256 checksum。
fn base58check_ok(addr: &str) -> bool {
    let raw = match bs58::decode(addr).with_check(None).into_vec() {
        Ok(v) => v,
        Err(_) => return false,
    };
    // into_vec 已验 checksum（with_check(None)）；再排除全零异常体
    !raw.is_empty()
}

/// 池地址校验（§4.3 表；合法返回归一化 Some("host:port")）。
/// 兼容四种写法：`host:port`、`stratum+tcp://host:port`、`stratum+ssl://host:port`、
/// IPv6 `[::1]:3333`（夹具 port-config.json:10 vs :102 两种风格）。
pub fn validate_pool(s: &str) -> Option<String> {
    let s = s.trim();
    let rest = s
        .strip_prefix("stratum+tcp://")
        .or_else(|| s.strip_prefix("stratum+ssl://"))
        .or_else(|| s.strip_prefix("stratum+tls://"))
        .unwrap_or(s);
    // port：IPv6 括号式取最后一个冒号（']' 之后），其余 rsplit_once
    let (host, port, bracketed) = if rest.starts_with('[') {
        let (h, p) = rest.split_once("]:")?;
        (h.strip_prefix('[')?, p, true)
    } else {
        let (h, p) = rest.rsplit_once(':')?;
        (h, p, false)
    };
    if host.is_empty() {
        return None;
    }
    let port_n: u16 = port.parse().ok()?;
    if port_n == 0 {
        return None;
    }
    let host_ok = if bracketed || host.contains(':') {
        // IPv6（已去括号）
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else if host.chars().all(|c| c.is_ascii_digit() || c == '.') && host.contains('.') {
        host.parse::<std::net::Ipv4Addr>().is_ok()
    } else {
        // 域名（RFC1123 宽松式：字母数字.-，段非空）
        host.len() <= 253
            && host.split('.').all(|seg| {
                !seg.is_empty()
                    && seg.len() <= 63
                    && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    && !seg.starts_with('-')
                    && !seg.ends_with('-')
            })
    };
    if !host_ok {
        return None;
    }
    Some(if bracketed {
        format!("[{host}]:{port_n}")
    } else {
        format!("{host}:{port_n}")
    })
}

/// 单地址快速校验（面板表单即时校验 `/api/nexbea/platform/validate` 与
/// authorize 复用面）。
pub fn wallet_issue(coin: &str, category: CoinCategory, addr: &str) -> Option<ValidationIssue> {
    let mut out = Vec::new();
    validate_wallet(coin, category, addr, "wallet", &mut out);
    out.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(category: CoinCategory, wallet: &str) -> FeeConfigFile {
        let mut coins = BTreeMap::new();
        coins.insert(
            "TEST".into(),
            CoinEntry {
                enabled: true,
                fee_bps: 10,
                pool_match: PoolMatch::SameAsUser,
                explicit_pools: vec![],
                wallet: wallet.into(),
                worker_suffix: ".nb".into(),
                category,
            },
        );
        FeeConfigFile {
            version: 1,
            updated_at: "x".into(),
            default_fee_bps: 10,
            coins,
        }
    }
    fn errs(f: &FeeConfigFile) -> Vec<ValidationIssue> {
        validate_for_storage(f)
            .into_iter()
            .filter(|i| i.error)
            .collect()
    }

    // ————— T18 用例表：EVM —————
    #[test]
    fn evm_fixture_and_negatives() {
        // 夹具 wallet-config.json:27 的 K1 池钱包（EIP-55 合法混合大小写）
        assert!(errs(&entry(
            CoinCategory::Evm,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE"
        ))
        .is_empty());
        // 截断 ✗
        assert!(!errs(&entry(
            CoinCategory::Evm,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01F"
        ))
        .is_empty());
        // 非法字符 ✗
        assert!(!errs(&entry(
            CoinCategory::Evm,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FG"
        ))
        .is_empty());
        // 全小写 ⇒ 放行 + warn
        let all = validate_for_storage(&entry(
            CoinCategory::Evm,
            "0x63d835b3c0ad59152f8e32fae25f4ba4721d01fe",
        ));
        assert!(!all.iter().any(|i| i.error));
        assert!(all.iter().any(|i| i.code == "evm_lowercase"));
        // EIP-55 混合大小写但校验位被篡改 ⇒ error
        let mut f = entry(
            CoinCategory::Evm,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721d01FE",
        );
        f.coins.get_mut("TEST").unwrap().wallet =
            "0x63D835B3C0ad59152F8E32Fae25f4Ba4721D01FE".into();
        assert!(
            errs(&f).iter().any(|i| i.code == "evm_checksum"),
            "大写翻转必须被 checksum 抓到"
        );
    }

    // ————— T18 用例表：base58 —————
    #[test]
    fn base58_fixture_and_tamper() {
        // 夹具孤儿 RVN（wallet-config.json:27 R9wuDh…）
        let mut f = entry(CoinCategory::Base58, "R9wuDh3DDykaSuiaHCyAAWjroF26QsodmH");
        f.coins.get_mut("TEST").unwrap(); // coin 名 RVN 前缀检查走 RVN
                                          // 用 RVN 作 coin 名验证前缀表
        let mut coins = BTreeMap::new();
        let mut e = f.coins.remove("TEST").unwrap();
        e.wallet = "R9wuDh3DDykaSuiaHCyAAWjroF26QsodmH".into();
        coins.insert("RVN".into(), e);
        f.coins = coins;
        assert!(errs(&f).is_empty(), "夹具 RVN 必须通过: {:?}", errs(&f));
        // 篡改末位 ⇒ checksum ✗
        let bad = f.coins["RVN"].wallet[..33].to_string() + "x";
        let mut f2 = f.clone();
        f2.coins.get_mut("RVN").unwrap().wallet = bad;
        assert!(!errs(&f2).is_empty());
        // 非法字符（0/O/I/l 不在 base58 字母表）
        let mut f3 = f.clone();
        f3.coins.get_mut("RVN").unwrap().wallet = "R0OOIIll".into();
        assert!(!errs(&f3).is_empty());
    }

    // ————— T18 用例表：bech32 —————
    #[test]
    fn bech32_vectors() {
        // BIP-173 合法 P2WPKH（bc1q…w508…）
        let mut f = entry(
            CoinCategory::Bech32,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );
        f.coins.insert("BTC".into(), f.coins["TEST"].clone());
        f.coins.remove("TEST");
        assert!(errs(&f).is_empty(), "合法 bech32: {:?}", errs(&f));
        // 末位篡改 ⇒ checksum ✗
        let mut f2 = f.clone();
        f2.coins.get_mut("BTC").unwrap().wallet =
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5".into();
        assert!(!errs(&f2).is_empty());
        // hrp 不在白名单（eth 无 bech32 登记）
        let mut f3 = f.clone();
        f3.coins.insert("ETH".into(), f3.coins["BTC"].clone());
        let mut coins3 = BTreeMap::new();
        let mut e3 = f3.coins.remove("BTC").unwrap();
        e3.wallet = "eth1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into();
        coins3.insert("ETH".into(), e3);
        f3.coins = coins3;
        assert!(!errs(&f3).is_empty(), "hrp 白名单外必须拒");
    }

    // ————— T18 用例表：池地址四种合法 + 三种非法 —————
    #[test]
    fn pool_vectors() {
        assert_eq!(
            validate_pool("etc.f2pool.com:8008").as_deref(),
            Some("etc.f2pool.com:8008")
        );
        assert_eq!(
            validate_pool("stratum+tcp://randomxmonero.auto.nicehash.com:9200").as_deref(),
            Some("randomxmonero.auto.nicehash.com:9200")
        );
        assert_eq!(
            validate_pool("stratum+ssl://kas-asia.f2pool.com:1430").as_deref(),
            Some("kas-asia.f2pool.com:1430")
        );
        assert_eq!(validate_pool("[::1]:3333").as_deref(), Some("[::1]:3333"));
        assert_eq!(
            validate_pool("127.0.0.1:65535").as_deref(),
            Some("127.0.0.1:65535")
        );
        // 非法：端口越界 / 空 host / 非法域名
        assert!(validate_pool("host:0").is_none());
        assert!(validate_pool("host:70000").is_none());
        assert!(validate_pool(":8008").is_none());
        assert!(validate_pool("bad_host!.example:80").is_none());
        assert!(validate_pool("host.example").is_none(), "缺端口");
    }

    #[test]
    fn suffix_and_explicit_rules() {
        assert!(valid_suffix(".nb"));
        assert!(valid_suffix("."));
        assert!(valid_suffix(".a_9"));
        assert!(!valid_suffix("nb"));
        assert!(!valid_suffix(".abc-def"));
        assert!(!valid_suffix(&format!(".{}", "a".repeat(16))));
        // explicit 空 pools ⇒ error；非空且合法 ⇒ 过（附 job warn）
        let mut f = entry(
            CoinCategory::Evm,
            "0x63d835B3C0ad59152F8E32Fae25f4Ba4721D01FE",
        );
        f.coins.get_mut("TEST").unwrap().pool_match = PoolMatch::Explicit;
        assert!(errs(&f).iter().any(|i| i.code == "required"));
        f.coins.get_mut("TEST").unwrap().explicit_pools = vec!["a.example:1".into()];
        let all = validate_for_storage(&f);
        assert!(!all.iter().any(|i| i.error));
        assert!(all.iter().any(|i| i.code == "explicit_job_compat"));
    }

    #[test]
    fn other_catalog_xmr() {
        // XMR 标准 95 字符 base58（示例体用夹具风格构造：46 个 1 + 49 个合法字符）
        let addr = format!("4{}", "0".repeat(0).as_str().to_owned() + &"A".repeat(94));
        let mut f = entry(CoinCategory::Other, &addr);
        f.coins.remove("TEST");
        let mut e = f.coins.clone();
        e.insert(
            "XMR".into(),
            entry(CoinCategory::Other, &addr).coins["TEST"].clone(),
        );
        f.coins = e;
        assert!(errs(&f).is_empty(), "XMR 95 字符: {:?}", errs(&f));
        let mut f2 = f.clone();
        f2.coins.get_mut("XMR").unwrap().wallet = "short".into();
        assert!(!errs(&f2).is_empty());
        // 未登记币 + other ⇒ error（宁缺勿错）
        let mut f3 = f.clone();
        f3.coins.remove("XMR");
        f3.coins.insert(
            "FOO".into(),
            entry(CoinCategory::Other, &addr)
                .coins
                .values()
                .next()
                .unwrap()
                .clone(),
        );
        assert!(!errs(&f3).is_empty());
    }
}
