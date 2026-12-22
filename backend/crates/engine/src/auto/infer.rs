//! 币种推断（§5.2 全工程唯一优先级表，D18；纯函数，零 IO）。
//!
//! 优先级（评审修订后唯一出处，T9 用例逐条钉死）：
//! 1. authorize username 最后一段（`.` 或 `/` 分隔）∈ 币种表（UPPER 归一）⇒ 该币；
//!    **且该末段为通道寻址后缀 ⇒ 向池转发时剥离**（§5.2.1，唯一声明式改写）；
//! 2. 桥连接期 wss query 提示 `?coin=X`（X ∈ 币种表才采信）；与规则 1 并存但
//!    不一致 ⇒ 规则 1 恒获胜 + `coin_hint_conflict` 计数；
//! 3. 监听器 `default_coin` 非空；
//! 4. 连接期 subscribe 提示（ks3 系双挖标记，蓝本 §6.4）；
//! 5. 全部落空 ⇒ 调用方按标准回执 `{"error":"unidentified coin","rejected":true}`
//!    断开并计数 `coin_unresolved`（本函数返回 `coin=None` 即该分支）。
//!
//! 规则 2/3/4 **只参与币种判定与池调度，绝不改写矿机字节**；§5.2.1 的剥离是
//! 唯一改写，且只在规则 1 命中时发生（确定性规则：命中即剥，不做池能力条件
//! 分支）。币种表 = `fee_config.json.coins ∪ auto_channel_routes.coin` 动态并集
//! （ArcSwap，调用方传入快照）。

use std::collections::HashSet;

use serde_json::Value;

/// ks3 系双挖标记 → 币种（蓝本 §6.4；命中仍要求币种表包含，否则跳过该规则）。
const SUBSCRIBE_HINTS: &[(&str, &str)] = &[("ks3", "KAS")];

/// 推断结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inference {
    /// 判定币种（大写归一）；None=规则 5 未识别。
    pub coin: Option<String>,
    /// 向池转发的 authorize username（§5.2.1：规则 1 命中=剥后缀段，其余原样）。
    pub forwarded_username: String,
    /// 规则 1 命中且发生剥离（`coin_suffix_stripped` 计数 + 接入文档明示义务）。
    pub stripped: bool,
    /// 规则 1 与 query 提示并存但不一致（`coin_hint_conflict` 计数，low）。
    pub hint_conflict: bool,
    /// 判定来源（观测/测试断言用）。
    pub via: &'static str,
}

/// 最后一段分隔符位置（`.` 或 `/` 的最后一次出现；不存在 ⇒ None）。
/// 无分隔符的裸币名（如 username=="ETH"）**不构成**通道寻址后缀——剥离后
/// username 为空必被池拒，伤害面 100%，与 §5.2.1 的裁决理由相悖。
fn last_sep(username: &str) -> Option<usize> {
    username.rfind(['.', '/'])
}

/// 规则 1：返回 (币种, 剥离后的转发串)；末段不在币种表 ⇒ None。
pub fn suffix_coin<'a>(username: &'a str, table: &HashSet<String>) -> Option<(String, &'a str)> {
    let sep = last_sep(username)?;
    let tail = &username[sep + 1..];
    if tail.is_empty() {
        return None;
    }
    let up = tail.to_ascii_uppercase();
    if table.contains(&up) {
        Some((up, &username[..sep]))
    } else {
        None
    }
}

/// 规则 4 素材：从 subscribe params 里提取已知双挖标记（大小写不敏感子串）。
pub fn subscribe_hint(sub_params: Option<&Value>) -> Option<&'static str> {
    let arr = sub_params?.as_array()?;
    for v in arr.iter() {
        let s = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
        .to_ascii_lowercase();
        for (marker, coin) in SUBSCRIBE_HINTS {
            if s.contains(marker) {
                return Some(coin);
            }
        }
    }
    None
}

/// 币种表归一（大写、去空）。
pub fn normalize_table<'a, I: IntoIterator<Item = &'a str>>(coins: I) -> HashSet<String> {
    coins
        .into_iter()
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
        .collect()
}

/// §5.2 优先级表求值（纯函数）。
///
/// - `username`：矿机 authorize params[0] 原文；
/// - `query_hint`：wss 握手 `?coin=` 提示（§5.6 桥；仅规则 2 采信）；
/// - `default_coin`：监听器 `default_coin`（规则 3，不要求∈表——声明式兜底）;
/// - `sub_params`：subscribe params（规则 4）。
pub fn resolve(
    username: &str,
    query_hint: Option<&str>,
    default_coin: Option<&str>,
    sub_params: Option<&Value>,
    table: &HashSet<String>,
) -> Inference {
    let hint_norm = query_hint
        .map(|h| h.trim().to_ascii_uppercase())
        .filter(|h| table.contains(h));

    if let Some((coin, stripped)) = suffix_coin(username, table) {
        let conflict = hint_norm.as_deref().is_some_and(|h| h != coin);
        return Inference {
            coin: Some(coin),
            forwarded_username: stripped.to_string(),
            stripped: true,
            hint_conflict: conflict,
            via: "suffix",
        };
    }
    // 规则 1 未命中 ⇒ username 原样透传（§5.2.1）
    if let Some(coin) = hint_norm {
        return Inference {
            coin: Some(coin),
            forwarded_username: username.to_string(),
            stripped: false,
            hint_conflict: false,
            via: "query_hint",
        };
    }
    if let Some(d) = default_coin.map(|d| d.trim()).filter(|d| !d.is_empty()) {
        return Inference {
            coin: Some(d.to_ascii_uppercase()),
            forwarded_username: username.to_string(),
            stripped: false,
            hint_conflict: false,
            via: "default_coin",
        };
    }
    if let Some(coin) = subscribe_hint(sub_params).filter(|c| table.contains(*c)) {
        return Inference {
            coin: Some(coin.to_string()),
            forwarded_username: username.to_string(),
            stripped: false,
            hint_conflict: false,
            via: "subscribe_hint",
        };
    }
    Inference {
        coin: None,
        forwarded_username: username.to_string(),
        stripped: false,
        hint_conflict: false,
        via: "unresolved",
    }
}

/// 规则 5 标准回执（§5.2 原文形状；id=authorize 原 id，矿工侧可见后断开）。
pub fn unidentified_coin_reply(id: Option<&crate::proxy::frame::Id>) -> Vec<u8> {
    let id_json = match id {
        Some(crate::proxy::frame::Id::Num(n)) => Value::from(*n),
        Some(crate::proxy::frame::Id::Str(s)) => Value::String(s.clone()),
        None => Value::Null,
    };
    let mut out = serde_json::to_vec(&serde_json::json!({
        "id": id_json,
        "error": "unidentified coin",
        "rejected": true,
    }))
    .unwrap_or_else(|_| br#"{"id":null,"error":"unidentified coin","rejected":true}"#.to_vec());
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> HashSet<String> {
        normalize_table(["ETC", "ETH", "KAS", "BTC"])
    }

    #[test]
    fn rule1_suffix_hit_strips_only_that_segment() {
        let t = table();
        let r = resolve("0xA.w1.ETH", None, None, None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETH"));
        assert_eq!(r.forwarded_username, "0xA.w1");
        assert!(r.stripped);
        // 大小写不敏感
        let r = resolve("0xA.etc", None, None, None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETC"));
        assert_eq!(r.forwarded_username, "0xA");
        // `/` 分隔
        let r = resolve("0xA/w1.KAS", None, None, None, &t);
        assert_eq!(r.forwarded_username, "0xA/w1");
        // 无分隔符的裸币名不剥离（剥离后为空=必被池拒）
        let r = resolve("ETH", None, None, None, &t);
        assert_eq!(r.forwarded_username, "ETH");
        assert!(!r.stripped);
        // 表外后缀 ⇒ 不是寻址后缀，原样
        let r = resolve("0xA.w1.ETH2", None, Some("ETC"), None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETC"));
        assert_eq!(r.forwarded_username, "0xA.w1.ETH2");
        assert!(!r.stripped);
    }

    #[test]
    fn rule2_query_hint_and_conflict() {
        let t = table();
        // 后缀与提示一致 ⇒ 规则 1（无冲突）
        let r = resolve("0xA.ETH", Some("eth"), None, None, &t);
        assert_eq!(r.via, "suffix");
        assert!(!r.hint_conflict);
        // 不一致 ⇒ 规则 1 恒获胜 + 冲突计数
        let r = resolve("0xA.ETH", Some("KAS"), None, None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETH"));
        assert!(r.hint_conflict);
        // 无后缀 ⇒ 规则 2 采信（表内）
        let r = resolve("0xA.w1", Some("kas"), Some("ETC"), None, &t);
        assert_eq!(r.coin.as_deref(), Some("KAS"));
        assert_eq!(r.via, "query_hint");
        // 表外提示不采信 ⇒ 落到规则 3
        let r = resolve("0xA.w1", Some("PRL"), Some("ETC"), None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETC"));
    }

    #[test]
    fn rule3_default_and_rule4_subscribe_hint() {
        let t = table();
        let r = resolve("0xA.w1", None, Some("etc"), None, &t);
        assert_eq!(r.coin.as_deref(), Some("ETC"));
        assert_eq!(r.via, "default_coin");
        assert_eq!(r.forwarded_username, "0xA.w1", "非规则 1 绝不改写");
        // 规则 4：ks3 标记（在 default 之后：default 先吃）
        let sub = serde_json::json!(["ks3/2.1"]);
        let r = resolve("0xA.w1", None, None, Some(&sub), &t);
        assert_eq!(r.coin.as_deref(), Some("KAS"));
        assert_eq!(r.via, "subscribe_hint");
        // 表外标记币种 ⇒ 跳过（KAS 不在表时）
        let t2 = normalize_table(["ETC"]);
        let r = resolve("0xA.w1", None, None, Some(&sub), &t2);
        assert_eq!(r.coin, None);
    }

    #[test]
    fn rule5_unresolved_shape() {
        let t = table();
        let r = resolve("0xA.w1", None, None, None, &t);
        assert_eq!(r.coin, None);
        assert_eq!(r.via, "unresolved");
        let frame = unidentified_coin_reply(Some(&crate::proxy::frame::Id::Num(7)));
        let v: Value = serde_json::from_slice(&frame).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["error"], "unidentified coin");
        assert_eq!(v["rejected"], true);
        assert!(frame.ends_with(b"\n"));
    }

    #[test]
    fn subscribe_hint_extractor_scans_all_params() {
        let sub = serde_json::json!(["cgminer/1.0", null, 3, "KS3-dual"]);
        assert_eq!(subscribe_hint(Some(&sub)), Some("KAS"));
        assert_eq!(subscribe_hint(Some(&serde_json::json!(["x"]))), None);
        assert_eq!(subscribe_hint(None), None);
    }
}
