//! diff_before/diff_after 序列化前的敏感键剔除（§7.6：键名含 password/secret/token/
//! captcha/priv 的值一律 `[redacted]`；Logging_CS:188）。

/// 递归 redact（键名小写子串匹配）。
pub fn redact(v: &serde_json::Value) -> serde_json::Value {
    const SENSITIVE: [&str; 5] = ["password", "secret", "token", "captcha", "priv"];
    fn walk(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, val) in map {
                    let lk = k.to_lowercase();
                    if SENSITIVE.iter().any(|s| lk.contains(s)) {
                        out.insert(k.clone(), serde_json::Value::String("[redacted]".into()));
                    } else {
                        out.insert(k.clone(), walk(val));
                    }
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(walk).collect())
            }
            other => other.clone(),
        }
    }
    walk(v)
}

/// 便捷：序列化为落库文本（已过 redact）。
pub fn redacted_json(v: &serde_json::Value) -> String {
    redact(v).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_nested_sensitive_keys_only() {
        let input = json!({
            "username": "admin",
            "OldPassword": "hunter2",
            "jwt_secret": "abc",
            "renew_token": {"nested": 1},
            "captcha_text": "xy12",
            "private_key": "-----BEGIN",
            "new_rate": 1500,
            "list": [{"privilege": "admin", "note": "ok"}]
        });
        let out = redact(&input);
        assert_eq!(out["username"], "admin");
        assert_eq!(out["OldPassword"], "[redacted]");
        assert_eq!(out["jwt_secret"], "[redacted]");
        assert_eq!(out["renew_token"], "[redacted]");
        assert_eq!(out["captcha_text"], "[redacted]");
        assert_eq!(out["private_key"], "[redacted]");
        assert_eq!(out["new_rate"], 1500);
        assert_eq!(out["list"][0]["privilege"], "[redacted]");
        assert_eq!(out["list"][0]["note"], "ok");
    }
}
