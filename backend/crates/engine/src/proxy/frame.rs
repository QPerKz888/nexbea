//! stratum v1 行协议编解码（蓝本 §6.1 / 规格 §7.5）。
//!
//! 一帧 = 一行 JSON（`\n` 结尾，UTF-8）。**行上限 4096B**（§7.5 行长校验；
//! §5.4 明文「单帧 ≤4096B（同 §7.5 行上限）」）。超限/非 UTF-8/非 JSON ⇒
//! 调用方按握手闸或会话错误断连（`handshake_dropped` 计数路径）。
//!
//! 本模块只做**帧边界 + 只读访问器**，不改写、不重排 JSON——v1 承诺=纯透传
//! （蓝本 §2.2「proxy_worker … 纯透传」），需要改写的位置（无）在此无入口。

use serde_json::Value;
use thiserror::Error;

/// 单行字节上限（不含 `\n`）。§7.5 握手闸与数据面共用（§5.4 同口径）。
pub const MAX_LINE_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum FrameError {
    /// 行长超过 [`MAX_LINE_BYTES`]（M2.1 验收：4096B 边界断连）。
    #[error("line exceeds {MAX_LINE_BYTES} bytes")]
    TooLong,
    /// 非 UTF-8（M2.1 验收：断连）。
    #[error("line is not valid utf-8")]
    NotUtf8,
    /// 握手期要求 JSON object（方法/回执判定依赖），非法即断（§7.5）。
    #[error("line is not a json object")]
    NotObject,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// 只读 stratum 消息视图（对原始行不做任何改写；`raw` 即上行/下行转发体）。
#[derive(Debug, Clone)]
pub struct Msg {
    /// 含结尾 `\n` 的原始帧字节（转发时逐字节原样写回）。
    pub raw: bytes::Bytes,
    pub json: Value,
}

impl Msg {
    pub fn parse(raw: bytes::Bytes) -> Result<Self, FrameError> {
        let text = std::str::from_utf8(&raw).map_err(|_| FrameError::NotUtf8)?;
        let json: Value =
            serde_json::from_str(text.trim_end()).map_err(|_| FrameError::NotObject)?;
        if !json.is_object() {
            return Err(FrameError::NotObject);
        }
        Ok(Self { raw, json })
    }

    pub fn method(&self) -> Option<&str> {
        self.json.get("method").and_then(|v| v.as_str())
    }

    pub fn id(&self) -> Option<Id> {
        self.json.get("id").and_then(Id::from_value)
    }

    /// JSON-RPC 回执（有 id 且 method 缺省）。
    pub fn is_response(&self) -> bool {
        self.json.get("method").is_none() && self.json.get("id").is_some()
    }

    /// 回执 result 字段（`error` 为空/null 且 result 非 false ⇒ 视为接受）。
    pub fn response_accepted(&self) -> Option<bool> {
        if !self.is_response() {
            return None;
        }
        let err = self.json.get("error");
        let err_null = matches!(err, None | Some(Value::Null));
        let result = self.json.get("result");
        let result_ok = matches!(result, Some(v) if !v.is_null() && *v != Value::Bool(false));
        Some(err_null && result_ok)
    }

    /// `mining.set_difficulty` params[0]。
    pub fn set_difficulty(&self) -> Option<f64> {
        if self.method()? != "mining.set_difficulty" {
            return None;
        }
        self.json
            .get("params")
            .and_then(|p| p.get(0))
            .and_then(|v| v.as_f64())
    }

    /// `mining.notify` 的 job id（params[1]）。
    pub fn notify_job_id(&self) -> Option<&str> {
        if self.method()? != "mining.notify" {
            return None;
        }
        self.json
            .get("params")
            .and_then(|p| p.get(1))
            .and_then(|v| v.as_str())
    }

    /// 握手首行校验（§7.5 HandshakeGate：JSON/id/method 三校验 + subscribe 优先序）。
    /// 返回 Ok(()) 才可建上游（§7.5-17「通过前不建上游连接」）。
    pub fn check_handshake_first_line(&self) -> Result<(), &'static str> {
        if self.id().is_none() {
            return Err("handshake line missing id");
        }
        match self.method() {
            Some("mining.subscribe") => Ok(()),
            Some(other) => Err(other).map_err(|_| "first method must be mining.subscribe"),
            None => Err("handshake line has no method"),
        }
    }

    /// authorize username（params[0]）。
    pub fn authorize_username(&self) -> Option<&str> {
        if self.method()? != "mining.authorize" {
            return None;
        }
        self.json
            .get("params")
            .and_then(|p| p.get(0))
            .and_then(|v| v.as_str())
    }

    /// subscribe 首参（老 stratum 约定的 user-agent 串，§8.5 `ua` 观测源）。
    pub fn subscribe_agent(&self) -> Option<&str> {
        if self.method()? != "mining.subscribe" {
            return None;
        }
        self.json
            .get("params")
            .and_then(|p| p.get(0))
            .and_then(|v| v.as_str())
    }

    /// `mining.submit` params（转发前本地校验用；不改写原帧——参数非字符串
    /// （个别币 nonce 为数字）时字符串化供校验，转发的仍是 `raw`）。
    pub fn submit_params(&self) -> Option<Vec<String>> {
        if self.method()? != "mining.submit" {
            return None;
        }
        let p = self.json.get("params")?.as_array()?;
        Some(
            p.iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect(),
        )
    }
}

/// stratum 请求 id（数字或字符串两态；数字统一 f64 比较，字符串按内容）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Id {
    Num(u64),
    Str(String),
}

impl Id {
    fn from_value(v: &Value) -> Option<Id> {
        match v {
            Value::Number(n) => n
                .as_u64()
                .map(Id::Num)
                .or_else(|| n.as_f64().map(|f| Id::Str(f.to_string()))),
            Value::String(s) => Some(Id::Str(s.clone())),
            _ => None,
        }
    }
}

/// 构造标准 JSON-RPC 错误回执（本地拒收/握手错误共用；矿工侧与池侧同方言：
/// `error=[code, message, data]`，蓝本 §6.3「对矿机可见地以标准 stratum 回执表达」）。
pub fn error_reply(id: Option<Id>, code: i64, message: &str, data: &str) -> Vec<u8> {
    let id_json = match id {
        Some(Id::Num(n)) => Value::from(n),
        Some(Id::Str(s)) => Value::String(s),
        None => Value::Null,
    };
    let mut out = serde_json::to_vec(&serde_json::json!({
        "id": id_json,
        "result": Value::Null,
        "error": [code, message, data],
    }))
    .unwrap_or_else(|_| br#"{"id":null,"result":null,"error":[0,"internal","frame"]}"#.to_vec());
    out.push(b'\n');
    out
}

/// 构造广播型错误帧（无 id；§5.3 全灭语义 `error="all pools unavailable"`）。
pub fn broadcast_error(message: &str) -> Vec<u8> {
    let mut out = serde_json::to_vec(&serde_json::json!({
        "id": Value::Null,
        "method": "mining.notify",
        "error": message,
    }))
    .unwrap_or_else(|_| br#"{"id":null,"method":"mining.notify","error":"error"}"#.to_vec());
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn msg(s: &str) -> Msg {
        Msg::parse(Bytes::from(s.to_string())).unwrap()
    }

    #[test]
    fn parse_and_accessors() {
        let m = msg(r#"{"id":1,"method":"mining.subscribe","params":["cgminer/1.0"]}"#);
        assert_eq!(m.method(), Some("mining.subscribe"));
        assert_eq!(m.id(), Some(Id::Num(1)));
        assert_eq!(m.subscribe_agent(), Some("cgminer/1.0"));
        assert!(!m.is_response());
        assert!(m.check_handshake_first_line().is_ok());
    }

    #[test]
    fn non_utf8_and_non_object_rejected() {
        assert!(matches!(
            Msg::parse(Bytes::from_static(&[0xff, 0xfe, b'\n'])),
            Err(FrameError::NotUtf8)
        ));
        assert!(matches!(
            Msg::parse(Bytes::from_static(b"[1,2]\n")),
            Err(FrameError::NotObject)
        ));
    }

    #[test]
    fn handshake_requires_subscribe_first() {
        let m = msg(r#"{"id":1,"method":"mining.authorize","params":["w.d","x"]}"#);
        assert!(m.check_handshake_first_line().is_err());
        let m2 = msg(r#"{"method":"mining.subscribe","params":[]}"#);
        assert!(m2.check_handshake_first_line().is_err()); // 无 id
    }

    #[test]
    fn response_acceptance_dialect() {
        assert_eq!(
            msg(r#"{"id":3,"result":true,"error":null}"#).response_accepted(),
            Some(true)
        );
        assert_eq!(
            msg(r#"{"id":3,"result":null,"error":[20,"bad","h-not-zero"]}"#).response_accepted(),
            Some(false)
        );
        assert_eq!(
            msg(r#"{"id":3,"result":"ok"}"#).response_accepted(),
            Some(true)
        );
    }

    #[test]
    fn error_reply_is_standard_stratum_reject_shape() {
        let b = error_reply(Some(Id::Num(9)), 20, "invalid share", "h-not-zero");
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["id"], 9);
        assert!(v["error"].is_array());
        assert_eq!(v["error"][2], "h-not-zero");
        assert!(b.ends_with(b"\n"));
    }
}
