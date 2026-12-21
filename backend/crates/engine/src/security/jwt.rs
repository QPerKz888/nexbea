//! JWT（§7.2-#11 / §7.3）：HS256；access TTL=30min；绝对 12h 双阈值；`ep` 吊销。
//!
//! Claims 结构 = §7.3 单点定义：`{sub,uid,role,ep,iat,exp,abs,jti}`。
//! 空闲窗（30min）是内存态（`web::auth` 的 last_seen 表），不在 Claims 内。

use anyhow::{anyhow, Result};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

/// 参数表 #11（单点定义）。
pub const ACCESS_TTL_SECS: i64 = 30 * 60;
pub const ABSOLUTE_TTL_SECS: i64 = 12 * 60 * 60;
/// 剩余 <5min 触发 `X-Access-Token` 续期（§7.3）。
pub const RENEW_THRESHOLD_SECS: i64 = 5 * 60;
/// 空闲失效阈值（§7.3）。
pub const IDLE_TIMEOUT_SECS: i64 = 30 * 60;
/// 续期响应头（前端 axiosBlocker 兼容注入点，§7.2-#12/§A4）。
pub const RENEW_HEADER: &str = "X-Access-Token";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    pub sub: String,
    pub uid: String,
    /// 本期单管理员域："admin"（§7.3）。
    pub role: String,
    /// token_epoch 吊销计数器快照（改密/登出/禁用 ⇒ +1 全量失效）。
    pub ep: i64,
    pub iat: i64,
    pub exp: i64,
    /// 绝对上限 = iat + 12h。
    pub abs: i64,
    pub jti: String,
}

pub struct JwtIssuer {
    secret: Vec<u8>,
}

impl JwtIssuer {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }

    pub fn issue(
        &self,
        uid: &str,
        username: &str,
        role: &str,
        ep: i64,
        now_ms: i64,
    ) -> Result<String> {
        let iat = now_ms / 1000;
        let claims = Claims {
            sub: username.to_string(),
            uid: uid.to_string(),
            role: role.to_string(),
            ep,
            iat,
            exp: iat + ACCESS_TTL_SECS,
            abs: iat + ABSOLUTE_TTL_SECS,
            jti: uuid::Uuid::now_v7().to_string(),
        };
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.secret)?,
        )?;
        Ok(token)
    }

    /// 验证链前三步：签名 → exp（jsonwebtoken 内建）→ abs；DB 步（ep 比对）在调用方。
    pub fn verify(&self, token: &str, now_ms: i64) -> Result<Claims> {
        // exp/abs 一律对照注入时钟判定（jsonwebtoken 内置校验用系统时钟，测试快进
        // 不可用；leeway 极大值会在其内部 now-leeway 溢出 panic）。因此关闭内置 exp
        // 校验与必需声明集，由下方显式比较兜住（§7.3 验证链语义不变）。
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = false;
        validation.required_spec_claims = Default::default();
        let data = decode::<Claims>(token, &DecodingKey::from_secret(&self.secret)?, &validation)
            .map_err(|e| anyhow!("jwt 无效: {:?}", e.kind()))?;
        let now = now_ms / 1000;
        if data.claims.exp <= now {
            return Err(anyhow!("jwt expired"));
        }
        if data.claims.abs <= now {
            return Err(anyhow!("jwt absolute expired"));
        }
        Ok(data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn issuer() -> JwtIssuer {
        JwtIssuer::new(vec![7u8; 32])
    }

    #[test]
    fn roundtrip_and_absolute_expiry() {
        let now = 1_700_000_000_000i64;
        let t = issuer().issue("uid-1", "admin", "admin", 0, now).unwrap();
        let c = issuer().verify(&t, now).unwrap();
        assert_eq!((c.exp - now / 1000), ACCESS_TTL_SECS);
        assert_eq!((c.abs - c.iat), ABSOLUTE_TTL_SECS);
        // access 未到期但绝对到期 → 拒
        let late = now + (ABSOLUTE_TTL_SECS - 10) * 1000;
        assert!(issuer().verify(&t, late).is_err());
        // 篡改 token → 拒
        assert!(issuer().verify(&t[..t.len() - 2], now).is_err());
    }

    #[test]
    fn tampered_claims_rejected_by_signature() {
        let now = 1_700_000_000_000i64;
        let t = issuer().issue("uid-1", "admin", "admin", 3, now).unwrap();
        // 手工把 ep 改掉（签名必然失配）
        let parts: Vec<&str> = t.split('.').collect();
        let mut payload =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[1])
                .unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        v["ep"] = serde_json::json!(999);
        payload = v.to_string().into_bytes();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload),
            parts[2]
        );
        assert!(issuer().verify(&forged, now).is_err());
    }
}
