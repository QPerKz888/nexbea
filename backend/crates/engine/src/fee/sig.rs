//! fee-config Ed25519 签名规范（§3.4 全工程唯一实现点，platform 签 / v2 验同源）。
//!
//! 签名对象（钉死，杜绝「签的反序列化后≠发送的」）：
//! `sig = Ed25519_sign(priv, SHA-512( b"nexbea/fee-config v1\n" || raw_body_bytes ))`
//! —— 摘要 = SHA-512(前缀 ‖ **原始响应字节**)，Ed25519 再签该 64B 摘要。
//! 验签对**原始字节**（先验签后反序列化，INV-4/D23）。
//!
//! `key_id` = SHA-256(pubkey)[..4] 的 hex（8 位），供 `X-Nexbea-Key-Id` 选钥；
//! 轮换=两键并行期（`pinned_pubkeys` 可 pin 多个）。

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha512};

/// 前缀域分隔常量（协议版本钉死，跨版本不可互验）。
pub const SIGN_PREFIX: &[u8] = b"nexbea/fee-config v1\n";

/// 摘要 = SHA-512(prefix ‖ raw_body)。
pub fn signing_digest(raw_body: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(SIGN_PREFIX);
    h.update(raw_body);
    h.finalize().into()
}

/// key_id = hex(SHA-256(pubkey)[..4])（8 位小写 hex）。
pub fn key_id_of(pubkey: &VerifyingKey) -> String {
    let mut h = sha2::Sha256::new();
    h.update(pubkey.as_bytes());
    let d: [u8; 32] = h.finalize().into();
    d[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// 由 32B 私钥 seed 构造签名钥。
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// 签名原始响应体 → base64(std) 签名字符串（写入 `X-Nexbea-Signature: ed25519=<b64>`）。
pub fn sign_body(sk: &SigningKey, raw_body: &[u8]) -> String {
    let digest = signing_digest(raw_body);
    let sig: Signature = sk.sign(&digest);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes())
}

/// 验签：`sig_b64` 对 `raw_body` 是否被 `vk` 接受。任何解析失败=验签失败（false）。
pub fn verify_body(vk: &VerifyingKey, raw_body: &[u8], sig_b64: &str) -> bool {
    let raw = match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sig_b64) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let arr: [u8; 64] = match raw.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig = Signature::from_bytes(&arr);
    let digest = signing_digest(raw_body);
    vk.verify(&digest, &sig).is_ok()
}

/// 解析 base64 公钥（`pinned_pubkeys` 条目）。
pub fn pubkey_from_b64(b64: &str) -> Option<VerifyingKey> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok()?;
    let arr: [u8; 32] = raw.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let seed = [7u8; 32];
        let sk = signing_key_from_seed(&seed);
        let vk: VerifyingKey = sk.verifying_key();
        let body = br#"{"coin":"ETC","fee_bps":10,"version":42}"#;
        let sig = sign_body(&sk, body);
        assert!(verify_body(&vk, body, &sig));
        // 篡改 body ⇒ 验签失败（先验签后反序列化的前提）
        assert!(!verify_body(
            &vk,
            br#"{"coin":"ETC","fee_bps":9999,"version":42}"#,
            &sig
        ));
        // 换钥 ⇒ 失败
        let other = signing_key_from_seed(&[9u8; 32]);
        assert!(!verify_body(&other.verifying_key(), body, &sig));
    }

    #[test]
    fn key_id_stable_8hex() {
        let sk = signing_key_from_seed(&[1u8; 32]);
        let id = key_id_of(&sk.verifying_key());
        assert_eq!(id.len(), 8);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id, key_id_of(&sk.verifying_key()), "key_id 确定性");
    }

    #[test]
    fn bad_sig_encoding_is_false_not_panic() {
        let vk = signing_key_from_seed(&[3u8; 32]).verifying_key();
        assert!(!verify_body(&vk, b"x", "not-base64!!!"));
        assert!(!verify_body(&vk, b"x", "c2hvcnQ=")); // 合法 base64 但长度错
    }
}
