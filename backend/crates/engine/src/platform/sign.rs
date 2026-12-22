//! 平台签名材料（§4.4：签名私钥仅存 platform 实例 `proxy.toml [platform]`）。
//!
//! 签名规范本体在 [`crate::fee::sig`]（§3.4 全工程唯一实现点，签/验同源）；
//! 本模块只做**密钥生命周期**：解析配置、缺失时生成临时钥、暴露公钥/key_id
//! 给面板与 onboarding 文档（v2 客户端 pin 的是**公钥**）。
//!
//! **临时钥策略（与 [secrets] 既有裁决一致，proxy_toml.rs:348-351）**：配置缺
//! `signing_key` 时不静默改写用户敏感文件，生成进程内临时钥 + warn +
//! `/api/nexbea/platform/status` 明示 `ephemeral_key=true`——重启换钥会使 v2 端
//! pin 验签失败（GraceCached→Suspended，零更新零误收，方向安全），面板必须在
//! 运营前固化私钥。

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;

use crate::fee::sig;

/// 签名材料（PlatformRuntime 装配一次，全程只读）。
pub struct SigningMaterial {
    sk: SigningKey,
    pub key_id: String,
    /// base64(std) 公钥（v2 `[fee] pinned_pubkeys` 的 pin 值）。
    pub pubkey_b64: String,
    /// true=配置缺 signing_key、本次运行用临时钥（重启即换，必须面板可见）。
    pub ephemeral: bool,
}

impl SigningMaterial {
    /// 从 proxy.toml 值构造；`None`/非法 ⇒ 临时随机钥（warn 由调用方发）。
    pub fn load_or_generate(configured: Option<&str>) -> Result<Self> {
        let (seed, ephemeral) = match configured {
            Some(s) if !s.trim().is_empty() => {
                let bytes =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim())
                        .with_context(|| "[platform] signing_key 必须是 32 字节种子的 base64")?;
                let raw: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    anyhow::anyhow!("[platform] signing_key 解码后必须恰为 32 字节")
                })?;
                (raw, false)
            }
            _ => {
                let mut raw = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
                (raw, true)
            }
        };
        Self::from_seed(&seed, ephemeral)
    }

    pub fn from_seed(seed: &[u8; 32], ephemeral: bool) -> Result<Self> {
        let sk = sig::signing_key_from_seed(seed);
        let vk = sk.verifying_key();
        Ok(Self {
            key_id: sig::key_id_of(&vk),
            pubkey_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                vk.as_bytes(),
            ),
            sk,
            ephemeral,
        })
    }

    /// 对**响应原始字节**签名（同 Buffer 签/发，杜绝字节漂移）。
    pub fn sign_body(&self, raw_body: &[u8]) -> String {
        sig::sign_body(&self.sk, raw_body)
    }

    /// 自检：当前材料能否验证自己签的体（测试/诊断用）。
    pub fn verify_own(&self, raw_body: &[u8], sig_b64: &str) -> bool {
        sig::verify_body(&self.sk.verifying_key(), raw_body, sig_b64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_seed_is_deterministic_key() {
        let seed_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5u8; 32]);
        let a = SigningMaterial::load_or_generate(Some(&seed_b64)).unwrap();
        let b = SigningMaterial::load_or_generate(Some(&seed_b64)).unwrap();
        assert!(!a.ephemeral);
        assert_eq!(a.key_id, b.key_id);
        assert_eq!(a.pubkey_b64, b.pubkey_b64);
    }

    #[test]
    fn missing_seed_yields_ephemeral_and_valid_sig() {
        let m = SigningMaterial::load_or_generate(None).unwrap();
        assert!(m.ephemeral);
        let body = br#"{"coin":"ETC"}"#;
        let s = m.sign_body(body);
        assert!(m.verify_own(body, &s));
        assert!(!m.verify_own(br#"{"coin":"X"}"#, &s));
    }

    #[test]
    fn bad_seed_rejects() {
        assert!(SigningMaterial::load_or_generate(Some("not base64 !!!")).is_err());
        let short = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [1u8; 16]);
        assert!(SigningMaterial::load_or_generate(Some(&short)).is_err());
        // 空串 ⇒ 临时钥（等价缺失）
        assert!(
            SigningMaterial::load_or_generate(Some(""))
                .unwrap()
                .ephemeral
        );
    }
}
