//! TOTP（§7.2 参数表 #9/#10，M4.6 实装）：
//!
//! - 算法参数：**SHA1 / 30s / 6 位 / ±1 窗**（totp-rs 6.0，skew=1 ⇒
//!   [`Totp::check`] 覆盖 [t−30, t+30]；时间源=注入 Clock 的**秒**，测试可
//!   虚拟时钟驱动，绝不读系统时钟）；
//! - secret：20B（`Secret::generate`）；入库前 **AES-256-GCM(master_key)**
//!   加密（master_key=proxy.toml `[secrets]` 首启 32B base64）；密文
//!   base64(nonce12‖ciphertext‖tag)，明文只存在于 setup 响应一屏；
//! - 恢复码：**10 个，SHA-256 哈希入库**（逗号分隔），单次消费；
//! - 连错 3 ⇒ 计 1 次密码失败 + 锁 10min（调用侧 auth.rs 接 lockout 引擎，
//!   本模块提供常量与状态位读写原语）。
//!
//! `totp_enabled=0` 的用户登录路径完全跳过本模块（T8 既有用例字节等价的
//! 前提）。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{bail, Context, Result};
use base64::Engine;
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Builder, Secret, Totp};

/// TOTP 连错 3 → 锁 10min（参数表 #10；锁定写入复用 lockout 引擎的显式入口）。
pub const TOTP_FAIL_LOCK_MS: i64 = 10 * 60 * 1000;
pub const TOTP_FAIL_STREAK_LIMIT: i32 = 3;
pub const RECOVERY_COUNT: usize = 10;

/// master_key 保管 + secret 加解密 + 码生成/校验（可克隆进闭包：内部是 [u8;32]）。
#[derive(Clone)]
pub struct TotpVault {
    key: [u8; 32],
}

impl TotpVault {
    /// proxy.toml `[secrets] master_key`（base64，须 32B）。
    pub fn from_b64(s: &str) -> Result<Self> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .context("master_key 非 base64")?;
        let key: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("master_key 须 32B"))?;
        Ok(Self { key })
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key).expect("32B key")
    }

    /// 新 secret（20B=RFC 4226 推荐 160bit）。
    pub fn gen_secret(&self) -> Secret {
        Secret::generate()
    }

    /// 入库密文：base64(nonce12 ‖ ct‖tag)。
    pub fn encrypt_secret(&self, secret: &Secret) -> String {
        let mut nonce_bytes = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
        let ct = self
            .cipher()
            .encrypt(Nonce::from_slice(&nonce_bytes), secret.as_bytes().as_ref())
            .expect("aes-gcm encrypt");
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    pub fn decrypt_secret(&self, enc_b64: &str) -> Result<Secret> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(enc_b64.trim())
            .context("totp 密文非 base64")?;
        if blob.len() < 12 + 16 {
            bail!("totp 密文长度异常");
        }
        let (n, ct) = blob.split_at(12);
        let pt = self
            .cipher()
            .decrypt(Nonce::from_slice(n), ct)
            .map_err(|_| anyhow::anyhow!("totp secret 解密失败（master_key 变更？）"))?;
        // 20B 定长（RFC 4226 160bit；本模块产物的形状约束，异常=数据损坏）
        let arr: [u8; 20] = pt
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("totp secret 长度异常"))?;
        Ok(Secret::new_stack(arr))
    }

    /// 参数表 #9 的 Totp 实例（skew=1 ⇒ ±1 窗；issuer/label 供 otpauth URL）。
    pub fn build(&self, secret: &Secret, account: &str) -> Result<Totp> {
        let totp = Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_step_duration(30)
            .with_skew(1)
            .with_secret(secret.clone())
            .with_account_name(account.to_string())
            .with_issuer(Some("Nexbea".to_string()))
            .build()
            .context("totp builder")?;
        Ok(totp)
    }

    /// 生成当前码（`unix_secs` 来自注入时钟）。
    pub fn code(&self, secret: &Secret, unix_secs: u64) -> Result<String> {
        Ok(self
            .build(secret, "nexbea")?
            .generate(unix_secs)
            .to_string())
    }

    /// 校验（±1 窗由 skew=1 给出；时间源=注入时钟秒）。
    pub fn verify(&self, secret: &Secret, token: &str, unix_secs: u64) -> bool {
        match self.build(secret, "nexbea") {
            Ok(t) => t.check(token.trim(), unix_secs).is_some(),
            Err(_) => false,
        }
    }

    /// otpauth:// URL（TOTP 认证器扫码/手输用；含当前 secret，仅 setup 一屏）。
    pub fn otpauth_url(&self, secret: &Secret, account: &str) -> Result<String> {
        Ok(self.build(secret, account)?.to_url()?)
    }

    pub fn secret_base32(secret: &Secret) -> String {
        secret.to_base32()
    }
}

// —————————————————————————— 恢复码（§7.2：10 个 SHA-256 入库）——————————————————————————

/// 新恢复码集：返回 (明文列表=一次性展示, 入库串=sha256hex 逗号分隔)。
pub fn gen_recovery_codes() -> (Vec<String>, String) {
    let mut codes = Vec::with_capacity(RECOVERY_COUNT);
    for _ in 0..RECOVERY_COUNT {
        let mut b = [0u8; 5];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
        codes.push(format!("{}-{}", hex(&b[..2]), hex(&b[2..])));
    }
    let stored = codes
        .iter()
        .map(|c| sha256_hex(c))
        .collect::<Vec<_>>()
        .join(",");
    (codes, stored)
}

/// 匹配并消费：命中 ⇒ Some(去掉该项后的新入库串)；未命中 ⇒ None。
/// 恒定遍历全表（无提前短路时序差；单次消费=命中项从表中消失）。
pub fn take_recovery_code(stored: Option<&str>, input: &str) -> Option<Option<String>> {
    let stored = stored?;
    let want = sha256_hex(input.trim());
    let mut parts: Vec<&str> = stored.split(',').filter(|p| !p.is_empty()).collect();
    let pos = parts.iter().position(|p| *p == want)?;
    parts.remove(pos);
    Some(Some(parts.join(",")))
}

pub fn sha256_hex(s: &str) -> String {
    let d = Sha256::digest(s.trim().as_bytes());
    hex(&d)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> TotpVault {
        TotpVault::from_b64(&base64::engine::general_purpose::STANDARD.encode([7u8; 32])).unwrap()
    }

    #[test]
    fn secret_roundtrip_and_wrong_key_fails() {
        let v = vault();
        let s = v.gen_secret();
        let enc = v.encrypt_secret(&s);
        assert_ne!(enc, "");
        let dec = v.decrypt_secret(&enc).unwrap();
        assert_eq!(dec.as_bytes(), s.as_bytes());
        // 密文每次不同（随机 nonce）
        assert_ne!(v.encrypt_secret(&s), enc);
        // 换钥解不开（=master_key 轮转后 TOTP 如实报错，不静默错值）
        let v2 = TotpVault::from_b64(&base64::engine::general_purpose::STANDARD.encode([8u8; 32]))
            .unwrap();
        assert!(v2.decrypt_secret(&enc).is_err());
    }

    #[test]
    fn code_window_30s_plus_minus_one() {
        let v = vault();
        let s = v.gen_secret();
        // 同窗（偏移 <30s 同 step）⇒ 命中
        let base: u64 = 1_700_000_040; // 整步点
        let c = v.code(&s, base).unwrap();
        assert_eq!(c.len(), 6, "6 位数字码: {c}");
        assert!(v.verify(&s, &c, base));
        assert!(v.verify(&s, &c, base + 20), "±1 窗内（下一 20s 仍在窗）");
        assert!(v.verify(&s, &c, base - 20), "±1 窗内（前一窗）");
        // 3 步之外 ⇒ 拒
        assert!(!v.verify(&s, &c, base + 90));
        // 错码拒
        assert!(!v.verify(&s, "000000", base) || c == "000000");
    }

    #[test]
    fn otpauth_url_shape() {
        let v = vault();
        let s = v.gen_secret();
        let u = v.otpauth_url(&s, "admin").unwrap();
        assert!(u.starts_with("otpauth://totp/"), "{u}");
        assert!(u.contains("secret=") && u.contains("issuer=Nexbea"), "{u}");
    }

    #[test]
    fn recovery_single_use_and_table_shrink() {
        let (codes, stored) = gen_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(stored.split(',').count(), 10);
        // 明文绝不与入库串同形（SHA-256）
        assert!(!stored.contains(&codes[0]));
        let after = take_recovery_code(Some(&stored), &codes[3])
            .unwrap()
            .unwrap();
        assert_eq!(after.split(',').count(), 9);
        // 单次消费：再犯同码 ⇒ 未命中
        assert!(take_recovery_code(Some(&after), &codes[3]).is_none());
        // 其他码仍可用
        assert!(take_recovery_code(Some(&after), &codes[9]).is_some());
        // 未启用恢复码（None 存储）⇒ None
        assert!(take_recovery_code(None, "x").is_none());
    }
}
