//! Argon2id 口令哈希（§7.1 / 参数表 #1：m=19MiB(19456 KiB)、t=2、p=1；
//! salt=16B CSPRNG；输出 32B；存 PHC 串；常数时间比较由 password-hash verify 内建）。

use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;

/// §7.1 参数（单点定义；xtask/面板「安全」页展示同源）。
pub const ARGON_M_KIB: u32 = 19456;
pub const ARGON_T: u32 = 2;
pub const ARGON_P: u32 = 1;
pub const ARGON_OUT_LEN: usize = 32;
/// 口令长度 8–64，禁止静默截断（Auth_CS:38）。
pub const PASSWORD_MIN_LEN: usize = 8;
pub const PASSWORD_MAX_LEN: usize = 64;

pub fn params() -> Params {
    Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(ARGON_OUT_LEN))
        .expect("argon2 params fixed valid")
}

/// 校验口令长度约束（首启生成与改密入口共用）。
pub fn validate_password_len(pw: &str) -> Result<(), String> {
    if pw.len() < PASSWORD_MIN_LEN || pw.len() > PASSWORD_MAX_LEN {
        return Err(format!(
            "口令长度必须为 {PASSWORD_MIN_LEN}–{PASSWORD_MAX_LEN} 字符"
        ));
    }
    Ok(())
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let phc = Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
        .hash_password(password.as_bytes(), &salt)?;
    Ok(phc.to_string())
}

pub fn verify_password(phc: &str, password: &str) -> bool {
    match argon2::password_hash::PasswordHash::new(phc) {
        Ok(parsed) => Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// 未知用户路径的**等价工作**哈希（反枚举计时侧信道对齐，§7.2-⑪精神）：
/// 用固定盐的预置串 verify，耗时与真实 verify 同档。
pub fn dummy_verify(password: &str) -> bool {
    // 固定盐的合法 PHC 串（一次性离线生成，参数与 params() 一致）。
    const DUMMY_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$cXqzTtMvJ0kG3ZQ8W6y1u0s3N2r5T7p9V0bKcFdRmXo";
    verify_password(DUMMY_PHC, password)
}

/// 首启随机口令生成（§7.1：用户名 8 + 口令 16，只打印一次）。
pub fn random_username() -> String {
    rand_alphabet(8, b"abcdefghijklmnopqrstuvwxyz0123456789")
}
pub fn random_password() -> String {
    // 可读且满足 8–64：16 位小写字母+数字（避免原样打印时的终端歧义字符）
    rand_alphabet(16, b"abcdefghijkmnopqrstuvwxyz0123456789")
}

fn rand_alphabet(len: usize, alphabet: &[u8]) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phc_roundtrip_and_constant_time_params() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(h.contains("m=19456,t=2,p=1"));
        assert!(verify_password(&h, "correct horse battery"));
        assert!(!verify_password(&h, "wrong"));
    }

    #[test]
    fn password_length_bounds_enforced() {
        assert!(validate_password_len("short7!").is_err());
        assert!(validate_password_len(&"x".repeat(65)).is_err());
        assert!(validate_password_len("exactly8").is_ok());
    }

    #[test]
    fn dummy_verify_does_not_panic_and_rejects() {
        assert!(!dummy_verify("whatever"));
    }
}
