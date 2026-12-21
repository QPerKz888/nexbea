//! 图形验证码（§7.2 参数表 #8：captcha 1.0.0，220×120 Medium——`captcha::generate(
//! Difficulty::Medium)` 即夹具尺寸；uuid→答案内存表，TTL 300s，单次消费）。

use std::collections::HashMap;
use std::sync::Mutex;

use crate::security::Clock;

/// TTL 300s（参数表 #8）。
pub const CAPTCHA_TTL_MS: i64 = 300 * 1000;

#[derive(Default)]
struct Inner {
    answers: HashMap<String, StoredCaptcha>,
}

struct StoredCaptcha {
    answer: String, // 统一小写比较
    expires_at_ms: i64,
}

pub struct CaptchaStore {
    inner: Mutex<Inner>,
    clock: std::sync::Arc<dyn Clock>,
}

pub struct NewCaptcha {
    pub id: String,
    pub png: Vec<u8>,
}

impl CaptchaStore {
    pub fn new(clock: std::sync::Arc<dyn Clock>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                answers: HashMap::new(),
            }),
            clock,
        }
    }

    /// 生成 220×120 Medium 图 + uuid id（`GET /api/_/captcha` 的响应面）。
    pub fn issue(&self) -> NewCaptcha {
        let (id, png, _answer) = self.issue_internal();
        NewCaptcha { id, png }
    }

    /// 测试专用：额外返回答案明文（集成测试要过验证码门；生产处理器不可见答案）。
    #[doc(hidden)]
    pub fn issue_with_answer(&self) -> (String, Vec<u8>, String) {
        self.issue_internal()
    }

    fn issue_internal(&self) -> (String, Vec<u8>, String) {
        let now = self.clock.now_ms();
        let captcha = captcha::generate(captcha::Difficulty::Medium);
        let (answer, png) = captcha.as_tuple().expect("captcha png 生成失败");
        let id = uuid::Uuid::now_v7().to_string();
        let mut g = self.inner.lock().unwrap();
        // 顺带清扫过期项（无独立 GC 任务，量级受 TTL/请求面天然约束）
        g.answers.retain(|_, c| c.expires_at_ms > now);
        g.answers.insert(
            id.clone(),
            StoredCaptcha {
                answer: answer.to_lowercase(),
                expires_at_ms: now + CAPTCHA_TTL_MS,
            },
        );
        (id, png, answer)
    }

    /// 校验并**单次消费**（成功/失败都从表中移除，防重放）。
    pub fn verify(&self, id: &str, text: &str) -> bool {
        let now = self.clock.now_ms();
        let mut g = self.inner.lock().unwrap();
        if let Some(c) = g.answers.remove(id) {
            c.expires_at_ms > now && c.answer == text.trim().to_lowercase()
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().answers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::TestClock;

    #[test]
    fn issue_verify_single_use_and_ttl() {
        let clock = TestClock::new(1_700_000_000_000);
        let store = CaptchaStore::new(clock.clone());
        let c = store.issue();
        assert!(!c.png.is_empty());
        assert_eq!(&c.png[..8], b"\x89PNG\r\n\x1a\n", "PNG magic");
        // 大小写不敏感
        let answer = {
            // 通过错误答案确认存在后，正确答案验证；答案无法从外部读取——
            // 用内部记录取回（测试专用路径）。
            let g = store.inner.lock().unwrap();
            g.answers.get(&c.id).unwrap().answer.clone()
        };
        assert!(store.verify(&c.id, &answer.to_uppercase()));
        // 单次消费：同一 id 再验必失败
        assert!(!store.verify(&c.id, &answer));
        // TTL 过期
        let c2 = store.issue();
        let a2 = store
            .inner
            .lock()
            .unwrap()
            .answers
            .get(&c2.id)
            .unwrap()
            .answer
            .clone();
        clock.advance_ms(CAPTCHA_TTL_MS + 1);
        assert!(!store.verify(&c2.id, &a2));
        // 未知 id
        assert!(!store.verify("nope", "x"));
    }
}
