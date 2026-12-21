//! `DbHandle`（§1.5 三句柄之一）：mpsc → 单写者线程。

use std::future::Future;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use anyhow::anyhow;
use rusqlite::Connection;
use tokio::sync::oneshot;

/// 类型擦除的 DB 作业：闭包在 worker 线程上持有 `&mut Connection` 执行，
/// 结果经 oneshot 回传（闭包内部自行发送，失败即 worker 已消亡）。
pub type DbJob = Box<dyn FnOnce(&mut Connection) + Send>;

/// 跨模块共享的 DB 句柄（Clone，内部 Arc）。
#[derive(Clone)]
pub struct DbHandle {
    tx: Arc<Mutex<Sender<DbJob>>>,
}

impl DbHandle {
    pub(crate) fn new(tx: Arc<Mutex<Sender<DbJob>>>) -> Self {
        Self { tx }
    }

    /// 投递命令并等待结果。`f` 在单写者线程执行（可阻塞，rusqlite 同步 API）。
    pub fn send<T, F>(&self, f: F) -> impl Future<Output = anyhow::Result<T>> + Send
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> anyhow::Result<T> + Send + 'static,
    {
        let (rtx, rrx) = oneshot::channel();
        let job: DbJob = Box::new(move |conn: &mut Connection| {
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(conn)));
            let _ = rtx.send(match out {
                Ok(r) => r,
                Err(_) => Err(anyhow!("db 命令 panic")),
            });
        });
        let send_res = self.tx.lock().expect("db sender poisoned").send(job);
        async move {
            send_res.map_err(|_| anyhow!("db worker 已退出"))?;
            rrx.await
                .map_err(|_| anyhow!("db worker 未应答（panic 或退出）"))?
        }
    }
}
