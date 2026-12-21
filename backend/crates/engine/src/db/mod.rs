//! DB 访问层（§1.2/§6.3）：**单写者命令队列**杜绝 SQLITE_BUSY。
//!
//! 全部 SQL 经 [`DbHandle`] 投递到唯一持有 `rusqlite::Connection` 的专用线程执行；
//! 业务模块之间不共享 `Connection`（§1.2 边界规则：跨模块只经 models 与三句柄）。
//! 命令以闭包形式投递（类型擦除返回值经 oneshot 回传），保证「一个连接、一个执行者」。

pub mod commands;
pub mod migrate;
pub mod query;

use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rusqlite::Connection;

pub use commands::DbHandle;

/// §6.3 存储运行参数。
pub fn configure_conn(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    Ok(())
}

pub fn open(data_dir: &std::path::Path) -> Result<Connection> {
    // 文件名兼容原版（§1.4：SQLite `0.d1`）。
    let path = data_dir.join(migrate::DB_FILE_NAME);
    let conn =
        Connection::open(&path).with_context(|| format!("打开 SQLite 失败: {}", path.display()))?;
    configure_conn(&conn)?;
    Ok(conn)
}

/// 启动单写者线程，返回句柄。线程随进程结束（进程级唯一 DB 通道）。
pub fn spawn_worker(conn: Connection) -> DbHandle {
    let (tx, rx): (Sender<commands::DbJob>, Receiver<commands::DbJob>) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("nexbea-db".into())
        .spawn(move || {
            let mut conn = conn;
            while let Ok(job) = rx.recv() {
                job(&mut conn);
            }
            tracing::info!("db worker 退出");
        })
        .expect("spawn nexbea-db thread");
    DbHandle::new(Arc::new(Mutex::new(tx)))
}
