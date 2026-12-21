//! stratum 代理平面（§7.5 / 蓝本 §2）。
//!
//! M1 = 模块声明占位（§2.2 矩阵：proxy/ 在所有构建存在但 M1 无监听行为）。
//! M2 落地：`server.rs`（accept + bans/令牌桶/并发双闸）、`worker.rs`（会话状态机
//! Init→Handshake→Authorized→Working→UpLost→Closing，§7.5.1 每会话 1:1 专属上游连接）、
//! `connection.rs`（Tcp/Tls 行抽象 + SOCKS5）、`util.rs`（h-not-zero / 低难度校验）、
//! `frame.rs`（stratum 行编解码）、`tls.rs`（rustls 池侧）。
//!
//! 运行期裁决（§6.2-V5）：protocol=3 端口在 M2 装配阶段跳过启动 + error 文案 +
//! `port_unsupported_protocol` 审计（M1.6 已按裁决处理 status 与 error，见 app::bootstrap）。

// M2: pub mod server; pub mod worker; pub mod connection; pub mod util; pub mod frame; pub mod tls;
