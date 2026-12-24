# Security Policy（安全策略）

版本支持：`0.1.x`（当前）。本报告为公开仓库的安全说明与漏洞披露通道。

## 1. 与上游（RustMinerSystem v3.9.3）相比，被结构性移除的攻击面

这些不是「默认关闭」，而是**不存在代码路径**（V1 轨道连符号都不存在，
`cargo xtask audit-v1` 机械验证；V2/Platform 轨道同样移除右侧前三项）：

| 上游能力 | 风险 | Nexbea 处置 |
|---|---|---|
| `pattern_addr/replace_addr` 钱包正则替换 | 矿工毫不知情的份额改派（窃取） | 列删除（V5 迁移），全轨道无实现 |
| `REMOTE_CODE/REMOTE_KEY → rustminer.vip` 远程下发钱包/费率 | 上游域名复活/被接管即「反向抽水」，操作者无感 | **不存在任何远程配置下发通道**；rust-config 读到该键 ⇒ 忽略 + `remote_channel_dropped` 审计；`rustminer.vip`/`minerproxy.org` 字面量被全轨道字节门禁 |
| Pump 注水（虚增份额/算力展示） | 欺骗性统计 | 无实现；统计口径=池确认的 `result:true` 实收 |
| 面板口令明文打印 stdout | 泄密 | 首启随机口令打印**一次**即轮换制，历史不落日志 |
| JWT 无吊销 | 失窃 token 永久有效 | `token_epoch` 吊销链：改密/登出/禁用 ⇒ 全量失效 |

## 2. 防爆破 / 访问控制设计（规格 §7 全表落地；面板「安全」页只读展示生效值）

**口令与凭据**：Argon2id（m=19MiB, t=2, p=1，salt 16B）；口令 8–64 不截断；
TOTP（SHA1/30s/6 位/±1 窗；secret 以 AES-256-GCM 主密钥加密入库；恢复码 10 枚
存 SHA-256，重铸即作废；连错 3 次 = 记 1 次密码失败 + 锁 10min）；
JWT HS256，secret ≥32B 仅存 `proxy.toml`；access 30min + 空闲 30min + 绝对 12h 三重阈值。

**登录锁定状态机**（账号 × IP 双轨，防「远程把管理员锁死」的 DoS）：

- 15min 窗内 5 败 ⇒ 锁 15min → 30min → 60min，**自动升档封顶 60min**；
  永久锁（`until=NULL`）只有两个入口：本机 CLI `nexbea lock` 或面板内**验证当前口令**
  的操作——远程攻击者买不到「永久」。
- 锁定响应 `423 + Retry-After`；每 IP 令牌桶溢出 `429 + Retry-After`；
  其余凭据错误**同构 401**（`{"message":"invalid credentials"}` 逐字节一致，
  用户名/密码/验证码错误不可区分，无枚举面）。
- 验证码门**双键**：username 或 源 IP 任一连败 ≥2 ⇒ 该 IP 强制 captcha。
- 同源 IP 15min 失败 ≥5 ⇒ 自动软封 15min（bans 表，到期自解，无自动永久封）。
- 全局升级门：面板级登录失败 ≥60 次/分 ⇒ **全员强制 captcha**（跌破 30 次/分解除）
  ——换 IP 分布式爆破每次都要先解验证码，经济上不可行。
- 可选登录来源白名单 `[security] login_allow_cidrs`（默认空=不限）：
  非白名单来源的登录/captcha 请求直接 403（把「0.0.0.0 暴露」收口做成一行配置）。

**矿机侧闸门**（stratum 面）：新建连接每 IP 1/s（burst 8，可调倍率白名单矿场 NAT）；
每 IP 每端口并发 64 + 每端口总闸 `limit_connections`，超限即断不排队；
**握手通过前不向任何上游发起连接**（防借道打池）；首行 10s 超时、单行 ≤4096B、
非法 UTF-8/非 JSON 即断；subscribe ≤3 次/min/IP/端口；非法钱包 20 次/10min
⇒ 软封 15min。所有防护动作计数上大盘（`handshake_dropped/flood_ban/softban/…`），
封禁表可在面板查询/增删（操作入审计）。

## 3. 收益敏感路径的完整性

- **费率钱包写路径**（V2）：全部挂认证 + `addr`/费率变更需**手打确认句**
  （面板展示句逐字匹配，缺省/不符 422），新旧值 + 确认句原文入 high 审计。
- **开发费下发**：platform 对响应**原始字节** Ed25519 签名，v2 端从 pin 公钥验签、
  **先验签后反序列化**；验签失败=等同网络故障走宽限（沿用上一份验签通过的配置），
  **不即刻停收也不接受新值**——任何能投递伪造响应者拿不到「改费率」的能力，
  只能触发「停收」这一对矿工无害方向。pin 空/无匹配 ⇒ 恒验签失败（安全默认）。
- **运行期上限**：`(user_bps + dev_bps) ≤ 2000` 保存期+运行期双闸；运行期钳制
  只允许下调（方向恒利于矿工），钳制事件 high 审计 + 面板琥珀标注。
- **上报准入（F6）**：`/v1/fee-report` 支持注册制 token（库内仅存 SHA-256）；
  签发首枚后未带/带错/已吊销一律同构 401（无枚举面）。
- **矿工自证**：`GET /fee/verify?port=&wallet=&worker=` 免登录、零审计记录、
  存在性零泄露（未知对象与零记录响应同构），任何矿机可核对自己的路由计数。
- **审计日志 append-only**：DB 触发器拦截 UPDATE/DELETE；180 天到期清理走
  RENAME+重建且 purge 自身 critical 留痕；查询游标分页 + CSV 导出（行数=COUNT
  有回归测试钉死）。

## 4. 已知边界（如实声明）

- 面板 TLS 可选启用（自签/自购证书均可，状态三态如实展示）；默认 HTTP，
  与原版运维习惯一致——**公网暴露面板前必须**启用 TLS 或反代 + `login_allow_cidrs`。
- 1:1 上游连接模型下，矿池看到的是代理源 IP 的多连接（N 台矿机 = N 条连接），
  池的 per-IP/per-user 连接上限过紧会由**池侧**拒绝，面板 `up_rejected` 计数如实呈现。
- `audit-v1` 审计的禁字面量与符号门针对本仓库构建配方（`debug = 1` + MSVC）；
  自行改 profile 会削弱符号门（`SYMBOL_SOURCE_ABSENT` 会显式报错，不会静默放行）。
- KENC 私有协议未复刻（以 TLS 等价替代）；原版 1688 端口 `protocol=3` 行在导入时
  如实标注不可启动并审计。

## 5. 漏洞披露

- 渠道：`security@nexbea.example`（占位邮箱，发布时替换；PGP 指纹随发布页公布）。
- 请**不要**为收益敏感类问题（费率绕过、份额篡改、验签绕过、锁死绕过）开公开 issue。
- 响应目标：72h 内人工回复确认；修复+公告窗口 ≤90 天（coordinated disclosure）；
  目前无赏金计划。
- 报告请尽量附：轨道（v1/v2/platform）+ 二进制 sha256（发布页核对）+ 复现步骤。

## 6. 发布门禁（每个发行版本入库前必须全绿，可本地复跑）

```bash
cd backend
cargo xtask check          # fmt + clippy -D warnings（v1/v2/platform/xtask）+ 三轨全量测试
cargo xtask audit-v1       # V1 二进制纯度：符号双通道 + 禁字面量 + 资产门（前端 bundle grep）
cargo xtask repro          # SOURCE_DATE_EPOCH 双编译 sha256 相等（可复现构建）
cargo test --release --no-default-features --features v2 -- --include-ignored   # 含 10k 并发压测
```

测试矩阵 T1–T19（份额守恒、费率边界算术、锁定行为、币种推断、mock 池 e2e、
桥字节直通、平台自证清白、审计完备穷举）见规格 §10 与 `backend/crates/engine/tests/`。
