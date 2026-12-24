# Nexbea 平台运营 RUNBOOK

> 适用：用 `--no-default-features --features platform` 构建 + `mode = "platform"`
> 运行的 Nexbea 实例（官方托管实例与自建运营实例**同一发行物、无特权分支**）。
> 全部操作走面板「平台运营」Tab；本文同时给出等效 API 调用（`curl` 以本机
> `http://127.0.0.1:23916` 为例，登录取 `POST /api/_/login` 的 `token` 后加
> `Authorization: Bearer`）。规格出处：`docs/Nexbea架构规格.md` §4（工作区根 docs）。
>
> 红线先行（§4.9 / 硬约束）：**平台自身代理端口一律 `fee_bps=0`**——官方实例
> 自身零份额改派由 `tests/platform_purity.rs`（T10）机械自证；下发费率与
> 收开发费的是接入的 v2 客户端，且只在用户自己配置了抽水时才随之触发。

---

## 1. Ed25519 签名密钥（运营第一天就要固化）

签名对象 = `/v1/fee-config` 响应原始字节，规范
`Ed25519( SHA-512("nexbea/fee-config v1\n" ‖ body) )`，v2 端**先验签后反序列化**，
公钥按 `X-Nexbea-Key-Id`（`sha256(pubkey)[..4]` hex8）从 pin 列表选取。

1. **生成 32 字节种子**（任选其一，全程离线机执行）：

   ```powershell
   # PowerShell
   $b = New-Object byte[] 32
   [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
   [Convert]::ToBase64String($b)
   ```

   ```
   python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"
   ```

2. **写入实例配置** `proxy.toml`（该文件是全实例唯一敏感文件，0600/NTFS ACL，
   **永不入库、永不贴工单**）：

   ```toml
   [platform]
   signing_key = "<上一步的 base64>"
   data_note   = "etc-ops-1"
   ```

3. **读取公钥并公示**：重启后
   `GET /api/nexbea/platform/status` → 记录 `pubkey_b64` 与 `key_id`。
   确认 **`ephemeral_key=false`**——若为 true 表示配置里缺私钥、进程在用
   临时随机钥（重启即换钥，所有 v2 端验签失败→GraceCached→Suspended，
   开发费自动停收、零误收但下发面停摆），**禁止带 ephemeral 对外运营**。

4. **客户端 pin**：v2 端在自己的 `proxy.toml` 写
   `[fee] pinned_pubkeys = ["<pubkey_b64>"]`。运营方应把 `pubkey_b64` +
   `key_id` 与代码仓库发布页同一处公示（与二进制哈希同屏），用户改 pin
   前不依赖任何传输路径的信任。免部署包出厂模板里该键注释占位（见
   `release/portable/proxy.toml`）。

5. **轮换**（支持多 pin 即双钥并行窗口）：
   ① 公示新 `pubkey_b64`；② 通知/预置所有 v2 端 `pinned_pubkeys` 追加新钥
   （旧钥暂不删）；③ platform 的 `signing_key` 换新种子并重启；
   ④ 观察 v2 端 `fee_config_sig_invalid` 审计归零后，⑤ v2 端移除旧钥。
   顺序颠倒 = 中途全员 Suspended（安全但停摆）。

## 2. 新币上架五步（pending 发现 → 加币 → 校验 → 发布 → 自动生效）

> 前置：数据目录有 `fee_config.json`（首启自动生成示例，`enabled=false`
> 零下发）；文件损坏/校验不过 ⇒ 实例自动退到内存示例并置
> `degraded_file=true`（status 可见 + `config_refresh` 审计），修复入口就是本 Tab。
> 示例文件参考：`docs/examples/fee_config.sample.json`。

1. **pending 发现**：`GET /api/nexbea/platform/pending-coins`
   ——v2 客户端拉到 404（未上架/已禁用）后自动上报币符+样例池
   （`POST /v1/pending-coin`，60 req/min/IP 限流，每币每 24h 至多一次）。
   列表含币符/次数/首见末见/样例池 = 加币依据；噪音币
   `POST /api/nexbea/platform/pending-coins/{coin}/dismiss`（审计 `coin_report_dismiss`）。
2. **加币**：`POST /api/nexbea/platform/coin`
   （面板表单同义）——`{sym, entry:{enabled, fee_bps, pool_match:"same_as_user",
   explicit_pools:[], wallet, worker_suffix:".nb", category:"evm|bech32|base58|other"}}`。
   `fee_bps` 缺省取 `default_fee_bps`（当前发行默认 10 bps=0.1%）。
   `pool_match:"explicit"` 会要求二次确认 + 面板黄条（跨池份额物理不可重放，
   §D4——除非费率池与目标池同后端，保持 same_as_user）。
3. **地址校验**：写路径强制过校验器（§4.3，**error 级问题 ⇒ 整文件拒绝，
   不落盘不 bump**，回 400 + 逐字段 `issues[]`）：evm 正则+EIP-55 混合大小写
   checksum；bech32 hrp 白名单+checksum；base58 Base58Check+币前缀表
   （RVN=R…/LTC=L,M,T）；other 逐币 `{min,max,charset}`（XMR 95–106 等）。
   表单编辑期可用 `POST /api/nexbea/platform/validate`（无副作用，同时回显
   `confirm_text_expected`）。
4. **发布（version+1）**：coin/编辑/启停/删除接口**写入即发布**——原子落盘
   （tmp+rename+fsync）→ `version = old+1` → 旧全文进 `fee_config_history`
   → high 审计 `fee_config_change`（diff 含新旧费率/钱包；改钱包/费率必须带
   `confirm_text` 手打确认句，缺省/不符 = 422，确认句**原文入审计**）。
   手工改过磁盘文件后：`POST /api/nexbea/platform/reload`（校验失败回 400
   并保持旧生效副本）；面板「发布」按钮 = reload 语义别名 + `fee_config_active`。
5. **v2 客户端自动生效**：每活跃币 `poll_interval_secs`（默认 3600±10%）拉取
   `GET /v1/fee-config?coin=X` + `If-None-Match` → 变更时 200 +
   `X-Nexbea-Signature` + `X-Nexbea-Key-Id` → 验签过 ⇒ 热更新路由费率并在
   面板披露区块刷新（来源/版本/宽限倒计时三态）；304 只重置宽限时钟；
   404 ⇒ 置 unlisted 并回到本 RUNBOOK 第 1 步。**运营侧无需联系任何用户**。

## 3. 台账与 report_token（对账面）

- 台账双源（D8 对账边界声明见规格 §4.7）：
  - `auto_local`：platform 自身 auto 通道的本地路由记录；
  - `engine_report`：v2 客户端 `POST /v1/fee-report` 批量上报（6/min/IP，
    按 `batch_id` 幂等）。两源在 `GET /api/nexbea/platform/ledger`
    （from/to/device/coin/source/page 过滤）与 `/ledger/overview` 汇总，
    缺口对照审计 `ledger_reconcile_gap`。
- **注册制上报准入（F6）**：`POST /api/nexbea/platform/report-token` 签发
  （明文只在签发响应出现一次，库内只存 SHA-256）；`GET …/report-tokens`
  列表（hash8 前缀）；`POST …/report-token/{hash8}/revoke` 吊销。
  **注册表一旦非空即整体 fail-closed**：未带/带错/已吊销 token 一律同构 401，
  合法 token 的台账 `engine_id`=绑定实例（不再匿名）。签发/吊销均 high 审计
  `report_token_change`。
- 台账导出：面板「平台运营」→ 台账 → CSV；等同安全页 CSV 导出路径。

## 4. 备份（三项，缺一不可）

| 对象 | 位置 | 方法 |
|---|---|---|
| `fee_config.json` | 数据目录（**存储真源**） | 直接复制；写入本身是原子的，任何时刻副本完整 |
| `0.d1`（SQLite，含 history/台账/审计） | 数据目录 | `sqlite3 0.d1 ".backup backup-$(date +%F).db"`；或停进程后复制（WAL 三件套一起） |
| `proxy.toml` 中 `signing_key` 种子 | **仅离线** | 种子即身份：丢失=被迫轮换（§1.5 流程）；入库/入云盘=事故 |

异地/离线介质的搬运属运营方策略，本程序不内置任何上传通道。
恢复 = 停进程 → 覆盖文件 → 启动；`fee_config.json` 与 DB history 不一致时
以文件为准（reload 一次即对齐并留审计）。

## 5. 回滚

`POST /api/nexbea/platform/rollback/{version}`：把历史快照作为**新版本**重新
发布（version 只增不减，避免 ETag 歧义），high 审计 `fee_config_rollback`。
验证闭环三步：`GET /v1/health` 看 `fee_config_version` 已变 → 用旧 ETag 请求
`/v1/fee-config?coin=X` 不得再回 304 → v2 端披露区块版本号/钱包更新。
历史查询：`GET /api/nexbea/platform/history`（列表）与 `/{version}`（全文）。

## 6. 审计与合规巡检

- 关键事件（§7.6 枚举）：`fee_config_change`(high) / `fee_config_publish` /
  `fee_config_active` / `fee_config_rollback`(high) / `fee_config_sig_invalid`(high)
  / `fee_rate_clamped`(high) / `fee_channel_diff_mismatch`(high) /
  `report_token_change`(high) / `coin_report_pending|dismiss` /
  `auto_listener_*` / `auto_failover` / `remote_channel_dropped`（出现即事故：
  任何原版远程下发键被读到）。
- 查询/导出：面板「安全」→ 审计（游标分页 + CSV，X-Total-Count=COUNT 一致），
  CLI `nexbea.exe audit-export --out audit.csv`；保留 ≥180 天，到期
  `nexbea.exe audit-purge`（append-only 表走 RENAME+重建，purge 自身 critical 留痕）。
- 每周巡检建议：status 的 `ephemeral_key/degraded_file` 恒 false；
  `fee_config_active` 小时级时间序列无断点；pending-coins 增速异常
  （= 有人群发上报）→ 看 IP 分布，必要时上白名单（§7.2-④ `login_allow_cidrs`
  只管登录面，公开 `/v1/*` 走 governor 桶 + Cloudflare）。

## 7. 事故卡（症状 → 判读 → 动作）

| 症状 | 判读 | 动作 |
|---|---|---|
| status `ephemeral_key=true` | 未固化私钥/种子格式错 | 立即按 §1 固化；期间下发虽可验但**重启即断**，勿接新用户 |
| v2 面板开发费黄条 `已暂停（宽限超期）` | platform 不可达/证书/DNS >7 天 | 属**设计内停收**（零误收方向）；恢复连通后自动进补缴队列（未来份额多路由，不重放历史）；`repay_allowed:false` 时欠账作废并记录 |
| v2 审计 `fee_config_sig_invalid`(high) 持续 | 轮换顺序错 / key_id 无匹配 pin / 中间人 | 按 §1.5 顺序修复；验签失败只走宽限，**参数零更新**，矿工转发面不受影响（INV-4） |
| platform 端 `degraded_file=true` | fee_config.json 手工改坏 | status 可见；按 issues 修文件后 `reload`，或 rollback 上一版本 |
| `/v1/*` 404（v1/v2 二进制上） | **正常**：公开下发面仅 platform 构建注册（规格 §8.4），非故障 | — |
| 有人要求「帮矿工设费率/改钱包」 | 平台无此能力也**不得**有此流程：费率只影响用户自己 opt-in 抽水的端口（INV-1），钱包只能用户面板手打确认句改（D13-E1） | 拒绝并引用 COMPLIANCE.md |

---

*发布文案与域名替换（`auto.nexbea.example` / `fee.nexbea.example` → 真实域名，
绝不裸 IP）见 `DEPLOY.md` 与 `docs/github-公开文案.md`。*
