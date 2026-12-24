# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，
版本号遵循 [SemVer](https://semver.org/lang/zh-CN/)。

## [0.1.0] - 2026-12-24

首个完整发行：对 RustMinerSystem v3.9.3 的行为级复刻与透明化演化。

### Added

- **代理核心（M2）**：stratum 会话状态机（Init→Handshake→Authorized→Working→
  UpLost→Closing）、每矿机 1:1 专属上游连接、主备池 3s 内故障切换、
  无效份额本地拦截（可配置 + 丢弃计数面板明示）、Tcp/Tls 行抽象（KENC 以 TLS 替代）。
- **面板（M3）**：Vue 3.5 + Vite 8 + Element Plus SPA 内嵌单二进制；登录防爆破 UX
  （验证码双键门/锁定倒计时/强制改密/TOTP）、总览披露横幅、端口/设备/钱包观测/
  审计/设置/自动通道/平台运营各 Tab、i18n 中英双语、CSV 导出（行数=COUNT 回归钉死）；
  与还原原版界面逐屏对照存档（`docs/screens-m3.md`）。
- **V2 开发费机制（M4）**：确定性整数 bps 累加器（替代原版随机骰子，跨会话持久、
  可复算对账）；仅当端口用户抽水 >0 触发（INV-1）；fee-config ETag+Ed25519 验签拉取、
  离线宽限→Suspended→补缴队列状态机；面板「开发费披露」六要素 + 矿工自证端点
  `GET /fee/verify`（免登录、零审计、存在性零泄露）。
- **平台运营模式（M4）**：`fee_config.json` 托管 + 按类别钱包校验器（EVM/bech32/
  base58/other+池地址）+ 发布 version+1/历史/回滚 + 双源台账（auto_local/engine_report）
  + pending 币发现 + `/v1/*` 公开下发面；同面板「平台运营」Tab，无独立程序。
- **自动通道与免部署桥（M4）**：N 路 tcp/wss 监听器、币种推断五级优先级（后缀剥离
  为唯一声明式改写，接入文档明示）、打分选路 + 3s 故障切换 + cooldown、托管服务费
  30 bps 与开发费 10 bps 分列；`nexbea.exe bridge`（首启向导/netsh 一键放行/UDP 信标/
  退避重连/在途缓冲/1:1 字节直通）。
- **安全栈**：Argon2id、账号锁定封顶 g3+永久锁仅本地可达、验证码双键门、全局
  验证码升级门（≥60 败/分）、登录 IP 软封、`login_allow_cidrs`、stratum 闸门链
  （握手前不建上游）、governor 限流、JWT token_epoch 吊销、TOTP（AES-GCM 保管+恢复码）、
  面板 TLS、webhook 告警（零内置 URL）、审计 append-only（触发器+180d purge）。
- **发布工程**：feature 三轨显式化（裸构建 compile_error）、`cargo xtask
  check/audit-v1/repro/audit-purge/package-portable`、可复现构建（`-Brepro` 入库，
  双编译 sha256 相等）、V1 纯度符号双通道审计。
- **发行文档**：README（中英）、SECURITY、COMPLIANCE、DEPLOY、RUNBOOK-平台运营、
  hosting-onboarding、免部署包模板与启动说明。

### Changed（相对原版行为，安全裁决）

- `servers.pattern_addr/replace_addr/proxy_addr/proxy_device` 四列删除（V5）；
  `wallets.ratio` → `fee_bps` 整数口径（V6：历史 ratio>0 行导入即**禁用+钳位**并审计，
  逐条人工确认后才可启用）。
- 原版 RMS/MB_PORT/KENC 远程控制通道整体不实现；`REMOTE_CODE/REMOTE_KEY` 读到即
  忽略 + `remote_channel_dropped` 审计。
- 锁定响应取 423+Retry-After（凭据错误保持同构 401，裁决记录 D2）；骰子 `rr` 字段
  保留但恒 0（D3）。

### Security（0.1.0 安全终审，F1–F8）

- F1 费率钱包写路径全量入认证面，`addr` 变更并入手打确认句触发；
- F3 披露窗口基线纠正为真实 24h 滚动窗（原实现为生命周期累计）；
- F4 `/fee/verify` 与端口面同义精确匹配；
- F5 fee 通道吞份额「只观测不改收」+ high 审计；
- F6 `/v1/fee-report` 注册制 report_token（签发后 fail-closed，同构 401）；
- F7 审计写入 bounded mpsc 反压（high/critical 不丢）；
- F8 非法 authorize 检测窗与封禁时长解耦（10min 窗 / 15min 封）。

### Known limits（已知未尽）

- M5+ 兼容扩展未在本版：币种解析器目录扩充、双挖方法名改写、SOCKS5 上游、
  nginx 组隧道、群控、现网 72h 对账灰度。
- 占位域名（`auto/fee.nexbea.example`、`security@nexbea.example`）待发布时替换；
  favicon PNG 位图导出未含。
- 完整闸门事实与未尽清单见工作区 `docs/Nexbea完工报告.md`。

[0.1.0]: 本仓库首个版本（本地 git，无远程 tag）
