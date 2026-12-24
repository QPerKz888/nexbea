# Deployment Guide（部署指南）

> **当前发行状态：暂不部署到任何远程服务器。** 本项目的全部构建、测试、验收
> 均在本机完成；发布物 = 交付给用户的**可执行文件/压缩包**，由用户自托管。
> 项目硬约束：开发过程从未连接、也不得连接任何生产服务器（含历史取证对象
> 的 HK 主机）。本文件同时给出「你拿到 exe 之后」的部署路径。

## 0. 形态速览（一个 exe，三种角色）

| 角色 | 启动命令 | 轨道要求 | 监听面 |
|---|---|---|---|
| engine（自用/公开） | `nexbea.exe run`（缺省子命令） | v1 或 v2 | 面板 `:23916` + 每配置端口一个 stratum acceptor |
| bridge（免部署桥） | `nexbea.exe bridge` | v2 | 矿机 LAN 端口（`bridge.map`）+ 回环只读面板 `127.0.0.1:23916` |
| platform（运营） | `proxy.toml [mode] name="platform"` | platform | engine 全部 + auto 监听器 ×N + 公开 `/v1/*` |

数据目录 = `--data-dir`（默认程序目录；bridge 亦可 `%APPDATA%\Nexbea`）。
目录内文件：`proxy.toml`（唯一敏感文件，0600/NTFS ACL）、`0.d1`（SQLite，
WAL 三件套）、`logs/`、platform 模式追加 `fee_config.json`；原版件（`rust-config`、
`port-config.json`、`wallet-config.json`、旧 `0.d1`）放进同目录即被识别导入。

## 1. 免部署版（个人矿工 / 小矿场，Windows）

1. 解压 `nexbea-portable.zip`（含 `nexbea.exe` + 预置 `proxy.toml` + `启动说明.md` +
   `SHA256SUMS.txt`；先 `certutil -hashfile nexbea.exe SHA256` 比对发布页）。
2. `nexbea.exe bridge --wizard`：选监听端口（默认 `8008/ETH`、`14444/KAS`）→
   防火墙一键放行（需管理员；无权限时打印等效 `netsh` 命令手动执行，不阻塞）→
   打印矿机要贴的局域网地址示例。
3. 日常运行 `nexbea.exe bridge`（可注册任务计划自启）；状态看
   `http://127.0.0.1:23916`（只绑回环，LAN 不可达）。
4. 矿机示例：`-o 192.168.1.50:8008 -u 0x你的钱包.矿机名`。
   经官方托管通道接入时可选 `.COIN` 后缀寻址（`0x钱包.矿机名.ETH`），
   该后缀在通道侧被剥离后转发——语义在 `docs/hosting-onboarding.md` 事前明示。

桥的网络行为：唯一出站 = `[bridge] upstream_wss` 的 wss（TLS）；断线指数退避
1→60s 重连；离线期间新矿机连接本地拒接、在途 submit 有界缓冲 10000 条
（满丢最旧并计数，面板可见）。5000 矿机连接内存预算 <300MB（T12 实测口径）。

## 2. 单机 engine（自用 v1 / 公开 v2）

```bash
# Linux 示例（Windows 同理，服务化见 §4）
./nexbea run --data-dir /srv/nexbea
# 首启 stdout 打印一次随机管理员口令 → 登录 → 强制改密
```

- **面板暴露面收口（公网必做）**：`[panel] bind = "127.0.0.1"` + 反代（TLS 终结），
  或启用内置面板 TLS（面板「设置」内三步：生成/导入证书 → 指纹展示 → 开关，
  状态三态如实）；再加 `[security] login_allow_cidrs = ["内网段"]` 白名单登录来源。
- stratum 端口按需放行（`firewall-cmd --add-port=8008/tcp` 或 Windows 防火墙等效）；
  矿机量大时核对目标池的 per-IP/per-user 连接上限 ≥ 端口 `limit_connections`
  （1:1 上游连接模型，池侧拒绝由 `up_rejected` 计数如实呈现）。
- 备份 = 拷 `0.d1`(+WAL) 与 `proxy.toml`；升级 = 替换 exe（启动自动迁移）。

## 3. Platform 运营模式（自托管托管通道）

前置：`--features platform` 构建 + `mode = "platform"` + `[platform] signing_key`
固化（**临时 ephemeral 钥禁止对外运营**，判读见 RUNBOOK §1/§7）。

```toml
# proxy.toml 关键段（全量 schema 见规格 §1.4）
[mode]
name = "platform"
[[auto_listener]]
id = "al1"
bind = "0.0.0.0:8008"
transport = "wss"          # 公网推荐 wss：Cloudflare 免费档只代理 HTTP/WS，
                           # wss = 隐藏源站 + 免费抗 D 的唯一免费路径
default_coin = "ETH"
fee_bps = 30               # 托管服务费 0.3%；0 = 纯转发
fee_wallet = "0x…"
[auto]
probe_interval_secs = 60
```

- 域名与接入点：**发布前把占位域名替换为真实域名**（`auto.nexbea.example` →
  托管通道、`fee.nexbea.example` → 费率下发、`security@nexbea.example` → 披露邮箱）；
  对外文案只出现域名（Cloudflare 之后），**绝不写裸 IP、不暴露源站**。
- 运营动作全部走面板「平台运营」Tab + `docs/RUNBOOK-平台运营.md`
  （密钥/pin、新币五步、台账双源与 report_token、备份三件套、回滚、审计巡检）。
- v2 端要接官方下发：`[fee] platform_base_url + pinned_pubkeys`（pin 值=运营方
  公示的 `pubkey_b64`）。未 pin 的后果=开发费自动停收（安全默认），不影响转发。

## 4. 服务化

**systemd**（Linux engine/platform）：

```ini
[Unit]
Description=Nexbea stratum proxy
After=network-online.target
[Service]
ExecStart=/srv/nexbea/nexbea run --data-dir /srv/nexbea
User=nexbea
Restart=on-failure
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
```

（原版运维习惯：启动日志打印 `web访问端口【23916】开启`，但**不再**打印口令。）

**Windows 任务计划**（bridge 免部署场景）：`schtasks /create /tn NexbeaBridge
/tr "C:\nexbea\nexbea.exe bridge" /sc onstart /ru SYSTEM`——向导结束页有等价提示。

**审计保留策略**：≥180 天；到期跑 `nexbea.exe audit-purge`（或 xtask 透传），
append-only 表走 RENAME+重建，purge 自身 critical 留痕。

## 5. 发布工程（每个版本的出厂流水线）

```bash
# 0) 全绿前置（发布门禁）
cd frontend && npm ci && npm run type-check && npm run build:all && cd ../backend
cargo xtask check
cargo xtask audit-v1
cargo xtask repro
cargo test --release --no-default-features --features v2 -- --include-ignored

# 1) 三轨 release（显式点名；裸 cargo build 会被轨道守卫拒绝——设计如此）
cargo build --release --no-default-features --features v1
cargo build --release --no-default-features --features v2
cargo build --release --no-default-features --features platform

# 2) 免部署包
cargo xtask package-portable      # → nexbea-portable/（exe+proxy.toml+启动说明+VERSION+SHA256SUMS）
```

发布物清单：`nexbea-portable.zip`（v2 桥）、`nexbea-v1-<os>.zip`（审计轨）、
`nexbea-v2-<os>.zip`、`nexbea-platform-<os>.zip` + 全量 `SHA256SUMS.txt` +
`audit-v1-report.json`（V1 纯度证明随版本归档）+ release notes
（模板与文案见 `docs/github-公开文案.md`；其中「费率三件套 + 占位域名替换 +
pin 公示」为发布检查项）。GitHub Release 上传属人工发布步骤，本仓库不自动化、
也不 push 任何远程。
