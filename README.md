<p align="left"><img src="brand/logo.svg" width="72" alt="Nexbea logo"><img src="brand/logo-dark.svg" width="72" alt="Nexbea logo (dark)"></p>

# Nexbea

**透明可审计的 Stratum 矿池代理 + 内嵌 Web 面板 —— 单文件、自托管、默认零外联。**

Nexbea 是 [RustMinerSystem / minerproxy](https://github.com/EvilGenius-dot/RustMinerSystem)（MIT，v3.9.3，
上游仅发二进制）的**行为级复刻与演化**：代理转发、主备故障切换、难度协商、无效份额本地拦截、
统计与运维面板逐能力对齐；**移除了一切对矿工不可见的机制**（钱包替换、RMS 远程控制、注水），
并把「收益敏感行为必须面板可见、可审计」做成硬约束。取证与审计过程见
`../docs/安全审计报告-作弊与劫持功能.md`（工作区），复刻红线见 `../docs/复刻蓝本.md` §10。

> **English summary below.** 快速开始 ↓ 第一条 = 免部署版。

---

## 快速开始

1. **免部署版（Windows，推荐自用起步）**：下载 `nexbea-portable.zip` → 双击
   → 按向导 30 秒（选端口 → 防火墙一键放行 → 给矿机贴局域网地址）→ 矿机改地址 → 完事。

   ```
   nexbea.exe bridge --wizard   # 首次；之后开机跑 nexbea.exe bridge
   ```

   包内自带 `proxy.toml`（官方托管通道接入点预置 + 平台公钥 pin 占位）与
   `启动说明.md`。桥对矿机报文 **1:1 字节直通**，桥角色不装配任何费率逻辑。
2. **源码运行（面板模式）**：`cargo run -p engine --no-default-features --features v1`
   —— 首启在 stdout 打印一次随机管理员口令，登录 `http://127.0.0.1:23916` 强制改密。
3. **从原版迁移**：把 RustMinerSystem 数据目录的 `0.d1`、`rust-config`、
   `port-config.json`、`wallet-config.json` 放进数据目录直接启动——refinery 从
   原版 V1–V4 无缝直升；原版 `REMOTE_CODE/REMOTE_KEY` 读到即**忽略并审计**
   （Nexbea 不存在任何远程配置下发通道）。

## 三个发行轨道（编译期隔离，非运行时开关）

| 能力 | **V1 自用**（审计轨） | **V2 公开** | **Platform 运营** |
|---|---|---|---|
| stratum 代理/主备切换/难度协商/份额统计 | ✅ | ✅ | ✅ |
| Web 面板（登录防爆破/审计/日志/TLS） | ✅ | ✅ | ✅ |
| 费率钱包（对自己矿场抽水） | ❌ 写路由不存在（405），只读观测 | ✅ 手打确认句 + high 审计 | ✅ |
| **开发费（被接受有效份额的 0.1%）** | ❌ 代码不进二进制 | ✅ **仅当你配置了抽水 >0** 才随之触发；费率与去向面板明示，无手动入口 | ✅（同 V2） |
| 免部署 EXE 桥（bridge） | ❌ | ✅ | ✅ |
| 自动通道服务端 + 「平台运营」Tab | ❌ | ❌ | ✅ |
| 钱包替换/远程下发/注水（原版作弊面） | ❌ **全轨道永不实现** | ❌ | ❌ |

- `platform` 轨道 = V2 全部 + 平台运营**运行模式**（同一二进制、同一面板多一个 Tab，
  无独立程序/独立 UI）。官方托管实例与用户自建实例跑**同一个发行物**。
- **V1 的「零抽水」是机械证明，不是口头承诺**：`cargo xtask audit-v1` 对 release
  二进制做符号级（pdb 全表 + PE 模块路径串双通道）+ 字节级禁字面量审计，外加
  `fee/auto/bridge/platform` 模块根本不进编译单元的 feature 隔离。详见
  [SECURITY.md](SECURITY.md) 与规格 §2.3。
- 三条不变量（V2/Platform）：**只在用户自己配置抽水 >0 的端口**触发开发费；
  单端口（用户抽水+开发费）≤20% 保存期与运行期双闸；任何费率异常/断网
  只导致**停收**，永不阻断矿工份额转发。详见 [COMPLIANCE.md](COMPLIANCE.md)。

## 构建矩阵（发布口径）

轨道一律显式点名（`default = []`，未点名编译即失败——防「薛定谔的 v1」混轨构建）：

| 轨道 | ① 前端（内嵌输入） | ② 后端 release | 产物内嵌目录 |
|---|---|---|---|
| V1 | `npm run build:v1` | `cargo build --release --no-default-features --features v1` | `frontend/dist-v1` |
| V2 | `npm run build:v2` | `cargo build --release --no-default-features --features v2` | `frontend/dist-v2` |
| Platform | `npm run build`（默认=platform 全量） | `cargo build --release --no-default-features --features platform` | `frontend/dist` |

```bash
cd frontend && npm ci && npm run type-check && npm run build:all
cd ../backend && cargo xtask check           # fmt + clippy -D warnings ×4 + test ×3 轨道
cargo xtask audit-v1                         # V1 纯度审计（硬约束②的机械证明）
cargo xtask repro                            # 可复现构建（双编译 sha256 相等）
cargo xtask package-portable                 # 装配 nexbea-portable/ 免部署包
```

工具链：Rust stable（`backend/rust-toolchain.toml`）、Windows 需 MSVC 生成工具；
Node ≥ 20（Vite 8）。SPA 经 rust-embed 打进单一可执行文件，部署 = 拷一个文件。

## 文档

| 文件 | 内容 |
|---|---|
| [SECURITY.md](SECURITY.md) | 防爆破/防劫持设计全表 + 漏洞披露 |
| [COMPLIANCE.md](COMPLIANCE.md) | 透明收费声明（V1 零抽水；V2 抽水与 0.1% 开发费口径） |
| [DEPLOY.md](DEPLOY.md) | 本地/单机/自动通道部署 + 发布工程（含「暂不部署远程服务器」声明） |
| [CHANGELOG.md](CHANGELOG.md) | 版本历史 |
| [docs/RUNBOOK-平台运营.md](docs/RUNBOOK-平台运营.md) | 平台运营手册：密钥/pin/新币五步/台账/回滚/审计 |
| [docs/hosting-onboarding.md](docs/hosting-onboarding.md) | 托管通道接入指引（三种费用明示 + 后缀剥离语义） |
| [docs/examples/fee_config.sample.json](docs/examples/fee_config.sample.json) | platform `fee_config.json` 示例 |
| `docs/Nexbea完工报告.md`（工作区 docs/） | 各阶段交付与闸门结果 |

## 网络行为（默认）

- 面板绑定 `0.0.0.0:23916`（原版习惯）；bridge 模式强制 `127.0.0.1`。
- **没有任何内置外联/遥测/自动更新**。仅有的两种出站都来自你的显式配置：
  V2 的 fee-config 拉取（`[fee] platform_base_url`，占位 `fee.nexbea.example`，
  发布时替换真实域名）与桥的托管通道 wss（`[bridge] upstream_wss`，占位
  `auto.nexbea.example`）。接入文档与仓库中**绝不出现裸 IP**。
- 托管通道为**自愿接入**：服务费 0.3% 事前明示（面板 + `docs/hosting-onboarding.md`），
  仅用于本人算力加速中转；矿工可随时改回直连矿池。

## 目录结构

```
nexbea/
├── backend/          # cargo workspace：engine（单 crate 三角色）+ xtask（发布门禁）
├── frontend/         # Vue 3.5 + Vite 8 + Element Plus（三轨构建，内嵌进 exe）
├── brand/            # 品牌资产（logo/loader/规范，全单色 SVG）
├── docs/             # RUNBOOK / 接入指引 / 示例配置 / 逐屏对照存档
├── release/portable/ # 免部署包模板（打包单一真相源）
└── nexbea-portable/  # cargo xtask package-portable 产物（不入库）
```

## English (summary)

**Nexbea** is a transparent, auditable stratum mining-pool proxy with an embedded web
panel — a single self-hosted binary that makes **zero outbound connections by default**.
It is a behavioral re-implementation and evolution of RustMinerSystem (MIT, binary-only
upstream), with every miner-invisible mechanism (wallet rewriting, remote control channel,
share inflation) **structurally removed**.

- **V1 (self-use, audit track)**: proxy + panel + security + audit. **No fee code exists in
  the binary at all** — enforced by cargo feature isolation and mechanically verified by
  `cargo xtask audit-v1` (symbol + byte-level scans) and reproducible builds.
- **V2 (public track)**: adds *explicit* fee wallets (typed confirmation sentence + high-severity
  audit) for operators skimming **their own** miners, plus a 0.1% development fee that is
  technically triggered **only when the operator's own fee > 0**, always disclosed in the panel
  (rate, destination wallet, source, version, grace countdown). Cap: user fee + dev fee ≤ 20% per port;
  any config error, signature failure or downtime can only **stop** collection — never block shares.
- **Platform track**: same binary as a hosted-service operator (fee-config signing/distribution,
  auto-channel scheduling, ledger, one extra panel tab). Opt-in hosting at a flat, pre-disclosed
  0.3%, addressable via `wss://auto.nexbea.example` (placeholder; real domain at release,
  never a bare IP).

Build: `npm run build:all`, then `cargo build --release --no-default-features --features v1|v2|platform`
(tracks are always explicit; a bare build intentionally fails). Gates: `cargo xtask check |
audit-v1 | repro | package-portable`. See `SECURITY.md` / `COMPLIANCE.md` / `DEPLOY.md`.

## 许可与出处

MIT © Nexbea contributors（见 [LICENSE](LICENSE)）。本项目为对 MIT 上游
RustMinerSystem 的**行为级复刻**（未复制其源码，上游仅发布二进制；前端为对照还原的
独立实现）。上游历史行为的安全评估结论见工作区 `docs/安全审计报告-作弊与劫持功能.md`；
Nexbea 与其的关系是「同名能力的透明重建」，不是官方衍生版。
