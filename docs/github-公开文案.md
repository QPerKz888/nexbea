# GitHub 公开文案（发布资产）

> 本文件是公开仓库文案的**单一真相源**：仓库描述、Topics、README 之外不再另写
> 一份收费说明。所有托管通道表述遵循透明话术三要素：**自愿接入 / 费率事前明示 /
> 仅用于本人算力加速中转**。占位域名在正式发布时统一替换（见 §5 清单），
> 任何公开页面**绝不出现裸 IP**（源站由 Cloudflare 类反代隐藏）。

## 1. 仓库描述（About）

- 中文（≤350 字符）：
  > 透明可审计的 Stratum 矿池代理 + 内嵌面板，单文件自托管、默认零外联。RustMinerSystem（MIT）的行为级复刻：移除钱包替换/远程控制/注水，保留代理、故障切换与统计。V1 轨道二进制内不含任何抽水代码（可机械审计）；V2 费率仅适用于操作者自身算力，明示 + 矿工可自证。防爆破/审计日志/Ed25519 费率下发。MIT。
- English:
  > Transparent, auditable stratum pool proxy + embedded panel. Single self-hosted binary, zero outbound by default. Behavioral re-implementation of RustMinerSystem (MIT) with wallet-rewriting / remote-control / share-inflation removed. The V1 track contains no fee code at all (machine-verifiable); V2 fees apply only to the operator's own hashrate, fully disclosed and miner-verifiable. MIT.

## 2. Topics

`stratum` `mining-proxy` `mining-pool` `proxy-panel` `rust` `vue3` `self-hosted`
`transparency` `auditable` `nexbea`

## 3. 托管通道文案（面板外唯一的公开描述位）

> **官方托管通道（可选服务，非软件必需）**
> 面向希望由本人算力走更稳中转路径的矿工：自愿接入、随时改回直连。
> 接入地址：`wss://auto.nexbea.example/stratum`（占位，发布时替换真实域名）。
> 服务费 **0.3%（30 bps）**，接入前在面板与接入指引（`docs/hosting-onboarding.md`）
> 双向明示：对操作者在创建监听器时强制勾选确认（未勾不落库），对矿工在指引中
> 事前告知。服务费只路由到明示的费率钱包，每条被路由份额回执逐条如实转发，
> 任何矿机可用免登录端点 `GET /fee/verify` 自行核对自己的路由计数。
> 除 `.COIN` 后缀寻址被剥离外，你的报文原样转发——不猜币、不改路由、不吞回执。

（措辞约束：不写「加速包/躺赚/防封/白嫖算力/最高收益」；不承诺收益；
不点名任何矿池的合作关系——上游 k1pool/okminer 引流标识为原版遗留，Nexbea 无。）

## 4. Release notes 模板（GitHub Release v0.1.0）

```
Nexbea v0.1.0 —— 首个发行版

三种轨道，一个代码库（feature 编译隔离）：
- V1 自用审计轨：二进制内不存在任何费率/改派代码，附 audit-v1-report.json 纯度证明
- V2 公开轨：显式费率钱包（自己矿场）+ 0.1% 开发费（仅当自己配置了抽水才随之触发），面板六要素披露
- Platform 运营轨：费率签名下发 + 托管通道调度 + 台账

免部署版：下载 nexbea-portable.zip → 双击 → 向导 30 秒 → 矿机改地址（详见包内启动说明）

资产：SHA256SUMS.txt（全部产物）/ audit-v1-report.json / 可复现构建（cargo xtask repro）
声明：COMPLIANCE.md（收费与用途）/ SECURITY.md（防爆破与披露通道）/ DEPLOY.md（暂不部署任何远程服务器）

Changes: CHANGELOG.md
```

## 5. 发布前替换清单（占位 → 真实值）

| 占位 | 出现位置 | 替换为 |
|---|---|---|
| `auto.nexbea.example` | `release/portable/proxy.toml`、README、本文件 | 真实 wss 接入域名（反代后） |
| `fee.nexbea.example` | 同上 + `proxy_toml.rs` 模板注释 | 真实 fee-config 下发域名 |
| `security@nexbea.example` | SECURITY.md、release notes | 真实披露邮箱（+PGP） |
| pin 公钥占位（注释行） | `release/portable/proxy.toml` | 公示 `pubkey_b64` 后取消注释填入 |

替换后必须重跑 `cargo xtask check && cargo xtask audit-v1 && cargo xtask repro
&& cargo xtask package-portable`，并确认禁字面量表仍零命中（占位域名不在禁表，
真实域名同样不得写成 IP 字面量）。

## 6. README 公开面自查（本次已做的措辞体检）

- 无收益承诺、无「最/唯一」类绝对化用语用于营销场景；
- 收费三件套（0.1% 开发费 / 自设抽水 / 0.3% 托管费）在 README 首屏表格与
  COMPLIANCE 均出现，去向钱包口径一致；
- 与上游关系表述为「行为级复刻、非官方衍生」，未使用上游品牌词引流；
- 审计/合规章节只陈述可复跑事实（命令+产物），不引用无法验证的第三方背书。
