# Nexbea 面板前端（nexbea/frontend）

Vue 3.5.48 + Vite 8.4.4 + vue-router 4.6.5（**hash 路由**，与原版一致）+ Pinia 4.1.1 +
Element Plus 2.14.10（按需导入）+ echarts 6.1.0 / vue-echarts 8.4.0 + @xterm/xterm 6.0.0 +
vue-i18n 11.5.2 + axios 1.22.0 + @formkit/auto-animate 0.11.0。版本在 package.json 全精确锁定。

## 命令

```bash
npm install        # 依赖锁定版本（无浮动区间）
npm run dev        # vite dev server :5173，/api 与 /fee 代理到 VITE_BACKEND（默认 http://127.0.0.1:23916）
npm run build      # 产出 dist/（engine rust-embed 的内嵌目录 = 本目录 dist）
npm run type-check # vue-tsc --noEmit
```

## 与 engine 的关系（交付链）

- `engine/src/web/embed.rs`：`#[folder = "../../../frontend/dist"]`。
  - **release 发行**：构建前必须先 `npm run build`（CI/发布脚本顺序：frontend build → cargo build --release --no-default-features --features v1；M4.7 起 feature 轨道须显式点名，发行轨按需 v1|v2|platform）；
    内嵌资源经 `compression` 特性压缩进二进制，运行期零外部文件依赖。
  - **本地 dev（改前端免重编 Rust）**，二选一：
    1. debug 构建天然 `debug-embed`：直读磁盘 `frontend/dist`，`npm run build` 后重启面板即见；
    2. **环境变量覆盖**（任意轨道，含 release exe）：`NEXBEA_SPA_DIR=<abs path to frontend/dist>`，
       逐请求直读磁盘；目录内路径做了越界防护（`..`/绝对/盘符段拒绝→404）。
- 契约：所有接口按 `docs/Nexbea架构规格.md` §8（裸 JSON 无信封；`Authorization: Bearer`；
  `X-Access-Token` 续期；401/403→/login；403 `password_change_required`→强制改密页）。
  路径清单集中在 `src/api/config.ts`（原版 `script/config.js` 兼容表的 TS 化）。

## 能力旗标（发行轨道显隐）

`GET /api/nexbea/info` 是 UI 显隐的单点数据源（登录后的路由守卫拉取）：

| 旗标 | 控制 |
|---|---|
| `dev_fee_active`（v2 轨道=true） | 总览顶部「开发费披露」横幅 + 设备表“抽水分”列对账口径 + `…/fee/disclosure` 请求 |
| `platform_feature`（platform 轨道=true） | 「平台运营」Tab 与「自动通道」菜单/路由注册（v1/v2 不可达，深链也被守卫重定向） |
| `mode` / `panel_tls_enabled` | 设置页只读展示（TLS 监听器实装=M4.8；平台模式写路径=M4） |

> 交付形态说明：SPA 是**单一产物、三轨道共用**（单二进制三角色的部署语义决定），
> “v1/v2 不可见 platform 面”由运行时旗标+守卫实现，而非三份前端构建。
> 规格 M3.5“前端产物 grep 断言”对应改为：**运行时不可达** + v1 后端路由本就不注册
> （`/api/nexbea/platform/*`、`/api/nexbea/auto/*` 在 v1=v2 构建=404，行为面已由 `xtask audit-v1`/T2 把关）。

## 动效纪律（选型裁决落地，零动画库）

- CSS transition：反馈≤120ms / 入场≤240ms / 单一缓动 cubicOut（`--nx-ease`）；
  只动 `color/background/border-color/opacity/transform`。
- 数字变化 = rAF tween（`src/utils/motion.ts`）；导航进度条 = WAAPI `transform:scaleX`；
  图表过渡 = echarts 内置（300ms cubicOut）；表格行增删 = @formkit/auto-animate。
- 全部路径受 `prefers-reduced-motion` 守卫（JS + CSS 双保险）。

## 品牌

令牌与资产来自 `nexbea/brand/`：石墨深底、工程钴蓝 `#2E5BFF` 仅主操作/选中、
**审计琥珀 `#F2A33C` 只用于费率/抽水信息且必须与文字成对**（硬约束③⑤的视觉执行）。
字体 Inter / JetBrains Mono 自托管（@fontsource，OFL），无 CDN——面板永不连外网。
