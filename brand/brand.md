# Nexbea 品牌规范 v1.0（2026-12-20）

> Nexbea = Nex + ubea：下一代方块/矿块网络。产品是一台**透明的 Stratum 转发代理**——
> 品牌的全部任务，是把「透明、可审计、工程克制」画出来。

---

## 1. 设计说明

**主标（logo.svg / logo-dark.svg）**

- 图形是一个**线框立方**（wireframe cube），不是实心块。实心意味着"内部不可见"，
  与产品红线（`docs/复刻蓝本.md` §10：一切影响矿工收益的行为要么不存在、要么面板可见可审计）相反；
  线框意味着结构敞开、可以一眼看穿——这就是 Nexbea 对矿工的承诺。
- 立方的正面天然构成字母 **N**：左边棱、面的对角棱（左上→右下）、右边棱。
  对角棱就是"转发"本身：份额从矿工侧进入，穿过方块，从矿池侧出去。
- 两枚节点圆点钉在 N 对角棱的两端 = 份额的两个端点（矿工端 / 矿池端）；
  八颗立方顶点落在节点网格意象里。
- **单色系统**：所有描边与填充都是 `currentColor`。默认即单色（墨色/反白），
  钴蓝只是可选的品牌着色（见 §6 嵌入片段），印刷、刻字、终端 ASCII 场景同样成立。

**几何规格**（手写矢量，无外部依赖，viewBox 内整数坐标为主）

| 元素 | 规格 |
|---|---|
| 立方前面 | `(10,22)–(38,50)`，边长 28 |
| 立方后面 | 前面偏移 `(+16,−16)`，即 `(26,6)–(54,34)`；只画 9 条可见棱（实心立方体投影），无隐藏棱 |
| N 对角棱 | 前面 `(10,22)→(38,50)`，45° |
| 节点 | `r=4.4`（favicon 档 `r=5`），圆心在 `(10,22)` 与 `(38,50)` |
| 描边 | 图形 6 / 字标 5，`stroke-linecap/linejoin: round` |
| 组合字标 | "Nexbea" 手写 monoline 路径（**非字体、无 `<text>` 元素**）：x-height 22、cap 32、基线 y=50；e 为开口弧+横杠，a 为 Futura 式单层圆肚+右竖；字距留白恒定 3px |
| 整体 | `viewBox 0 0 262 56` |

**字标不跟字体走**：任何字体改版、任何未装字体的机器上，字标渲染逐像素一致，
且无字体版权分发问题。系统字体只用于界面文字（§4），与字标无关。

---

## 2. 资产清单

| 文件 | 用途 | 说明 |
|---|---|---|
| `logo.svg` | 浅色背景主标 | 墨色 `#17181B`，`currentColor` 可重着色 |
| `logo-dark.svg` | 深色面板主标 | 反白 `#ECEEF2`，几何与 logo.svg 完全一致 |
| `favicon-32.svg` | 标签页/应用图标 | 仅图形；描边加粗至 7；钴蓝 `#2E5BFF`（中亮度，深浅标签栏上均 ≥3:1，不依赖底色） |
| `loader.svg` | 3s 循环加载指示 | 份额沿 N 三笔接力（左棱上行→对角→右棱上行）；SMIL，零依赖；`prefers-reduced-motion` 降级为静止帧 |

- 主标最小尺寸：宽 ≥ 96px；图形（立方 N）单独使用最小 16px。
- 安全空间：四周留白 ≥ 图形宽度的 1/4（以 64 单位图形计 ≥16 单位），此范围内不放任何文字/元素。
- favicon 另备位图导出（16/32/180 PNG）留给前端阶段用栅格工具从 SVG 生成，SVG 是唯一母版。

---

## 3. 色板

中性面全部采用石墨灰阶（graphite，来源 `_tools/research/unslop_tokens.md`，本场景采纳的设计准则）；
品牌色用**工程钴蓝**——刻意避开原版面板的 iView 蓝 `#2d8cf0`，也避开紫蓝渐变（明令禁止的 slop 样式）。

### 3.1 主色（Nexbea Cobalt）

| Token | Hex | 用途 | 实测对比度 |
|---|---|---|---|
| `--nx-brand-600` | `#2E5BFF` | 主按钮、选中态、链接（浅底）、favicon | 白字于其上 5.18:1 ✓；作图形于浅底 5.18:1、于深底 3.56:1 ✓ |
| `--nx-brand-700` | `#1E3FCC` | 浅底悬停/按下、正文级品牌文字（浅底） | 于白 7.96:1 ✓ |
| `--nx-brand-400` | `#6E8CFF` | 深底链接/文字级品牌色 | 于 `#141415` 6.01:1 ✓ |

规则：钴蓝只占屏幕几个百分点（主操作、选中、一个关键数字）。**禁止**用钴蓝画渐变、发光、光晕。

### 3.2 中性面（Graphite ramp）

| 角色 | 深色 | 浅色 |
|---|---|---|
| 最深面（侧栏） | `#0F0F10` | — |
| 页面底 | `#141415` | `#FAFAFA` |
| 卡片 | `#19191B` | `#FFFFFF` |
| 抬起（输入框/行 hover） | `#232325` | `#F4F4F5` |
| 发丝线 | 主文本 8% | 主文本 8% |
| 主文本 | `#EDEDED`（于卡片 15.00:1 ✓） | `#171717`（于卡片 17.93:1 ✓） |
| 次文本 | `#A1A1A6`（6.82:1 ✓） | `#525252`（7.81:1 ✓） |
| 弱文本/图标 | `#85858B` | `#737373`（仅注记，≥4.5:1） |

### 3.3 语义色（在线/离线/告警 + 审计琥珀）

| 语义 | 深色底 | 浅色底 | 实测 |
|---|---|---|---|
| 在线 | `#4CC38A` | `#15803D`（状态点与文字同值；图表大色块可用 `#16A34A`） | 深 8.31:1 ✓；浅 5.02:1 / 于卡 4.56:1 ✓（`#16A34A` 仅装饰档 3.30:1） |
| 离线 | `#7A828C` | `#6B7280`（中性灰——离线矿工是常态，不是事故，不用红） | 4.73:1 / 4.83:1 ✓ |
| 告警/危险 | `#E5484D` | `#DC2626` | 4.70:1 / 4.83:1 ✓ |
| 提示/进行中 | `--nx-brand-400/600` | 同左 | 见 3.1 |
| **审计琥珀（开发费/抽水/费率类信息）** | `#F2A33C` | `#B45309` | 8.84:1 / 5.02:1 ✓ |

**审计琥珀是规范不是装饰**：V2 的千分之一开发费（费率、去向、累计额）在任何界面
一律用审计琥珀 + 文字标签成对出现，禁止只在 tooltip 里出现。这是硬约束
「任何影响矿工收益的行为必须面板可见可审计」的视觉执行；V1 零 fee 代码、无此色。

### 3.4 禁用

紫→蓝渐变标题、霓虹 glow、玻璃拟态、彩色阴影；主标禁止出现第三种颜色。

---

## 4. 字体

界面走"精确、技术、平静"路线（unslop SKILL 字族表的 Precise/technical/calm 行）：

| 角色 | 字体 | 备注 |
|---|---|---|
| 界面 | **Inter**（或 Geist） | 自托管子集，SIL OFL 1.1；回退 `system-ui, "PingFang SC", "Microsoft YaHei", "Noto Sans SC", sans-serif` |
| 数字/表格/钱包地址/终端 | **JetBrains Mono**（或 IBM Plex Mono） | 开启 `font-variant-numeric: tabular-nums`；哈希、地址、端口一律等宽 |
| 字重 | 400 正文 / 500 标签 / 600 标题与关键数字 | 不用更重字重 |
| 字号 | 面板基线 13px 行 32px、正文 14、卡片标题 15、页面标题 18、统计大数字 28–32（等宽） | 4 的倍数间距阶 |

中文字重只取 400/500/700 映射；字体文件随前端构建自托管（OFL 可再分发），**不引用任何 CDN**——
与「绝不连外网」的工程约束一致。

---

## 5. 动效规范（与前端动画决策完全一致）

**不用 GSAP。** 依据（本任务给定材料）：`_tools/research/gsap_license.html` 原文——Standard
"No Charge" 许可要求终端用户不被收费；Nexbea V2 在 pump>0 时抽有效份额千分之一开发费，
按使用向终用户收费，落在需要 Business 会员一侧（风险评估，非法律意见），且与
「feature 编译隔离可审计」的发行方式相抵。面板动效收益（hover/按压、数字滚动、
图表过渡、入场一次）用零依赖方案全部覆盖：

1. **CSS transition** 做交互反馈与菜单：反馈 ≤150ms、入场 ≤250ms；只 transition 具名属性
   （color/background/border/opacity/transform），禁止 `transition: all`、禁止动画
   width/height/top/left/大模糊（unslop SKILL §9，`_tools/research/unslop_SKILL.md:168-175`）。
2. **Web Animations API** 做 JS 驱动的数字补间与导航进度条；全部包在
   `prefers-reduced-motion` 守卫内。
3. **echarts 内置过渡**（animation 默认开、`animationThreshold=2000`、更新 300ms、cubicOut），0 KB。
4. 设备表行增删用 `@formkit/auto-animate` 0.11.0（MIT）。
5. **一个缓动**：cubicOut `cubic-bezier(0.33, 1, 0.68, 1)`；时长只取 120 / 240 / 3000ms 三档。
   入场最多一次（小 stagger），变化的数字 tween，不闪跳。
6. **唯一允许循环的动效 = loader**：循环有存在理由（等待状态本身），其余一律不循环——
   无呼吸辉光、无漂浮元素、无 shimmer。

**loader.svg**（本目录，已交付）：底稿为 16%/28% 亮度的 N-立方，两枚钴蓝份额点错峰 1.5s
沿「左棱上行→对角→右棱上行」接力，3s 无缝循环，SMIL 实现（`<animate>` cx/cy/opacity，
每段 keySpline 即 cubicOut），无 JS、无外部引用；`prefers-reduced-motion: reduce` 时
CSS 隐藏动画点、显示对角线中点的静止份额。嵌入方式：`<img src="/brand/loader.svg">`
或内联；在面板内联时把 `#2E5BFF` 换成 `currentColor` 即随主题色。

若未来品牌落地页确需滚动叙事：用 motion 15.0.3（MIT）替代 GSAP，且不随面板分发。

---

## 6. 使用规范

**Do**

- 浅色背景用 `logo.svg`（墨 `#17181B`），深色面板/页脚用 `logo-dark.svg`（`#ECEEF2`）。
- 需要品牌色版时整体换 `currentColor` 为 `#2E5BFF`（或 `#6E8CFF`，深底）——整体只此一色。
- 复现/改尺寸时直接改 SVG 的 `width/height`，**保持 viewBox 纵横比 262:56 不变**。
- 单色印刷、头像（方形裁切取图形居中）、终端 banner（可用下方 ASCII 简化）各取所需。

**Don't**

- 禁止拉伸、旋转、倾斜、加投影/外发光/渐变/描边特效；禁止把 N 对角棱单独拆走。
- 禁止改双色及以上配色（节点、对角棱不玩"撞色"）；禁止在低于 3:1 对比的背景上放置主标。
- 禁止把图形用作界面图标（菜单/按钮图标是另一套 16px 线性图标，前端阶段另出）。
- 禁止在营销物料里把 "Nexbea" 换成系统字体近似重写——字标只用 SVG 路径。

**嵌入片段**

```html
<!-- 页头（自动跟随主题色的做法：内联 + CSS color） -->
<img src="/brand/logo.svg" width="157" height="34" alt="Nexbea">          <!-- 浅底 -->
<img src="/brand/logo-dark.svg" width="157" height="34" alt="Nexbea">     <!-- 深底 -->

<!-- favicon（SVG 母版 + PNG 兜底） -->
<link rel="icon" href="/brand/favicon-32.svg" type="image/svg+xml">
<link rel="alternate icon" href="/favicon-32.png">

<!-- 主题化内联：让 logo 随面板色 -->
<style>.nx-logo { color: var(--nx-ink); } /* 深底: #ECEEF2, 浅底: #17181B, 品牌版: #2E5BFF */</style>
```

---

## 7. 验证记录（本机实际执行）

- XML 合法性：`python -I -c "import xml.dom.minidom, glob; [xml.dom.minidom.parse(p) for p in glob.glob('nexbea/brand/*.svg')]"` → 4/4 通过（root=svg，viewBox 见输出）。
- 零外部依赖：`grep -nE '<(image|script|foreignObject|text|use|filter)|xlink:href|href=|font-family|https?://' *.svg`（排除 xmlns 命名空间 URI）→ 无命中。
- 对比度：`python -I _tools/brand_contrast.py`（WCAG 2.1 相对亮度公式，纯标准库）→ **21/21 PASS**，本文所有对比度数字即该脚本输出。
- 视觉渲染：`python -I _tools/brand_preview.py`（svglib+reportlab/rlPyCairo 本地栅格化，白/深底对照 `_tools/brand_preview.png`）→ 主标、favicon（真实 32px 与 5× 放大）、loader 首帧均清晰；注意 svglib 会给无 `style` 根的图打白底，属光栅器伪影，源文件无任何背景元素（见零依赖 grep）。
- 未做：浏览器真机动画回放（SMIL 时间轴）；loader 的动画行为在浏览器打开 `loader.svg` 一次即为验收。
