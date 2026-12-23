# M3 逐屏对照 checklist（规格 §M3.2 存档）

> 方法：后端 bin 临时实例（`cargo build --release --bin nexbea` → 14.0MB 内嵌 dist）
> 起于 `127.0.0.1:45123`（数据目录 `_tools/m3_smoke/data`，rust-config 仅 `START_PORT=45123`），
> 浏览器（ZCode IAB）逐屏渲染 + ARIA DOM 快照对照还原原版源码 `_tools/frontend_extracted/`，
> 截图存 `nexbea/docs/screens-m3/`。全程本地，未触碰 HK 服务器。
> 日期：2026-12-22。屏幕状态为 v1 默认构建（`/api/nexbea/info` = `dev_fee_active:false, platform_feature:false`）。

## 逐屏对照表

| # | 屏 | 原版证据（还原源码） | Nexbea 实现 | DOM 核对结果 | 截图 | 状态 |
|---|---|---|---|---|---|---|
| 1 | 登录 | `src/js/123.08ecdfe7/minersystem/src/views/LoginView.vue`（用户名/口令/记住我；el-link 于 :65） | `frontend/src/views/LoginView.vue` | 用户名+口令+记住账号+登录按钮齐；品牌侧栏+防爆破参数说明（每 IP 10 次/分、5 败锁 15→30→60 封顶、验证码双键触发）；423/429 时 `Retry-After` 倒计时（源码 LoginView.vue:113,163,168）；登录成功 token 入 storage、无整页 reload | `00-login.png` | ✅ |
| 2 | 首启强制改密 | docs §B6（原版随机口令明文 stdout）；规格 §7.1 | `views/ChangePasswordView.vue` + 路由守卫 mustChange 门 | 实测：首启 stdout 打印随机账号/密码一次 → 登录后除 /password 全 403 `password_change_required` → 改密 200 → 重新登录正常 | —（走查序列） | ✅ |
| 3 | 框架/菜单 | `src/js/830.4febde3e/.../Layout/{HeaderBar,MenuBar,FooterBar}.vue` | `views/SystemView.vue` | 侧栏菜单（v1=总览/审计日志/设置）+ 头部语言切换(中文/EN)+操作菜单 + Footer(build=v1·mode=engine·实例 UUID)；语言 combobox 在位 | `01-chartcard-overview.png` | ✅ |
| 4 | 总览大盘 | `src/js/186.9b468122/.../HomeChartCard.vue`、`Card/{IndexHashStat,PortListCard}.vue`、`Chart/LineChart1.vue` | `views/HomeView.vue` + `components/{PortCard,StatLineChart,DisclosurePanel}.vue` | 统计条（总在线/总连接/声明算力/运行端口 x/y）+ 在线/算力走势图（echarts 内置过渡、5s 轮询）+ §7.5 防护计数九项同盘 + 「v1 零抽水构建：不存在任何费率路由」横幅；**开发费披露区块未渲染**（v1 旗标=false，正确缺席，硬约束②） | `01-chartcard-overview.png` | ✅ |
| 5 | 端口卡 | `186.../Card/PortListCard.vue`（TCP/SSL 徽标、在线/延迟/算力/nc） | `components/PortCard.vue` | 实测卡片：名称+TCP+ETH 徽标+算力+在线/延迟/连接数 0/64+池地址+启动/停止/设备列表/编辑/⋯；导入 JSON/新建端口入口 | `01-chartcard-overview.png` | ✅ |
| 6 | 端口编辑弹窗 | `src/js/830.4febde3e/.../Model/SetPortModel.vue`（Pool+Extract 主备/费率对列表——费率对**不移植**） | `components/PortEditModal.vue` | 实测弹窗：监听端口（改端口需先停止提示）/显示名/币种/接入协议(TCP/SSL，运行态禁用)/连接上限/连接模式(高效·兼容，沿用原版 i18n 语义)/主池+协议/备池+协议(connect_mode2 异协议)；**无任何钱包改派/费率入口**，弹窗内明示红线文案「Nexbea 不提供钱包替换/统一钱包/远程下发等任何改派矿工份额的入口（蓝本 §10 红线）」 | `02-port-edit-modal.png` | ✅ |
| 7 | 设备列表 | `src/js/188.dd37cf70/.../PortInside/DeviceList.vue`（1853 行：钱包/UA/wn/s_thh/f/c 分列；右键封禁/设费率——**不做**） | `views/PortInsideView.vue` + `components/DeviceTable.vue`（auto-animate 行增删） | 实测三 tab（设备列表/钱包（只读观测）/term）；设备表列头：钱包/设备/UA（矿机标识）/登录时间/延迟/声明算力/**有效份额/无效份额/无效算力/抽水分** 分列；v1 抽水分列头 tooltip=「v1 恒 0」；空态如实「矿机连入即出现」 | `03-portinside.png` | ✅ |
| 8 | 伪终端 | `188.../TermCon.vue`（xterm 渲染面+前端解析命令轮询 REST，非真 shell） | `components/TermConsole.vue`（@xterm/xterm 6.0.0） | 实测：xterm 挂载，`help` 命令回显 help/clear/fail/log/err 五条（对应 /api/running/log、/api/error/log、/api/worker/{id}/error/log）；非 websocket，与 docs §A5 语义一致 | `03-portinside-term.png` | ✅ |
| 9 | 自动通道 | 原版无对应屏（Nexbea 新增 §5） | `views/AutoChannelsView.vue` | 路由+页壳：调度表（listener/coin/pool/score）+通道状态+币种推断记录（审计事件前缀 coin_report_*/auto_* 过滤）；**v1 门控**：直访 `#/system/auto` 实测 redirect→`#/system/index/chartcard`，菜单不显示 | —（v1 不可见） | ✅（实装=M4.4） |
| 10 | 平台运营 Tab | 原版无（§4.8） | `views/PlatformView.vue` 空壳 | v1 直访 `#/system/platform` 实测 redirect→chartcard；显隐单点=`/api/nexbea/info.platform_feature`（实测 false） | —（v1 不可见） | ✅（真实接线=M4） |
| 11 | 审计日志页 | 原版无此页（§7.6 新增；数据源 security.rs） | `views/AuditView.vue` | 三 tab（审计事件/爆破痕迹/封禁管理）；筛选（时间/event/actor/级别）；「共 N 条」实测 10；行展开 diff；CSV ⤓ 导出：实测 `audit/export.csv` 数据行 10 == API `audit?limit=500` COUNT 10（UTF-8 BOM） | `04-audit.png` | ✅ |
| 12 | 设置页 | `830.../Model/{SetHttps,EngineControl}.vue` 等分散模态 → 收敛为单页 | `views/SettingsView.vue` | 实测：改密表单（5/min 注记+「修改并重新登录」）/面板 TLS 只读位（诚实注记 M4.8 实装，不放假开关）/平台模式只读（当前=engine）/防爆破参数表全量只读（§7.2 生效值 JSON）/构建·版本·实例 UUID | `05-settings.png` | ✅ |
| 13 | i18n | `src/js/.../lang/{zh-CN,zh-EN}` | `src/i18n/{zh-CN,en}.ts` | 界面中文渲染正常；语言 combobox 在位（EN 切换为代码级双字典，未逐屏切屏重拍） | — | ✅（EN 逐屏未拍，见缺口） |

## 联调揪出并修复的缺陷（本轮）

1. **登录/改密页嵌套 `<form>` 原生提交 bug**（真实用户可触发）：外层 `<form @submit.prevent>` 包 `el-form`
   （其自身渲染 `<form>`），提交按钮绑在**内层** form，prevent 在外层——点击/Enter 触发原生 GET 整页
   重载、token 丢失。浏览器实测复现（URL 变 `/?#/login`、表单清空、无 XHR）。
   修复：`LoginView.vue`、`ChangePasswordView.vue` 统一为 `SettingsView.vue:83` 模式——单 form、
   `@submit.prevent` 挂 `el-form`；重建 dist+release 后浏览器复测：登录跳转
   `#/system/index/chartcard`、无 reload、`forms:0`（登录卡不再是嵌套 form）。
2. **`AutoChannelsView.vue` TS2322**：`routes = ref<unknown[]>` 直接喂 `el-table :data`，`vue-tsc` 红。
   修复：定义 `AutoRouteRow` 接口（§5.3 形状注记）。`npm run type-check` 由红转绿。

## 本轮验收命令与结果（均在本轮实际执行）

| 命令 | 结果 |
|---|---|
| `npm run type-check` | 修复后 exit 0（修复前 AutoChannelsView TS2322） |
| `npm run build` | ✓ built（dist/ 2.3MB，产物转构建产物不入库） |
| `cargo build --release --bin nexbea` | Finished，nexbea.exe 14.0MB（rust-embed 内嵌 dist；`GET /` 与 `dist/index.html` md5 逐字节相等 `ebd98096…`） |
| `cargo test -p engine --test wire_dialect_snapshot` | 4 passed / 0 failed（v1 轨；键集合树 == golden + v1 负样本 405/404） |
| `cargo xtask check` | **全绿 308.2s**（v1/v2/platform 三轨 cargo test + clippy -D warnings ×4 + fmt + audit-v1；`XTASK_EXIT=0`，日志 `_tools/m3_smoke/xtask_check.log`；本轮同时覆盖 M2 未提交的 PoolConnectRetry 改动——三轨均绿） |
| 临时实例联调（curl） | 内嵌 SPA 200+正确 MIME；非 API 未命中 404（`/fee/verify`、`/randompath` 均 404——T2 负样本前提成立）；错口令 401→正确登录 token→must_change 403 门→changepassword 200→`/api/nexbea/info` v1 旗标 false/false；security/params·audit·login-attempts·bans 200；v1 `POST /api/wallet/new`=405、`GET /api/nexbea/fee/disclosure`=404；`POST /api/port/new` 201 |
| `NEXBEA_SPA_DIR` 覆盖 | 指自定义目录：`GET /` 返回覆盖 marker；目录内不存在文件=404（不回退内嵌旧产物）；`..`/编码穿越=404；验后 kill |
| 实例处置 | 45123 实例测毕 `taskkill`，端口已释放 |

## 已知缺口（如实记录，非造假）

- `/api/currency/config` 后端未实装（=M5）：路由守卫 `void meta.updateCurrency()` 容错不阻塞导航（router/index.ts:88-90 注记）。
- 面板 TLS 写路径（M4.8）、平台 Tab 真实接线（M4）、auto 路由表数据（M4.4）：UI 已就位、按后端旗标/404 如实显示空态与注记。
- M3.5 原文「v1 构建产物 grep 无 platform 路径」与「按 /api/nexbea/info 旗标显示」（本轮任务指令）冲突：按任务指令实现为**动态门控**（守卫 redirect + 菜单隐藏，实测通过），静态路由表保留 path 字符串；裁决理由记录于 router/index.ts:96-98 注释。
- EN 语言逐屏截图未拍（zh 全量+代码级双字典）；423 锁定倒计时 UI 为源码级核对（LoginView.vue:113-168），未在浏览器制造真实 5 连败锁定（会锁死 smoke 账号 15 分钟，锁状态机本身由 T8 覆盖）。

---

## 阶段 17 补记（2026-12-24，M3 复查第二轮 · 收口阶段 15 遗留）

- **收口：DisclosurePanel 浏览器级渲染核验**（阶段 15「未收口缺口 1」）。v2 release 临时实例
  127.0.0.1:45318（fixture 三件 + 手打确认句建 1500bps 费钱包），ZCode 内置浏览器实测：
  - `10-overview-disclosure-v2.png`：总览顶部披露横幅六要素全渲染——开发费口径句
    （「被接受有效份额×千分之一」）/ 端口 :1111 「用户抽水 1500 bps (15.00%)」/「抽水去向
    0x63d8…01FE」（打码+title 全量）/「开发费 0 bps (0.00%) · inactive · none · v0 · 宽限 —」/
    「对账两列 routed 0/0 · accepted 0」/ `/fee/verify?wallet=…&port=1111` 自证 URL+复制按钮 +
    补缴队列行；F2 修复（types.ts 对齐后端嵌套契约）经浏览器证实生效——**费端口非零态、
    未误入零态横幅**。
  - `11-port-edit-modal-v2.png`：编辑弹窗字段=监听端口/显示名/币种/接入协议(TCP/SSL)/连接上限/
    连接模式/主备矿池(tcp/ssl)，**零钱包字段**，底部红线声明「不提供钱包替换/统一钱包/远程
    下发等任何改派入口」在位。
  - v2 构建深链 `#/system/platform`、`#/system/auto` 均被守卫重定向 `#/system/index/chartcard`
    （浏览器实测 URL 断言）；侧导航仅 总览/审计日志/安全/设置。
  - platform 实例 45319（mode=platform）：菜单出现 自动通道/平台运营——`12-platform-tab.png`
    （§4.8 五区块骨架+手打确认句注记）、`13-auto-channels.png`（通道状态=auto/status 实时
    JSON 直读、调度表/auto/routes 真实空态、币种推断记录=审计流过滤）。
- **423 锁定倒计时由「源码级核对」升级为「HTTP 实测」**：锁定态数据面直写 `nexbea_users.
  locked_until_ms` 后登录 ⇒ `423 + Retry-After: 892 + {"message":"account locked"}`——正是
  LoginView.vue:114-119 倒计时消费的形状。完整 5 败→423 状态机由 `brute_lockout` 本轮复跑
  11/11 覆盖（33.25s）。
- **文案时效修正（3 条 zh/en 各一）**：`settings.tlsNote`（POST /api/web/tls/1|0 已实装+重启
  生效语义）、`auto.routesNote`（auto/status+routes 已实装，页面显示的是实时数据而非「待
  实装」）、`platform.shell`（§4.5 管理接口已实装，Tab 的 CRUD/发布/台账接线在 M4 收尾队列
  ——阶段 14 未尽②）。
- 浏览器通道注记（非面板缺陷，如实记录）：IAB 宿主对登录按钮的 Playwright actionability 等待
  超时（页面对象存在、`elementFromPoint` 命中按钮内 span），改用页面原生 click 提交成功、
  渲染与跳转全正常；阶段 11 已证真实交互（Enter/点击）无碍。
