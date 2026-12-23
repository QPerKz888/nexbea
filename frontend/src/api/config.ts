/**
 * API 路径表——原版 `script/config.js` CONFIG.API 表的 TS 化版本（docs §A4：
 * 全部集中一张表、路径参数手工 replace 的兼容性保留，规格 §9）。
 * 路径与规格 §8 契约表逐条保名；`{id}` 占位用 fn 参数替换。
 */

export const API = {
  // ————— 轨道裁剪（安全审查①/规格 M3.5）：__NEXBEA_TRACK__ 是 vite define
  // 注入的**编译期字符串常量**，下列常量条件分支在构建期被 rollup/esbuild 折叠，
  // 被禁分支的**路径字面量整体不进 bundle**（xtask audit-v1 资产门机械校验）。
  // ————— 认证（§8.2）——
  login: '/api/_/login',
  logout: '/api/_/logout',
  changepassword: '/api/_/changepassword',
  captcha: '/api/_/captcha',
  ping: '/api/ping',
  // —— 端口（§8.2 保名）——
  ports: '/api/ports',
  port: (id: string) => `/api/port/${encodeURIComponent(id)}`,
  portNew: '/api/port/new',
  portsImport: '/api/ports/import',
  portStart: (id: string) => `/api/port/${encodeURIComponent(id)}/start`,
  portStop: (id: string) => `/api/port/${encodeURIComponent(id)}/stop`,
  portWorkers: (id: string) => `/api/port/${encodeURIComponent(id)}/workers`,
  portWallets: (id: string) => `/api/port/${encodeURIComponent(id)}/wallets`,
  // —— 统计/系统（§8.2）——
  statPort: (id: string) => `/api/stat/port/${encodeURIComponent(id)}`,
  sysInfo: '/api/sys/info',
  instanceUuid: '/api/u/i',
  version: '/api/version',
  localVersion: '/api/local/version',
  // —— 发行轨道旗标（§8.3 组 UI 投影；M3 前端显隐的单点数据源）——
  nexbeaInfo: '/api/nexbea/info',
  // —— 安全面（§8.3 security 组）——
  securityParams: '/api/nexbea/security/params',
  securityAudit: '/api/nexbea/security/audit',
  securityAuditExport: '/api/nexbea/security/audit/export.csv',
  securityLoginAttempts: '/api/nexbea/security/login-attempts',
  securityTotpStatus: '/api/nexbea/security/totp/status',
  securityTotpSetup: '/api/nexbea/security/totp/setup',
  securityTotpEnable: '/api/nexbea/security/totp/enable',
  securityTotpDisable: '/api/nexbea/security/totp/disable',
  securityTotpRecovery: '/api/nexbea/security/totp/recovery',
  securityWebhook: '/api/nexbea/security/webhook',
  certs: '/api/nexbea/cert',
  certByName: (name: string) => `/api/nexbea/cert/${encodeURIComponent(name)}`,
  securityBans: '/api/nexbea/security/bans',
  securityBan: (id: number) => `/api/nexbea/security/bans/${id}`,
  // —— 面板 TLS（§8.2 保名；M4.8 前只读）——
  webTls: '/api/web/tls',
  webTlsSet: (flag: 0 | 1) => `/api/web/tls/${flag}`,
  // —— fee（§8.3 fee 组；dev_fee_active 旗标为 true 才调用；v1 轨道整块不进 bundle）——
  ...(__NEXBEA_TRACK__ === 'v1'
    ? {}
    : {
        feeDisclosure: '/api/nexbea/fee/disclosure',
        // 矿工自证公开端点（D13-E2）：面板只生成可复制 URL，不由前端 fetch
        feeVerify: '/fee/verify',
      }),
  // —— 桥（§5.6/§8.3 bridge 组；mode=bridge 旗标才调用；v1 轨道不进 bundle）——
  ...(__NEXBEA_TRACK__ === 'v1'
    ? {}
    : {
        bridgeStatus: '/api/nexbea/bridge/status',
        bridgeMap: '/api/nexbea/bridge/map',
      }),
  // —— auto（§8.3 auto 组；仅 platform 轨道进 bundle）——
  ...(__NEXBEA_TRACK__ === 'platform'
    ? {
        autoRoutes: '/api/nexbea/auto/routes',
        autoStatus: '/api/nexbea/auto/status',
        autoListeners: '/api/nexbea/auto/listeners',
      }
    : {}),
  // —— platform 管理面（§4.5；仅 platform 轨道进 bundle）——
  ...(__NEXBEA_TRACK__ === 'platform'
    ? {
        platformFeeConfig: '/api/nexbea/platform/fee-config',
        platformLedger: '/api/nexbea/platform/ledger',
        platformPendingCoins: '/api/nexbea/platform/pending-coins',
      }
    : {}),
  // —— 日志（伪终端数据源 §A5；实装=M4，面板如实展示缺口）——
  workerErrorLog: (id: string) => `/api/worker/${encodeURIComponent(id)}/error/log`,
  runningLog: '/api/running/log',
  errorLog: '/api/error/log',
  requestLog: '/api/request/log',
  // —— 币种字典（路由守卫全局依赖 §A2；实装=M5 币种目录）——
  currencyConfig: '/api/currency/config',
} as const
