/**
 * 前后端契约类型（规格 §8.5 方言字段逐字段表；§C 裸 JSON 无信封）。
 * 字段名与后端 wire 形态逐字一致（snake_case 短键方言是契约的一部分，不做 camel 转换）。
 */

/** `GET /api/ports` → [{server, wallets, stat, setting}]（§C:98 / §8.6） */
export interface ServerRow {
  id: string
  port: number
  name: string | null
  currency: string | null
  category: string | null
  /** 0=tcp 1=tls 3=nginx 隧道监听（观测值保留、不启动，D14/§6.2-V5）；2=rms 已废 */
  protocol: number
  limit_connections: number
  pool_address: string | null
  pool_address2: string | null
  connect_mode: number
  connect_mode2: number
  /** 0=高效 1=兼容（§A6；2=矿池统一钱包模式已按红线移除） */
  mode: number
  /** 0=停止 2=运行（§B5 status 热启停） */
  status: number
  error: string | null
  nc: number
  created_at: string
  updated_at: string
}

export interface WalletWire {
  id: string
  server_id: string
  addr: string
  device: string
  pool_address: string
  pool_protocol: number
  /** 兼容别名 = fee_bps/10000（v1 亦输出观测值，§8.5） */
  ratio: number
  /** 权威费率字段（v1 恒不参与任何路由） */
  fee_bps: number
  enabled: number
  note: string | null
  status: number
  error: string | null
  created_at: string | null
  updated_at: string | null
}

export interface PortStat {
  online: number
  offline: number
  delay: number
  /** 矿工声明算力（已接受份额速率推算） */
  thh: number
  s_thh: number
  /** v1 恒 0（零抽水构建无路由能力）；v2=用户抽水+开发费合计路由速率 */
  f_h: number
  phh: number
  conn: number
}

/** rust-config PORT_SETTINGS 原样回显（D12 opaque 透传，前端不解释 pth/cut/fr/op） */
export interface PortSetting {
  port: number
  et_mode: number
  pth: number
  cut: number
  fr: number
  op: number
}

export interface PortAggregate {
  server: ServerRow
  wallets: WalletWire[]
  stat: PortStat
  setting: PortSetting
}

/** `GET /api/port/{id}/workers`（§8.5 workers 方言；rr 恒 0=D3） */
export interface WorkerRow {
  id: string
  sid: string
  server_id: string
  wallet: string
  ua: string
  /** 登录时间戳 ms（§C:99） */
  wn: number
  delay: number
  dly: number
  /** 拒绝率%（对账项 D12，按原值渲染） */
  r: number
  succ: number
  fail: number
  /** 无效算力（docs §A5） */
  f: number
  thh: number
  s_thh: number
  phh: number
  s_phh: number
  rr: number
  ct: boolean
  dc: number
  pl: number
  ca: number
  status: number
  online: boolean
  offline: boolean
  nexbea_user_fee_bps: number
  nexbea_dev_fee_bps: number
  nexbea_routed_user: number
  nexbea_routed_dev: number
  nexbea_routed_accepted: number
}

/** `GET /api/nexbea/info`（面板发行轨道旗标；披露区块/平台 Tab 显隐的单点数据源） */
export interface NexbeaInfo {
  feature: string
  version: string
  instance: string
  mode: string
  dev_fee_active: boolean
  platform_feature: boolean
  panel_tls_enabled: boolean
}

/** `GET /api/sys/info`（§7.5 防护动作 + §7.5.1 上游侧计数同盘可观测） */
export interface SysInfo {
  instance: string
  build_feature: string
  mode: string
  guards: Record<string, number>
  proxy_running: string[]
  ports: Record<string, unknown>
}

/** 抽水钱包引用（后端 fee/disclosure.rs：fee_wallet=对象，中段打码+全量） */
export interface FeeWalletRef {
  masked: string
  full: string
  wallet_id: string
}

/** 端口生效开发费（§3.6 要素 2/3/4；F2 修复：与此前误读的 `dev_fee_bps`
 * 扁平 stub 不同，后端实际输出嵌套 `dev_fee.*`） */
export interface DisclosureDevFee {
  active: boolean
  triggered: boolean
  not_triggered_reason: string | null
  effective_bps: number
  requested_bps: number
  clamped: boolean
  state: string
  source: string
  version: number
  fetched_at_ms: number
  grace_remaining_ms: number
  platform_wallet: { masked: string; full: string } | null
  worker_suffix: string
}

/** 每端口披露行（§3.6 缺一不可六要素的端口维） */
export interface DisclosurePort {
  server_id: string
  port: number
  currency: string | null
  user_fee_bps: number
  fee_wallet: FeeWalletRef | null
  multiple_fee_rows: number
  dev_fee: DisclosureDevFee
  routed_user: number
  routed_dev: number
  routed_accepted: number
  verify_url_example: string
}

export interface DisclosureCoinState {
  coin: string
  state: string
  source: string
  fee_bps: number
  effective_bps: number
  version: number
  etag: string | null
  wallet_masked: string | null
  fetched_at_ms: number
  grace_deadline_ms: number | null
  grace_remaining_ms: number
  last_error: string | null
  repay_allowed: boolean
}

/** `GET /api/nexbea/fee/disclosure`（§3.6；契约单点=后端
 * `fee/disclosure.rs::disclosure_payload`，字段名逐一对齐，F2 修复） */
export interface FeeDisclosure {
  build_feature: string
  instance: string
  manual_dev_pause: boolean
  coins: DisclosureCoinState[]
  repay: { pending_units: number; approx_shares_at_10bps: number }
  ports: DisclosurePort[]
  unbanked: { paused_units: number; capped_units: number }
  note: string
}

export interface AuditRow {
  id: number
  ts_ms: number
  interaction_id: string
  actor_id: string | null
  actor_name: string | null
  source_ip: string | null
  source_port: number | null
  user_agent: string | null
  event_type: string
  target_type: string | null
  target_id: string | null
  diff_before: string | null
  diff_after: string | null
  result: string
  reason: string | null
  http_status: number | null
  severity: string
  build_feature: string
  app_name: string
  app_version: string
  code_location: string | null
}

export interface LoginAttempt {
  ts_ms: number
  username: string
  source_ip: string
  outcome: string
}

export interface BanRow {
  id: number
  ip: string
  port: number | null
  reason: string
  kind: string
  hits: number
  created_at_ms: number
  expires_at_ms: number | null
  active: number
}

export interface WebTlsState {
  enabled: boolean
  active: boolean
  message: string
}

// ——— M4.8 安全/桥面（后端 payload 形状对齐 web/api/{security,bridge}.rs）———
export interface TotpStatus {
  enabled: boolean
  pending?: boolean
}
export interface WebhookState {
  enabled: boolean
  url_masked: string
}
export interface CertRow {
  name: string
  updated_at: string
  fingerprint: string
}
export interface BridgeStatus {
  mode: string
  upstream_host_masked: string
  tunnel: { uplink_state: string; next_retry_in_ms: number; backoff_failures: number; rtt_ms: number }
  inflight: { buffered: number; cap: number; dropped_full: number; dropped_stale: number; peak: number }
  lan_conns: number
  lan_conns_peak: number
  per_port: Record<string, number>
  rejected_max: number
  rejected_offline: number
  dropped_nonsubmit_offline: number
  max_miners: number
  enable_beacon: boolean
  map: { listen: string; coin: string }[]
}
