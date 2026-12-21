/** 展示格式化工具（等宽数字/tabular-nums 由 CSS 保证，这里只管数值语义） */

const HASH_UNITS = ['H/s', 'KH/s', 'MH/s', 'GH/s', 'TH/s', 'PH/s', 'EH/s', 'ZH/s']

/** 算力人形化（stratum 难度速率口径；保留 2 位小数、单位阶梯进） */
export function hashHuman(v: number | null | undefined): { value: number; text: string } {
  const n = Number.isFinite(v as number) ? (v as number) : 0
  if (n <= 0) return { value: 0, text: '0 H/s' }
  let i = 0
  let x = n
  while (x >= 1000 && i < HASH_UNITS.length - 1) {
    x /= 1000
    i++
  }
  const digits = x >= 100 ? 0 : x >= 10 ? 1 : 2
  return { value: x, text: `${x.toFixed(digits)} ${HASH_UNITS[i]}` }
}

/** 延迟 ms（§C:99 dly/delay 语义=份额往返毫秒） */
export function delayText(ms: number | null | undefined): string {
  const n = Number.isFinite(ms as number) ? (ms as number) : 0
  return `${Math.round(n)} ms`
}

/** bps 费率人形化（开发费=千分之一=10bps；bps/100=% 口径，§3.1 术语表） */
export function bpsText(bps: number | null | undefined): string {
  if (bps === null || bps === undefined) return '—'
  return `${bps} bps (${(bps / 100).toFixed(2)}%)`
}

/** 地址中段打码（§3.6：中段打码、悬停全量+复制） */
export function maskAddr(a: string | null | undefined): string {
  if (!a) return '—'
  if (a.length <= 12) return a
  return `${a.slice(0, 6)}…${a.slice(-4)}`
}

/** 时间戳（ms）本地化；后端另有 RFC3339 纳秒串（created_at）原样截秒展示 */
export function tsText(ms: number | null | undefined): string {
  if (!ms) return '—'
  const d = new Date(ms)
  const p = (n: number, w = 2) => String(n).padStart(w, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

/** RFC3339（含纳秒）截断到秒，原样时区展示（created_at/updated_at 方言） */
export function rfcCut(s: string | null | undefined): string {
  if (!s) return '—'
  const m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/.exec(s)
  return m ? `${m[1]} ${m[2]}` : s
}

/** 锁定/限流倒计时秒 → mm:ss */
export function countdownText(secs: number): string {
  const s = Math.max(0, Math.ceil(secs))
  const m = Math.floor(s / 60)
  return `${String(m).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
}
