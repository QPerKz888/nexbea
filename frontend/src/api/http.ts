/**
 * axios 单例 + 拦截器（原版 `axiosBlocker.js` 语义的承接层，docs §A4 / 规格 §7.3/§9）：
 *  - 请求：`Authorization: Bearer` 注入（仅 localStorage 的 JWT，§7.2-#12）；
 *  - 响应：`X-Access-Token` 续期替换 localStorage（§7.3，剩余 <5min 时后端下发）；
 *  - 401/403 → debounce 提示“尚未登陆” + 跳 /#/login（原版语义保留）；
 *    403 `password_change_required` 特判 → 跳强制改密页（§7.1 首启门）；
 *  - 错误 = 裸 JSON/纯文本 `message` 直显（§8.1 契约原则 1），不做信封假设。
 */
import axios, { AxiosError, type AxiosRequestConfig, type InternalAxiosRequestConfig } from 'axios'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { getToken, setToken } from '@/stores/storage'

// 自定义 per-request 标记挂进 axios 配置类型（避免每个调用点做类型体操）
declare module 'axios' {
  export interface AxiosRequestConfig {
    /** 登录等公开面自行处理凭据错误时置 true（原版 debounce 跳登录的例外通道） */
    skipAuthRedirect?: boolean
    /** 403 改密门自行处理（改密页/探测请求） */
    skipMustChange?: boolean
  }
}

export type HttpOpts = AxiosRequestConfig

export const http = axios.create({ timeout: 20000 })

http.interceptors.request.use((cfg: InternalAxiosRequestConfig) => {
  const t = getToken()
  if (t) cfg.headers.set('Authorization', `Bearer ${t}`)
  return cfg
})

/** 跳转 debounce（原版 debounce 提示“尚未登陆”的行为等价；1s 窗内只跳一次） */
let lastKick = 0
function kick(hash: string) {
  const now = Date.now()
  if (now - lastKick < 1000) return
  lastKick = now
  if (location.hash !== hash) location.hash = hash
}

let lastToast = 0
function toastOnce(msg: string) {
  const now = Date.now()
  if (now - lastToast < 1000) return
  lastToast = now
  ElMessage({ message: msg, type: 'warning', duration: 3000 })
}

http.interceptors.response.use(
  (res) => {
    const renew = res.headers['x-access-token'] as string | undefined
    if (renew) setToken(renew)
    return res
  },
  (err: AxiosError<{ message?: string }>) => {
    const opts: AxiosRequestConfig = err.config ?? {}
    const status = err.response?.status
    const msg = (err.response?.data?.message || err.message || 'network error') as string
    if (status === 403 && msg === 'password_change_required' && !opts.skipMustChange) {
      kick('#/password')
      return Promise.reject(err)
    }
    if ((status === 401 || status === 403) && !opts.skipAuthRedirect) {
      setToken(null)
      toastOnce(msg === 'unauthorized' || msg === 'session revoked' || msg === 'session idle expired' ? '尚未登陆 / 会话已结束' : msg)
      kick('#/login')
    }
    return Promise.reject(err)
  },
)

/** 统一提取后端 message（裸 JSON {message} 或纯文本；§8.1 契约原则 1）。 */
export function errText(e: unknown): string {
  const ax = e as AxiosError<{ message?: string }>
  if (ax?.response) {
    const m = ax.response.data?.message
    if (m) return m
    const d = ax.response.data as unknown
    if (typeof d === 'string' && d) return d
    return `HTTP ${ax.response.status}`
  }
  return ax?.message || 'network error'
}
