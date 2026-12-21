/**
 * `storage` 模块（原版 Vuex storage 模块承接，docs §A3：localStorage 封装——
 * Authorization JWT / 记住的账号 loginfo / listTab / 语言）。
 *
 * token 读写刻意做成 pinia 之外的纯函数：http.ts 拦截器需要在任何组件生命周期
 * 之外取用（避免 pinia 初始化顺序耦合），键名与原版本地存储语义一致。
 */
import { defineStore } from 'pinia'

const K_TOKEN = 'Authorization'
const K_LOGININFO = 'loginfo'
const K_LISTTAB = 'listTab'
const K_LANG = 'lang'

export function getToken(): string | null {
  return localStorage.getItem(K_TOKEN)
}
export function setToken(v: string | null) {
  if (v) localStorage.setItem(K_TOKEN, v)
  else localStorage.removeItem(K_TOKEN)
}

export interface RememberedLogin {
  username: string
}
export function getRememberedLogin(): RememberedLogin | null {
  try {
    const raw = localStorage.getItem(K_LOGININFO)
    return raw ? (JSON.parse(raw) as RememberedLogin) : null
  } catch {
    return null
  }
}
export function setRememberedLogin(v: RememberedLogin | null) {
  if (v) localStorage.setItem(K_LOGININFO, JSON.stringify(v))
  else localStorage.removeItem(K_LOGININFO)
}

export function getLang(): 'zh-CN' | 'en' {
  return localStorage.getItem(K_LANG) === 'en' ? 'en' : 'zh-CN'
}
export function setLang(l: 'zh-CN' | 'en') {
  localStorage.setItem(K_LANG, l)
}

export const useStorageStore = defineStore('storage', {
  state: () => ({
    /** 端口列表当前 tab（devices|wallets|terminal；原版 listTab 记忆语义） */
    listTab: localStorage.getItem(K_LISTTAB) || 'devices',
  }),
  actions: {
    setListTab(t: string) {
      this.listTab = t
      localStorage.setItem(K_LISTTAB, t)
    },
    clearSession() {
      setToken(null)
    },
  },
})
