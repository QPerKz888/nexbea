/**
 * `port` 模块——原版防腐层写法的 1:1 承接（docs §A3 / 规格 §8.6 尾注：
 * `store/modules/port.js:58–67` 把后端 `[{server,wallets,stat,setting}]` 拍平成
 * 组件行对象并注入 `__online/__delay`，按端口号排序——“后端改结构不改组件”）。
 */
import { defineStore } from 'pinia'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { PortAggregate, ServerRow, PortStat, WalletWire, PortSetting } from '@/api/types'

/** 拍平后的行对象（原版组件旧结构：server 字段在顶层 + 统计注入位） */
export interface PortRow extends ServerRow {
  wallets: WalletWire[]
  stat: PortStat
  setting: PortSetting
  /** 原版防腐层注入位（port.js:58–67 同名） */
  __online: number
  __delay: number
}

function flatten(a: PortAggregate): PortRow {
  return {
    ...a.server,
    wallets: a.wallets ?? [],
    stat: a.stat,
    setting: a.setting,
    __online: a.stat?.online ?? 0,
    __delay: a.stat?.delay ?? 0,
  }
}

export const usePortStore = defineStore('port', {
  state: () => ({
    rows: [] as PortRow[],
    lastUpdated: 0,
    error: null as string | null,
    loading: false,
  }),
  getters: {
    running: (s) => s.rows.filter((r) => r.status === 2).length,
    totals: (s) => {
      let online = 0
      let conn = 0
      let thh = 0
      let fH = 0
      for (const r of s.rows) {
        online += r.stat?.online ?? 0
        conn += r.stat?.conn ?? 0
        thh += r.stat?.thh ?? 0
        fH += r.stat?.f_h ?? 0
      }
      return { online, conn, thh, fH }
    },
    byId: (s) => (id: string) => s.rows.find((r) => r.id === id) || null,
  },
  actions: {
    async updatePorts(): Promise<boolean> {
      this.loading = true
      try {
        const { data } = await http.get<PortAggregate[]>(API.ports)
        // 按端口号排序（原版 updatePorts 同语义）
        this.rows = data.map(flatten).sort((a, b) => a.port - b.port)
        this.lastUpdated = Date.now()
        this.error = null
        return true
      } catch (e) {
        this.error = errText(e)
        return false
      } finally {
        this.loading = false
      }
    },
  },
})
