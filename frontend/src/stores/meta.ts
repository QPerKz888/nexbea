/**
 * `meta` 模块（原版 Vuex meta 承接，docs §A3：币种配置 / sysinfo / 版本 / 旗标）。
 * 新增职责（M3）：`/api/nexbea/info` 旗标缓存——开发费披露区块（dev_fee_active）
 * 与「平台运营」Tab（platform_feature）的显隐单点；403 password_change_required
 * 在此转为 mustChange 态（§7.1 首启强制改密门的路由守卫数据源）。
 */
import { defineStore } from 'pinia'
import { AxiosError } from 'axios'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { NexbeaInfo, SysInfo } from '@/api/types'

export const useMetaStore = defineStore('meta', {
  state: () => ({
    info: null as NexbeaInfo | null,
    /** 首启强制改密门（403 password_change_required 探测结果） */
    mustChange: false,
    /** 币种字典（/api/currency/config；M5 币种目录实装，前端对缺口容错） */
    currencies: {} as Record<string, unknown>,
    currencyLoaded: false,
    sysinfo: null as SysInfo | null,
    sysinfoError: null as string | null,
  }),
  getters: {
    /** 披露区块/费率列的显隐判据（v2 编译轨道才为 true） */
    devFeeVisible: (s) => !!s.info?.dev_fee_active,
    platformVisible: (s) => !!s.info?.platform_feature,
  },
  actions: {
    async loadInfo(force = false): Promise<NexbeaInfo | null> {
      if (this.info && !force) return this.info
      try {
        const { data } = await http.get<NexbeaInfo>(API.nexbeaInfo, {
          skipAuthRedirect: true,
          skipMustChange: true,
        })
        this.info = data
        this.mustChange = false
        return data
      } catch (e) {
        const ax = e as AxiosError<{ message?: string }>
        if (ax.response?.status === 403 && ax.response.data?.message === 'password_change_required') {
          this.mustChange = true
          return null
        }
        // 缺口容错：info 拿不到（旧后端/网络）不炸面板——按 v1 保守显隐
        return null
      }
    },
    /** 路由守卫全局依赖（原版 beforeEach → meta/updateCurrency，docs §A2）。 */
    async updateCurrency(): Promise<void> {
      if (this.currencyLoaded) return
      try {
        const { data } = await http.get<Record<string, unknown>>(API.currencyConfig, {
          skipAuthRedirect: true,
        })
        this.currencies = data && typeof data === 'object' ? data : {}
      } catch {
        this.currencies = {} // M5 实装前的如实空态（404 不炸守卫）
      }
      this.currencyLoaded = true
    },
    async refreshSysInfo(): Promise<void> {
      try {
        const { data } = await http.get<SysInfo>(API.sysInfo, { skipAuthRedirect: true })
        this.sysinfo = data
        this.sysinfoError = null
      } catch (e) {
        this.sysinfoError = errText(e)
      }
    },
    reset() {
      this.info = null
      this.mustChange = false
      this.currencyLoaded = false
      this.sysinfo = null
    },
  },
})
