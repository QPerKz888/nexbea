import { createI18n } from 'vue-i18n'
import { getLang } from '@/stores/storage'
import zhCN from './zh-CN'
import en from './en'

export const i18n = createI18n({
  legacy: false,
  locale: getLang(),
  fallbackLocale: 'zh-CN',
  messages: { 'zh-CN': zhCN, en },
})

export type NxLocale = 'zh-CN' | 'en'

export function setLocale(l: NxLocale) {
  i18n.global.locale.value = l
}
