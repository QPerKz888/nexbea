/// <reference types="vite/client" />

/** 发行轨道编译期常量（vite.config.ts define 注入；规格 M3.5/安全审查①）。
 * v1=零抽水发行轨：fee/auto/bridge/platform 的 API 路径与路由/视图块**不进
 * bundle**；v2=fee+bridge，无 platform/auto；platform=全量。运行时显隐旗标
 * （/api/nexbea/info）保留=纵深防御，构建期裁剪是机械可证的第一层。 */
declare const __NEXBEA_TRACK__: 'v1' | 'v2' | 'platform'

declare module '*.vue' {
  import type { DefineComponent } from 'vue'
  const component: DefineComponent<Record<string, unknown>, Record<string, unknown>, unknown>
  export default component
}

declare module '*.svg' {
  const src: string
  export default src
}
