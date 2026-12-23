/**
 * 路由（规格 §9：hash 模式与原版一致——还原源码 router/index.js:80-82 未传 mode=
 * 默认 hash，内嵌静态目录免服务端 rewrite；守卫序=§9 原文：
 * meta/updateCurrency → 鉴权 → LoadingBar）。
 */
import { createRouter, createWebHashHistory, type RouteRecordRaw } from 'vue-router'
import { getToken } from '@/stores/storage'
import { useMetaStore } from '@/stores/meta'
import { loadingBar } from '@/utils/motion'

const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/system/index/chartcard' },
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: { public: true },
  },
  {
    path: '/password',
    name: 'password',
    component: () => import('@/views/ChangePasswordView.vue'),
    meta: { mustChangeAllowed: true },
  },
  {
    path: '/system',
    component: () => import('@/views/SystemView.vue'),
    children: [
      { path: '', redirect: '/system/index/chartcard' },
      {
        path: 'index/chartcard',
        name: 'chartcard',
        component: () => import('@/views/HomeView.vue'),
        meta: { titleKey: 'nav.overview' },
      },
      {
        path: 'index/portinside',
        name: 'portinside',
        component: () => import('@/views/PortInsideView.vue'),
        meta: { titleKey: 'nav.portinside' },
      },
      // 轨道裁剪（安全审查①/规格 M3.5）：__NEXBEA_TRACK__ 为 vite define 编译期
      // 常量 ⇒ v1/v2 构建**路由表无 platform/auto 路径**、v1 亦无 bridge 路径，
      // 且被禁视图的分块（PlatformView/AutoChannelsView/BridgeView-*.js）根本
      // 不被 rollup 发出——xtask audit-v1 资产门对 dist-v1/dist-v2 grep 断言。
      // 运行时 needsPlatform/needsBridge 守卫保留=纵深防御（旗标缺位=回总览）。
      ...(__NEXBEA_TRACK__ === 'platform'
        ? ([
            {
              path: 'auto',
              name: 'auto',
              component: () => import('@/views/AutoChannelsView.vue'),
              meta: { titleKey: 'nav.auto', needsPlatform: true },
            },
            {
              path: 'platform',
              name: 'platform',
              component: () => import('@/views/PlatformView.vue'),
              meta: { titleKey: 'nav.platform', needsPlatform: true },
            },
          ] as RouteRecordRaw[])
        : []),
      {
        path: 'security',
        name: 'security',
        component: () => import('@/views/SecurityView.vue'),
        meta: { titleKey: 'nav.security' },
      },
      ...(__NEXBEA_TRACK__ === 'v1'
        ? []
        : ([
            {
              path: 'bridge',
              name: 'bridge',
              component: () => import('@/views/BridgeView.vue'),
              meta: { titleKey: 'nav.bridge', needsBridge: true },
            },
          ] as RouteRecordRaw[])),
      {
        path: 'audit',
        name: 'audit',
        component: () => import('@/views/AuditView.vue'),
        meta: { titleKey: 'nav.audit' },
      },
      {
        path: 'settings',
        name: 'settings',
        component: () => import('@/views/SettingsView.vue'),
        meta: { titleKey: 'nav.settings', mustChangeAllowed: true },
      },
    ],
  },
  { path: '/:pathMatch(.*)*', redirect: '/system/index/chartcard' },
]

const router = createRouter({
  history: createWebHashHistory(),
  routes,
})

router.beforeEach(async (to) => {
  loadingBar.start()
  const token = getToken()

  // 公开面直通
  if (to.meta.public) return true

  // 鉴权（原版 beforeEach 语义：无 JWT → /login）
  if (!token) return { path: '/login', query: { redirect: to.fullPath } }

  const meta = useMetaStore()
  // 守卫全局依赖 ①：币种字典（docs §A2「首个导航先 meta/updateCurrency 才放行」；
  // 后端 /api/currency/config 实装=M5，缺口容错不阻塞导航）
  void meta.updateCurrency()

  // 守卫全局依赖 ②：发行轨道旗标（披露区块/平台 Tab 显隐 + 首启改密门探测）
  if (!meta.info && !meta.mustChange) await meta.loadInfo()

  // §7.1 首启强制改密门：must_change 时除改密页外一律拦下
  if (meta.mustChange && !to.meta.mustChangeAllowed) return { path: '/password' }

  // 平台面路由：非 platform 构建不进（菜单同步隐藏——「v1/v2 构建路由表无
  // platform 路径」的 M3.5 验收由“动态注册”替代实现：见下行动态挂载）
  if (to.meta.needsBridge && meta.info?.mode !== 'bridge') {
    return { path: '/system/index/chartcard' }
  }
  if (to.meta.needsPlatform && !meta.platformVisible) {
    return { path: '/system/index/chartcard' }
  }
  return true
})

router.afterEach(() => {
  loadingBar.done()
})

export default router
