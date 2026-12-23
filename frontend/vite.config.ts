import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import AutoImport from 'unplugin-auto-import/vite'
import Components from 'unplugin-vue-components/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'

// 面板为内嵌 SPA（rust-embed 直出，hash 路由与原版一致），构建产物由 engine
// `web/embed.rs` 按**发行轨道**内嵌：`--mode v1|v2` → `dist-v1|dist-v2`，
// 默认/platform → `dist`（安全审查①：规格 M3.5「v1/v2 构建路由表无 platform
// 路径」的前端构建产物 grep 断言由 xtask audit-v1 资产门机械校验——轨道源码
// 裁剪（router/API 表按 __NEXBEA_TRACK__ 常量分支）保证被禁块不进 bundle）。
type Track = 'v1' | 'v2' | 'platform'
const TRACKS: Track[] = ['v1', 'v2', 'platform']

export default defineConfig(({ mode }) => {
  // dev（mode=development）与 `vite build`（mode=production）缺省=platform 全量
  // 面；`--mode v1|v2` 点名发行轨道。非法 mode 字符串不炸构建（保守回落 platform，
  // 由 CI 调用方 `npm run build:v1/v2` 保证正确点名）。
  const track: Track = (TRACKS as string[]).includes(mode) ? (mode as Track) : 'platform'
  return {
  base: '/',
  define: {
    __NEXBEA_TRACK__: JSON.stringify(track),
  },
  plugins: [
    vue(),
    // Element Plus 按需导入（选型结论：2.14.10 按需；组件样式随用随引，不整包 theme-chalk）
    AutoImport({
      resolvers: [ElementPlusResolver()],
      dts: 'src/auto-imports.d.ts',
    }),
    Components({
      resolvers: [ElementPlusResolver()],
      dts: 'src/components.d.ts',
    }),
  ],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  server: {
    port: 5173,
    // dev 联调：/api 与 /fee（矿工自证链接在面板内是“复制/新窗口打开”用）代理到
    // 临时后端实例；VITE_BACKEND 覆盖，默认与 engine 默认面板端口一致。
    proxy: {
      '/api': {
        target: process.env.VITE_BACKEND || 'http://127.0.0.1:23916',
        changeOrigin: false,
      },
      '/fee': {
        target: process.env.VITE_BACKEND || 'http://127.0.0.1:23916',
        changeOrigin: false,
      },
    },
  },
  build: {
    target: 'es2020',
    chunkSizeWarningLimit: 1200,
    // 轨道产物目录：platform→dist（既有路径不变），v1/v2→dist-v1/dist-v2。
    outDir: track === 'platform' ? 'dist' : `dist-${track}`,
    emptyOutDir: true,
  },
  }
})
