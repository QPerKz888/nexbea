import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import AutoImport from 'unplugin-auto-import/vite'
import Components from 'unplugin-vue-components/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'

// 面板为内嵌 SPA（rust-embed 直出，hash 路由与原版一致），构建产物 dist/ 由
// engine `web/embed.rs #[folder="../../../frontend/dist"]` 内嵌。
export default defineConfig({
  base: '/',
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
  },
})
