import { createApp } from 'vue'
import { createPinia } from 'pinia'

// 自托管字体（brand §4：OFL 可再分发、不引用任何 CDN——与「绝不连外网」工程约束一致）
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
// Element Plus 深色 css-vars（组件样式由 unplugin 按需注入；这里只挂主题变量轨）
import 'element-plus/theme-chalk/dark/css-vars.css'
import './assets/base.css'

import App from './App.vue'
import router from './router'
import { i18n } from './i18n'
// axios 拦截器在模块加载时注册（Bearer 注入/续期/401→登录；http.ts 顶部注释）
import '@/api/http'

const app = createApp(App)
app.use(createPinia())
app.use(router)
app.use(i18n)
app.mount('#app')
