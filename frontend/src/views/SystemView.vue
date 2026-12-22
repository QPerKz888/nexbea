<script setup lang="ts">
/**
 * 框架视图（原版 SystemView + HeaderBar/MenuBar/FooterBar 承接，docs §A2；
 * 「平台运营」是同一面板的一个 Tab——项目布局硬约束：不做独立 UI/程序，规格 §4.8）。
 */
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http } from '@/api/http'
import { API } from '@/api/config'
import { setToken, setLang as persistLang, getLang } from '@/stores/storage'
import { useMetaStore } from '@/stores/meta'
import { setLocale, type NxLocale } from '@/i18n'
import logoUrl from '@/assets/brand/logo-dark.svg'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const meta = useMetaStore()

const active = computed(() => route.name as string)
const platformVisible = computed(() => meta.platformVisible)
const bridgeVisible = computed(() => meta.info?.mode === 'bridge')
const title = computed(() => (route.meta.titleKey ? t(String(route.meta.titleKey)) : 'Nexbea'))
const locale = ref<NxLocale>(getLang())

function go(name: string) {
  router.push({ name })
}

function switchLang(v: string | number | boolean | undefined) {
  const l = v === 'en' ? 'en' : 'zh-CN'
  setLocale(l)
  persistLang(l)
}

async function logout() {
  try {
    await http.post(API.logout, {}, { skipAuthRedirect: true })
  } catch {
    /* 网络失败也要脱出（token_epoch 服务端语义尽力而为） */
  }
  setToken(null)
  meta.reset()
  ElMessage({ message: t('common.logout'), type: 'success', duration: 1500 })
  router.replace('/login')
}
</script>

<template>
  <div class="sys">
    <aside class="side">
      <div class="brand">
        <img :src="logoUrl" alt="Nexbea" />
      </div>
      <nav class="menu">
        <button class="mitem" :class="{ on: active === 'chartcard' }" @click="go('chartcard')">
          <span class="mi">▦</span>{{ t('nav.overview') }}
        </button>
        <button v-if="platformVisible" class="mitem" :class="{ on: active === 'auto' }" @click="go('auto')">
          <span class="mi">⇄</span>{{ t('nav.auto') }}
        </button>
        <button v-if="platformVisible" class="mitem" :class="{ on: active === 'platform' }" @click="go('platform')">
          <span class="mi">⛁</span>{{ t('nav.platform') }}
        </button>
        <button v-if="bridgeVisible" class="mitem" :class="{ on: active === 'bridge' }" @click="go('bridge')">
          <span class="mi">⚯</span>{{ t('nav.bridge') }}
        </button>
        <button class="mitem" :class="{ on: active === 'audit' }" @click="go('audit')">
          <span class="mi">≡</span>{{ t('nav.audit') }}
        </button>
        <button class="mitem" :class="{ on: active === 'security' }" @click="go('security')">
          <span class="mi">⛨</span>{{ t('nav.security') }}
        </button>
        <button class="mitem" :class="{ on: active === 'settings' }" @click="go('settings')">
          <span class="mi">⚙</span>{{ t('nav.settings') }}
        </button>
      </nav>
      <div class="side-foot">
        <el-tag size="small" effect="plain" type="info">{{ meta.info?.feature || '···' }}</el-tag>
      </div>
    </aside>

    <div class="body">
      <header class="top">
        <h2 class="crumb">{{ title }}</h2>
        <div class="tools">
          <el-select :model-value="locale" size="small" class="lang" @change="switchLang">
            <el-option label="中文" value="zh-CN" />
            <el-option label="EN" value="en" />
          </el-select>
          <el-dropdown trigger="click">
            <span class="user">⌬ {{ t('common.actions') }}</span>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item @click="logout">{{ t('common.logout') }}</el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <main class="main">
        <RouterView />
      </main>

      <footer class="foot nx-mono">
        <span>Nexbea {{ meta.info?.version || '' }}</span>
        <span class="dot">·</span>
        <span>build={{ meta.info?.feature || '?' }}</span>
        <span class="dot">·</span>
        <span>mode={{ meta.info?.mode || '?' }}</span>
        <span class="dot">·</span>
        <span class="inst" :title="meta.info?.instance">{{ (meta.info?.instance || '').slice(0, 8) }}</span>
      </footer>
    </div>
  </div>
</template>

<style scoped>
.sys {
  display: grid;
  grid-template-columns: 184px 1fr;
  min-height: 100vh;
}
.side {
  background: var(--nx-sidebar);
  border-right: 1px solid var(--nx-hairline);
  display: flex;
  flex-direction: column;
  padding: 16px 10px;
  gap: 16px;
}
.brand img {
  width: 132px;
  padding: 0 6px;
}
.menu {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.mitem {
  display: flex;
  align-items: center;
  gap: 10px;
  background: none;
  border: 0;
  color: var(--nx-text-2);
  font: inherit;
  font-size: 13px;
  text-align: left;
  padding: 8px 10px;
  border-radius: 6px;
  cursor: pointer;
  transition: background-color var(--nx-dur-feedback) var(--nx-ease), color var(--nx-dur-feedback) var(--nx-ease);
}
.mitem .mi {
  width: 16px;
  text-align: center;
  color: var(--nx-text-3);
}
.mitem:hover {
  background: var(--nx-raised);
  color: var(--nx-text);
}
.mitem.on {
  background: rgba(46, 91, 255, 0.14);
  color: var(--nx-text);
}
.mitem.on .mi {
  color: var(--nx-brand-400);
}
.side-foot {
  margin-top: auto;
  padding: 0 6px;
}
.body {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 16px;
  border-bottom: 1px solid var(--nx-hairline);
}
.crumb {
  font-size: 15px;
  font-weight: 600;
  margin: 0;
}
.tools {
  display: flex;
  align-items: center;
  gap: 12px;
}
.lang {
  width: 86px;
}
.user {
  cursor: pointer;
  color: var(--nx-text-2);
  font-size: 13px;
}
.main {
  flex: 1;
  min-width: 0;
  background: var(--nx-page);
}
.foot {
  border-top: 1px solid var(--nx-hairline);
  padding: 8px 16px;
  color: var(--nx-text-3);
  font-size: 11px;
  display: flex;
  gap: 8px;
  align-items: center;
}
.foot .dot {
  opacity: 0.5;
}
.inst {
  cursor: help;
}
</style>
