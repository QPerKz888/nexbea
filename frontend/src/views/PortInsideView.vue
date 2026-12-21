<script setup lang="ts">
/**
 * 端口下钻（原版 index/portinside 承接，docs §A5：设备表/钱包/伪终端三视图 +
 * listTab 记忆）。设备表=§8.5 workers 方言实时源；行增删动画=@formkit/auto-animate
 * （选型裁决④）。
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import autoAnimate from '@formkit/auto-animate'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { usePortStore, type PortRow } from '@/stores/port'
import { useMetaStore } from '@/stores/meta'
import { useStorageStore } from '@/stores/storage'
import type { WorkerRow } from '@/api/types'
import DeviceTable from '@/components/DeviceTable.vue'
import WalletTable from '@/components/WalletTable.vue'
import TermConsole from '@/components/TermConsole.vue'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()
const port = usePortStore()
const meta = useMetaStore()
const storage = useStorageStore()

const serverId = computed(() => String(route.query.id ?? ''))
const row = ref<PortRow | null>(port.byId(serverId.value))
const workers = ref<WorkerRow[]>([])
const workersError = ref<string | null>(null)
const filter = ref('')
const tab = ref<string>(['devices', 'wallets', 'terminal'].includes(storage.listTab) ? storage.listTab : 'devices')
const tableEl = ref<HTMLElement>()
let timer: number | undefined
let animBound: HTMLElement | null = null

async function tickWorkers() {
  if (!serverId.value) return
  if (!row.value) row.value = port.byId(serverId.value)
  try {
    const { data } = await http.get<WorkerRow[]>(API.portWorkers(serverId.value), { skipAuthRedirect: true })
    workers.value = data
    workersError.value = null
  } catch (e) {
    workersError.value = errText(e)
  }
}

function setTab(v: string | number | boolean | undefined) {
  storage.setListTab(String(v))
}

/** auto-animate 挂到 el-table 的 tbody（行级 DOM 在那里；el-table 不暴露插槽） */
async function bindRowAnim() {
  await new Promise((r) => setTimeout(r, 80))
  const tbody = tableEl.value?.querySelector('.el-table__body-wrapper tbody') as HTMLElement | null
  if (tbody && tbody !== animBound) {
    animBound = tbody
    try {
      autoAnimate(tbody, { duration: 240, easing: 'cubic-bezier(0.33,1,0.68,1)' })
    } catch {
      /* tbody 被 el-table 重建时重绑失败=可接受的降级（数据照常） */
    }
  }
}

onMounted(async () => {
  await port.updatePorts()
  row.value = port.byId(serverId.value)
  await tickWorkers()
  timer = window.setInterval(() => {
    if (!document.hidden && tab.value === 'devices') void tickWorkers()
  }, 3000)
  void bindRowAnim()
})

onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div class="nx-page">
    <header class="head">
      <el-button size="small" text @click="router.back()">← {{ t('device.back') }}</el-button>
      <template v-if="row">
        <h3 class="title">
          <span class="nx-dot" :class="row.status === 2 ? 'nx-dot--online' : 'nx-dot--offline'"></span>
          :{{ row.port }} {{ row.name || '' }}
        </h3>
        <span class="nx-mono nx-sub">{{ row.pool_address }}</span>
        <span v-if="row.error" class="err nx-mono">{{ row.error }}</span>
      </template>
    </header>

    <el-alert v-if="!serverId" type="warning" :closable="false">{{ 'id=' }}query 缺失</el-alert>
    <el-alert v-else-if="!row && !port.loading" type="warning" :closable="false">{{ t('common.empty') }}</el-alert>

    <el-tabs v-model="tab" class="tabs" @tab-change="setTab">
      <el-tab-pane name="devices" :label="t('device.title')">
        <div class="dev-tools">
          <el-input v-model="filter" size="small" :placeholder="t('device.searchPlaceholder')" clearable class="search" />
          <span class="nx-mono nx-hint">{{ workers.length }} · {{ t('common.updated') }} {{ new Date().toLocaleTimeString() }}</span>
        </div>
        <el-alert v-if="workersError" type="error" :closable="false">{{ workersError }}</el-alert>
        <div ref="tableEl" class="dev-table">
          <DeviceTable :workers="workers" :dev-fee-track="meta.devFeeVisible" :filter="filter" />
        </div>
      </el-tab-pane>
      <el-tab-pane name="wallets" :label="t('port.walletTab')">
        <WalletTable v-if="row" :wallets="row.wallets" :dev-fee-track="meta.devFeeVisible" />
      </el-tab-pane>
      <el-tab-pane name="terminal" label="term">
        <TermConsole v-if="serverId" :server-id="serverId" />
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.head {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.title {
  margin: 0;
  font-size: 16px;
  display: flex;
  align-items: center;
  gap: 8px;
}
.err {
  color: var(--nx-alert);
  font-size: 12px;
}
.dev-tools {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 8px;
}
.search {
  max-width: 280px;
}
</style>
