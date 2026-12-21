<script setup lang="ts">
/**
 * 端口卡（对照原版 Home/PortCard 信息架构，docs §A5：徽标/在线/延迟/算力/操作；
 * 原版的“抽水分层”与 RMS 徽标按红线不做——Nexbea v1 无 fee 代码、RMS/KENC 删除）。
 */
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { PortRow } from '@/stores/port'
import { usePortStore } from '@/stores/port'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { delayText } from '@/utils/format'
import WNumber from './WNumber.vue'
import WalletTable from './WalletTable.vue'

const props = defineProps<{ row: PortRow; devFeeTrack: boolean }>()
const emit = defineEmits<{ (e: 'edit', row: PortRow): void }>()

const { t } = useI18n()
const router = useRouter()
const port = usePortStore()
const drawer = ref(false)
const busy = ref(false)

const running = () => props.row.status === 2
const tunnel = () => props.row.protocol === 3

function protoLabel(p: number): string {
  if (p === 1) return t('port.ssl')
  if (p === 3) return t('port.tunnel')
  return t('port.tcp')
}

async function toggle() {
  busy.value = true
  try {
    const url = running() ? API.portStop(props.row.id) : API.portStart(props.row.id)
    await http.post(url)
    ElMessage({ message: running() ? t('port.stopOk') : t('port.startOk'), type: 'success', duration: 1600 })
    await port.updatePorts()
  } catch (e) {
    // protocol=3 启动 = 400 + 固定文案（§6.2-V5 运行期裁决；面板如实呈现不粉饰）
    ElMessage({ message: errText(e), type: 'warning', duration: 3000 })
  } finally {
    busy.value = false
  }
}

async function remove() {
  try {
    await http.delete(API.port(props.row.id))
    ElMessage({ message: t('port.deleted'), type: 'success', duration: 1600 })
    await port.updatePorts()
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  }
}

function devices() {
  router.push({ path: '/system/index/portinside', query: { id: props.row.id } })
}
</script>

<template>
  <div class="nx-card nx-hoverable port-card nx-enter">
    <div class="head">
      <span class="nx-dot" :class="running() ? 'nx-dot--online' : 'nx-dot--offline'"></span>
      <span class="pname">{{ row.name || `port-${row.port}` }}</span>
      <span class="badges">
        <el-tag size="small" effect="plain" :type="tunnel() ? 'warning' : 'info'">{{ protoLabel(row.protocol) }}</el-tag>
        <el-tag v-if="row.currency" size="small" effect="plain">{{ row.currency }}</el-tag>
      </span>
    </div>

    <div class="hash">
      <WNumber :value="row.stat?.thh ?? 0" kind="hash" big />
    </div>

    <div class="metrics nx-mono">
      <span :title="t('common.online')">{{ row.__online }}</span>
      <span class="sep">·</span>
      <span :title="t('common.delay')">{{ delayText(row.__delay) }}</span>
      <span class="sep">·</span>
      <span :title="t('common.connections')">{{ row.stat?.conn ?? 0 }}/{{ row.limit_connections }}</span>
      <span class="sep">·</span>
      <span class="port-no">:{{ row.port }}</span>
    </div>

    <div class="pool nx-mono" :title="row.pool_address || ''">{{ row.pool_address || '—' }}</div>
    <div v-if="row.error" class="err" :class="{ amber: tunnel() }" :title="row.error">{{ row.error }}</div>

    <div class="ops">
      <el-button size="small" :type="running() ? 'default' : 'primary'" :loading="busy" @click="toggle">
        {{ running() ? t('port.stopAction') : t('port.startAction') }}
      </el-button>
      <el-button size="small" @click="devices">{{ t('device.title') }}</el-button>
      <el-button size="small" @click="emit('edit', row)">{{ t('common.edit') }}</el-button>
      <el-dropdown trigger="click">
        <el-button size="small" text>⋯</el-button>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item @click="drawer = true">{{ t('port.drawer') }}</el-dropdown-item>
            <el-popconfirm :title="t('port.deleteConfirm')" width="260" @confirm="remove">
              <template #reference>
                <el-dropdown-item>{{ t('common.del') }}</el-dropdown-item>
              </template>
            </el-popconfirm>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
    </div>

    <el-drawer v-model="drawer" :title="`:${row.port} ${row.name || ''}`" size="560px" append-to-body>
      <el-tabs>
        <el-tab-pane :label="t('port.walletTab')">
          <WalletTable :wallets="row.wallets" :dev-fee-track="devFeeTrack" />
        </el-tab-pane>
        <el-tab-pane :label="t('port.settingTab')">
          <pre class="nx-mono setting">{{ JSON.stringify(row.setting, null, 2) }}</pre>
          <p class="nx-hint">{{ t('port.settingOpaque') }}</p>
        </el-tab-pane>
      </el-tabs>
    </el-drawer>
  </div>
</template>

<style scoped>
.port-card {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 240px;
}
.head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.pname {
  font-weight: 600;
  font-size: 15px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.badges {
  margin-left: auto;
  display: flex;
  gap: 4px;
  flex: none;
}
.hash {
  min-height: 34px;
}
.metrics {
  font-size: 12px;
  color: var(--nx-text-2);
  display: flex;
  gap: 6px;
  align-items: baseline;
}
.metrics .sep {
  color: var(--nx-text-3);
}
.port-no {
  color: var(--nx-text-3);
}
.pool {
  font-size: 11px;
  color: var(--nx-text-3);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.err {
  font-size: 12px;
  color: var(--nx-alert);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.err.amber {
  color: var(--nx-audit-amber);
}
.ops {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  align-items: center;
}
.setting {
  background: var(--nx-raised);
  padding: 10px;
  border-radius: 6px;
  font-size: 12px;
  overflow: auto;
}
</style>
