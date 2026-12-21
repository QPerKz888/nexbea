<script setup lang="ts">
/**
 * 端口编辑弹窗（对照原版 SetPortModel，docs §A5：主备池/协议/连接上限/连接模式）。
 * 刻意**不含**任何钱包改派入口：pattern/replace/proxy_addr/proxy_device 四列在
 * V5 已删、后端也不接受（蓝本 §10 红线）；mode=2（矿池统一钱包）与 protocol=2（RMS）、
 * et_mode=1（KENC）在表单层面就不出现，后端对应 400 兜底。
 */
import { reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { PortRow } from '@/stores/port'
import { usePortStore } from '@/stores/port'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'

const visible = defineModel<boolean>({ required: true })
const props = defineProps<{ row: PortRow | null }>()

const { t } = useI18n()
const port = usePortStore()
const busy = ref(false)

const form = reactive({
  port: 0 as number,
  name: '',
  currency: '',
  protocol: 0,
  limit_connections: 20000,
  pool_address: '',
  connect_mode: 0,
  pool_address2: '',
  connect_mode2: 0,
  mode: 0,
})

watch(visible, (open) => {
  if (!open) return
  const r = props.row
  form.port = r?.port ?? 0
  form.name = r?.name ?? ''
  form.currency = r?.currency ?? ''
  form.protocol = r?.protocol === 1 ? 1 : 0
  form.limit_connections = r?.limit_connections ?? 20000
  form.pool_address = r?.pool_address ?? ''
  form.connect_mode = r?.connect_mode ?? 0
  form.pool_address2 = r?.pool_address2 ?? ''
  form.connect_mode2 = r?.connect_mode2 ?? 0
  form.mode = r?.mode ?? 0
})

const isEdit = () => !!props.row
const protocolLocked = () => !!props.row // 编辑态协议不可改（改协议需停止+专用裁决面）
const tunnelRow = () => props.row?.protocol === 3

async function save() {
  if (!form.pool_address.trim() && !isEdit()) {
    ElMessage({ message: `${t('port.primary')} —`, type: 'warning', duration: 1600 })
    return
  }
  busy.value = true
  try {
    if (isEdit() && props.row) {
      await http.put(API.port(props.row.id), {
        port: form.port || null,
        name: form.name || null,
        currency: form.currency || null,
        limit_connections: form.limit_connections,
        pool_address: form.pool_address || null,
        connect_mode: form.connect_mode,
        pool_address2: form.pool_address2 || null,
        connect_mode2: form.connect_mode2,
        mode: form.mode,
      })
      ElMessage({ message: t('port.updated'), type: 'success', duration: 1600 })
    } else {
      await http.post(API.portNew, {
        port: form.port,
        name: form.name || null,
        currency: form.currency || null,
        protocol: form.protocol,
        limit_connections: form.limit_connections,
        pool_address: form.pool_address,
        connect_mode: form.connect_mode,
        pool_address2: form.pool_address2 || null,
        connect_mode2: form.connect_mode2,
        mode: form.mode,
      })
      ElMessage({ message: t('port.created'), type: 'success', duration: 1600 })
    }
    visible.value = false
    await port.updatePorts()
  } catch (e) {
    // 400「stop the port before changing port/protocol」等后端裁决直显（§8.1 裸文本）
    ElMessage({ message: errText(e), type: 'error', duration: 3200 })
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <el-dialog v-model="visible" :title="isEdit() ? t('port.editTitle') : t('port.editNew')" width="560px">
    <el-form label-width="120px" label-position="left">
      <el-form-item :label="t('port.portNo')">
        <el-input-number v-model="form.port" :min="1" :max="65535" :disabled="tunnelRow()" />
        <span class="nx-hint hint">{{ t('port.portHint') }}</span>
      </el-form-item>
      <el-form-item :label="t('port.label')">
        <el-input v-model="form.name" maxlength="64" />
      </el-form-item>
      <el-form-item :label="t('port.currency')">
        <el-input v-model="form.currency" maxlength="32" placeholder="ETC / KAS / …" />
      </el-form-item>
      <el-form-item :label="t('port.protocol')">
        <el-radio-group v-model="form.protocol" :disabled="protocolLocked()">
          <el-radio :value="0">{{ t('port.tcp') }}</el-radio>
          <el-radio :value="1">{{ t('port.ssl') }}</el-radio>
          <el-radio v-if="tunnelRow()" :value="3" disabled>{{ t('port.tunnel') }}</el-radio>
        </el-radio-group>
        <span v-if="tunnelRow()" class="nx-hint hint">{{ t('port.tunnelNote') }}</span>
      </el-form-item>
      <el-form-item :label="t('port.limit')">
        <el-input-number v-model="form.limit_connections" :min="1" :max="1000000" :step="1000" />
      </el-form-item>
      <el-form-item :label="t('port.mode')">
        <el-radio-group v-model="form.mode">
          <el-radio :value="0">{{ t('port.modeEff') }}</el-radio>
          <el-radio :value="1">{{ t('port.modeCom') }}</el-radio>
        </el-radio-group>
      </el-form-item>
      <el-divider>①</el-divider>
      <el-form-item :label="t('port.primary')">
        <el-input v-model="form.pool_address" class="mono" placeholder="etc.f2pool.com:8008 / stratum+tcp://host:port" />
        <el-radio-group v-model="form.connect_mode" size="small" class="mode">
          <el-radio-button :value="0">{{ t('port.chainTcp') }}</el-radio-button>
          <el-radio-button :value="1">{{ t('port.chainSsl') }}</el-radio-button>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="t('port.backup')">
        <el-input v-model="form.pool_address2" class="mono" placeholder="etc-asia.f2pool.com:8008" />
        <el-radio-group v-model="form.connect_mode2" size="small" class="mode">
          <el-radio-button :value="0">{{ t('port.chainTcp') }}</el-radio-button>
          <el-radio-button :value="1">{{ t('port.chainSsl') }}</el-radio-button>
        </el-radio-group>
        <span class="nx-hint hint">{{ t('port.failoverHint') }}</span>
      </el-form-item>
    </el-form>
    <div class="redline">{{ t('port.noRedlineTitle') }}：{{ t('port.noRedline') }}</div>
    <template #footer>
      <el-button @click="visible = false">{{ t('common.cancel') }}</el-button>
      <el-button type="primary" :loading="busy" @click="save">{{ t('common.save') }}</el-button>
    </template>
  </el-dialog>
</template>

<style scoped>
.hint {
  margin-left: 10px;
}
.mono :deep(input) {
  font-family: var(--nx-mono);
}
.mode {
  margin-top: 6px;
}
.redline {
  font-size: 12px;
  color: var(--nx-text-2);
  background: var(--nx-raised);
  border: 1px solid var(--nx-hairline);
  border-radius: 6px;
  padding: 8px 10px;
}
</style>
