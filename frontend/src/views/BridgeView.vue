<script setup lang="ts">
/**
 * 桥状态页（§5.6/M4.8；mode=bridge 时可见）：出站隧道态/RTT、在途缓冲水位、
 * per-端口连接数、拒绝/丢弃计数 + 端口↔币种映射编辑（PUT 落 bridge.toml
 * 并热重启监听）。5s 轮询=面板可见性承诺（硬约束⑤）。
 */
import { onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { BridgeStatus } from '@/api/types'

const { t } = useI18n()
const st = ref<BridgeStatus | null>(null)
const err = ref('')
const rows = ref<{ listen: string; coin: string }[]>([])
const dirty = ref(false)
const busy = ref(false)
let timer: number | undefined

async function load() {
  try {
    const { data } = await http.get<BridgeStatus>(API.bridgeStatus!)
    st.value = data
    if (!dirty.value) rows.value = (data.map ?? []).map((m) => ({ ...m }))
    err.value = ''
  } catch (e) {
    err.value = errText(e)
  }
}
async function save() {
  busy.value = true
  try {
    const { data } = await http.put<{ listening: string[] }>(API.bridgeMap!, {
      map: rows.value.filter((r) => r.listen.trim() !== ''),
    })
    ElMessage({ message: `OK → ${data.listening.join(', ')}`, type: 'success', duration: 2500 })
    dirty.value = false
    await load()
  } catch (e) {
    err.value = errText(e)
  } finally {
    busy.value = false
  }
}
function addRow() {
  rows.value.push({ listen: '0.0.0.0:', coin: '' })
  dirty.value = true
}
function mark() {
  dirty.value = true
}
onMounted(() => {
  void load()
  timer = window.setInterval(() => void load(), 5000)
})
onUnmounted(() => {
  if (timer) window.clearInterval(timer)
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('bridge.title') }}</h3>
    <el-alert v-if="err" type="error" :closable="false" class="errline">{{ err }}</el-alert>

    <section v-if="st" class="nx-card sec">
      <div class="grid">
        <div>
          <b>{{ t('bridge.tunnel') }}</b>
          <p class="nx-mono">{{ st.tunnel.uplink_state }} · RTT {{ st.tunnel.rtt_ms }}ms</p>
          <p class="nx-hint">{{ t('bridge.retry') }} {{ st.tunnel.next_retry_in_ms }}ms · fail×{{ st.tunnel.backoff_failures }}</p>
        </div>
        <div>
          <b>{{ t('bridge.inflight') }}</b>
          <p class="nx-mono">{{ st.inflight.buffered }}/{{ st.inflight.cap }}</p>
          <p class="nx-hint">drop-full {{ st.inflight.dropped_full }} · stale {{ st.inflight.dropped_stale }} · peak {{ st.inflight.peak }}</p>
        </div>
        <div>
          <b>{{ t('bridge.conns') }}</b>
          <p class="nx-mono">{{ st.lan_conns }} (peak {{ st.lan_conns_peak }})</p>
          <p class="nx-hint">{{ t('bridge.rejected') }} max×{{ st.rejected_max }} · offline×{{ st.rejected_offline }} · nonsubmit×{{ st.dropped_nonsubmit_offline }}</p>
        </div>
        <div>
          <b>{{ t('bridge.upstream') }}</b>
          <p class="nx-mono">{{ st.upstream_host_masked }}</p>
          <p class="nx-hint">beacon={{ st.enable_beacon }} · max_miners={{ st.max_miners }}</p>
        </div>
      </div>
      <div v-if="Object.keys(st.per_port).length" class="row mt">
        <el-tag v-for="(n, port) in st.per_port" :key="port" size="small" effect="plain" class="nx-mono">
          :{{ port }} → {{ n }}
        </el-tag>
      </div>
    </section>

    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('bridge.map') }}</b>
        <el-button size="small" @click="addRow">{{ t('bridge.addRow') }}</el-button>
        <el-button class="sw" size="small" type="primary" :loading="busy" :disabled="!dirty" @click="save">
          {{ t('bridge.save') }}
        </el-button>
      </div>
      <p class="nx-hint">{{ t('bridge.hint') }}</p>
      <el-table :data="rows" size="small" class="mtable">
        <el-table-column :label="t('bridge.listen')">
          <template #default="{ row }">
            <el-input v-model="row.listen" size="small" placeholder="0.0.0.0:8008" @input="mark" />
          </template>
        </el-table-column>
        <el-table-column :label="t('bridge.coin')" width="180">
          <template #default="{ row }">
            <el-input v-model="row.coin" size="small" placeholder="ETH / 空=后缀自识别" @input="mark" />
          </template>
        </el-table-column>
        <el-table-column width="80">
          <template #default="{ $index }">
            <el-button size="small" text type="danger" @click="rows.splice($index, 1); mark()">×</el-button>
          </template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.sec {
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 12px;
}
.row {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.sw {
  margin-left: auto;
}
.errline {
  margin-bottom: 8px;
}
.mt {
  margin-top: 6px;
}
.mtable {
  max-width: 760px;
}
</style>
