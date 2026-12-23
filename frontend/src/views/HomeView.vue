<script setup lang="ts">
/**
 * 总览大盘（原版 index/chartcard 承接，docs §A5 卡片化布局；实时性=全部轮询、
 * 无推送通道——§A5 原版语义保留：updatePorts 循环）。
 * 开发费披露横幅（§3.6「登录后的总览大盘顶部横幅」）仅在 /api/nexbea/info 的
 * dev_fee_active=true（v2 编译轨道）时请求/显示——v1 构建此区块不存在（硬约束②）。
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import autoAnimate from '@formkit/auto-animate'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { usePortStore } from '@/stores/port'
import { useMetaStore } from '@/stores/meta'
import type { FeeDisclosure } from '@/api/types'
import WNumber from '@/components/WNumber.vue'
import StatLineChart from '@/components/StatLineChart.vue'
import DisclosurePanel from '@/components/DisclosurePanel.vue'
import PortCard from '@/components/PortCard.vue'
import PortEditModal from '@/components/PortEditModal.vue'
import type { PortRow } from '@/stores/port'

const { t } = useI18n()
const port = usePortStore()
const meta = useMetaStore()

// —— 轮询（5s；页面隐藏暂停，回到前台立即补一次——避免后台空转也避免回来看到旧数） ——
let timer: number | undefined
let hidden = false

const xs = ref<string[]>([])
const onlineSeries = ref<number[]>([])
const hashSeries = ref<number[]>([])
const CAP = 120

const disclosure = ref<FeeDisclosure | null>(null)
const disclosureError = ref<string | null>(null)

const editOpen = ref(false)
const editRow = ref<PortRow | null>(null)

const gridEl = ref<HTMLElement>()
const fileEl = ref<HTMLInputElement>()

const totals = computed(() => port.totals)

// 计数器名=§7.5 代码级命名（与 /api/sys/info guards 键、审计文档逐字一致；
// 不做二次翻译，避免“面板词”和“事故词”两张皮）
const GUARD_KEYS = [
  'handshake_dropped',
  'handshake_flood_ban',
  'softban',
  'conn_gate_denied',
  'accept_throttled',
  'authorize_invalid',
  'up_connect_fail',
  'up_rejected',
  'up_closed',
]

async function tick() {
  const ok = await port.updatePorts()
  if (ok) {
    const s = port.totals
    const d = new Date()
    const p = (n: number) => String(n).padStart(2, '0')
    xs.value.push(`${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`)
    onlineSeries.value.push(s.online)
    hashSeries.value.push(Math.round(s.thh))
    if (xs.value.length > CAP) {
      xs.value.shift()
      onlineSeries.value.shift()
      hashSeries.value.shift()
    }
  }
  void meta.refreshSysInfo()
}

async function loadDisclosure() {
  if (!meta.devFeeVisible) return
  try {
    const { data } = await http.get<FeeDisclosure>(API.feeDisclosure!, { skipAuthRedirect: true })
    disclosure.value = data
    disclosureError.value = null
  } catch (e) {
    disclosureError.value = errText(e)
  }
}

onMounted(async () => {
  await meta.loadInfo()
  await tick()
  void loadDisclosure()
  timer = window.setInterval(() => {
    if (!hidden) void tick()
  }, 5000)
  document.addEventListener('visibilitychange', onVis)
  if (gridEl.value) autoAnimate(gridEl.value, { duration: 240, easing: 'cubic-bezier(0.33,1,0.68,1)' })
})

onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  document.removeEventListener('visibilitychange', onVis)
})

function onVis() {
  hidden = document.hidden
  if (!hidden) void tick()
}

function openNew() {
  editRow.value = null
  editOpen.value = true
}
function openEdit(row: PortRow) {
  editRow.value = row
  editOpen.value = true
}

// —— 配置导入（§8.2 /api/ports/import：port-config.json 或 wallet-config.json 载体；
// 每 IP 5/min 限流=后端裁决，429 直显；wallet 载体导入 ratio>0 ⇒ 钳位+enabled=0，
// 导入永不自动恢复抽水 §6.2-V6——结果计数原样 toast） ——
async function onFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const f = input.files?.[0]
  input.value = ''
  if (!f) return
  try {
    const json = JSON.parse(await f.text())
    if (!Array.isArray(json)) throw new Error('expect array')
    const { data } = await http.post<Record<string, number>>(API.portsImport, json)
    ElMessage({ message: `${t('overview.importDone')}: ${JSON.stringify(data)}`, type: 'success', duration: 2500 })
    await tick()
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  }
}
</script>

<template>
  <div class="nx-page">
    <!-- 开发费披露横幅：仅 v2 轨道（flag 来自 /api/nexbea/info，任务 §M3 要求） -->
    <DisclosurePanel v-if="meta.devFeeVisible" :disclosure="disclosure" :error="disclosureError" />

    <el-alert v-if="port.error" type="error" :closable="false" show-icon>
      {{ port.error }}
      <el-button size="small" text @click="tick">{{ t('common.refresh') }}</el-button>
    </el-alert>

    <!-- 大盘统计行 -->
    <section class="stats">
      <div class="nx-card stat">
        <span class="lbl">{{ t('overview.statOnline') }}</span>
        <WNumber :value="totals.online" />
      </div>
      <div class="nx-card stat">
        <span class="lbl">{{ t('overview.statConn') }}</span>
        <WNumber :value="totals.conn" />
      </div>
      <div class="nx-card stat">
        <span class="lbl">{{ t('overview.statHash') }}</span>
        <WNumber :value="totals.thh" kind="hash" />
      </div>
      <div class="nx-card stat">
        <span class="lbl">{{ t('overview.statRunning') }}</span>
        <WNumber :value="port.running" />
        <span class="nx-hint">/{{ port.rows.length }}</span>
      </div>
    </section>

    <section class="nx-card chart-card">
      <h3 class="sec">{{ t('overview.chartTitle') }}</h3>
      <StatLineChart :xs="xs" :online="onlineSeries" :hash="hashSeries" />
    </section>

    <!-- 防护与上游计数（§7.5：防护动作可观测 + §7.5.1 上游侧结果同盘可观测） -->
    <section v-if="meta.sysinfo?.guards" class="guards nx-mono">
      <span class="glbl">{{ t('overview.guardsTitle') }}</span>
      <span v-for="k in GUARD_KEYS" :key="k" class="g">
        {{ k }} <b>{{ meta.sysinfo.guards[k] ?? 0 }}</b>
      </span>
      <span v-if="meta.info && !meta.devFeeVisible" class="g v1off">{{ t('overview.v1Zero') }}</span>
    </section>

    <section class="ports-head">
      <h3 class="sec">{{ t('nav.overview') }} — {{ t('common.port') }}</h3>
      <div class="acts">
        <input ref="fileEl" type="file" accept="application/json,.json" hidden @change="onFile" />
        <el-tooltip :content="t('overview.importTitle')" placement="top">
          <el-button size="small" @click="fileEl?.click()">{{ t('overview.importPick') }}</el-button>
        </el-tooltip>
        <el-button size="small" type="primary" @click="openNew">{{ t('overview.addPort') }}</el-button>
      </div>
    </section>

    <section ref="gridEl" class="grid">
      <PortCard v-for="row in port.rows" :key="row.id" :row="row" :dev-fee-track="meta.devFeeVisible" @edit="openEdit" />
    </section>
    <p v-if="!port.rows.length && !port.error" class="nx-hint">{{ t('common.empty') }}</p>

    <PortEditModal v-model="editOpen" :row="editRow" />
  </div>
</template>

<style scoped>
.stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(150px, 1fr));
  gap: 12px;
}
.stat {
  padding: 12px 16px;
  display: flex;
  align-items: baseline;
  gap: 10px;
}
.stat .lbl {
  font-size: 12px;
  color: var(--nx-text-2);
  flex: none;
}
.chart-card {
  padding: 12px 16px;
}
.sec {
  font-size: 13px;
  font-weight: 500;
  color: var(--nx-text-2);
  margin: 0 0 8px;
}
.guards {
  display: flex;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 11px;
  color: var(--nx-text-3);
  padding: 2px 2px;
}
.guards .glbl {
  color: var(--nx-text-2);
}
.guards b {
  color: var(--nx-text);
  font-weight: 500;
}
.guards .v1off {
  margin-left: auto;
}
.ports-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.acts {
  display: flex;
  gap: 8px;
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(268px, 1fr));
  gap: 12px;
}
</style>
