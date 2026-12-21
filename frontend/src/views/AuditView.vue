<script setup lang="ts">
/**
 * 审计日志页（§8.3 security/audit：游标分页 + 筛选 + 流式 CSV 导出；§7.6 规范：
 * redact 后的 diff、severity 分级、180 天保留）。附爆破痕迹（login-attempts）与
 * 封禁管理（bans CRUD，写操作审计 ban_add/ban_remove——影响连接的行为必留痕）。
 */
import { onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { AuditRow, BanRow, LoginAttempt } from '@/api/types'
import { countdownText, tsText } from '@/utils/format'

const { t } = useI18n()
const tab = ref('audit')

// —————————————————————————— 审计事件 ——————————————————————————
const rows = ref<AuditRow[]>([])
const total = ref(0)
const loading = ref(false)
const exhausted = ref(false)
const filters = reactive({
  range: null as [Date, Date] | null,
  event: '',
  actor: '',
  severity: '',
})

function baseParams(): Record<string, string | number> {
  const p: Record<string, string | number> = { limit: 100 }
  if (filters.range) {
    p.from = filters.range[0].getTime()
    p.to = filters.range[1].getTime()
  }
  if (filters.event) p.event = filters.event
  if (filters.actor) p.actor = filters.actor
  if (filters.severity) p.severity = filters.severity
  return p
}

async function loadFirst() {
  loading.value = true
  try {
    const res = await http.get<AuditRow[]>(API.securityAudit, {
      params: { ...baseParams(), before: Number.MAX_SAFE_INTEGER },
      skipAuthRedirect: true,
    })
    rows.value = res.data
    total.value = Number(res.headers['x-total-count'] ?? res.data.length)
    exhausted.value = res.data.length === 0
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  } finally {
    loading.value = false
  }
}

async function loadOlder() {
  const last = rows.value[rows.value.length - 1]
  if (!last) return
  loading.value = true
  try {
    const { data } = await http.get<AuditRow[]>(API.securityAudit, {
      params: { ...baseParams(), before: last.id },
      skipAuthRedirect: true,
    })
    if (!data.length) exhausted.value = true
    else rows.value = rows.value.concat(data)
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  } finally {
    loading.value = false
  }
}

async function exportCsv() {
  try {
    const res = await http.get<Blob>(API.securityAuditExport, {
      params: baseParams(),
      responseType: 'blob',
      skipAuthRedirect: true,
    })
    const dispo = String(res.headers['content-disposition'] || '')
    const m = /filename="?([^";]+)"?/.exec(dispo)
    const a = document.createElement('a')
    a.href = URL.createObjectURL(res.data)
    a.download = m ? m[1] : 'nexbea-audit.csv'
    a.click()
    URL.revokeObjectURL(a.href)
    ElMessage({ message: t('audit.exported'), type: 'success', duration: 2000 })
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  }
}

// —————————————————————————— 爆破痕迹 ——————————————————————————
const attempts = ref<LoginAttempt[]>([])
const attemptsErr = ref<string | null>(null)

async function loadAttempts() {
  try {
    const { data } = await http.get<LoginAttempt[]>(API.securityLoginAttempts, {
      params: { from: Date.now() - 24 * 3600 * 1000, limit: 500 },
      skipAuthRedirect: true,
    })
    attempts.value = data
    attemptsErr.value = null
  } catch (e) {
    attemptsErr.value = errText(e)
  }
}

// —————————————————————————— 封禁管理 ——————————————————————————
const bans = ref<BanRow[]>([])
const banForm = reactive({ ip: '', minutes: 60, reason: 'manual' })
const banBusy = ref(false)

async function loadBans() {
  try {
    const { data } = await http.get<BanRow[]>(API.securityBans, { skipAuthRedirect: true })
    bans.value = data
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  }
}

async function addBan() {
  banBusy.value = true
  try {
    await http.post(API.securityBans, { ...banForm })
    ElMessage({ message: t('audit.banAdded'), type: 'success', duration: 2000 })
    await loadBans()
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  } finally {
    banBusy.value = false
  }
}

async function unban(id: number) {
  try {
    await http.delete(API.securityBan(id))
    ElMessage({ message: t('audit.banRemoved'), type: 'success', duration: 2000 })
    await loadBans()
  } catch (e) {
    ElMessage({ message: errText(e), type: 'error', duration: 3000 })
  }
}

function banExpiry(row: BanRow): string {
  if (!row.expires_at_ms) return '∞'
  const left = row.expires_at_ms - Date.now()
  return left > 0 ? `${countdownText(left / 1000)}` : '—'
}

// 惰性标签页：首次切入才拉数据（爆破痕迹/封禁表不白拉）
const loaded = reactive<Record<string, boolean>>({ audit: false })
watch(tab, (v) => {
  if (loaded[v]) return
  loaded[v] = true
  if (v === 'attempts') void loadAttempts()
  if (v === 'bans') void loadBans()
})

onMounted(() => {
  loaded.audit = true
  void loadFirst()
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('audit.title') }}</h3>
    <el-tabs v-model="tab" class="tabs">
      <el-tab-pane name="audit" :label="t('audit.tabAudit')">
        <div class="filters">
          <el-date-picker
            v-model="filters.range"
            type="datetimerange"
            size="small"
            :start-placeholder="t('common.from')"
            :end-placeholder="t('common.to')"
            class="range"
          />
          <el-input v-model="filters.event" size="small" :placeholder="t('audit.filterEventPlaceholder')" clearable class="f-in" />
          <el-input v-model="filters.actor" size="small" :placeholder="t('audit.actor')" clearable class="f-in" />
          <el-select v-model="filters.severity" size="small" :placeholder="t('audit.severity')" clearable class="f-sel">
            <el-option label="low" value="low" />
            <el-option label="medium" value="medium" />
            <el-option label="high" value="high" />
            <el-option label="critical" value="critical" />
          </el-select>
          <el-button size="small" type="primary" @click="loadFirst">{{ t('common.search') }}</el-button>
          <el-button size="small" @click="exportCsv">CSV ⤓</el-button>
          <span class="nx-hint nx-mono">{{ t('audit.total', { n: total }) }}</span>
        </div>
        <p class="nx-hint">{{ t('audit.exportTip') }}</p>

        <el-table :data="rows" size="small" max-height="calc(100vh - 330px)" :loading="loading">
          <el-table-column type="expand">
            <template #default="{ row }">
              <div class="diff">
                <div><span class="nx-hint">diff_before</span><pre class="nx-mono">{{ row.diff_before || '—' }}</pre></div>
                <div><span class="nx-hint">diff_after</span><pre class="nx-mono">{{ row.diff_after || '—' }}</pre></div>
                <div class="nx-hint">interaction={{ row.interaction_id }} · http={{ row.http_status ?? '—' }} · build={{ row.build_feature }}</div>
              </div>
            </template>
          </el-table-column>
          <el-table-column :label="t('audit.eventId')" prop="id" width="70" />
          <el-table-column :label="t('common.time')" width="150">
            <template #default="{ row }"><span class="nx-mono nx-hint">{{ tsText(row.ts_ms) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('audit.event')" prop="event_type" min-width="170" show-overflow-tooltip />
          <el-table-column :label="t('audit.result')" width="80">
            <template #default="{ row }">
              <el-tag size="small" effect="plain" :type="row.result === 'success' ? 'success' : row.result === 'fail' ? 'danger' : 'warning'">
                {{ row.result }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('audit.severity')" width="86">
            <template #default="{ row }">
              <span :class="['sev', row.severity]">{{ row.severity }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('audit.actor')" prop="actor_name" min-width="110" show-overflow-tooltip />
          <el-table-column :label="t('audit.sourceIp')" prop="source_ip" width="120" />
          <el-table-column :label="t('audit.reason')" prop="reason" min-width="150" show-overflow-tooltip />
        </el-table>
        <div class="more">
          <el-button v-if="!exhausted" size="small" :loading="loading" @click="loadOlder">↑ {{ t('audit.loadOlder') }}</el-button>
          <el-button size="small" @click="loadFirst">{{ t('audit.loadNewest') }}</el-button>
        </div>
      </el-tab-pane>

      <el-tab-pane name="attempts" :label="t('audit.tabAttempts')">
        <p class="nx-hint">{{ t('audit.attemptsNote') }}（24h）</p>
        <div class="more"><el-button size="small" @click="loadAttempts">{{ t('common.refresh') }}</el-button></div>
        <el-alert v-if="attemptsErr" type="error" :closable="false">{{ attemptsErr }}</el-alert>
        <el-table :data="attempts" size="small" max-height="calc(100vh - 330px)">
          <el-table-column :label="t('common.time')" width="160">
            <template #default="{ row }"><span class="nx-mono nx-hint">{{ tsText(row.ts_ms) }}</span></template>
          </el-table-column>
          <el-table-column prop="username" :label="t('login.username')" min-width="140" />
          <el-table-column prop="source_ip" :label="t('audit.sourceIp')" width="150" />
          <el-table-column prop="outcome" :label="t('audit.outcome')" width="150" />
        </el-table>
      </el-tab-pane>

      <el-tab-pane name="bans" :label="t('audit.tabBans')">
        <p class="nx-hint">{{ t('audit.bansNote') }}</p>
        <div class="ban-form">
          <el-input v-model="banForm.ip" size="small" :placeholder="t('audit.banIp')" class="f-in" />
          <el-input-number v-model="banForm.minutes" size="small" :min="0" :max="365 * 24 * 60" class="f-min" />
          <span class="nx-hint">{{ t('audit.banMinutes') }}</span>
          <el-input v-model="banForm.reason" size="small" :placeholder="t('audit.banReason')" class="f-in" />
          <el-button size="small" type="danger" :loading="banBusy" @click="addBan">{{ t('audit.banAdd') }}</el-button>
          <el-button size="small" @click="loadBans">{{ t('common.refresh') }}</el-button>
        </div>
        <el-table :data="bans" size="small" max-height="calc(100vh - 380px)">
          <el-table-column prop="id" width="60" />
          <el-table-column prop="ip" :label="t('audit.sourceIp')" width="150" />
          <el-table-column prop="reason" :label="t('audit.reason')" min-width="130" show-overflow-tooltip />
          <el-table-column prop="kind" :label="t('audit.kind')" width="80" />
          <el-table-column prop="hits" :label="t('audit.hits')" width="70" />
          <el-table-column :label="t('audit.expires')" width="100">
            <template #default="{ row }"><span class="nx-mono">{{ banExpiry(row as BanRow) }}</span></template>
          </el-table-column>
          <el-table-column :label="t('audit.activeState')" width="80">
            <template #default="{ row }">
              <el-tag size="small" :type="row.active ? 'danger' : 'info'" effect="plain">{{ row.active ? 'active' : 'off' }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column :label="t('common.actions')" width="90">
            <template #default="{ row }">
              <el-button v-if="row.active" size="small" text @click="unban(row.id)">{{ t('audit.unban') }}</el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>
    </el-tabs>
  </div>
</template>

<style scoped>
.filters {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.range {
  max-width: 340px;
}
.f-in {
  width: 170px;
}
.f-sel {
  width: 110px;
}
.f-min {
  width: 120px;
}
.ban-form {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
  margin-bottom: 10px;
}
.more {
  display: flex;
  gap: 8px;
  margin: 8px 0;
}
.diff {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 16px;
}
.diff pre {
  margin: 2px 0;
  background: var(--nx-raised);
  padding: 8px;
  border-radius: 6px;
  font-size: 11px;
  max-height: 160px;
  overflow: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.sev {
  font-size: 11px;
  font-family: var(--nx-mono);
}
.sev.high,
.sev.critical {
  color: var(--nx-alert);
}
.sev.medium {
  color: var(--nx-audit-amber);
}
.sev.low {
  color: var(--nx-text-3);
}
</style>
