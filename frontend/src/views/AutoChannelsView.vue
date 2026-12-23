<script setup lang="ts">
/**
 * 自动通道页（§5：币种推断唯一优先级表 + 打分调度；§8.3 auto 组=platform 门控）。
 * M3 现实：/api/nexbea/auto/* 实装于 M4.4 —— 路由守卫保证仅 platform 构建可见本页；
 * 接口未实装时表格空态 + 如实注记（不伪造路由行）。
 * “币种推断记录”=审计事件流按 §7.6 事件前缀（coin_report_* / auto_*）过滤。
 */
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { AuditRow } from '@/api/types'
import { tsText } from '@/utils/format'

const { t } = useI18n()

/** 调度表行（§5.3；接口 M4.4 实装，此处为响应形状注记，字段如实可缺省） */
interface AutoRouteRow {
  listener?: string
  coin?: string
  pool?: string
  score?: number
}
const routes = ref<AutoRouteRow[]>([])
const routesError = ref<string | null>(null)
const status = ref<Record<string, unknown> | null>(null)
const inference = ref<AuditRow[]>([])
const inferenceError = ref<string | null>(null)

onMounted(async () => {
  // 调度表（§5.3）
  try {
    const { data } = await http.get<AutoRouteRow[]>(API.autoRoutes!, { skipAuthRedirect: true })
    routes.value = Array.isArray(data) ? data : []
  } catch (e) {
    routesError.value = errText(e)
  }
  // 通道状态（§8.3 auto/status：会话数/币种分布/丢弃计数/握手拒绝计数）
  try {
    const { data } = await http.get<Record<string, unknown>>(API.autoStatus!, { skipAuthRedirect: true })
    status.value = data
  } catch {
    status.value = null
  }
  // 币种推断记录：审计面过滤（coin_report_pending 上报=§5.2 “表外”路径的可见痕迹；
  // auto_failover=切换事实；均为已实装的审计查询，不依赖 M4.4）
  try {
    const { data } = await http.get<AuditRow[]>(API.securityAudit, {
      params: { limit: 200 },
      skipAuthRedirect: true,
    })
    inference.value = (data || []).filter(
      (r) => r.event_type.startsWith('coin_report') || r.event_type.startsWith('auto_'),
    )
  } catch (e) {
    inferenceError.value = errText(e)
  }
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('auto.title') }}</h3>

    <section class="nx-card sec">
      <div class="sec-head">
        <b>{{ t('auto.status') }}</b>
        <span class="nx-hint">{{ t('auto.routesNote') }}</span>
      </div>
      <pre v-if="status" class="nx-mono pre">{{ JSON.stringify(status, null, 2) }}</pre>
      <p v-else class="nx-hint">{{ t('auto.gated') }}</p>
    </section>

    <section class="nx-card sec">
      <div class="sec-head"><b>{{ t('auto.routes') }}</b></div>
      <el-alert v-if="routesError" type="info" :closable="false" class="note">{{ routesError }}</el-alert>
      <el-table :data="routes" size="small" :empty-text="t('common.empty')">
        <el-table-column prop="listener" label="listener" min-width="140" />
        <el-table-column prop="coin" label="coin" width="90" />
        <el-table-column prop="pool" label="pool" min-width="180" />
        <el-table-column prop="score" label="score" width="90" />
      </el-table>
    </section>

    <section class="nx-card sec">
      <div class="sec-head">
        <b>{{ t('auto.inference') }}</b>
        <span class="nx-hint">{{ t('auto.inferenceNote') }}</span>
      </div>
      <el-alert v-if="inferenceError" type="info" :closable="false" class="note">{{ inferenceError }}</el-alert>
      <el-table :data="inference" size="small" :empty-text="t('common.empty')">
        <el-table-column :label="t('common.time')" width="150">
          <template #default="{ row }"><span class="nx-mono nx-hint">{{ tsText(row.ts_ms) }}</span></template>
        </el-table-column>
        <el-table-column prop="event_type" :label="t('audit.event')" width="190" />
        <el-table-column prop="reason" :label="t('audit.reason')" min-width="200" show-overflow-tooltip />
        <el-table-column prop="target_id" label="target" min-width="140" show-overflow-tooltip />
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.sec {
  padding: 12px 16px;
}
.sec-head {
  display: flex;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}
.pre {
  background: var(--nx-raised);
  padding: 10px;
  border-radius: 6px;
  font-size: 12px;
  overflow: auto;
}
.note {
  margin-bottom: 8px;
}
</style>
