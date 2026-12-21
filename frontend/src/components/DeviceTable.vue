<script setup lang="ts">
/**
 * 设备表（§8.5 workers 方言列集，对照原版 PortInside/DeviceList.vue 1853 行核心组件
 * 的信息密度；抽水分列=§3.6 行级可见（硬约束⑤）：v1 恒 0 + 文字说明，v2 展示
 * routed/routed_accepted 对账两列。原版右键 IP 封禁/按钱包设费率通道不做——
 * 前者走 bans 面板页、后者在 v2 改为显式钱包 CRUD（§8.2 原路径 410 指路）。
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { WorkerRow } from '@/api/types'
import { delayText, hashHuman, tsText, maskAddr } from '@/utils/format'
import { copyText } from '@/utils/clipboard'

const props = defineProps<{ workers: WorkerRow[]; devFeeTrack: boolean; filter: string }>()
const { t } = useI18n()

const rows = computed(() => {
  const f = props.filter.trim().toLowerCase()
  const list = f
    ? props.workers.filter(
        (w) =>
          w.wallet.toLowerCase().includes(f) ||
          w.id.toLowerCase().includes(f) ||
          w.ua.toLowerCase().includes(f),
      )
    : props.workers.slice()
  return list.sort((a, b) => b.thh - a.thh)
})

async function copy(s: string) {
  if (await copyText(s)) ElMessage({ message: t('common.copied'), type: 'success', duration: 1500 })
}
</script>

<template>
  <el-table :data="rows" size="small" max-height="560" :empty-text="t('device.empty')">
    <el-table-column width="36">
      <template #default="{ row }">
        <span class="nx-dot" :class="row.online ? 'nx-dot--online' : 'nx-dot--offline'"></span>
      </template>
    </el-table-column>
    <el-table-column :label="t('device.wallet')" min-width="180">
      <template #default="{ row }">
        <span class="nx-mono wallet" :title="row.wallet" @click="copy(row.wallet)">{{ maskAddr(row.wallet) }}</span>
      </template>
    </el-table-column>
    <el-table-column prop="id" :label="t('device.deviceName')" min-width="120" show-overflow-tooltip>
      <template #default="{ row }"><span class="nx-mono">{{ row.id }}</span></template>
    </el-table-column>
    <el-table-column prop="ua" :label="t('device.ua')" min-width="140" show-overflow-tooltip />
    <el-table-column :label="t('device.loginAt')" width="150">
      <template #default="{ row }"><span class="nx-mono nx-hint">{{ tsText(row.wn) }}</span></template>
    </el-table-column>
    <el-table-column :label="t('device.delay')" width="80" align="right">
      <template #default="{ row }"><span class="nx-mono">{{ delayText(row.delay) }}</span></template>
    </el-table-column>
    <el-table-column :label="t('device.hash')" width="110" align="right">
      <template #default="{ row }"><span class="nx-mono">{{ hashHuman(row.thh).text }}</span></template>
    </el-table-column>
    <el-table-column :label="t('device.valid')" width="90" align="right">
      <template #default="{ row }"><span class="nx-mono ok">{{ row.succ }}</span></template>
    </el-table-column>
    <el-table-column width="90" align="right">
      <template #header>
        <el-tooltip :content="t('device.failTip')" placement="top">
          <span>{{ t('device.invalid') }}</span>
        </el-tooltip>
      </template>
      <template #default="{ row }">
        <span class="nx-mono" :class="{ alert: row.fail > 0 }">{{ row.fail }}</span>
      </template>
    </el-table-column>
    <el-table-column :label="t('device.invalidHash')" width="110" align="right">
      <template #default="{ row }"><span class="nx-mono">{{ hashHuman(row.f).text }}</span></template>
    </el-table-column>
    <el-table-column width="110" align="right">
      <template #header>
        <el-tooltip :content="devFeeTrack ? t('device.routedTip') : t('device.v1Zero')" placement="top">
          <span :class="{ nx_amber_head: devFeeTrack }">{{ t('device.routed') }}</span>
        </el-tooltip>
      </template>
      <template #default="{ row }">
        <span class="nx-mono" :class="devFeeTrack && row.nexbea_routed_user + row.nexbea_routed_dev > 0 ? 'nx-amber' : 'dim'">
          {{ row.nexbea_routed_user + row.nexbea_routed_dev }}
          <em v-if="devFeeTrack">/{{ row.nexbea_routed_accepted }}</em>
        </span>
      </template>
    </el-table-column>
  </el-table>
</template>

<style scoped>
.wallet {
  cursor: pointer;
}
.ok {
  color: var(--nx-online);
}
.alert {
  color: var(--nx-alert);
}
.dim {
  color: var(--nx-text-3);
}
em {
  font-style: normal;
  color: var(--nx-text-3);
}
.nx_amber_head {
  color: var(--nx-audit-amber);
}
</style>
