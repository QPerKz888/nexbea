<script setup lang="ts">
/**
 * 钱包表（只读观测，§8.2「v1 只读」/§2.3 兼容契约：fee_bps 字段在 v1 亦输出
 * 观测值但不参与任何路由）。费率>0 行用审计琥珀+文字成对展示（brand §3.3）；
 * 迁移遗留行（V6 note=migrated_from_ratio）明示“导入不自动恢复抽水”。
 */
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { WalletWire } from '@/api/types'
import { bpsText, maskAddr, rfcCut } from '@/utils/format'
import { copyText } from '@/utils/clipboard'

const props = defineProps<{ wallets: WalletWire[]; devFeeTrack: boolean }>()
const { t } = useI18n()

async function copy(a: string) {
  if (await copyText(a)) ElMessage({ message: t('common.copied'), type: 'success', duration: 1500 })
}
</script>

<template>
  <el-table :data="props.wallets" size="small" :empty-text="t('wallet.empty')">
    <el-table-column :label="t('wallet.addr')" min-width="180">
      <template #default="{ row }">
        <span class="nx-mono addr" :title="row.addr" @click="copy(row.addr)">{{ maskAddr(row.addr) }}</span>
      </template>
    </el-table-column>
    <el-table-column prop="device" :label="t('wallet.device')" width="110" show-overflow-tooltip />
    <el-table-column prop="pool_address" :label="t('wallet.pool')" min-width="160" show-overflow-tooltip />
    <el-table-column :label="t('wallet.feeBps')" width="150">
      <template #default="{ row }">
        <span v-if="row.fee_bps > 0" class="nx-amber nx-mono fee">{{ bpsText(row.fee_bps) }}</span>
        <span v-else class="nx-mono">0 bps</span>
      </template>
    </el-table-column>
    <el-table-column :label="t('wallet.enabled')" width="90">
      <template #default="{ row }">
        <el-tag :type="row.enabled ? 'warning' : 'info'" size="small" effect="plain">
          {{ row.enabled ? 1 : 0 }}
        </el-tag>
      </template>
    </el-table-column>
    <el-table-column :label="t('wallet.note')" min-width="170">
      <template #default="{ row }">
        <el-tooltip v-if="row.note === 'migrated_from_ratio'" :content="t('wallet.legacy')" placement="top">
          <el-tag size="small" type="warning" effect="plain">migrated_from_ratio</el-tag>
        </el-tooltip>
        <span v-else class="nx-hint">{{ row.note || '—' }}</span>
      </template>
    </el-table-column>
    <el-table-column :label="t('common.updated')" width="150">
      <template #default="{ row }"><span class="nx-hint nx-mono">{{ rfcCut(row.updated_at) }}</span></template>
    </el-table-column>
  </el-table>
  <p v-if="!devFeeTrack && wallets.length" class="nx-hint v1note">{{ t('wallet.v1Readonly') }}</p>
</template>

<style scoped>
.addr {
  cursor: pointer;
}
.fee {
  font-weight: 600;
}
.v1note {
  margin: 4px 0 0;
}
</style>
