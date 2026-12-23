<script setup lang="ts">
/**
 * 开发费披露区块（§3.6 强制常驻，v2 起；显隐由 /api/nexbea/info 的
 * dev_fee_active 旗标控制——v1 编译单元无 fee 代码、无此区块）。
 *
 * F2（安全审查）修复：字段读取以**后端实际契约**为单点
 * （`fee/disclosure.rs::disclosure_payload`）——此前读的是 M3 stub 时代的
 * `dev_fee_bps`/`ports[].active_user_fee_bps`/字符串 `fee_wallet`，与 v4
 * 后端输出的 `ports[].user_fee_bps`/`dev_fee.effective_bps`/对象 `fee_wallet`
 * 全部错位 ⇒ feePorts 恒空、六要素对操作者不可见、零态文案对已抽水端口
 * 构成误导。现在：抽水端口行 + 来源/版本/宽限/对账两列/少收异常态/
 * 自证 URL 全量渲染（§3.6「缺一不可」）；零态仅在**无任何生效费率端口**
 * 时出现。审计琥珀样式按 brand.md（硬约束⑥）。
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { DisclosurePort, FeeDisclosure } from '@/api/types'
import { API } from '@/api/config'
import { bpsText, tsText } from '@/utils/format'
import { copyText } from '@/utils/clipboard'

const props = defineProps<{ disclosure: FeeDisclosure | null; error: string | null }>()

const { t } = useI18n()

const ports = computed<DisclosurePort[]>(() => props.disclosure?.ports ?? [])
/** 抽水端口=INV-1 生效行存在（user_fee_bps>0）；六要素按端口逐行展示 */
const feePorts = computed(() => ports.value.filter((p) => p.user_fee_bps > 0))
const anyDevActive = computed(() =>
  (props.disclosure?.coins ?? []).some((c) => c.effective_bps > 0),
)
const manualPause = computed(() => props.disclosure?.manual_dev_pause === true)
const zeroState = computed(
  () => !props.disclosure || (feePorts.value.length === 0 && !anyDevActive.value),
)

function verifyUrl(example: string): string {
  return location.origin + example
}
function globalVerifyUrl(): string {
  return `${location.origin}${API.feeVerify}?wallet=<wallet>&worker=<worker>&port=<port>`
}
function graceText(ms: number): string {
  if (ms <= 0) return '—'
  const h = Math.floor(ms / 3_600_000)
  const m = Math.floor((ms % 3_600_000) / 60_000)
  return `${h}h ${m}m`
}

async function copy(url: string) {
  if (await copyText(url)) ElMessage({ message: t('common.copied'), type: 'success', duration: 1500 })
}
</script>

<template>
  <section class="nx-amber-block disclosure">
    <header class="d-head">
      <span class="nx-amber d-title">⛁ {{ t('overview.disclosureTitle') }}</span>
      <span class="nx-mono d-dev">
        {{ props.disclosure?.instance || '—' }}
        <em class="nx-hint">{{ t('overview.devFeeFormula') }}</em>
      </span>
      <span v-if="manualPause" class="nx-amber d-pause">⏸ {{ t('overview.dPauseManual') }}</span>
    </header>

    <div v-if="error" class="nx-hint">{{ error }}</div>
    <p v-if="disclosure?.note" class="nx-sub d-note">{{ disclosure.note }}</p>

    <!-- 逐端口六要素（§3.6：用户抽水/去向、开发费生效值+来源+版本+宽限、
         对账两列、少收/异常态、自证 URL） -->
    <div v-if="feePorts.length" class="fee-ports">
      <div v-for="p in feePorts" :key="p.server_id" class="fee-block">
        <div class="fee-row">
          <span class="nx-mono port-tag">:{{ p.port }}</span>
          <span v-if="p.currency" class="nx-hint">{{ p.currency }}</span>
          <span class="nx-amber">{{ t('overview.dUserFee') }} {{ bpsText(p.user_fee_bps) }}</span>
          <span v-if="p.fee_wallet" class="nx-mono" :title="p.fee_wallet.full">
            {{ t('overview.dWallet') }} {{ p.fee_wallet.masked }}
          </span>
          <span v-if="p.multiple_fee_rows > 0" class="nx-amber warn">
            ⚠ {{ t('overview.dMulti') }}
          </span>
        </div>
        <div class="fee-row sub">
          <span class="nx-amber">{{ t('overview.dDevFee') }} {{ bpsText(p.dev_fee.effective_bps) }}</span>
          <span class="nx-hint">
            {{ p.dev_fee.state }} · {{ p.dev_fee.source }} · v{{ p.dev_fee.version }}
          </span>
          <span class="nx-hint">
            {{ t('overview.dGrace') }} {{ graceText(p.dev_fee.grace_remaining_ms) }}
            · @{{ tsText(p.dev_fee.fetched_at_ms) }}
          </span>
          <span v-if="p.dev_fee.platform_wallet" class="nx-mono" :title="p.dev_fee.platform_wallet.full">
            → {{ p.dev_fee.platform_wallet.masked }}{{ p.dev_fee.worker_suffix }}
          </span>
          <span v-if="p.dev_fee.clamped" class="nx-amber warn">⚠ {{ t('overview.dClamp') }}</span>
        </div>
        <div class="fee-row sub">
          <span class="nx-hint">{{ t('overview.dRecon') }}</span>
          <span class="nx-mono">routed {{ p.routed_user }}/{{ p.routed_dev }} · accepted {{ p.routed_accepted }}</span>
          <span class="verify">
            <code>{{ verifyUrl(p.verify_url_example) }}</code>
            <el-button size="small" text @click="copy(verifyUrl(p.verify_url_example))">{{ t('common.copy') }}</el-button>
          </span>
        </div>
      </div>
    </div>
    <div v-else-if="zeroState" class="zero">{{ t('overview.disclosureZero') }}</div>

    <footer class="d-foot">
      <span class="nx-hint">{{ t('overview.verifyHint') }}</span>
      <span v-if="disclosure" class="nx-mono foot-stats">
        {{ t('overview.dRepay') }} {{ disclosure.repay.pending_units }}u(≈{{ disclosure.repay.approx_shares_at_10bps }}s)
        · {{ t('overview.dUnbanked') }} {{ disclosure.unbanked.paused_units }}/{{ disclosure.unbanked.capped_units }}
      </span>
      <span class="verify">
        <code>{{ globalVerifyUrl() }}</code>
        <el-button size="small" text @click="copy(globalVerifyUrl())">{{ t('overview.verifyExample') }}</el-button>
      </span>
    </footer>
  </section>
</template>

<style scoped>
.disclosure {
  padding: 12px 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.d-head {
  display: flex;
  align-items: baseline;
  gap: 16px;
  flex-wrap: wrap;
}
.d-title {
  font-weight: 600;
  font-size: 15px;
}
.d-dev {
  color: var(--nx-text-2);
  font-size: 13px;
}
.d-dev b {
  color: var(--nx-audit-amber);
  font-weight: 600;
}
.d-dev em {
  font-style: normal;
}
.stub {
  margin: 0;
}
.fee-ports {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.fee-row {
  display: flex;
  gap: 12px;
  align-items: center;
  font-size: 13px;
  flex-wrap: wrap;
}
.fee-block {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 6px 0;
  border-top: 1px dashed rgba(242, 163, 60, 0.2);
}
.fee-row.sub {
  font-size: 12px;
}
.port-tag {
  color: var(--nx-text-2);
  font-weight: 600;
}
.warn {
  font-weight: 600;
}
.d-pause {
  font-weight: 600;
}
.d-note {
  margin: 0;
  color: var(--nx-text-2);
}
.foot-stats {
  font-size: 11px;
  color: var(--nx-text-2);
}
.verify {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-width: 0;
}
.verify code {
  font-family: var(--nx-mono);
  font-size: 11px;
  color: var(--nx-text-2);
  background: var(--nx-raised);
  padding: 2px 6px;
  border-radius: 4px;
  overflow-wrap: anywhere;
}
.zero {
  color: var(--nx-text-2);
  font-size: 13px;
}
.d-foot {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  border-top: 1px solid rgba(242, 163, 60, 0.25);
  padding-top: 8px;
}
</style>
