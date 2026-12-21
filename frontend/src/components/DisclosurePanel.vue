<script setup lang="ts">
/**
 * 开发费披露区块（§3.6 强制常驻，v2 起；显隐由 /api/nexbea/info 的
 * dev_fee_active 旗标控制——v1 编译单元无 fee 代码、无此区块）。
 *
 * M3 现实（如实呈现，不装已接好线）：`/api/nexbea/fee/disclosure` 目前是
 * v2 stub（build_feature/dev_fee_bps/ports=[]），六要素中的来源/版本/宽限/
 * 对账两列在 M4.1 接入后自动点亮本区块；矿工自证 URL 按 §3.6-5 固定给出。
 * 审计琥珀 + 文字成对展示（brand §3.3 规范）。
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import type { FeeDisclosure } from '@/api/types'
import { API } from '@/api/config'
import { bpsText, maskAddr } from '@/utils/format'
import { copyText } from '@/utils/clipboard'

interface DisclosurePort {
  server_id?: string
  port?: number
  active_user_fee_bps?: number
  fee_wallet?: string
}

const props = defineProps<{ disclosure: FeeDisclosure | null; error: string | null }>()

const { t } = useI18n()

const devBps = computed(() => props.disclosure?.dev_fee_bps ?? null)
const ports = computed(() => (props.disclosure?.ports ?? []) as DisclosurePort[])
const feePorts = computed(() =>
  ports.value.filter((p) => typeof p.active_user_fee_bps === 'number' && p.active_user_fee_bps! > 0),
)

function verifyUrl(port?: number): string {
  const origin = location.origin
  const p = port ?? '<port>'
  return `${origin}${API.feeVerify}?wallet=<wallet>&worker=<worker>&port=${p}`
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
        dev fee = <b>{{ bpsText(devBps) }}</b>
        <em class="nx-hint">{{ t('overview.devFeeFormula') }}</em>
      </span>
    </header>

    <div v-if="error" class="nx-hint">{{ error }}</div>
    <p class="nx-sub stub">{{ t('overview.disclosureStub') }}</p>

    <div v-if="feePorts.length" class="fee-ports">
      <div v-for="p in feePorts" :key="p.server_id" class="fee-row">
        <span class="nx-mono">:{{ p.port }}</span>
        <span class="nx-amber">{{ bpsText(p.active_user_fee_bps) }}</span>
        <span :title="p.fee_wallet || ''" class="nx-mono">{{ maskAddr(p.fee_wallet) }}</span>
        <span class="verify">
          <code>{{ verifyUrl(p.port) }}</code>
          <el-button size="small" text @click="copy(verifyUrl(p.port))">{{ t('common.copy') }}</el-button>
        </span>
      </div>
    </div>
    <div v-else-if="devBps === 0 || ports.length === 0" class="zero">
      {{ t('overview.disclosureZero') }}
    </div>

    <footer class="d-foot">
      <span class="nx-hint">{{ t('overview.verifyHint') }}</span>
      <span class="verify">
        <code>{{ verifyUrl() }}</code>
        <el-button size="small" text @click="copy(verifyUrl())">{{ t('overview.verifyExample') }}</el-button>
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
