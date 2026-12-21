<script setup lang="ts">
/**
 * 设置页（任务 §M3：改密 / TLS / 防爆破参数 / 平台模式开关）。
 * 诚实原则：TLS 监听器（M4.8）与平台模式写路径（M4）未实装——本页对应控件为
 * 只读状态+原因说明，POST 面由后端如实 400 兜底（不做“保存成功但无效果”的假开关，
 * 这也与硬约束⑤“面板可见即真实”一致）。
 */
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { setToken } from '@/stores/storage'
import { useMetaStore } from '@/stores/meta'
import type { WebTlsState } from '@/api/types'

const { t } = useI18n()
const router = useRouter()
const meta = useMetaStore()

// —— 改密（§7.1/§8.2；成功=epoch+1 ⇒ 清 token 重新登录）——
const pw = reactive({ old1: '', next: '', confirm: '' })
const pwBusy = ref(false)
const pwErr = ref('')

async function changePw() {
  pwErr.value = ''
  if (pw.next !== pw.confirm) {
    pwErr.value = t('password.mismatch')
    return
  }
  pwBusy.value = true
  try {
    await http.post(API.changepassword, { old_password: pw.old1, new_password: pw.next }, { skipAuthRedirect: true, skipMustChange: true })
    ElMessage({ message: t('password.success'), type: 'success', duration: 2500 })
    setToken(null)
    meta.reset()
    router.replace('/login')
  } catch (e) {
    pwErr.value = errText(e)
  } finally {
    pwBusy.value = false
  }
}

// —— TLS 状态（只读）——
const tls = ref<WebTlsState | null>(null)

// —— 防爆破参数（只读，§7.2 单点定义的投影）——
const params = ref<Record<string, unknown> | null>(null)
const paramsError = ref<string | null>(null)

const platformMode = computed(() => meta.info?.mode === 'platform')

onMounted(async () => {
  await meta.loadInfo()
  try {
    const { data } = await http.get<WebTlsState>(API.webTls, { skipAuthRedirect: true })
    tls.value = data
  } catch (e) {
    tls.value = { enabled: false, active: false, message: errText(e) }
  }
  try {
    const { data } = await http.get<Record<string, unknown>>(API.securityParams, { skipAuthRedirect: true })
    params.value = data
    paramsError.value = null
  } catch (e) {
    paramsError.value = errText(e)
  }
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('settings.title') }}</h3>

    <!-- 账号口令 -->
    <section class="nx-card sec">
      <b>{{ t('settings.account') }}</b>
      <p class="nx-hint">{{ t('settings.accountNote') }}</p>
      <el-form label-width="120px" class="pw-form" @submit.prevent="changePw">
        <el-form-item :label="t('password.old')">
          <el-input v-model="pw.old1" type="password" autocomplete="current-password" show-password />
        </el-form-item>
        <el-form-item :label="t('password.next')">
          <el-input v-model="pw.next" type="password" autocomplete="new-password" show-password />
          <span class="nx-hint">{{ t('password.rule') }}</span>
        </el-form-item>
        <el-form-item :label="t('password.confirmNew')">
          <el-input v-model="pw.confirm" type="password" autocomplete="new-password" show-password />
        </el-form-item>
        <el-alert v-if="pwErr" type="error" :closable="false" show-icon class="errline">{{ pwErr }}</el-alert>
        <el-button type="primary" native-type="submit" :loading="pwBusy">{{ t('password.submit') }}</el-button>
      </el-form>
    </section>

    <!-- TLS（只读） -->
    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('settings.tls') }}</b>
        <el-tag v-if="tls" size="small" :type="tls.enabled ? 'warning' : 'info'" effect="plain">
          {{ tls.enabled ? t('settings.tlsEnabled') : t('settings.tlsDisabled') }}
        </el-tag>
        <el-tag v-if="tls" size="small" :type="tls.active ? 'success' : 'info'" effect="plain">
          {{ tls.active ? t('settings.tlsActive') : t('settings.tlsNotActive') }}
        </el-tag>
        <el-switch class="sw" :model-value="tls?.enabled ?? false" disabled />
      </div>
      <p class="nx-hint">{{ t('settings.tlsNote') }}</p>
      <p v-if="tls?.message" class="nx-hint nx-mono">{{ tls.message }}</p>
    </section>

    <!-- 平台模式（只读） -->
    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('settings.platform') }}</b>
        <span class="nx-sub">{{ t('settings.modeNow') }} = <span class="nx-mono">{{ meta.info?.mode ?? '…' }}</span></span>
        <el-switch class="sw" :model-value="platformMode" :disabled="true" />
      </div>
      <p class="nx-hint">{{ t('settings.platformNote') }}</p>
    </section>

    <!-- 防爆破参数（只读表） -->
    <section class="nx-card sec">
      <b>{{ t('settings.params') }}</b>
      <p class="nx-hint">{{ t('settings.paramsNote') }}</p>
      <el-alert v-if="paramsError" type="error" :closable="false">{{ paramsError }}</el-alert>
      <pre v-if="params" class="nx-mono pre">{{ JSON.stringify(params, null, 2) }}</pre>
    </section>

    <!-- 系统信息 -->
    <section class="nx-card sec nx-mono sysline">
      <span>{{ t('settings.feature') }} = <b>{{ meta.info?.feature ?? '…' }}</b></span>
      <span>{{ t('settings.version') }} = {{ meta.info?.version ?? '…' }}</span>
      <span>{{ t('settings.instance') }} = {{ meta.info?.instance ?? '…' }}</span>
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
.row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.sw {
  margin-left: auto;
}
.pw-form {
  max-width: 520px;
}
.errline {
  margin-bottom: 10px;
}
.pre {
  background: var(--nx-raised);
  padding: 12px;
  border-radius: 8px;
  font-size: 12px;
  overflow: auto;
  max-height: 420px;
  margin: 0;
}
.sysline {
  flex-direction: row;
  gap: 24px;
  font-size: 12px;
  color: var(--nx-text-2);
  flex-wrap: wrap;
}
</style>
