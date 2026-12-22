<script setup lang="ts">
/**
 * 安全 Tab（M4.8）：TOTP 生命周期 / 告警 webhook / 面板 TLS 与证书管理。
 * 诚实原则：所有状态来自后端实时端点；TOTP secret 与恢复码=一次性展示
 * （后端只存密文/哈希，无法回读——页面如实标注）；TLS 开关=持久化+
 * 重启生效（active 与 enabled 分列展示）。
 */
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import type { CertRow, TotpStatus, WebhookState, WebTlsState } from '@/api/types'

const { t } = useI18n()

// ————— TOTP —————
const totp = ref<TotpStatus | null>(null)
const setup = reactive({ base32: '', url: '', shown: false })
const enableCode = ref('')
const disablePw = ref('')
const recovery = ref<string[] | null>(null)
const totpBusy = ref(false)
const totpErr = ref('')

async function loadTotp() {
  try {
    const { data } = await http.get<TotpStatus>(API.securityTotpStatus)
    totp.value = data
  } catch (e) {
    totpErr.value = errText(e)
  }
}
async function totpSetup() {
  totpErr.value = ''
  totpBusy.value = true
  try {
    const { data } = await http.post<{ secret_base32: string; otpauth_url: string }>(API.securityTotpSetup, {})
    setup.base32 = data.secret_base32
    setup.url = data.otpauth_url
    setup.shown = true
    await loadTotp()
  } catch (e) {
    totpErr.value = errText(e)
  } finally {
    totpBusy.value = false
  }
}
async function totpEnable() {
  totpErr.value = ''
  totpBusy.value = true
  try {
    await http.post(API.securityTotpEnable, { code: enableCode.value.trim() })
    ElMessage({ message: t('security.saved'), type: 'success', duration: 2000 })
    setup.shown = false
    setup.base32 = ''
    setup.url = ''
    enableCode.value = ''
    await loadTotp()
  } catch (e) {
    totpErr.value = errText(e)
  } finally {
    totpBusy.value = false
  }
}
async function totpRecovery() {
  totpErr.value = ''
  try {
    const { data } = await http.get<{ recovery_codes: string[] }>(API.securityTotpRecovery)
    recovery.value = data.recovery_codes
  } catch (e) {
    totpErr.value = errText(e)
  }
}
async function totpDisable() {
  totpErr.value = ''
  totpBusy.value = true
  try {
    await http.post(API.securityTotpDisable, { password: disablePw.value })
    ElMessage({ message: t('security.saved'), type: 'success', duration: 2000 })
    disablePw.value = ''
    recovery.value = null
    await loadTotp()
  } catch (e) {
    totpErr.value = errText(e)
  } finally {
    totpBusy.value = false
  }
}

// ————— webhook —————
const hook = reactive({ url: '', masked: '', enabled: false })
const hookErr = ref('')
async function loadHook() {
  try {
    const { data } = await http.get<WebhookState>(API.securityWebhook)
    hook.masked = data.url_masked
    hook.enabled = data.enabled
  } catch (e) {
    hookErr.value = errText(e)
  }
}
async function saveHook(url: string) {
  hookErr.value = ''
  try {
    await http.post(API.securityWebhook, { url })
    hook.url = ''
    await loadHook()
    ElMessage({ message: t('security.saved'), type: 'success', duration: 2000 })
  } catch (e) {
    hookErr.value = errText(e)
  }
}

// ————— TLS + 证书 —————
const tls = ref<WebTlsState | null>(null)
const certs = ref<CertRow[]>([])
const cert = reactive({ name: 'panel', pem: '', key: '' })
const tlsErr = ref('')
async function loadTls() {
  try {
    const { data } = await http.get<WebTlsState>(API.webTls)
    tls.value = data
  } catch (e) {
    tlsErr.value = errText(e)
  }
}
async function setTls(on: boolean) {
  tlsErr.value = ''
  try {
    await http.post(API.webTlsSet(on ? 1 : 0), {})
    await loadTls()
    ElMessage({ message: t('security.saved'), type: 'success', duration: 2000 })
  } catch (e) {
    tlsErr.value = errText(e)
  }
}
async function loadCerts() {
  try {
    const { data } = await http.get<{ certs: CertRow[] }>(API.certs)
    certs.value = data.certs ?? []
  } catch (e) {
    tlsErr.value = errText(e)
  }
}
async function uploadCert() {
  tlsErr.value = ''
  try {
    await http.post(API.certs, { name: cert.name, pem: cert.pem, key: cert.key })
    cert.pem = ''
    cert.key = ''
    await Promise.all([loadCerts(), loadTls()])
    ElMessage({ message: t('security.saved'), type: 'success', duration: 2000 })
  } catch (e) {
    tlsErr.value = errText(e)
  }
}
async function deleteCert(name: string) {
  tlsErr.value = ''
  try {
    await http.delete(API.certByName(name))
    await Promise.all([loadCerts(), loadTls()])
  } catch (e) {
    tlsErr.value = errText(e)
  }
}

onMounted(() => {
  void loadTotp()
  void loadHook()
  void loadTls()
  void loadCerts()
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('security.title') }}</h3>

    <!-- TOTP 二次因子 -->
    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('security.totp') }}</b>
        <el-tag size="small" :type="totp?.enabled ? 'success' : 'info'" effect="plain">
          {{ totp?.enabled ? t('security.totpOn') : t('security.totpOff') }}
        </el-tag>
      </div>
      <p class="nx-hint">{{ t('security.totpNote') }}</p>
      <el-alert v-if="totpErr" type="error" :closable="false" class="errline">{{ totpErr }}</el-alert>

      <template v-if="totp && !totp.enabled">
        <div class="row">
          <el-button :loading="totpBusy" @click="totpSetup">{{ t('security.totpSetup') }}</el-button>
        </div>
        <div v-if="setup.shown" class="setupbox">
          <p class="nx-mono break">{{ setup.base32 }}</p>
          <p class="nx-mono break small">{{ setup.url }}</p>
          <p class="nx-hint">{{ t('security.totpSetupHint') }}</p>
          <div class="row">
            <el-input v-model="enableCode" :placeholder="t('security.totpCode')" maxlength="8" class="code" />
            <el-button type="primary" :loading="totpBusy" @click="totpEnable">{{ t('security.totpEnable') }}</el-button>
          </div>
        </div>
      </template>

      <template v-else>
        <div class="row">
          <el-button @click="totpRecovery">{{ t('security.totpRecovery') }}</el-button>
        </div>
        <p class="nx-hint">{{ t('security.totpRecoveryHint') }}</p>
        <div v-if="recovery" class="recovery nx-mono">
          <span v-for="c in recovery" :key="c" class="rcode">{{ c }}</span>
        </div>
        <div class="row">
          <el-input v-model="disablePw" type="password" show-password :placeholder="t('security.disableNeedPw')" class="code" />
          <el-button type="danger" plain :loading="totpBusy" @click="totpDisable">{{ t('security.totpDisable') }}</el-button>
        </div>
      </template>
    </section>

    <!-- 告警 webhook -->
    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('security.webhook') }}</b>
        <el-tag size="small" :type="hook.enabled ? 'success' : 'info'" effect="plain">
          {{ hook.enabled ? hook.masked : t('security.webhookOff') }}
        </el-tag>
      </div>
      <p class="nx-hint">{{ t('security.webhookHint') }}</p>
      <el-alert v-if="hookErr" type="error" :closable="false" class="errline">{{ hookErr }}</el-alert>
      <div class="row">
        <el-input v-model="hook.url" placeholder="https://… 或 http://内网:端口/hook" class="wide" />
        <el-button type="primary" @click="saveHook(hook.url)">{{ t('security.webhookSave') }}</el-button>
        <el-button @click="saveHook('')">{{ t('security.webhookClear') }}</el-button>
      </div>
    </section>

    <!-- 面板 TLS -->
    <section class="nx-card sec">
      <div class="row">
        <b>{{ t('security.tls') }}</b>
        <el-tag size="small" :type="tls?.enabled ? 'warning' : 'info'" effect="plain">
          {{ tls?.enabled ? t('settings.tlsEnabled') : t('settings.tlsDisabled') }}
        </el-tag>
        <el-tag size="small" :type="tls?.active ? 'success' : 'info'" effect="plain">
          {{ tls?.active ? t('settings.tlsActive') : t('settings.tlsNotActive') }}
        </el-tag>
        <el-switch
          class="sw"
          :model-value="tls?.enabled ?? false"
          @change="(v: any) => setTls(!!v)"
        />
      </div>
      <p class="nx-hint">{{ tls?.message || t('security.tlsRestart') }}</p>
      <el-alert v-if="tlsErr" type="error" :closable="false" class="errline">{{ tlsErr }}</el-alert>

      <b class="mt">{{ t('security.certs') }}</b>
      <el-table :data="certs" size="small" class="ctable">
        <el-table-column prop="name" :label="t('security.certName')" width="140" />
        <el-table-column prop="fingerprint" label="SHA-256" width="160" />
        <el-table-column prop="updated_at" :label="t('security.certUpdated')" />
        <el-table-column width="90">
          <template #default="{ row }">
            <el-button size="small" text type="danger" @click="deleteCert(row.name)">
              {{ t('security.certDelete') }}
            </el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-form label-position="top" @submit.prevent="uploadCert">
        <el-form-item :label="t('security.certName')">
          <el-input v-model="cert.name" class="code" />
        </el-form-item>
        <el-form-item label="PEM">
          <el-input v-model="cert.pem" type="textarea" :rows="3" placeholder="-----BEGIN CERTIFICATE-----" />
        </el-form-item>
        <el-form-item label="KEY">
          <el-input v-model="cert.key" type="textarea" :rows="3" placeholder="-----PRIVATE KEY-----" />
        </el-form-item>
        <el-button type="primary" native-type="submit">{{ t('security.certUpload') }}</el-button>
      </el-form>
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
.errline {
  margin-bottom: 6px;
}
.setupbox {
  background: var(--nx-raised);
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.break {
  word-break: break-all;
  margin: 0;
}
.small {
  font-size: 12px;
  color: var(--nx-text-2);
}
.code {
  max-width: 240px;
}
.wide {
  max-width: 460px;
}
.recovery {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.rcode {
  background: var(--nx-raised);
  border-radius: 6px;
  padding: 4px 8px;
  font-size: 12px;
}
.mt {
  margin-top: 10px;
}
.ctable {
  max-width: 720px;
}
</style>
