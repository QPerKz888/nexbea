<script setup lang="ts">
/**
 * 登录页（对照原版 LoginView.vue 结构，docs §A4：用户名/口令/记住我；原版注释
 * 停用的 captcha 通道在此激活——§8.2「原版停用通道激活（LoginView.vue:49-55 证据处）」。
 * 防爆破 UX（§7.2/§7.4）：
 *  - 401 同构体 → 失败提示 + 出现验证码（后端凭据/streak 判定为准，客户端多带无害）；
 *  - 423 账号锁定 → Retry-After 锁定倒计时（面板显示剩余时长，§7.2）；
 *  - 429 每 IP 令牌桶 → 限流倒计时。
 * 原版硬编码 captcha:'Fuck you'（LoginView.vue:109）不带入（§8.5 尾注）。
 */
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import type { FormInstance, FormRules } from 'element-plus'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { setToken, setRememberedLogin, getRememberedLogin } from '@/stores/storage'
import { useMetaStore } from '@/stores/meta'
import { countdownText } from '@/utils/format'
import logoUrl from '@/assets/brand/logo-dark.svg'

const { t } = useI18n()
const router = useRouter()
const route = useRoute()
const meta = useMetaStore()

const formRef = ref<FormInstance>()
const username = ref(getRememberedLogin()?.username ?? '')
const password = ref('')
const remember = ref(!!getRememberedLogin())
const busy = ref(false)
const error = ref('')
const hint = ref('')

// —— 验证码 ——
const showCaptcha = ref(false)
const totpCode = ref('')
const captchaId = ref('')
const captchaUrl = ref('')
const captchaText = ref('')

// —— 锁定/限流倒计时（423/429 的 Retry-After） ——
const lockedUntil = ref(0)
const nowTick = ref(Date.now())
let timer: number | undefined

const remainSec = computed(() => Math.max(0, Math.ceil((lockedUntil.value - nowTick.value) / 1000)))
const locked = computed(() => remainSec.value > 0)

onMounted(() => {
  timer = window.setInterval(() => {
    nowTick.value = Date.now()
    if (lockedUntil.value && remainSec.value === 0) {
      lockedUntil.value = 0
      error.value = ''
      hint.value = t('login.unlockDone')
    }
  }, 500)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  revokeCaptcha()
})

function revokeCaptcha() {
  if (captchaUrl.value) URL.revokeObjectURL(captchaUrl.value)
  captchaUrl.value = ''
}

async function loadCaptcha() {
  try {
    const res = await http.get(API.captcha, { responseType: 'blob', skipAuthRedirect: true })
    revokeCaptcha()
    captchaId.value = String(res.headers['x-captcha-id'] ?? '')
    captchaUrl.value = URL.createObjectURL(res.data as Blob)
    showCaptcha.value = true
    hint.value = t('login.captchaShown')
  } catch {
    // captcha 面不可达（如 login_allow_cidrs 拒绝该来源）：错误信息已在主提示
  }
}

const rules: FormRules = {
  username: [{ required: true, message: () => `${t('login.username')} —`, trigger: 'blur' }],
  password: [{ required: true, message: () => `${t('login.password')} —`, trigger: 'blur' }],
}

async function submit() {
  const ok = await formRef.value?.validate().catch(() => false)
  if (!ok || locked.value) return
  busy.value = true
  error.value = ''
  hint.value = ''
  try {
    const { data } = await http.post<{ token: string; renew_hint: string }>(
      API.login,
      {
        username: username.value.trim(),
        password: password.value,
        totp_code: totpCode.value.trim() || undefined,
        captcha_id: showCaptcha.value ? captchaId.value : undefined,
        captcha_text: showCaptcha.value ? captchaText.value : undefined,
      },
      { skipAuthRedirect: true },
    )
    setToken(data.token)
    setRememberedLogin(remember.value ? { username: username.value.trim() } : null)
    meta.reset()
    const redirect = typeof route.query.redirect === 'string' ? (route.query.redirect as string) : '/system'
    router.replace(redirect)
  } catch (e) {
    const ax = e as { response?: { status?: number; headers?: Record<string, string> } }
    const status = ax.response?.status
    const retryAfter = Number(ax.response?.headers?.['retry-after'] ?? 0)
    if (status === 423) {
      lockedUntil.value = Date.now() + (retryAfter || 900) * 1000
      error.value = t('login.lockedWith')
    } else if (status === 429) {
      lockedUntil.value = Date.now() + (retryAfter || 6) * 1000
      error.value = t('login.throttled')
    } else {
      const msg = errText(e)
      error.value = msg === 'invalid credentials' ? t('login.fail') : msg
      if (!showCaptcha.value) await loadCaptcha()
      else {
        captchaText.value = ''
        await loadCaptcha() // 单次消费（参数表 #8）：失败后刷新
      }
      if (!hint.value) hint.value = t('login.failHint')
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="login-page">
    <aside class="brand-col">
      <img :src="logoUrl" alt="Nexbea" class="logo" />
      <h1>{{ t('common.appName') }}</h1>
      <p class="sub">{{ t('login.subtitle') }}</p>
      <p class="sec-note nx-hint">{{ t('login.securityNote') }}</p>
    </aside>

    <main class="form-col">
      <!-- 联调修复：el-form 自身渲染 <form>，外层再包 form 属嵌套非法且提交绑在
           内层（无 prevent）→ Enter/点击触发原生 GET 整页重载。统一为 SettingsView
           模式：单 form + @submit.prevent 挂 el-form。 -->
      <div class="nx-card login-card nx-enter">
        <el-form ref="formRef" :model="{ username, password }" :rules="rules" label-position="top" @submit.prevent="submit">
          <el-form-item :label="t('login.username')" prop="username">
            <el-input v-model="username" autocomplete="username" :disabled="locked" size="large" />
          </el-form-item>
          <el-form-item :label="t('login.password')" prop="password">
            <el-input v-model="password" type="password" autocomplete="current-password" show-password :disabled="locked" size="large" />
          </el-form-item>
          <el-form-item :label="t('login.totp')">
            <el-input v-model="totpCode" autocomplete="one-time-code" maxlength="10" :placeholder="t('login.totpPlaceholder')" :disabled="locked" size="large" />
          </el-form-item>
          <el-form-item v-if="showCaptcha" :label="t('login.captcha')">
            <div class="captcha-row">
              <el-input v-model="captchaText" :placeholder="t('login.captchaPlaceholder')" :disabled="locked" size="large" />
              <img v-if="captchaUrl" :src="captchaUrl" class="captcha-img" alt="captcha" title="refresh" @click="loadCaptcha" />
            </div>
          </el-form-item>
          <el-checkbox v-model="remember" :disabled="locked">{{ t('login.remember') }}</el-checkbox>
          <el-alert v-if="error" :closable="false" type="error" class="err" show-icon>
            <template #title>
              <span>{{ error }}</span>
              <span v-if="locked" class="nx-mono countdown"> {{ countdownText(remainSec) }}</span>
            </template>
          </el-alert>
          <p v-if="hint" class="nx-hint hint">{{ hint }}</p>
          <el-button type="primary" native-type="submit" size="large" block :loading="busy" :disabled="locked" class="submit">
            <template v-if="locked">{{ t('login.unlockIn') }} {{ countdownText(remainSec) }}</template>
            <template v-else-if="busy">{{ t('login.signingIn') }}</template>
            <template v-else>{{ t('login.submit') }}</template>
          </el-button>
        </el-form>
      </div>
    </main>
  </div>
</template>

<style scoped>
.login-page {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 1fr 1fr;
  background: var(--nx-page);
}
@media (max-width: 860px) {
  .login-page {
    grid-template-columns: 1fr;
  }
  .brand-col {
    display: none;
  }
}
.brand-col {
  display: flex;
  flex-direction: column;
  justify-content: center;
  padding: 8vh 8vw;
  background: var(--nx-sidebar);
  border-right: 1px solid var(--nx-hairline);
}
.logo {
  width: 200px;
  min-width: 96px; /* brand §2 主标最小尺寸 */
  margin-bottom: 24px;
}
.brand-col h1 {
  font-size: 32px;
  margin: 0 0 8px;
  letter-spacing: 0.5px;
}
.sub {
  color: var(--nx-text-2);
  margin: 0 0 32px;
}
.sec-note {
  max-width: 340px;
  line-height: 1.7;
}
.form-col {
  display: flex;
  align-items: center;
  justify-content: center;
}
.login-card {
  width: min(400px, 92vw);
  padding: 32px;
}
.captcha-row {
  display: flex;
  gap: 10px;
  width: 100%;
  align-items: center;
}
.captcha-img {
  height: 40px;
  width: 73px; /* 220×120 等比 */
  border-radius: 4px;
  cursor: pointer;
  background: #fff;
}
.err {
  margin: 8px 0;
}
.countdown {
  color: inherit;
  font-weight: 600;
}
.hint {
  margin: 4px 0 12px;
}
.submit {
  width: 100%;
  margin-top: 8px;
}
</style>
