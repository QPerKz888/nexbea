<script setup lang="ts">
/**
 * 强制改密页（§7.1：首启 must_change_password=1 时除 /changepassword 与 logout 外
 * 全部 API 回 403 password_change_required；http.ts 拦截器与路由守卫双重导向本页）。
 * 后端改密即 token_epoch+1（§7.3 吊销链）⇒ 成功后旧 token 必失效，前端清 token
 * 回登录页，不做“看起来还在线”的假续期。
 */
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus/es'
import 'element-plus/es/components/message/style/css'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { setToken } from '@/stores/storage'
import { useMetaStore } from '@/stores/meta'
import { countdownText } from '@/utils/format'
import logoUrl from '@/assets/brand/logo-dark.svg'

const { t } = useI18n()
const router = useRouter()
const meta = useMetaStore()

const old1 = ref('')
const next = ref('')
const confirm = ref('')
const busy = ref(false)
const error = ref('')
const throttle = ref(0)

async function submit() {
  error.value = ''
  if (next.value !== confirm.value) {
    error.value = t('password.mismatch')
    return
  }
  busy.value = true
  try {
    await http.post(API.changepassword, { old_password: old1.value, new_password: next.value }, {
      skipAuthRedirect: true,
      skipMustChange: true,
    })
    ElMessage({ message: t('password.success'), type: 'success', duration: 2500 })
    setToken(null)
    meta.reset()
    router.replace('/login')
  } catch (e) {
    const ax = e as { response?: { status?: number; headers?: Record<string, string> } }
    const ra = Number(ax.response?.headers?.['retry-after'] ?? 0)
    if (ax.response?.status === 429 && ra) {
      throttle.value = ra
      error.value = `${t('login.throttled')} ${countdownText(ra)}`
    } else {
      const msg = errText(e)
      error.value = msg === 'invalid credentials' ? t('login.fail') : msg
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="pw-page">
    <!-- 联调修复同 LoginView：不嵌套 form，提交事件绑在 el-form（其真实 <form>）上 -->
    <div class="nx-card pw-card nx-enter">
      <img :src="logoUrl" alt="Nexbea" class="logo" />
      <h1>{{ t('password.title') }}</h1>
      <p class="nx-sub desc">{{ t('password.desc') }}</p>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item :label="t('password.old')">
          <el-input v-model="old1" type="password" autocomplete="current-password" show-password />
        </el-form-item>
        <el-form-item :label="t('password.next')">
          <el-input v-model="next" type="password" autocomplete="new-password" show-password />
          <span class="nx-hint">{{ t('password.rule') }}</span>
        </el-form-item>
        <el-form-item :label="t('password.confirmNew')">
          <el-input v-model="confirm" type="password" autocomplete="new-password" show-password />
        </el-form-item>
        <el-alert v-if="error" :closable="false" type="error" show-icon class="err">{{ error }}</el-alert>
        <el-button type="primary" native-type="submit" :loading="busy" class="submit">{{ t('password.submit') }}</el-button>
      </el-form>
    </div>
  </div>
</template>

<style scoped>
.pw-page {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}
.pw-card {
  width: min(420px, 92vw);
  padding: 32px;
}
.logo {
  width: 120px;
  margin-bottom: 16px;
}
h1 {
  font-size: 18px;
  margin: 0 0 6px;
}
.desc {
  margin: 0 0 18px;
  line-height: 1.6;
}
.err {
  margin-bottom: 12px;
}
.submit {
  width: 100%;
}
</style>
