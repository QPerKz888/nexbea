<script setup lang="ts">
/**
 * 「平台运营」Tab —— M3=UI 挂点空壳（任务 §M3：路由+空壳+按 /api/nexbea/info 的
 * platform 标志显示；真实接线留给 M4）。路由/菜单已由守卫按 platform_feature
 * 门控——v1/v2 构建本路径被重定向（M3.5 验收：v1/v2 界面不可达 platform 面）。
 * 区块顺序照 §4.8 预排，保证 M4.3 接线时只换数据源不动版式。
 */
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'
import { useMetaStore } from '@/stores/meta'

const { t } = useI18n()
const meta = useMetaStore()
const probe = ref<string | null>(null)

onMounted(async () => {
  if (!meta.platformVisible) return
  try {
    await http.get(API.platformFeeConfig!, { skipAuthRedirect: true })
    probe.value = null
  } catch (e) {
    probe.value = errText(e)
  }
})
</script>

<template>
  <div class="nx-page">
    <h3 class="nx-page-title">{{ t('platform.title') }}</h3>
    <el-alert type="info" :closable="false" show-icon>
      {{ t('platform.shell') }}
      <template v-if="probe"> · /api/nexbea/platform/fee-config → {{ probe }}</template>
    </el-alert>

    <section class="nx-card blocks">
      <b>{{ t('platform.blocks') }}</b>
      <ul>
        <li>{{ t('platform.b1') }}</li>
        <li>{{ t('platform.b2') }}</li>
        <li>{{ t('platform.b3') }}</li>
        <li>{{ t('platform.b4') }}</li>
        <li>{{ t('platform.b5') }}</li>
      </ul>
      <p class="nx-hint">{{ t('platform.confirmNote') }}</p>
    </section>

    <!-- M4 挂点位：五个区块的真实组件在此替换（保持顺序=§4.8） -->
    <div class="slots">
      <div v-for="i in 5" :key="i" class="nx-card slot">⌁ M4.3</div>
    </div>
  </div>
</template>

<style scoped>
.blocks {
  padding: 12px 16px;
}
.blocks ul {
  margin: 8px 0;
  padding-left: 18px;
  color: var(--nx-text-2);
  font-size: 13px;
  line-height: 1.9;
}
.slots {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
}
.slot {
  height: 110px;
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--nx-text-3);
  font-size: 12px;
  border-style: dashed;
}
</style>
