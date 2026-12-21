<script setup lang="ts">
/**
 * 变化数字用 tween（unslop §9「变化数字用 tween」/ 选型裁决：WAAPI/rAF 驱动，
 * 零动画库；prefers-reduced-motion 直接落终值）。只写文本，不动布局属性。
 */
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { tweenNumber } from '@/utils/motion'
import { hashHuman } from '@/utils/format'

const props = defineProps<{
  value: number
  /** 'hash' = 算力阶梯人形化；默认整数 */
  kind?: 'hash' | 'int' | 'raw'
  big?: boolean
}>()

const cur = ref(props.value)
let cancel: (() => void) | null = null

const fmt = computed(() => {
  if (props.kind === 'hash') {
    const h = hashHuman(cur.value)
    return h.text
  }
  if (props.kind === 'raw') return cur.value.toFixed(2)
  return String(Math.round(cur.value))
})

watch(
  () => props.value,
  (nv, ov) => {
    cancel?.()
    const from = Number.isFinite(ov) ? (ov as number) : nv
    cancel = tweenNumber((v) => (cur.value = v), from, nv)
  },
)

onBeforeUnmount(() => cancel?.())
</script>

<template>
  <span class="nx-num" :class="{ nx_big: big }">{{ fmt }}</span>
</template>

<style scoped>
.nx_big {
  font-size: 28px;
  line-height: 1.2;
}
</style>
