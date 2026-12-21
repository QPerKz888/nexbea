<script setup lang="ts">
/**
 * 在线/算力折线（选型裁决③：图表动画用 echarts 内置——轮询刷新天然获得过渡，
 * animationDurationUpdate=300 + cubicOut 显式钉死与全局缓动一致，0 KB 额外代码；
 * prefers-reduced-motion 时关闭动画，数据照常直画）。
 * 按需注册（echarts/core 树摇，不整包）。
 */
import { computed } from 'vue'
import VChart from 'vue-echarts'
import type { EChartsOption } from 'echarts'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { useI18n } from 'vue-i18n'
import { prefersReducedMotion } from '@/utils/motion'

use([CanvasRenderer, LineChart, GridComponent, TooltipComponent, LegendComponent])

const props = defineProps<{
  xs: string[]
  online: number[]
  hash: number[]
}>()

const { t } = useI18n()

const option = computed<EChartsOption>(() => {
  const reduced = prefersReducedMotion()
  return {
    animation: !reduced,
    animationDuration: 300,
    animationDurationUpdate: 300,
    animationEasing: 'cubicOut',
    animationEasingUpdate: 'cubicOut',
    textStyle: { fontFamily: 'Inter Variable, system-ui, sans-serif', color: '#a1a1a6' },
    grid: { left: 56, right: 56, top: 32, bottom: 24 },
    legend: { data: [t('overview.chartOnline'), t('overview.chartHash')], textStyle: { color: '#a1a1a6' }, top: 0 },
    tooltip: { trigger: 'axis', backgroundColor: '#232325', borderColor: 'rgba(237,237,237,0.12)', textStyle: { color: '#ededed' } },
    xAxis: {
      type: 'category',
      data: props.xs,
      boundaryGap: false,
      axisLine: { lineStyle: { color: 'rgba(237,237,237,0.15)' } },
      axisLabel: { color: '#85858b', fontSize: 10 },
    },
    yAxis: [
      {
        type: 'value',
        name: t('overview.chartOnline'),
        minInterval: 1,
        splitLine: { lineStyle: { color: 'rgba(237,237,237,0.06)' } },
        axisLabel: { color: '#85858b' },
      },
      {
        type: 'value',
        name: 'H/s',
        splitLine: { show: false },
        axisLabel: {
          color: '#85858b',
          formatter: (v: number) => (v >= 1e9 ? `${(v / 1e9).toFixed(1)}G` : v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : v >= 1e3 ? `${(v / 1e3).toFixed(0)}K` : String(v)),
        },
      },
    ],
    series: [
      {
        name: t('overview.chartOnline'),
        type: 'line',
        smooth: false,
        symbol: 'none',
        data: props.online,
        lineStyle: { color: '#4CC38A', width: 1.5 },
        itemStyle: { color: '#4CC38A' },
      },
      {
        name: t('overview.chartHash'),
        type: 'line',
        smooth: false,
        symbol: 'none',
        yAxisIndex: 1,
        data: props.hash,
        lineStyle: { color: '#6E8CFF', width: 1.5 },
        itemStyle: { color: '#6E8CFF' },
      },
    ],
  }
})
</script>

<template>
  <VChart :option="option" autoresize class="chart" />
</template>

<style scoped>
.chart {
  height: 220px;
  width: 100%;
}
</style>
