<script setup lang="ts">
// 根组件：hash 路由宿主（engine 内嵌 SPA 的宿主文档只有 `/`，见 embed.rs 回退语义）。
import { RouterView } from 'vue-router'
</script>

<template>
  <RouterView />
</template>
