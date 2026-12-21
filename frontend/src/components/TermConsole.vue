<script setup lang="ts">
/**
 * 伪终端（docs §A5 TermCon 语义 1:1：xterm.js 只是渲染面，命令 help/clear/getFail
 * 由前端解析后轮询 REST 拼装输出——不是真 shell、无 websocket）。
 * M3 现实：`/api/worker/{id}/error/log` 等日志族路由实装=M4，这里如实写出缺口，
 * 不伪造输出。
 */
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import { useI18n } from 'vue-i18n'
import { http, errText } from '@/api/http'
import { API } from '@/api/config'

const props = defineProps<{ serverId: string }>()
const { t } = useI18n()

const host = ref<HTMLDivElement>()
let term: Terminal | null = null
let fit: FitAddon | null = null
let ro: ResizeObserver | null = null

const CMD = '\x1b[38;2;110;140;255;1m➜\x1b[0m '

function line(s: string) {
  term?.writeln(s)
}

onMounted(() => {
  if (!host.value) return
  term = new Terminal({
    convertEol: true,
    cursorBlink: false,
    disableStdin: true,
    fontSize: 12,
    fontFamily: "'JetBrains Mono Variable', ui-monospace, Consolas, monospace",
    theme: { background: '#19191b', foreground: '#ededed' },
  })
  fit = new FitAddon()
  term.loadAddon(fit)
  term.open(host.value)
  fit.fit()
  ro = new ResizeObserver(() => fit?.fit())
  ro.observe(host.value)
  line(`Nexbea term — ${t('terminal.intro')}`)
  line(t('terminal.placeholder'))
})

onBeforeUnmount(() => {
  ro?.disconnect()
  term?.dispose()
  term = null
})

const input = ref('')

async function run() {
  const cmd = input.value.trim()
  input.value = ''
  if (!cmd) return
  line(`${CMD}${cmd}`)
  const [name, arg] = cmd.split(/\s+/)
  switch (name.toLowerCase()) {
    case 'help':
      line('help                 本帮助')
      line('clear                清屏')
      line('fail <workerId>      GET /api/worker/{id}/error/log（份额失败原因，原版 getFail）')
      line('log                  GET /api/running/log（运行日志尾部）')
      line('err                  GET /api/error/log（错误日志尾部）')
      break
    case 'clear':
      term?.clear()
      break
    case 'fail': {
      const id = arg || props.serverId
      await poll(`/api/worker/${id}/error/log`, API.workerErrorLog(id))
      break
    }
    case 'log':
      await poll(API.runningLog, API.runningLog)
      break
    case 'err':
      await poll(API.errorLog, API.errorLog)
      break
    default:
      line(`unknown command: ${name} — type help`)
  }
}

async function poll(url: string, label: string) {
  try {
    const { data } = await http.get(url, { skipAuthRedirect: true })
    if (typeof data === 'string') line(data)
    else line(JSON.stringify(data, null, 2))
  } catch (e) {
    const status = (e as { response?: { status?: number } })?.response?.status
    if (status === 404 || status === 405) {
      line(t('terminal.notWired', { api: label }))
    } else {
      line(`[error] ${errText(e)}`)
    }
  }
}
</script>

<template>
  <div class="wrap">
    <div ref="host" class="term"></div>
    <div class="inputline">
      <span class="prompt">➜</span>
      <el-input v-model="input" size="small" :placeholder="t('terminal.placeholder')" @keyup.enter="run" />
    </div>
  </div>
</template>

<style scoped>
.wrap {
  display: flex;
  flex-direction: column;
  gap: 8px;
  height: calc(100vh - 260px);
  min-height: 260px;
}
.term {
  flex: 1;
  background: var(--nx-card);
  border: 1px solid var(--nx-hairline);
  border-radius: 8px;
  padding: 8px;
  overflow: hidden;
}
.inputline {
  display: flex;
  align-items: center;
  gap: 8px;
}
.prompt {
  color: var(--nx-brand-400);
  font-family: var(--nx-mono);
}
</style>
