<template>
  <AppShell>
  <div class="moff">
    <div class="card moff-card">
      <h1 class="moff-title">{{ label }} is switched off</h1>
      <p class="moff-text">An administrator switched this module off. Its data is kept and will be here again when it is switched back on.</p>
      <p class="moff-text moff-small">The module is not in the menu while it is off.</p>
      <router-link v-if="auth.can('admin.modules')" class="btn" to="/settings/modules">Go to Modules</router-link>
      <p v-else class="moff-text moff-small">Ask an administrator if you need it.</p>
    </div>
  </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import AppShell from '@/components/layout/AppShell.vue'

const LABELS: Record<string, string> = {
  patching: 'Patching', posture: 'Security posture', compliance: 'Compliance', changes: 'Change management',
  server_policy: 'Server policy', zabbix: 'Zabbix integration', mcp: 'MCP server',
}
const route = useRoute()
const auth = useAuthStore()
const label = computed(() => LABELS[String(route.params.key)] || 'This module')
</script>

<style scoped>
.moff { display: flex; justify-content: center; padding: 48px 16px; }
.moff-card { max-width: 520px; padding: 28px; display: flex; flex-direction: column; gap: 14px; align-items: flex-start; }
.moff-title { margin: 0; font-size: 21px; font-weight: 700; }
.moff-text { margin: 0; font-size: 15px; color: var(--text2); }
.moff-small { font-size: 14px; }
</style>
