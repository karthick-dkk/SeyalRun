<template>
  <div class="sb" role="img" :aria-label="text">
    <span v-for="s in shown" :key="s" :class="['seg', s]" :style="{ flexGrow: counts[s] }" :title="`${STATUS[s].label}: ${counts[s]}`" />
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { STATUS, STATUSES, type Status } from './compliance'

const props = defineProps<{ counts: Record<Status, number> }>()
const shown = computed(() => STATUSES.filter((s) => props.counts[s]))
const text = computed(() => shown.value.map((s) => `${props.counts[s]} ${STATUS[s].label.toLowerCase()}`).join(', ') || 'No controls')
</script>

<style scoped>
.sb { display: flex; gap: 2px; height: 8px; border-radius: 4px; overflow: hidden; background: var(--surface2); }
.seg { min-width: 3px; flex-basis: 0; background: var(--border); }
.failing { background: var(--bad); }
.incomplete { background: var(--warn); }
.accepted { background: var(--warn); opacity: .5; }
.needs_review { background: var(--link); }
.passing { background: var(--ok); }
</style>
