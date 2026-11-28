<template>
  <span class="tag-chips">
    <span v-for="k in keys" :key="k" class="tag-chip" :class="{ inherited: isInherited(k) }"
      :title="isInherited(k) ? `Inherited from ${groupName(sources?.[k])}` : 'Set on this host'">
      <span class="tag-k">{{ k }}</span>=<span class="tag-v">{{ tags[k] }}</span>
      <span v-if="isInherited(k) && showSource" class="tag-src">↳ {{ groupName(sources?.[k]) }}</span>
    </span>
    <span v-if="!keys.length && emptyText" class="text-muted-sm">{{ emptyText }}</span>
  </span>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import type { Tags } from './tags'

// tags: what to show. sources (optional): key -> group id it was inherited from,
// null for the host's own tag (inventory's tag_sources). Inherited chips are dashed.
const props = defineProps<{
  tags: Tags
  sources?: Record<string, string | null>
  groupNames?: Record<string, string>
  showSource?: boolean
  emptyText?: string
}>()

const keys = computed(() => Object.keys(props.tags || {}).sort())
const isInherited = (k: string) => !!props.sources && props.sources[k] != null
const groupName = (id?: string | null) => (id && props.groupNames?.[id]) || 'a group'
</script>

<style scoped>
.tag-chips { display: inline-flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.tag-chip {
  display: inline-flex; align-items: center; gap: 1px; padding: 1px 8px; border-radius: 999px;
  font-size: 11.5px; font-family: var(--mono, ui-monospace, monospace);
  background: color-mix(in srgb, var(--info) 14%, transparent); color: var(--info);
  border: 1px solid transparent; white-space: nowrap;
}
.tag-chip.inherited { background: transparent; border: 1px dashed color-mix(in srgb, var(--info) 55%, transparent); }
.tag-k { font-weight: 600; }
.tag-src { margin-left: 6px; color: var(--muted); font-family: inherit; font-size: 11px; }
</style>
