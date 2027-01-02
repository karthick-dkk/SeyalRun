<template>
  <nav class="gn card" aria-label="Host groups">
    <div class="gn-head">
      <span>Host groups</span>
      <button class="gn-hide" type="button" title="Hide host groups" aria-label="Hide host groups" @click="emit('hide')">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 6l-6 6 6 6" /></svg>
      </button>
    </div>
    <div v-if="groups.length > 8" class="gn-find"><input v-model="q" class="input" type="search" placeholder="Find a group" aria-label="Find a group" /></div>
    <ul class="gn-list">
      <li><button type="button" class="gn-row" :class="{ on: !modelValue }" :aria-current="!modelValue || undefined" @click="pick('')">
        <span class="gn-name">{{ allLabel }}</span><span class="gn-n">{{ items.length }}</span>
      </button></li>
      <li v-for="r in rows" :key="r.g.id" class="gn-item" :style="{ paddingLeft: r.depth * 14 + 'px' }">
        <button v-if="r.hasKids" class="gn-twisty" type="button" :disabled="!!needle" :aria-expanded="isOpen(r.g.id)"
          :aria-label="(isOpen(r.g.id) ? 'Collapse ' : 'Expand ') + r.g.name" @click="toggle(r.g.id)">
          <svg :class="{ open: isOpen(r.g.id) }" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg>
        </button>
        <span v-else-if="nested" class="gn-twisty"></span>
        <button type="button" class="gn-row" :class="{ on: modelValue === r.g.id }" :aria-current="modelValue === r.g.id || undefined" :title="r.g.name" @click="pick(r.g.id)">
          <svg class="gn-folder" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" aria-hidden="true"><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4.6l2.2 2.5h8.2A1.5 1.5 0 0 1 21 9v8.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z" /></svg>
          <span class="gn-name">{{ r.g.name }}</span><span class="gn-n">{{ count(r.g.id) }}</span>
        </button>
      </li>
      <li v-if="needle && !rows.length" class="gn-none">No group matches.</li>
      <li v-if="count(UNGROUPED)"><button type="button" class="gn-row" :class="{ on: modelValue === UNGROUPED }" :aria-current="modelValue === UNGROUPED || undefined" @click="pick(UNGROUPED)">
        <span class="gn-name">{{ noneLabel }}</span><span class="gn-n">{{ count(UNGROUPED) }}</span>
      </button></li>
    </ul>
  </nav>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { childrenOf, groupMatcher, UNGROUPED, type HostGroup } from '@/composables/hostGroups'

const props = defineProps<{
  modelValue: string
  groups: HostGroup[]
  /** One entry per listed thing: the ids of the groups it is in. Gives the counts. */
  items: string[][]
  allLabel: string
  noneLabel: string
}>()
const emit = defineEmits<{ (e: 'update:modelValue', v: string): void; (e: 'hide'): void }>()

const q = ref('')
const needle = computed(() => q.value.trim().toLowerCase())
const collapsed = reactive(new Set<string>())
const kids = computed(() => childrenOf(props.groups))
const nested = computed(() => [...kids.value.keys()].some(k => k))
const isOpen = (id: string) => !!needle.value || !collapsed.has(id)
const toggle = (id: string) => { collapsed.has(id) ? collapsed.delete(id) : collapsed.add(id) }
const pick = (id: string) => emit('update:modelValue', id)

/** Depth-first. While searching: the matches, and the groups above them. */
const rows = computed(() => {
  const walk = (parent: string, depth: number, seen: Set<string>): { g: HostGroup; depth: number; hasKids: boolean }[] =>
    (kids.value.get(parent) || []).filter(g => !seen.has(g.id)).flatMap(g => {
      const below = walk(g.id, depth + 1, new Set(seen).add(g.id))
      if (needle.value && !below.length && !g.name.toLowerCase().includes(needle.value)) return []
      return [{ g, depth, hasKids: below.length > 0 }, ...(isOpen(g.id) ? below : [])]
    })
  return walk('', 0, new Set())
})

const counts = computed(() => new Map([UNGROUPED, ...props.groups.map(g => g.id)].map(id => {
  const match = groupMatcher(props.groups, id)
  return [id, props.items.filter(match).length]
})))
const count = (id: string) => counts.value.get(id) ?? 0

// A group deleted elsewhere, or an emptied "no group" entry, must not leave the list filtered by nothing visible.
watch([() => props.groups, counts], () => {
  const v = props.modelValue
  if (v && (v === UNGROUPED ? !count(v) : !props.groups.some(g => g.id === v))) emit('update:modelValue', '')
})
</script>

<style scoped>
.gn { padding: 0 0 6px; align-self: start; }
.gn-head { display: flex; align-items: center; justify-content: space-between; padding: 10px 8px 8px 14px; font-size: 13px; font-weight: 600; }
.gn-hide { display: inline-flex; padding: 5px; background: none; border: 0; border-radius: 5px; color: var(--muted); cursor: pointer; }
.gn-hide:hover { background: var(--hover); color: var(--text); }
.gn-find { padding: 0 10px 8px; }
.gn-list { list-style: none; margin: 0; padding: 0 6px; max-height: 65vh; overflow: auto; }
.gn-item { display: flex; align-items: center; }
.gn-row { flex: 1; width: 100%; min-width: 0; height: 32px; display: flex; align-items: center; gap: 7px; padding: 0 8px; background: none; border: 0; border-radius: 6px; font: inherit; font-size: 13px; color: var(--text); text-align: left; cursor: pointer; }
.gn-row:hover { background: var(--hover); }
.gn-row.on { background: var(--primary); color: #fff; }
.gn-row.on .gn-folder, .gn-row.on .gn-n { color: inherit; }
.gn-folder { flex: none; color: var(--faint); }
.gn-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.gn-n { flex: none; font-size: 12px; font-variant-numeric: tabular-nums; color: var(--muted); }
.gn-twisty { flex: 0 0 18px; width: 18px; height: 24px; display: inline-flex; align-items: center; justify-content: center; padding: 0; background: none; border: 0; border-radius: 4px; color: var(--muted); }
button.gn-twisty { cursor: pointer; }
.gn-twisty svg.open { transform: rotate(90deg); }
.gn-row:focus-visible, .gn-twisty:focus-visible, .gn-hide:focus-visible { outline: 2px solid var(--link); outline-offset: -2px; }
.gn-none { padding: 8px; font-size: 12.5px; color: var(--muted); }
</style>
