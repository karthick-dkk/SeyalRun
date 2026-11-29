<template>
  <div class="pp">
    <div class="chips" :aria-label="`${label}: chosen`">
      <span v-for="g in modelValue.group_ids" :key="'g' + g" class="chip"><span class="tag">group</span>{{ groupName(g) }}
        <button class="x" type="button" :aria-label="`Remove ${groupName(g)}`" @click="drop('group_ids', g)">×</button></span>
      <span v-for="u in modelValue.user_ids" :key="'u' + u" class="chip">{{ userName(u) }}
        <button class="x" type="button" :aria-label="`Remove ${userName(u)}`" @click="drop('user_ids', u)">×</button></span>
      <span v-if="!modelValue.group_ids.length && !modelValue.user_ids.length" class="muted" style="font-size:13px">{{ emptyText }}</span>
    </div>
    <label class="vh" :for="id">Add to {{ label }}</label>
    <select :id="id" class="in" style="width:100%;max-width:340px" value="" @change="add(($event.target as HTMLSelectElement).value); ($event.target as HTMLSelectElement).value = ''">
      <option value="">Add a group or person…</option>
      <optgroup v-if="groups.length" label="User groups"><option v-for="g in groups" :key="g.id" :value="'g:' + g.id" :disabled="modelValue.group_ids.includes(g.id)">{{ g.name }} ({{ g.members }})</option></optgroup>
      <optgroup v-if="users.length" label="People"><option v-for="u in users" :key="u.id" :value="'u:' + u.id" :disabled="modelValue.user_ids.includes(u.id)">{{ u.display_name || u.username }}{{ u.has_email ? '' : ' · no mail address' }}</option></optgroup>
    </select>
  </div>
</template>

<script setup lang="ts">
import type { Spec } from '@/composables/changes'

const props = withDefaults(defineProps<{
  modelValue: Spec; users: any[]; groups: any[]; label: string; id: string; emptyText?: string
}>(), { emptyText: 'Nobody' })
const emit = defineEmits<{ 'update:modelValue': [Spec] }>()
const userName = (id: string) => { const u = props.users.find((x) => x.id === id); return u ? (u.display_name || u.username) : id }
const groupName = (id: string) => props.groups.find((x) => x.id === id)?.name || id
function add(v: string) {
  if (!v) return
  const [k, id] = [v.slice(0, 1), v.slice(2)]
  const key = k === 'g' ? 'group_ids' : 'user_ids'
  if (props.modelValue[key].includes(id)) return
  emit('update:modelValue', { ...props.modelValue, [key]: [...props.modelValue[key], id] })
}
function drop(key: 'user_ids' | 'group_ids', id: string) {
  emit('update:modelValue', { ...props.modelValue, [key]: props.modelValue[key].filter((x) => x !== id) })
}
</script>

<style scoped>
.pp { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; min-height: 28px; }
.chip { display: inline-flex; align-items: center; gap: 6px; padding: 2px 4px 2px 10px; border: 1px solid var(--border); border-radius: 999px; font-size: 13px; background: var(--surface); }
.chip .tag { font-size: 11px; }
.x { width: 24px; height: 24px; border: 0; background: transparent; color: var(--muted); border-radius: 999px; cursor: pointer; font-size: 15px; line-height: 1; }
.x:hover { background: var(--hover); color: var(--text); }
</style>
