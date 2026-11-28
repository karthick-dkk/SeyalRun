<template>
  <div class="tag-editor">
    <div class="tag-editor-chips">
      <span v-for="k in keys" :key="k" class="tag-chip">
        <span class="tag-k">{{ k }}</span>=<span>{{ modelValue[k] }}</span>
        <button type="button" class="tag-x" :disabled="disabled" :aria-label="`Remove tag ${k}`" @click="remove(k)">×</button>
      </span>
      <span v-if="!keys.length" class="text-muted-sm">No tags.</span>
    </div>
    <div class="tag-editor-add">
      <input v-model="newKey" class="input" placeholder="key (e.g. env)" maxlength="63" :disabled="disabled"
        aria-label="Tag key" @keydown.enter.prevent="add" />
      <span>=</span>
      <input v-model="newValue" class="input" placeholder="value (e.g. prod)" maxlength="128" :disabled="disabled"
        aria-label="Tag value" @keydown.enter.prevent="add" />
      <button type="button" class="btn btn-sm" :disabled="disabled || !newKey.trim() || !newValue.trim()" @click="add">
        {{ newKey.trim() in modelValue ? 'Replace' : 'Add' }}
      </button>
    </div>
    <div v-if="err" class="tag-err" role="alert">{{ err }}</div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { tagPairError, type Tags } from './tags'

// v-model is the OWN tags (key -> value). One value per key: adding an existing
// key replaces its value.
const props = defineProps<{ modelValue: Tags; disabled?: boolean }>()
const emit = defineEmits<{ (e: 'update:modelValue', v: Tags): void }>()

const newKey = ref('')
const newValue = ref('')
const err = ref('')
const keys = computed(() => Object.keys(props.modelValue || {}).sort())

function add() {
  const k = newKey.value.trim()
  const v = newValue.value.trim()
  err.value = tagPairError(k, v)
  if (err.value) return
  emit('update:modelValue', { ...props.modelValue, [k]: v })
  newKey.value = ''
  newValue.value = ''
}
function remove(k: string) {
  const next = { ...props.modelValue }
  delete next[k]
  emit('update:modelValue', next)
}
</script>

<style scoped>
.tag-editor { display: flex; flex-direction: column; gap: 6px; }
.tag-editor-chips { display: flex; flex-wrap: wrap; gap: 4px; min-height: 22px; align-items: center; }
.tag-chip {
  display: inline-flex; align-items: center; gap: 1px; padding: 1px 4px 1px 8px; border-radius: 999px;
  font-size: 11.5px; font-family: var(--mono, ui-monospace, monospace);
  background: color-mix(in srgb, var(--info) 14%, transparent); color: var(--info);
}
.tag-k { font-weight: 600; }
.tag-x { background: none; border: 0; color: inherit; cursor: pointer; font-size: 13px; line-height: 1; padding: 0 4px; opacity: .75; }
.tag-x:hover { opacity: 1; }
.tag-editor-add { display: flex; gap: 6px; align-items: center; }
.tag-editor-add .input { flex: 1 1 0; min-width: 0; }
.tag-err { color: var(--danger, var(--bad)); font-size: 12px; }
</style>
