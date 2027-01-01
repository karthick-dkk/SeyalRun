<template>
  <section class="stack" style="gap:10px">
    <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap">
      <b>Decisions</b>
      <span v-if="auth.isAdmin" class="acts"><button v-for="k in kinds" :key="k" class="btn sm" type="button" @click="start(k)">{{ KIND[k].add }}</button></span>
    </div>

    <form v-if="form" class="card fm stack" style="gap:10px" @submit.prevent="save">
      <p class="hint" style="margin:0">{{ KIND[form.kind].help }}</p>
      <div><label for="cr-text" class="lbl">{{ KIND[form.kind].text }}</label>
        <input v-if="form.kind === 'owner'" id="cr-text" v-model="form.text" class="in" maxlength="200" style="width:100%" />
        <textarea v-else id="cr-text" v-model="form.text" class="in" rows="3" maxlength="2000" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
      <template v-if="form.kind !== 'owner'">
        <div><label for="cr-ev" class="lbl">Evidence{{ form.kind === 'attestation' ? '' : ' (optional)' }}</label>
          <input id="cr-ev" v-model="form.evidence" class="in" maxlength="2000" placeholder="Link, document or ticket an auditor can open" style="width:100%" /></div>
        <div><label for="cr-day" class="lbl">Valid until</label><input id="cr-day" v-model="form.valid_until" type="date" class="in" :min="day(0)" :max="day(366)" />
          <div class="hint">One year at most. After this day it no longer counts.</div></div>
      </template>
      <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
      <div class="acts"><button class="btn sm" type="button" @click="form = null">Cancel</button>
        <button class="btn sm p" type="submit" :disabled="busy || !form.text.trim() || (form.kind === 'attestation' && !form.evidence.trim()) || (form.kind !== 'owner' && !form.valid_until)">{{ busy ? 'Saving…' : KIND[form.kind].approval ? 'Ask for approval' : 'Save' }}</button></div>
    </form>
    <div v-else-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>

    <div v-if="!records.length" class="muted">Nothing recorded on this control.</div>
    <RecordCard v-for="r in shown" :key="r.id" :record="r" @changed="emit('changed')" @error="(m: string) => (error = m)" />
    <button v-if="past.length" class="btn sm g" type="button" style="align-self:flex-start" @click="history = !history">{{ history ? 'Hide history' : `Show history (${past.length})` }}</button>
  </section>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import RecordCard from './RecordCard.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { detailOf } from '@/composables/patchingUtil'
import { KIND, type Kind, type Rec } from './compliance'

const props = defineProps<{ framework: string; control: string; kinds: Kind[]; records: Rec[] }>()
const emit = defineEmits<{ changed: [] }>()
const auth = useAuthStore()

const live = (r: Rec) => r.state === 'active' || r.state === 'pending'
const past = computed(() => props.records.filter((r) => !live(r)))
const history = ref(false)
const shown = computed(() => (history.value ? props.records : props.records.filter(live)))

const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10)
const form = ref<{ kind: Kind; text: string; evidence: string; valid_until: string } | null>(null)
const busy = ref(false); const error = ref('')
function start(kind: Kind) { error.value = ''; form.value = { kind, text: '', evidence: '', valid_until: day(365) } }
async function save() {
  if (!form.value) return
  busy.value = true; error.value = ''
  const f = form.value
  try {
    await api.post(`/posture/compliance/frameworks/${encodeURIComponent(props.framework)}/controls/${encodeURIComponent(props.control)}/records`,
      f.kind === 'owner' ? { kind: f.kind, text: f.text } : f)
    form.value = null
    emit('changed')
  } catch (e: any) { error.value = detailOf(e, 'Could not save it.') } finally { busy.value = false }
}
</script>

<style scoped>
.fm { padding: 12px; }
</style>
