<template>
  <section class="card">
    <div class="bar">
      <div class="seg" role="group" aria-label="Framework">
        <button v-for="f in FRAMEWORKS" :key="f.k" type="button" class="pc-f" :class="{ on: fw === f.k }" :aria-pressed="fw === f.k" @click="fw = f.k">{{ f.l }}</button>
      </div>
      <label for="pc-os" class="vh">Distribution</label>
      <select id="pc-os" v-model="os" class="in" style="width:auto"><option v-for="d in data?.distros || []" :key="d.key" :value="d.key">{{ d.label }}</option></select>
      <label for="pc-lv" class="vh">CIS level</label>
      <select id="pc-lv" v-model.number="level" class="in" style="width:auto"><option :value="1">CIS Level 1</option><option :value="2">CIS Level 2 (includes Level 1)</option></select>
      <label for="pc-q" class="vh">Search controls</label>
      <input id="pc-q" v-model="q" class="in" type="search" placeholder="Number or title…" style="flex:1 1 160px;max-width:280px" />
      <label class="row" style="gap:6px;font-size:13px"><input v-model="onlySettable" type="checkbox" class="chk" /> Only what a policy can set</label>
    </div>
    <div class="bar">
      <span class="muted pc-sum">{{ rows.length }} controls, {{ settable }} of them with a setting a policy can keep in place.
        {{ fw === 'cis' ? 'The rest are checked by a CIS scan.' : 'A setting supports the control; it does not prove it on its own.' }}</span>
      <template v-if="canCreate">
        <button class="btn sm" type="button" :disabled="!settable" @click="selectShown">Select all shown</button>
        <button class="btn sm" type="button" :disabled="!picked.size" @click="picked.clear()">Clear</button>
        <button class="btn sm p" type="button" :disabled="!picked.size" @click="create">New policy from {{ picked.size || 'selected' }} setting{{ picked.size === 1 ? '' : 's' }}</button>
      </template>
    </div>
    <div v-if="failed" class="empty-state"><b>Could not load the control list</b><button class="btn sm" type="button" @click="load">Retry</button></div>
    <div v-else-if="!data" class="empty-state">Loading…</div>
    <template v-else>
      <div class="tw"><table class="t">
        <thead><tr><th v-if="canCreate"><span class="vh">Select</span></th><th>{{ fw === 'cis' ? 'Section' : 'Control' }}</th><th class="pc-title">Title</th><th>Server policy</th><th>Latest scans</th></tr></thead>
        <tbody>
          <tr v-for="r in shown.slice(0, limit)" :key="r.id">
            <td v-if="canCreate" class="pc-c"><input v-if="r.settings.length" type="checkbox" class="chk" :aria-label="`Select ${r.number} ${r.title}`" :checked="isOn(r)" @change="toggle(r)" /></td>
            <td class="mono pc-n">{{ r.number || '—' }}</td>
            <td class="pc-t"><span class="nm">{{ r.title }}</span><span class="s2">{{ r.note }}{{ fw !== 'cis' && r.rules ? ` · ${r.rules} CIS rule${r.rules === 1 ? '' : 's'}` : '' }}</span></td>
            <td class="pc-t"><span v-for="s in r.settings" :key="s.where" class="tag mono pc-s">{{ settingText(s) }}</span><span v-if="!r.settings.length" class="muted">{{ r.manual ? 'Needs a person' : r.rules ? 'Scan only' : 'No CIS rule' }}</span></td>
            <td>
              <router-link v-if="status[r.id]" class="b" :class="STATUS[status[r.id]].kind" :title="STATUS[status[r.id]].help" :to="`/compliance/${encodeURIComponent(scanKey)}`">{{ STATUS[status[r.id]].label }}</router-link>
              <span v-else class="muted">Not scanned</span>
            </td>
          </tr>
        </tbody>
      </table></div>
      <div v-if="!shown.length" class="empty-state"><b>No controls</b>Nothing matches these filters.</div>
      <div v-if="shown.length > limit" class="foot"><span>{{ limit }} of {{ shown.length }}</span><button class="btn sm" type="button" @click="limit += PAGE">Show more</button></div>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import api from '@/api/client'
import { STATUS, type Status } from '@/components/posture/compliance'
import { loadControls, rowsOf, settingText, type ControlData, type ControlRow, type Setting } from '@/composables/controls'

defineProps<{ canCreate: boolean }>()
const emit = defineEmits<{ (e: 'create', settings: Setting[], from: string): void }>()

const PAGE = 100
const FRAMEWORKS = [{ k: 'cis', l: 'CIS' }, { k: 'pci_dss', l: 'PCI DSS' }, { k: 'iso27001', l: 'ISO 27001' }, { k: 'soc2', l: 'SOC 2' }]
const fw = ref('cis'); const os = ref('ubuntu2404'); const level = ref<1 | 2>(2)
const q = ref(''); const onlySettable = ref(false); const limit = ref(PAGE)
const data = ref<ControlData | null>(null); const failed = ref(false)
async function load() { failed.value = false; try { data.value = await loadControls() } catch { failed.value = true } }
load()

const distro = computed(() => data.value?.distros.find((d) => d.key === os.value))
const rows = computed<ControlRow[]>(() => (data.value && distro.value ? rowsOf(data.value, fw.value, distro.value, level.value) : []))
const settable = computed(() => rows.value.filter((r) => r.settings.length).length)
const shown = computed(() => {
  const n = q.value.trim().toLowerCase()
  return rows.value.filter((r) => (!onlySettable.value || r.settings.length) && (!n || `${r.number} ${r.title} ${r.settings.map(settingText).join(' ')}`.toLowerCase().includes(n)))
})
watch([fw, os, level, q, onlySettable], () => { limit.value = PAGE })

// What is picked is settings, not rows: one setting can serve several controls, also across frameworks.
const picked = reactive(new Map<string, Setting>())
// Values differ between distributions and levels, so a pick never carries over to another one.
watch([os, level], () => picked.clear())
const isOn = (r: ControlRow) => r.settings.every((s) => picked.has(s.where))
function toggle(r: ControlRow) { const on = isOn(r); for (const s of r.settings) on ? picked.delete(s.where) : picked.set(s.where, s) }
function selectShown() { for (const r of shown.value) for (const s of r.settings) picked.set(s.where, s) }
const create = () => emit('create', [...picked.values()], `${distro.value?.label}, CIS Level ${level.value}`)

// Results are extra: without the compliance module, or without a scan, the list stands on its own.
const status = ref<Record<string, Status>>({})
const scanKey = computed(() => (fw.value === 'cis' && distro.value ? `cis:${distro.value.benchmark}:${distro.value.profiles[level.value]}` : fw.value))
let asked = 0
watch(scanKey, async (key) => {
  const mine = ++asked
  status.value = {}
  try {
    if (!((await api.get('/posture/compliance/frameworks')).data?.items || []).some((f: any) => f.key === key)) return
    const items = (await api.get(`/posture/compliance/frameworks/${encodeURIComponent(key)}`)).data?.items || []
    if (mine !== asked) return
    status.value = Object.fromEntries(items.filter((c: any) => c.status !== 'not_assessed').map((c: any) => [fw.value === 'cis' ? c.id.split('content_rule_').pop() : c.id, c.status]))
  } catch { /* shown as not scanned */ }
}, { immediate: true })
</script>

<style scoped>
.seg > .pc-f.on { background: var(--primary); color: #fff; }
.pc-sum { flex: 1 1 320px; font-size: 13px; }
.pc-c { width: 34px; }
.pc-title { width: 45%; }
.pc-n { white-space: nowrap; }
.pc-t { white-space: normal; }
.pc-s { margin: 2px 4px 2px 0; }
</style>
