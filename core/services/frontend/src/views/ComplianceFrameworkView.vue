<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <router-link class="lk" to="/compliance">← Frameworks</router-link>
          <h1 class="h1">{{ fw?.label || 'Framework' }}</h1>
          <p v-if="fw" class="sub">{{ plural(fw.hosts_in_scope, 'host') }} in scope{{ fw.group_ids.length ? `: ${fw.group_ids.map(groupName).join(', ')}` : fw.kind === 'benchmark' ? ': every host scanned with this profile' : ': every enabled Linux host' }}.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
          <button v-if="fw" class="btn" type="button" @click="saveFile(`${fileName(fw.key)}.csv`, toCsv(controls), 'text/csv')">Export CSV</button>
          <button v-if="auth.isAdmin && fw" class="btn" type="button" @click="openSnaps">Snapshots</button>
          <button v-if="auth.isAdmin && fw" class="btn" type="button" @click="openScope">Change scope</button>
        </div>
      </div>

      <div v-if="missing" class="card"><div class="empty-state"><b>Framework not found</b>A CIS benchmark is listed while a scan of it is imported for a host you can see.</div></div>
      <div v-else class="stack">
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <template v-if="fw">
          <section class="tiles" aria-label="Status">
            <button v-for="s in STATUSES" :key="s" type="button" class="card stat tile" :aria-pressed="fStatus === s" :class="{ on: fStatus === s }" :title="STATUS[s].help" @click="fStatus = fStatus === s ? '' : s">
              <span class="l">{{ STATUS[s].label }}</span><span class="v">{{ fw.counts[s] }}</span>
            </button>
          </section>
          <p v-if="fw.kind === 'standard'" class="hint" style="margin:0">Scans can show that a control fails. They cannot prove on their own that it holds, so a clean control waits for a person to attest it. The mapping is SeyalRun's and does not replace your auditor's.</p>
          <section class="card">
            <div class="bar">
              <label for="cf-q" class="vh">Search controls</label><input id="cf-q" v-model="q" class="in" style="flex:1 1 220px;max-width:340px" placeholder="Number or title…" />
              <label for="cf-st" class="vh">Status</label>
              <select id="cf-st" v-model="fStatus" class="in" style="width:auto"><option value="">Any status</option><option v-for="s in STATUSES" :key="s" :value="s">{{ STATUS[s].label }}</option></select>
              <label v-if="fw.kind === 'standard'" class="row" style="gap:6px;font-size:13px"><input v-model="hideManual" type="checkbox" class="chk" /> Hide controls scans cannot help with</label>
            </div>
            <div class="tw"><table class="t">
              <thead><tr><th>{{ fw.kind === 'benchmark' ? 'Section' : 'Control' }}</th><th>Title</th><th v-if="fw.kind === 'benchmark'">Severity</th><th v-else>Scans can help</th><th>Status</th><th>Owner</th><th class="r">Hosts failing</th><th class="r">Hosts with a result</th></tr></thead>
              <tbody>
                <tr v-for="c in shown.slice(0, limit)" :key="c.id" style="cursor:pointer" tabindex="0" @click="open(c)" @keydown.enter="open(c)">
                  <td class="mono">{{ fw.kind === 'benchmark' ? c.group || '—' : c.id }}</td>
                  <td style="white-space:normal"><span class="nm">{{ c.title }}</span><span v-if="fw.kind === 'standard'" class="s2">{{ c.group }}</span></td>
                  <td v-if="fw.kind === 'benchmark'" class="muted">{{ label(c.severity || '') }}</td>
                  <td v-else class="muted">{{ c.coverage === 'manual' ? 'No' : 'Yes' }}</td>
                  <td><span class="b" :class="STATUS[c.status].kind" :title="STATUS[c.status].help">{{ STATUS[c.status].label }}</span><span v-if="c.status !== c.scan_status" class="s2">Scans: {{ STATUS[c.scan_status].label.toLowerCase() }}</span></td>
                  <td class="muted">{{ recOf(c, 'owner')?.text || '—' }}</td>
                  <td class="r num"><b v-if="c.hosts_failing" style="color:var(--bad)">{{ c.hosts_failing }}</b><span v-else class="muted">0</span></td>
                  <td class="r num">{{ c.hosts_assessed }} / {{ fw.hosts_in_scope }}</td>
                </tr>
              </tbody>
            </table></div>
            <div v-if="!shown.length" class="empty-state"><b>No controls</b>Nothing matches these filters.</div>
            <div v-if="shown.length > limit" class="foot"><span>{{ limit }} of {{ shown.length }}</span><button class="btn sm" type="button" @click="limit += PAGE">Show more</button></div>
          </section>
        </template>
        <div v-else-if="loading" class="empty-state">Loading…</div>
      </div>
    </div>

    <SlidePanel :model-value="!!sel" :title="sel ? (fw?.kind === 'benchmark' ? `${sel.group} ${sel.title}`.trim() : `${sel.id} ${sel.title}`) : ''" :width="820" @close="sel = null">
      <div class="stack" style="gap:14px">
        <div v-if="dError" class="callout" style="--c:var(--bad)" role="alert">{{ dError }}</div>
        <template v-if="sel"><div><span class="b" :class="STATUS[sel.status].kind">{{ STATUS[sel.status].label }}</span> <span class="muted">{{ STATUS[sel.status].help }}</span></div></template>
        <template v-if="detail">
          <ControlRecords :framework="key" :control="detail.id" :kinds="detail.kinds" :records="detail.records" @changed="changed" />
          <b>Scan results</b>
          <div v-if="!detail.rules.length" class="muted">{{ detail.coverage === 'manual' ? 'No scan rule can show this control. It needs a person\'s evidence.' : 'No imported scan holds a rule for this control.' }}</div>
          <details v-for="r in rules" :key="r.rule_id" class="card rule" :open="rules.length === 1">
            <summary><span class="b" :class="r.failing ? 'bad' : r.open ? 'warn' : 'ok'">{{ r.failing ? `${r.failing} failing` : r.open ? `${r.open} open` : 'Clean' }}</span> <span class="nm">{{ r.title }}</span>
              <span class="s2 mono">{{ shortRule(r.rule_id) }}{{ r.refs.length ? ` · ${r.refs.join(', ')}` : '' }}</span></summary>
            <table class="t"><tbody><tr v-for="h in r.hosts" :key="h.host_id">
              <td><router-link class="lk" :to="`/posture/hosts/${h.host_id}`">{{ h.hostname }}</router-link></td>
              <td><span class="b" :class="(RESULT[h.result] || RESULT.unknown).kind">{{ (RESULT[h.result] || RESULT.unknown).label }}</span> <span v-if="!h.fresh" class="b warn">Too old</span></td>
            </tr></tbody></table>
          </details>
          <div v-if="detail.hosts_without_result.length"><b>{{ plural(detail.hosts_in_scope - detail.hosts_assessed, 'host') }} without a result</b>
            <div class="muted">{{ detail.hosts_without_result.slice(0, 30).map((h: any) => h.hostname).join(', ') }}{{ detail.hosts_without_result.length > 30 ? ' …' : '' }}</div></div>
        </template>
        <div v-else-if="!dError" class="muted">Loading…</div>
      </div>
    </SlidePanel>

    <div v-if="snaps" class="modal-overlay" @click.self="snaps = null">
      <div class="modal" role="dialog" aria-label="Snapshots" style="width:min(640px,96vw)">
        <div class="modal-header"><span>Snapshots</span><button class="btn sm ib g" type="button" aria-label="Close" @click="snaps = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p style="margin:0">A snapshot keeps every control, decision, host and scan as they are now. It cannot be changed or deleted.</p>
          <form class="row" style="gap:8px" @submit.prevent="takeSnap"><label for="sn-note" class="vh">Note</label><input id="sn-note" v-model="snNote" class="in" maxlength="1000" placeholder="Note, such as Q1 audit" style="flex:1" />
            <button class="btn p" type="submit" :disabled="snBusy">{{ snBusy ? 'Working…' : 'Take snapshot' }}</button></form>
          <div v-if="snError" class="callout" style="--c:var(--bad)" role="alert">{{ snError }}</div>
          <div v-if="snaps.length" class="tw"><table class="t"><thead><tr><th>Taken</th><th>Note</th><th class="r">Failing</th><th class="r">Passing</th><th class="r"><span class="vh">Download</span></th></tr></thead>
            <tbody><tr v-for="s in snaps" :key="s.id"><td>{{ fmtTime(s.created_at) }}<span class="s2">{{ s.created_by_name }}</span></td><td style="white-space:normal">{{ s.note || '—' }}</td>
              <td class="r num">{{ s.counts.failing }}</td><td class="r num">{{ s.counts.passing }} / {{ s.controls }}</td>
              <td class="r"><button class="btn sm" type="button" @click="download(s, 'csv')">CSV</button> <button class="btn sm" type="button" @click="download(s, 'json')">JSON</button></td></tr></tbody></table></div>
          <div v-else class="muted">No snapshot yet.</div>
        </div>
      </div>
    </div>

    <div v-if="scope" class="modal-overlay" @click.self="scope = null">
      <div class="modal" role="dialog" aria-label="Change scope" style="width:min(480px,96vw)">
        <div class="modal-header"><span>Change scope</span><button class="btn sm ib g" type="button" aria-label="Close" @click="scope = null">×</button></div>
        <div class="modal-body stack" style="gap:10px">
          <p style="margin:0">Pick the host groups this framework applies to. Child groups are included. With none picked it covers {{ fw?.kind === 'benchmark' ? 'the hosts that were scanned with this profile' : 'every enabled Linux host' }}.</p>
          <div class="glist"><label v-for="g in groups" :key="g.id" class="row" style="gap:8px"><input v-model="scope" type="checkbox" class="chk" :value="g.id" /> {{ g.name }}</label>
            <span v-if="!groups.length" class="muted">There are no host groups.</span></div>
          <div v-if="scError" class="callout" style="--c:var(--bad)" role="alert">{{ scError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="scope = null">Cancel</button><button class="btn p" type="button" :disabled="scBusy" @click="saveScope">{{ scBusy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import ControlRecords from '@/components/posture/ControlRecords.vue'
import SlidePanel from '@/components/common/SlidePanel.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { fmtTime } from '@/composables/timezone'
import { detailOf, label } from '@/composables/patchingUtil'
import { RESULT, STATUS, STATUSES, plural, recOf, saveFile, shortRule, toCsv, type Control, type Framework, type Status } from '@/components/posture/compliance'

const PAGE = 100
const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const key = computed(() => String(route.params.key))
const base = computed(() => `/posture/compliance/frameworks/${encodeURIComponent(key.value)}`)

const fw = ref<Framework | null>(null); const controls = ref<Control[]>([])
const loading = ref(false); const missing = ref(false); const error = ref('')
const q = ref(''); const fStatus = ref<Status | ''>(''); const hideManual = ref(false); const limit = ref(PAGE)
const shown = computed(() => {
  const s = q.value.trim().toLowerCase()
  return controls.value.filter((c) => (!fStatus.value || c.status === fStatus.value) && !(hideManual.value && c.coverage === 'manual')
    && (!s || `${c.id} ${c.group} ${c.title}`.toLowerCase().includes(s)))
})
watch([q, fStatus, hideManual], () => { limit.value = PAGE })

const groups = ref<{ id: string; name: string }[]>([])
const groupName = (id: string) => groups.value.find((g) => g.id === id)?.name || id
async function load() {
  loading.value = true; error.value = ''; missing.value = false
  try { const d = (await api.get(base.value)).data; fw.value = d; controls.value = d.items }
  catch (e: any) { fw.value = null; if (e?.response?.status === 404) missing.value = true; else error.value = detailOf(e, 'Could not load the framework.') }
  finally { loading.value = false }
}
onMounted(async () => {
  // a link from the approvals list opens its control
  load().then(() => { const c = controls.value.find((x) => x.id === route.query.control); if (c) open(c) })
  try { groups.value = ((await api.get('/host-groups')).data || []).map((g: any) => ({ id: g.id, name: g.name || g.id })) } catch { groups.value = [] }
})
watch(key, (k, old) => { if (route.name === 'compliance-framework' && k !== old) load() })

const sel = ref<Control | null>(null); const detail = ref<any>(null); const dError = ref('')
const rules = computed(() => (detail.value?.rules || []).map((r: any) => ({
  ...r, failing: r.hosts.filter((h: any) => h.result === 'fail' && h.fresh).length,
  open: r.hosts.filter((h: any) => !h.fresh || ['error', 'unknown', 'notchecked'].includes(h.result)).length,
})).sort((a: any, b: any) => b.failing - a.failing || b.open - a.open))
async function open(c: Control) {
  sel.value = c; detail.value = null; dError.value = ''
  try { const d = (await api.get(`${base.value}/controls/${encodeURIComponent(c.id)}`)).data; if (sel.value === c) detail.value = d }
  catch (e: any) { if (sel.value === c) dError.value = detailOf(e, 'Could not load the control.') }
}

/** A decision changed: the status of the control and the totals may have too. */
async function changed() {
  await load()
  const c = controls.value.find((x) => x.id === sel.value?.id)
  if (c) await open(c)
}
watch(sel, (c) => { if (!c && route.query.control) router.replace({ query: {} }) })

const snaps = ref<any[] | null>(null); const snNote = ref(''); const snBusy = ref(false); const snError = ref('')
const fileName = (k: string) => `${k.replace(/[^A-Za-z0-9_.-]+/g, '-')}-${new Date().toISOString().slice(0, 10)}`
async function openSnaps() {
  snError.value = ''; snNote.value = ''; snaps.value = []
  try { snaps.value = (await api.get(`${base.value}/snapshots`)).data.items } catch (e: any) { snError.value = detailOf(e, 'Could not load the snapshots.') }
}
async function takeSnap() {
  snBusy.value = true; snError.value = ''
  try { const s = (await api.post(`${base.value}/snapshots`, { note: snNote.value })).data; snaps.value = [s, ...(snaps.value || [])]; snNote.value = '' }
  catch (e: any) { snError.value = detailOf(e, 'Could not take the snapshot.') } finally { snBusy.value = false }
}
async function download(s: any, as: 'csv' | 'json') {
  snError.value = ''
  try {
    const d = (await api.get(`/posture/compliance/snapshots/${s.id}`)).data
    const name = `${s.framework.replace(/[^A-Za-z0-9_.-]+/g, '-')}-${s.created_at.slice(0, 10)}`
    if (as === 'csv') saveFile(`${name}.csv`, toCsv(d.items), 'text/csv'); else saveFile(`${name}.json`, JSON.stringify(d, null, 2), 'application/json')
  } catch (e: any) { snError.value = detailOf(e, 'Could not load the snapshot.') }
}

const scope = ref<string[] | null>(null); const scBusy = ref(false); const scError = ref('')
function openScope() { scope.value = [...(fw.value?.group_ids || [])]; scError.value = '' }
async function saveScope() {
  scBusy.value = true; scError.value = ''
  try { await api.put(`${base.value}/scope`, { group_ids: scope.value }); scope.value = null; await load() }
  catch (e: any) { scError.value = detailOf(e, 'Could not change the scope.') } finally { scBusy.value = false }
}
</script>

<style scoped>
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.tile { font: inherit; color: inherit; text-align: left; cursor: pointer; }
.tile:hover, .tile.on { border-color: var(--link); }
.tile:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
tr[tabindex]:focus-visible { outline: 2px solid var(--link); outline-offset: -2px; }
.rule { padding: 10px 12px; }
.rule summary { cursor: pointer; }
.rule .s2 { display: block; margin: 4px 0 0 16px; overflow-wrap: anywhere; }
.rule .t { margin-top: 8px; }
.glist { max-height: 300px; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; }
</style>
