<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">Frameworks</h1>
          <p class="sub">CIS benchmark results of your Linux hosts, and what they say about PCI DSS, ISO 27001 and SOC 2.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
          <template v-if="auth.isAdmin && !unavailable"><button class="btn" type="button" @click="openImport">Import scan</button><button class="btn p" type="button" @click="scanNow">Scan now</button></template>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="load">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <div class="tabs" role="tablist">
          <button role="tab" :aria-selected="tab === 'frameworks'" :class="['tab', { on: tab === 'frameworks' }]" @click="setTab('frameworks')">Frameworks</button>
          <button role="tab" :aria-selected="tab === 'scans'" :class="['tab', { on: tab === 'scans' }]" @click="setTab('scans')">Scans <span class="cnt">{{ runs.length }}</span></button>
          <button v-if="auth.isAdmin" role="tab" :aria-selected="tab === 'approvals'" :class="['tab', { on: tab === 'approvals' }]" @click="setTab('approvals')">Waiting for approval <span class="cnt" :class="{ hot: pending.length }">{{ pending.length }}</span></button>
        </div>
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>

        <template v-if="tab === 'frameworks'">
          <section v-for="g in sections" :key="g.title" class="stack" style="gap:10px">
            <h2 class="h2">{{ g.title }}</h2>
            <div v-if="g.items.length" class="fw">
              <router-link v-for="f in g.items" :key="f.key" class="card fwc" :to="`/compliance/${encodeURIComponent(f.key)}`">
                <div class="fwt"><span class="nm">{{ f.label }}</span><span v-if="f.level" class="tag">Level {{ f.level }}</span></div>
                <div v-if="f.kind === 'benchmark'" class="fwv">{{ f.score ?? '—' }}<small v-if="f.score != null">%</small> <span class="muted fws">of the rules pass on every host in scope</span></div>
                <div v-else class="fwv">{{ f.controls - f.counts.not_assessed }} <span class="muted fws">of {{ f.controls }} controls have scan results</span></div>
                <StatusBar :counts="f.counts" />
                <div class="fwb">
                  <template v-for="s in STATUSES" :key="s"><span v-if="f.counts[s]" class="b" :class="STATUS[s].kind" :title="STATUS[s].help">{{ f.counts[s] }} {{ STATUS[s].label.toLowerCase() }}</span></template>
                </div>
                <div class="muted fws">{{ plural(f.hosts_in_scope, 'host') }} in scope{{ f.group_ids.length ? `, from ${plural(f.group_ids.length, 'host group')}` : '' }}</div>
              </router-link>
            </div>
            <div v-else-if="!loading" class="card"><div class="empty-state"><b>No CIS scan yet</b>{{ auth.isAdmin ? 'Scan your Linux hosts from here, or import the result file of a scan you ran yourself.' : 'An admin has not scanned a host yet.' }}
              <div v-if="auth.isAdmin" style="margin-top:12px"><button class="btn" type="button" @click="scanNow">Scan now</button></div></div></div>
          </section>
          <p class="hint">Scans older than {{ maxAge }} days do not count. This is evidence for an audit, not a certification.</p>
        </template>

        <section v-else-if="tab === 'approvals'" class="stack" style="gap:10px">
          <RecordCard v-for="r in pending" :key="r.id" :record="r" where @changed="load" @error="(m: string) => (error = m)" />
          <div v-if="!pending.length && !loading" class="card"><div class="empty-state"><b>Nothing is waiting</b>Exceptions and "not applicable" requests appear here until a second admin decides.</div></div>
        </section>

        <template v-else>
        <OwnScans v-model:open="scanning" @stored="load" />
        <section class="card">
          <div class="rh"><h2 class="h2">Results</h2></div>
          <div class="tw"><table class="t">
            <thead><tr><th>Host</th><th>Profile</th><th>Scanned</th><th class="r">Pass</th><th class="r">Fail</th><th class="r">Other</th><th>State</th><th>Added by</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
            <tbody>
              <tr v-for="r in runs" :key="r.id">
                <td><router-link class="lk" :to="`/posture/hosts/${r.host_id}`">{{ r.hostname || r.host_id }}</router-link></td>
                <td style="white-space:normal;max-width:380px"><span class="nm">{{ r.profile_title || r.profile_id }}</span><span class="s2">Content {{ r.benchmark_version || 'unknown' }}</span></td>
                <td class="muted" :title="fmtTime(r.evaluated_at)">{{ ago(r.evaluated_at) }}</td>
                <td class="r num">{{ r.counts.pass }}</td>
                <td class="r num"><b :style="r.counts.fail ? 'color:var(--bad)' : ''">{{ r.counts.fail }}</b></td>
                <td class="r num muted">{{ other(r) }}</td>
                <td><span class="b" :class="!r.current ? 'off' : r.fresh ? 'ok' : 'warn'">{{ !r.current ? 'Replaced' : r.fresh ? 'Current' : 'Too old' }}</span></td>
                <td class="muted">{{ r.imported_by_name || '—' }}</td>
                <td class="r"><button v-if="auth.isAdmin" class="btn sm" type="button" :aria-label="`Remove the scan of ${r.hostname}`" @click="remove(r)">Remove</button></td>
              </tr>
            </tbody>
          </table></div>
          <div v-if="!runs.length && !loading" class="empty-state"><b>No results</b>The results of scans, and imported ones, appear here.</div>
        </section>
        </template>
        <div v-if="loading && !frameworks.length" class="empty-state">Loading…</div>
      </div>
    </div>

    <div v-if="importing" class="modal-overlay" @click.self="importing = false">
      <div class="modal" role="dialog" aria-label="Import scan" style="width:min(560px,96vw)">
        <div class="modal-header"><span>Import scan</span><button class="btn sm ib g" type="button" aria-label="Close" @click="importing = false">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <div><label for="ci-host" class="lbl">Scanned host</label>
            <select id="ci-host" v-model="imHost" class="in" style="width:100%"><option value="">Select the host…</option><option v-for="h in hostOptions" :key="h.id" :value="h.id">{{ h.name }}</option></select></div>
          <div><label for="ci-file" class="lbl">OpenSCAP result file</label>
            <input id="ci-file" type="file" accept=".xml" class="in" style="height:auto;padding:6px;width:100%" @change="imFile = ($event.target as HTMLInputElement).files?.[0] || null" />
            <div class="hint">What <span class="mono">oscap xccdf eval --results</span> or <span class="mono">--results-arf</span> wrote. Example for CIS Level 2 on Ubuntu 24.04:</div>
            <pre class="mono cmd">{{ COMMAND }}</pre></div>
          <div v-if="imError" class="callout" style="--c:var(--bad)" role="alert">{{ imError }}</div>
          <div v-if="imResult" class="callout" :style="`--c:var(--${imResult.host_mismatch ? 'warn' : 'ok'})`" role="status">
            {{ imResult.duplicate ? 'This file was already imported.' : `Imported: ${imResult.counts.pass} pass, ${imResult.counts.fail} fail.` }}
            <template v-if="!imResult.current"> A newer scan of this host is already there, so this one changes no status.</template>
            <template v-if="imResult.host_mismatch"> The file says it was scanned on <b>{{ imResult.target }}</b>, not {{ imResult.hostname }}. If you picked the wrong host, remove it under Scans.</template>
          </div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="importing = false">Close</button><button class="btn p" type="button" :disabled="!imHost || !imFile || imBusy" @click="submitImport">{{ imBusy ? 'Importing…' : 'Import' }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import OwnScans from '@/components/posture/OwnScans.vue'
import RecordCard from '@/components/posture/RecordCard.vue'
import StatusBar from '@/components/posture/StatusBar.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { fmtTime } from '@/composables/timezone'
import { useConfirm } from '@/composables/useConfirm'
import { ago, detailOf, isDown } from '@/composables/patchingUtil'
import { STATUS, STATUSES, plural, type Framework, type Rec, type Run } from '@/components/posture/compliance'

const COMMAND = `sudo oscap xccdf eval --results results.xml \\
  --profile xccdf_org.ssgproject.content_profile_cis_level2_server \\
  /usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml`

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const { confirm } = useConfirm()

type Tab = 'frameworks' | 'scans' | 'approvals'
const tab = ref<Tab>(route.query.tab === 'scans' ? 'scans' : route.query.tab === 'approvals' && auth.isAdmin ? 'approvals' : 'frameworks')
function setTab(t: Tab) { tab.value = t; router.replace({ query: t === 'frameworks' ? {} : { tab: t } }) }

const scanning = ref(false)
function scanNow() { setTab('scans'); scanning.value = true }

const loading = ref(false); const unavailable = ref(false); const error = ref(''); const notice = ref('')
const frameworks = ref<Framework[]>([]); const runs = ref<Run[]>([]); const maxAge = ref(90)
const pending = ref<Rec[]>([])
const sections = computed(() => [
  { title: 'CIS benchmarks', items: frameworks.value.filter((f) => f.kind === 'benchmark') },
  { title: 'Standards', items: frameworks.value.filter((f) => f.kind === 'standard') },
])
const other = (r: Run) => Object.entries(r.counts).reduce((n, [k, v]) => (k === 'pass' || k === 'fail' ? n : n + v), 0)

async function load() {
  loading.value = true; error.value = ''; unavailable.value = false
  try {
    const [f, r] = await Promise.all([api.get('/posture/compliance/frameworks'), api.get('/posture/compliance/benchmarks')])
    frameworks.value = f.data.items; maxAge.value = f.data.max_age_days; runs.value = r.data.items
    if (auth.isAdmin) pending.value = (await api.get('/posture/compliance/records', { params: { state: 'pending' } })).data.items.filter((x: Rec) => x.state === 'pending')
  } catch (e: any) {
    if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, 'Could not load the frameworks.')
  } finally { loading.value = false }
}
onMounted(load)

async function remove(r: Run) {
  const ok = await confirm(`The scan of ${r.hostname} (${r.profile_title || r.profile_id}) is deleted. An earlier scan of the same profile counts again, if there is one.`,
    { title: 'Remove this scan?', confirmLabel: 'Remove', danger: true })
  if (!ok) return
  error.value = ''; notice.value = ''
  try { await api.delete(`/posture/compliance/benchmarks/${r.id}`); notice.value = `Removed the scan of ${r.hostname}.`; await load() }
  catch (e: any) { error.value = detailOf(e, 'Could not remove the scan.') }
}

const importing = ref(false); const imHost = ref(''); const imFile = ref<File | null>(null)
const imBusy = ref(false); const imError = ref(''); const imResult = ref<any>(null)
const hostOptions = ref<{ id: string; name: string }[]>([])
async function openImport() {
  importing.value = true; imHost.value = ''; imFile.value = null; imError.value = ''; imResult.value = null
  try { hostOptions.value = ((await api.get('/hosts')).data || []).filter((h: any) => h.os_type !== 'windows').map((h: any) => ({ id: h.id, name: h.hostname || h.name || h.id })) }
  catch (e: any) { imError.value = detailOf(e, 'Could not load the hosts.') }
}
async function submitImport() {
  if (!imHost.value || !imFile.value) return
  imBusy.value = true; imError.value = ''; imResult.value = null
  try {
    const fd = new FormData(); fd.append('file', imFile.value); fd.append('host_id', imHost.value)
    imResult.value = (await api.post('/posture/compliance/benchmarks/import', fd, { headers: { 'Content-Type': 'multipart/form-data' } })).data
    await load()
  } catch (e: any) { imError.value = detailOf(e, 'Import failed.') } finally { imBusy.value = false }
}
</script>

<style scoped>
.h2 { font-size: 15px; font-weight: 600; margin: 4px 0 0; }
.rh { padding: 12px 16px 8px; }
.fw { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(330px, 100%), 1fr)); gap: 12px; }
.fwc { padding: 16px; display: flex; flex-direction: column; gap: 10px; color: inherit; text-decoration: none; transition: border-color .15s; }
.fwc:hover { border-color: var(--link); }
.fwc:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.fwt { display: flex; justify-content: space-between; gap: 10px; align-items: flex-start; }
.fwv { font-size: 26px; font-weight: 600; line-height: 1.1; font-variant-numeric: tabular-nums; }
.fwv small { font-size: 16px; }
.fws { font-size: 12.5px; font-weight: 400; }
.fwb { display: flex; flex-wrap: wrap; gap: 6px; }
.cmd { margin: 6px 0 0; padding: 10px; border-radius: 6px; background: var(--surface2); font-size: 12px; overflow-x: auto; }
</style>
