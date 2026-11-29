<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">Patching</h1>
          <p class="sub">Plan, approve and run package updates across your Linux hosts in waves.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="reload">↺</button>
          <button class="btn" type="button" :aria-pressed="view === 'packages'" @click="setView(view === 'packages' ? 'rollouts' : 'packages')">Package operations</button>
          <router-link v-if="auth.isAdmin && !unavailable" class="btn p" to="/patching/new">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
            New rollout
          </router-link>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="reload">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <nav class="tabs" aria-label="Patching sections">
          <a href="#" class="tab" :class="{ on: view === 'rollouts' }" :aria-current="view === 'rollouts' ? 'page' : undefined" @click.prevent="setView('rollouts')">Rollouts <span class="cnt">{{ rollouts.length }}</span></a>
          <router-link class="tab" to="/posture/hosts">Hosts</router-link>
          <router-link class="tab" :to="{ path: '/patching/settings', hash: '#baselines' }">Baselines <span v-if="counts.baselines != null" class="cnt">{{ counts.baselines }}</span></router-link>
          <router-link class="tab" :to="{ path: '/patching/settings', hash: '#windows' }">Maintenance windows <span class="cnt">{{ windows.length }}</span></router-link>
          <router-link class="tab" :to="{ path: '/patching/settings', hash: '#mirrors' }">Mirrors <span v-if="counts.mirrors != null" class="cnt">{{ counts.mirrors }}</span></router-link>
          <router-link class="tab" :to="{ path: '/patching/settings', hash: '#proxies' }">Package proxy <span v-if="counts.proxies != null" class="cnt">{{ counts.proxies }}</span></router-link>
          <a v-if="view === 'packages'" href="#" class="tab on" aria-current="page" @click.prevent>Package operations</a>
        </nav>
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>

        <!-- Package operations (outside a rollout) -->
        <section v-if="view === 'packages'" class="card" aria-label="Package operations">
          <div class="card-header">Package operations <span class="muted" style="font-weight:400">Installs, removals and reboots run on single hosts</span></div>
          <PackageOpsTable :ops="pkgOps" :host-names="hostNames" />
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!pkgOps.length" class="empty-state"><b>No package operations</b>Operations started from a host's page show here.</div>
        </section>

        <template v-else>
          <!-- Needs attention -->
          <section class="tiles" aria-label="Needs attention">
            <button type="button" class="card tile" @click="setFilter('needs')">
              <span class="tl">Waiting for approval</span>
              <span class="tv" style="color:var(--pend)">{{ pendingList.length }}</span>
              <span class="ts">{{ pendingList.length ? `Oldest requested ${ago(oldestPending)}` : 'Nothing to approve' }}</span>
            </button>
            <component :is="runningList.length === 1 ? RouterLink : 'button'" v-bind="runningList.length === 1 ? { to: `/patching/${runningList[0].id}` } : { type: 'button' }" class="card tile" @click="runningList.length !== 1 && setFilter('active')">
              <span class="tl">Running now</span>
              <span class="tv" style="color:var(--info)">{{ runningList.length }}</span>
              <span class="ts">{{ runningList.length ? runningSub : 'No rollout is running' }}</span>
            </component>
            <component :is="haltedList.length === 1 ? RouterLink : 'button'" v-bind="haltedList.length === 1 ? { to: `/patching/${haltedList[0].id}` } : { type: 'button' }" class="card tile" :class="{ hot: haltedList.length }" @click="haltedList.length !== 1 && setFilter('needs')">
              <span class="tl">Halted</span>
              <span class="tv" :style="{ color: haltedList.length ? 'var(--bad)' : undefined }">{{ haltedList.length }}</span>
              <span class="ts">{{ haltedList.length ? haltedSub : 'Nothing halted' }}</span>
            </component>
            <router-link class="card tile" :to="{ path: '/patching/settings', hash: '#windows' }">
              <span class="tl">Next maintenance window</span>
              <template v-if="nextWindow">
                <span class="tv sm">{{ nextWindow.open_now ? 'Open now' : windowTime(nextWindow.next_open, nextWindow.timezone) }}</span>
                <span class="ts">{{ nextWindow.name }} · {{ nextWindow.open_now ? (nextWindow.open_until || nextWindow.closes_at ? `closes ${inText(nextWindow.open_until || nextWindow.closes_at)}` : 'open') : `opens ${inText(nextWindow.next_open)}` }}</span>
              </template>
              <template v-else>
                <span class="tv sm">—</span>
                <span class="ts">{{ windows.length ? 'No window opens soon' : 'No maintenance windows yet' }}</span>
              </template>
            </router-link>
          </section>

          <!-- Halted alerts -->
          <div v-for="a in haltAlerts" :key="a.rollout.id + (a.host?.host_id || '')" class="card halt" role="alert">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4M12 17h.01" /><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
            <div class="halt-text">
              <router-link class="nm-l" :to="`/patching/${a.rollout.id}`">{{ a.rollout.name }} · halted at wave {{ Math.min(a.rollout.current_wave + 1, waveCount(a.rollout)) }}</router-link>
              <span class="muted">
                <template v-if="a.host"><b class="mono" style="color:var(--text)">{{ a.host.hostname }}</b>: {{ a.host.error || 'failed' }}.<template v-if="a.host.drained || a.host.in_maintenance"> The host is still {{ [a.host.drained && 'drained', a.host.in_maintenance && 'in Zabbix maintenance'].filter(Boolean).join(' and ') }}.</template></template>
                <template v-else>{{ a.rollout.status_reason || 'The rollout stopped. Open it to see why.' }}</template>
              </span>
            </div>
            <div class="acts">
              <router-link v-if="a.host" class="btn sm" :to="`/posture/hosts/${a.host.host_id}`">Open host</router-link>
              <router-link v-else class="btn sm" :to="`/patching/${a.rollout.id}`">Open rollout</router-link>
              <template v-if="auth.isAdmin && a.host">
                <button v-if="canRetry(a)" class="btn sm" type="button" :disabled="busy" @click="askHost(a, 'retry', 'Retry host')">Retry host</button>
                <button v-if="canRelease(a)" class="btn sm" type="button" :disabled="busy" @click="askHost(a, 'release', 'Release host')">Release host</button>
              </template>
            </div>
          </div>

          <!-- Rollouts -->
          <section class="card" aria-label="Rollouts">
            <div class="bar">
              <label class="vh" for="r-q">Search rollouts</label>
              <input id="r-q" v-model="q" type="search" class="in" placeholder="Search rollouts, targets or people" style="flex:1 1 260px;min-width:0" />
              <div class="pills" role="group" aria-label="Status filter">
                <button v-for="p in FILTERS" :key="p.k" type="button" class="pill" :aria-pressed="filter === p.k" @click="setFilter(p.k)">{{ p.l }} <span class="cnt">{{ filterCount(p.k) }}</span></button>
              </div>
            </div>
            <div class="tw"><table class="t" style="min-width:980px">
              <thead><tr><th>Rollout</th><th>Status</th><th style="width:240px">Progress</th><th class="r">Hosts</th><th>Window</th><th>Requested · approved</th><th>Updated</th></tr></thead>
              <tbody>
                <tr v-for="x in shown" :key="x.id" class="clk" @click="open(x.id, $event)">
                  <td style="white-space:normal;min-width:200px">
                    <router-link class="nm" :to="`/patching/${x.id}`">{{ x.name }}</router-link>
                    <span class="s2">{{ subline(x) }}</span>
                  </td>
                  <td style="white-space:normal">
                    <span class="b" :class="kindOf(x)">{{ statusText(x) }}</span>
                    <span v-if="why(x)" class="s2" style="max-width:240px;margin-top:4px">{{ why(x) }}</span>
                  </td>
                  <td>
                    <div class="pbar" role="img" :aria-label="progressText(x)">
                      <span :style="{ width: pct(progressOf(x).done, progressOf(x).total) + '%', background: 'var(--ok)' }"></span>
                      <span :style="{ width: pct(progressOf(x).running, progressOf(x).total) + '%', background: 'var(--info)' }"></span>
                      <span :style="{ width: pct(progressOf(x).failed, progressOf(x).total) + '%', background: 'var(--bad)' }"></span>
                    </div>
                    <span class="s2" style="margin-top:6px">{{ progressText(x) }}</span>
                  </td>
                  <td class="r num">{{ x.hosts }}</td>
                  <td>{{ windowCol(x) }}</td>
                  <td>{{ x.created_by_name || '—' }} · <span :class="{ muted: !x.approved_by_name }">{{ approvedCol(x) }}</span></td>
                  <td class="muted" :title="when(updatedAt(x))">{{ updatedAt(x) ? ago(updatedAt(x)!) : '—' }}</td>
                </tr>
              </tbody>
            </table></div>
            <div v-if="loading && !rollouts.length" class="empty-state">Loading…</div>
            <div v-else-if="!shown.length" class="empty-state">
              <b>No rollouts</b>
              {{ rollouts.length ? 'Nothing matches the search or filter.' : auth.isAdmin ? 'Create a rollout to patch hosts in waves.' : 'No rollouts have been created yet.' }}
            </div>
          </section>
        </template>
      </div>
    </div>

    <!-- Reason dialog for a host action -->
    <div v-if="dlg" class="modal-overlay" @click.self="dlg = null">
      <div class="modal" role="dialog" aria-modal="true" :aria-label="dlg.label" style="width:min(480px,96vw)">
        <div class="modal-header"><span>{{ dlg.label }}<span class="muted" style="font-weight:400;margin-left:8px">{{ dlg.hostname }}</span></span><button class="btn sm ib g" type="button" aria-label="Close" @click="dlg = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p class="muted" style="margin:0">{{ dlg.action === 'retry' ? 'Run this host again from its pre-checks.' : 'Undrain the host and end its Zabbix maintenance. The rollout keeps the failure in its evidence.' }}</p>
          <label for="pv-reason" class="lbl">Reason (at least 3 characters)</label>
          <textarea id="pv-reason" v-model="reason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px"></textarea>
          <div v-if="dlgError" class="callout" style="--c:var(--bad)" role="alert">{{ dlgError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="dlg = null">Cancel</button><button class="btn p" type="button" :disabled="reason.trim().length < 3 || busy" @click="submitHost">{{ busy ? 'Working…' : dlg.label }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import PackageOpsTable from '@/components/patching/PackageOpsTable.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { ago, detailOf, isDown, rolloutKind, when } from '@/composables/patchingUtil'
import { inText, pct, progressOf, progressText, SCOPE_SHORT, statusText, windowTime } from '@/composables/rolloutUtil'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

// Old links: ?tab=baselines|windows|mirrors moved to the settings page; ?finding= opens the wizard.
const MOVED: Record<string, string> = { baselines: '#baselines', windows: '#windows', mirrors: '#mirrors', proxies: '#proxies' }

type View = 'rollouts' | 'packages'
const view = ref<View>(route.query.tab === 'packages' ? 'packages' : 'rollouts')
function setView(v: View) {
  view.value = v
  const qy = { ...route.query }
  if (v === 'rollouts') delete qy.tab; else qy.tab = v
  router.replace({ query: qy })
}
watch(() => route.query.tab, (t) => { const v: View = t === 'packages' ? 'packages' : 'rollouts'; if (v !== view.value) view.value = v })
watch(view, (v) => { if (v === 'packages') loadPkgOps() })

const loading = ref(false)
const unavailable = ref(false)
const error = ref('')
const notice = ref('')
const busy = ref(false)

const rollouts = ref<any[]>([])
const windows = ref<any[]>([])
const counts = reactive<{ baselines: number | null; mirrors: number | null; proxies: number | null }>({ baselines: null, mirrors: null, proxies: null })
const halted = ref<Record<string, any>>({})   // rollout id -> detail, for the halted alerts
const pkgOps = ref<any[]>([])
const hostNames = ref<Record<string, string>>({})

async function loadRollouts() {
  loading.value = true; error.value = ''
  try {
    rollouts.value = (await api.get('/posture/patches', { params: { limit: 200 } })).data?.items || []
    unavailable.value = false
    await loadHalted()
  } catch (e: any) {
    if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, 'Could not load rollouts.')
  } finally { loading.value = false }
}
// The list has no host rows, so read the detail of each halted rollout (a handful at most).
async function loadHalted() {
  const ids = rollouts.value.filter((r) => r.status === 'halted').slice(0, 5).map((r) => r.id)
  const out: Record<string, any> = {}
  await Promise.all(ids.map(async (id) => { try { out[id] = (await api.get(`/posture/patches/${id}`)).data } catch { /* the alert falls back to the reason */ } }))
  halted.value = out
}
async function loadRefs() {
  try { windows.value = (await api.get('/posture/patch-windows')).data || [] } catch { windows.value = [] }
  try { counts.baselines = ((await api.get('/posture/patch-baselines')).data?.items || []).length } catch { counts.baselines = null }
  try { counts.mirrors = ((await api.get('/posture/patch-repos')).data || []).length } catch { counts.mirrors = null }
  if (auth.isAdmin) { try { counts.proxies = ((await api.get('/posture/patch-proxies')).data || []).length } catch { counts.proxies = null } }
}
async function loadPkgOps() {
  loading.value = true; error.value = ''
  try {
    pkgOps.value = (await api.get('/posture/package-ops', { params: { limit: 50 } })).data || []
    unavailable.value = false
  } catch (e: any) {
    if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, 'Could not load package operations.')
  } finally { loading.value = false }
  if (!Object.keys(hostNames.value).length) {
    try { hostNames.value = Object.fromEntries(((await api.get('/posture/hosts')).data || []).map((h: any) => [h.host_id, h.hostname])) } catch { /* ids are shown instead */ }
  }
}
function reload() { loadRollouts(); loadRefs(); if (view.value === 'packages') loadPkgOps() }

onMounted(() => {
  const tab = String(route.query.tab || '')
  if (MOVED[tab]) { router.replace({ path: '/patching/settings', hash: MOVED[tab] }); return }
  if (typeof route.query.finding === 'string' && route.query.finding) {
    const qy: Record<string, string> = { finding_ids: route.query.finding }
    if (typeof route.query.label === 'string' && route.query.label) qy.name = route.query.label.slice(0, 150)
    router.replace({ path: '/patching/new', query: qy }); return
  }
  reload()
})

// ---- tiles -------------------------------------------------------------------
const pendingList = computed(() => rollouts.value.filter((r) => r.status === 'pending_approval'))
const runningList = computed(() => rollouts.value.filter((r) => r.status === 'running'))
const haltedList = computed(() => rollouts.value.filter((r) => r.status === 'halted'))
const oldestPending = computed(() => pendingList.value.map((r) => r.created_at).filter(Boolean).sort()[0] || '')
const waveCount = (r: any) => (Array.isArray(r?.waves) ? r.waves.length : Number(r?.waves || 0)) || 1
const runningSub = computed(() => {
  if (runningList.value.length > 1) return `${runningList.value.length} rollouts are moving`
  const r = runningList.value[0], p = progressOf(r)
  return `Wave ${Math.min(r.current_wave + 1, waveCount(r))} of ${waveCount(r)} · ${p.done} of ${p.total} hosts done`
})
const haltedSub = computed(() => {
  const r = haltedList.value[0]
  const a = haltAlerts.value.find((x) => x.rollout.id === r.id)
  if (a?.host) return `${a.host.hostname} ${a.host.drained ? 'failed, left drained' : 'failed'}`
  return r.status_reason || `${r.name} stopped`
})
const nextWindow = computed(() => {
  const open = windows.value.find((w) => w.open_now)
  if (open) return open
  return [...windows.value].filter((w) => w.next_open).sort((a, b) => String(a.next_open).localeCompare(String(b.next_open)))[0] || null
})

// ---- halted alerts -------------------------------------------------------------
interface Alert { rollout: any; detail: any; host: any | null }
const haltAlerts = computed<Alert[]>(() => haltedList.value.map((r) => {
  const d = halted.value[r.id]
  const rows: any[] = d ? (Array.isArray(d.host_rows) ? d.host_rows : Array.isArray(d.hosts) ? d.hosts : []) : []
  const host = rows.find((h) => h.status === 'failed') || rows.find((h) => h.status === 'rolled_back') || null
  return { rollout: r, detail: d, host }
}))
// Same rules as the API (HOST_ACTIONS in patching.py).
const canRetry = (a: Alert) => a.host?.status === 'failed' && ['running', 'paused', 'halted'].includes(a.rollout.status)
const canRelease = (a: Alert) => ['failed', 'rolled_back', 'skipped', 'cancelled'].includes(a.host?.status) && !!a.rollout.started_at

const dlg = ref<{ rid: string; hostId: string; hostname: string; action: string; label: string } | null>(null)
const reason = ref('')
const dlgError = ref('')
function askHost(a: Alert, action: string, lbl: string) {
  dlg.value = { rid: a.rollout.id, hostId: a.host.host_id, hostname: a.host.hostname, action, label: lbl }
  reason.value = ''; dlgError.value = ''
}
async function submitHost() {
  const d = dlg.value
  if (!d || reason.value.trim().length < 3) return
  busy.value = true; dlgError.value = ''
  try {
    await api.post(`/posture/patches/${d.rid}/hosts/${d.hostId}/${d.action}`, { reason: reason.value.trim() })
    dlg.value = null; notice.value = `${d.label} requested for ${d.hostname}.`; error.value = ''
    await loadRollouts()
  } catch (e: any) { dlgError.value = detailOf(e, `${d.label} failed.`) } finally { busy.value = false }
}

// ---- table -------------------------------------------------------------------
type Filter = 'all' | 'active' | 'needs' | 'finished'
const FILTERS: { k: Filter; l: string }[] = [{ k: 'all', l: 'All' }, { k: 'active', l: 'Active' }, { k: 'needs', l: 'Needs me' }, { k: 'finished', l: 'Finished' }]
const IN: Record<Filter, string[] | null> = {
  all: null,
  active: ['approved', 'running', 'paused', 'halted'],
  needs: ['pending_approval', 'halted', 'paused'],
  finished: ['completed', 'rejected', 'cancelled', 'failed'],
}
const filter = ref<Filter>('all')
const q = ref('')
function setFilter(f: Filter) { filter.value = f }
const filterCount = (f: Filter) => (IN[f] ? rollouts.value.filter((r) => IN[f]!.includes(r.status)).length : rollouts.value.length)
const shown = computed(() => {
  const s = q.value.trim().toLowerCase()
  return rollouts.value.filter((r) => (!IN[filter.value] || IN[filter.value]!.includes(r.status))
    && (!s || [r.name, r.targets, r.created_by_name, r.approved_by_name, statusText(r), r.window?.name].some((v) => String(v || '').toLowerCase().includes(s))))
})
function kindOf(r: any) { return r.status === 'approved' && /window/i.test(r.waiting || '') ? 'warn' : rolloutKind(r.status) }
function subline(r: any) {
  const scope = SCOPE_SHORT[r.scope || r.config?.scope] || ''
  return [scope, r.targets].filter(Boolean).join(' · ') || `${r.packages ?? 0} package updates`
}
const why = (r: any) => r.waiting || r.status_reason || ''
function windowCol(r: any) {
  if (!r.window) return 'As soon as approved'
  const w = windows.value.find((x) => x.id === r.window.id)
  return w?.open_now && ['approved', 'running'].includes(r.status) ? `${r.window.name} (open now)` : r.window.name
}
function approvedCol(r: any) {
  if (r.approved_by_name) return r.approved_by_name
  if (String(r.approval || '').startsWith('not required')) return 'not required'
  return r.status === 'pending_approval' ? 'waiting' : '—'
}
const updatedAt = (r: any): string | null => [r.finished_at, r.started_at, r.approved_at, r.created_at].filter(Boolean).sort().pop() || null
function open(id: string, ev: MouseEvent) {
  if ((ev.target as HTMLElement).closest('a,button')) return
  router.push(`/patching/${id}`)
}
</script>

<style scoped>
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }
.tile { display: flex; flex-direction: column; gap: 6px; padding: 16px 18px; text-align: left; color: inherit; text-decoration: none; font: inherit; cursor: pointer; }
.tile:hover { border-color: var(--border2); background: var(--hover); }
.tile.hot { border-color: color-mix(in srgb, var(--bad) 45%, transparent); background: color-mix(in srgb, var(--bad) 5%, var(--surface)); }
.tile.hot .tl { color: var(--bad); font-weight: 600; }
.tl { font-size: 13px; color: var(--muted); font-weight: 500; }
.tv { font-size: 28px; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tv.sm { font-size: 20px; padding: 4px 0; }
.ts { font-size: 13px; color: var(--muted); }
.halt { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; padding: 14px 18px; border-color: color-mix(in srgb, var(--bad) 45%, transparent); }
.halt > svg { color: var(--bad); flex: none; }
.halt-text { flex: 1 1 380px; min-width: 0; display: flex; flex-direction: column; gap: 2px; font-size: 13.5px; }
.nm-l { font-weight: 600; color: var(--text); text-decoration: none; }
.nm-l:hover { text-decoration: underline; }
.pills { display: flex; gap: 6px; flex-wrap: wrap; }
.pill { min-height: 32px; padding: 0 12px; border-radius: 999px; border: 1px solid var(--border2); background: var(--surface); color: var(--text); font: 500 13px var(--font); cursor: pointer; display: inline-flex; align-items: center; gap: 6px; }
.pill[aria-pressed="true"] { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 12%, transparent); color: var(--primary); font-weight: 600; }
.pill:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.pbar { display: flex; height: 8px; border-radius: 4px; overflow: hidden; background: var(--surface2); border: 1px solid var(--border); }
.pbar > span { display: block; height: 100%; }
tr.clk { cursor: pointer; }
tr.clk:hover td { background: var(--hover); }
</style>
