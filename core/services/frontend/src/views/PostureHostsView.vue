<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">Hosts</h1>
          <p class="sub">Patch state and security findings for every Linux host you can see.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="reload">↺</button>
          <button v-if="!unavailable" class="btn" type="button" :disabled="!shown.length" @click="exportCsv">Export CSV</button>
          <button v-if="auth.isAdmin && !unavailable" class="btn" type="button" :disabled="collectingAll" @click="collectAll">{{ collectingAll ? 'Collecting…' : 'Collect all' }}</button>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="reload">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>

        <section class="tiles" aria-label="Fleet summary">
          <button v-for="t in TILES" :key="t.key" type="button" class="card tile" :class="{ on: show === t.key, hot: t.hot }" :aria-pressed="show === t.key" @click="setShow(show === t.key ? 'all' : t.key)">
            <span class="l">{{ t.label }}</span>
            <span class="v" :style="{ color: t.color }">{{ counts[t.key] }}</span>
            <span class="d">{{ t.sub }}</span>
          </button>
        </section>

        <section class="card" aria-label="Host list">
          <div class="bar">
            <div class="srch" style="flex:1 1 240px;max-width:340px"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><label for="hq" class="vh">Search hosts</label><input id="hq" v-model="q" type="search" class="in" style="width:100%" placeholder="Hostname, IP, CVE or package" aria-describedby="hq-hint" /></div>
            <label for="hg" class="vh">Group</label>
            <select id="hg" v-model="groupId" class="in" style="width:auto;max-width:240px">
              <option value="">All groups</option>
              <option v-for="g in groupChoices" :key="g.id" :value="g.id">{{ g.label }}{{ g.hasChildren ? ' (incl. children)' : '' }}</option>
            </select>
            <label for="ht" class="vh">Tag selector</label>
            <input id="ht" v-model="tagSel" class="in" style="flex:0 1 220px;min-width:160px" placeholder="Tags, e.g. env=prod,app=db" :aria-invalid="!!tagSelError" :aria-describedby="tagSelError ? 'ht-err' : undefined" />
            <div ref="colsWrap" class="cols-wrap">
              <button class="btn ib" type="button" :aria-expanded="colsOpen" aria-controls="cols-pop" :aria-label="colsLabel" :title="colsLabel" @click="colsOpen = !colsOpen">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16M15 4v16" /></svg>
              </button>
              <div v-if="colsOpen" id="cols-pop" class="card cols-pop" role="group" aria-label="Show or hide columns" @keydown.esc="colsOpen = false">
                <span class="lbl">Show columns</span>
                <label v-for="c in COLS" :key="c.key" class="row" style="gap:8px;font-size:13px"><input type="checkbox" class="chk" :checked="!hidden[c.key]" @change="toggleCol(c.key)" /> {{ c.label }}</label>
                <div class="row" style="gap:8px;margin-top:6px"><button class="btn sm" type="button" @click="showAllCols">Show all</button><button class="btn sm" type="button" @click="colsOpen = false">Done</button></div>
              </div>
            </div>
          </div>
          <div v-if="tagSelError" id="ht-err" class="hint" style="padding:0 16px;color:var(--bad)">{{ tagSelError }}</div>
          <div id="hq-hint" class="countline">
            Showing {{ shown.length }} of {{ hosts.length }} hosts · sorted by {{ sortLabel }}
            <template v-if="legacy"> · <span class="tag">{{ legacy.label }}</span> <button class="btn sm g" type="button" @click="setShow('all')">Clear filter</button></template>
            <template v-if="q.trim()"> · <span :title="findingSearchNote">CVE and package matches come from open findings{{ findingSearchPartial ? ' (first 500 only)' : '' }}</span></template>
          </div>

          <div v-if="auth.isAdmin && selected.length" class="selbar" role="region" aria-label="Selected hosts">
            <b>{{ selected.length }} {{ selected.length === 1 ? 'host' : 'hosts' }} selected</b>
            <span class="muted">{{ selectedSec }} security updates across them. Patching opens New rollout with these hosts filled in.</span>
            <span class="acts" style="margin-left:auto">
              <button class="btn sm" type="button" @click="clearSel">Clear</button>
              <button class="btn sm" type="button" :disabled="collectingSel" @click="collectSelected">{{ collectingSel ? 'Collecting…' : 'Collect now' }}</button>
              <router-link class="btn sm p" :to="{ path: '/patching/new', query: { host_ids: selected.join(',') } }">Patch selected</router-link>
            </span>
          </div>

          <div class="tw"><table class="t compact">
            <thead><tr>
              <th v-if="auth.isAdmin" class="ck"><input type="checkbox" class="chk" :checked="allSelected" :indeterminate.prop="someSelected && !allSelected" :disabled="!shown.length" aria-label="Select all shown hosts" @change="toggleAll" /></th>
              <th v-for="c in visibleCols" :key="c.key" :class="{ r: c.key === 'sec' }" :aria-sort="ariaSort(c.key)">
                <button type="button" class="sh" :title="c.title || undefined" @click="sortBy(c.key)">{{ c.label }} <span aria-hidden="true">{{ arrow(c.key) }}</span></button>
              </th>
            </tr></thead>
            <tbody>
              <tr v-for="h in shown" :key="h.host_id" :class="{ sel: picked[h.host_id] }">
                <td v-if="auth.isAdmin" class="ck"><input type="checkbox" class="chk" :checked="!!picked[h.host_id]" :aria-label="`Select ${h.name || h.hostname}`" @change="togglePick(h.host_id)" /></td>
                <template v-for="c in visibleCols" :key="c.key">
                  <td v-if="c.key === 'name'"><router-link class="nm mono lk" :to="`/posture/hosts/${h.host_id}`" :title="h.hostname">{{ h.name || h.hostname }}</router-link></td>
                  <td v-else-if="c.key === 'ip'" class="mono">{{ h.ip || '—' }}</td>
                  <td v-else-if="c.key === 'os'">{{ distroLabel(h) }}</td>
                  <td v-else-if="c.key === 'findings'">
                    <span v-if="h.findings" class="sevs" role="img" :aria-label="findLabel(h)"><span v-for="s in SEV4" :key="s" :class="['sev', SEV_CLS[s], { z: !findingCounts(h)[s] }]" :title="cap(s)">{{ findingCounts(h)[s] }}</span><span v-if="h.kev" class="b bad nd" title="Listed in CISA Known Exploited Vulnerabilities">KEV</span></span>
                    <span v-else class="muted">—</span>
                  </td>
                  <td v-else-if="c.key === 'sec'" class="r num" :title="updatesKnown(h) ? '' : 'The last scan could not list updates'">
                    <template v-if="updatesKnown(h)"><span :style="h.security_updates ? 'color:var(--bad);font-weight:600' : ''">{{ h.security_updates ?? 0 }}</span><span class="muted"> / {{ h.pending_updates ?? 0 }}</span></template>
                    <span v-else class="muted">? / ?</span>
                  </td>
                  <td v-else-if="c.key === 'reboot'"><span v-if="h.reboot_required" class="b warn">Required</span><span v-else class="b off">No</span></td>
                  <td v-else-if="c.key === 'patched'"><template v-if="h.last_patched"><span>{{ h.last_patched.name }}</span><span class="muted"> · {{ ago(h.last_patched.at) }}</span></template><span v-else class="muted">Never</span></td>
                  <td v-else-if="c.key === 'rollout'"><router-link v-if="h.rollout" class="b" :class="rolloutKind(h.rollout.status)" :to="`/patching/${h.rollout.id}`" :title="h.rollout.name">{{ label(h.rollout.status) }}</router-link><span v-else class="muted">—</span></td>
                  <td v-else-if="c.key === 'group'" :title="groupPaths(h)">{{ groupLeaf(h) }}</td>
                  <td v-else-if="c.key === 'tags'"><span class="tags1"><span v-for="t in tagList(h)" :key="t" class="tag">{{ t }}</span><span v-if="!tagList(h).length" class="muted">—</span></span></td>
                </template>
              </tr>
            </tbody>
          </table></div>
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!shown.length" class="empty-state"><b>No hosts to show</b>{{ hosts.length ? 'Nothing matches these filters.' : 'No host has reported facts yet. Use Collect all to gather them.' }}</div>

          <div class="foot" style="justify-content:flex-start;gap:14px">
            <span>Findings by severity:</span>
            <span v-for="s in SEV4" :key="s" class="row" style="gap:5px"><span :class="['sev', SEV_CLS[s]]" aria-hidden="true">{{ s[0].toUpperCase() }}</span>{{ s }}</span>
          </div>
          <div class="callout note" style="--c:var(--faint);margin:0 16px 16px">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9" /><path d="M12 11v5M12 8h.01" /></svg>
            <span><b>Findings</b> counts open CVEs on the host. <b>Security updates</b> counts packages that have a security fix waiting, out of all pending packages. They differ because one package update can close several CVEs (one openssl update fixes 3), and some CVEs have no fixed package yet or were risk-accepted.</span>
          </div>
        </section>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { matchesSelector, parseSelector } from '@/components/common/tags'
import { label, rolloutKind } from '@/composables/patchingUtil'
import { ago, cap, daysSincePatched, detailOf, distroLabel, findingCounts, isDown, leafOf, SEV4, updatesKnown, type PostureHost } from '@/components/posture/posture'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const SEV_CLS: Record<string, string> = { critical: 'c', high: 'h', medium: 'm', low: 'l' }
const STALE_DAYS = 45

// ---- filters (tiles) ---------------------------------------------------------
// The five tiles, plus the older "show" values the Posture dashboard links to.
type Show = 'all' | 'risk' | 'reboot' | 'stale' | 'unknown' | 'rollout' | 'security' | 'attention'
const TILES: { key: Show; label: string; sub: string; color: string; hot?: boolean }[] = [
  { key: 'risk', label: 'Critical or KEV findings', sub: 'hosts to patch first', color: 'var(--bad)', hot: true },
  { key: 'reboot', label: 'Reboot required', sub: 'updates not active yet', color: 'var(--warn)' },
  { key: 'stale', label: `Not patched in ${STALE_DAYS}+ days`, sub: 'outside your patch SLA', color: 'var(--warn)' },
  { key: 'unknown', label: 'Updates unknown', sub: 'last collection failed', color: 'var(--muted)' },
  { key: 'rollout', label: 'In a rollout', sub: 'running, waiting or halted', color: 'var(--info)' },
]
const LEGACY: Partial<Record<Show, string>> = { security: 'Security updates pending', attention: 'Stale or failed collection' }
const match: Record<Show, (h: PostureHost) => boolean> = {
  all: () => true,
  risk: (h) => !!h.kev || findingCounts(h).critical > 0,
  reboot: (h) => !!h.reboot_required,
  stale: (h) => daysSincePatched(h) >= STALE_DAYS,
  unknown: (h) => !!h.collected_at && h.pending_updates_known === false,
  rollout: (h) => !!h.rollout,
  security: (h) => updatesKnown(h) && !!h.security_updates,
  attention: (h) => h.status === 'stale' || h.status === 'failed' || !updatesKnown(h),
}
const isShow = (v: string): v is Show => v in match
const show = ref<Show>(isShow(String(route.query.show)) ? (route.query.show as Show) : 'all')
const legacy = computed(() => (LEGACY[show.value] ? { label: LEGACY[show.value] as string } : null))
// The filter lives in the URL, so the dashboard can link straight to "reboot required".
function setShow(s: Show) {
  show.value = s
  const qy = { ...route.query }
  if (s === 'all') delete qy.show; else qy.show = s
  router.replace({ query: qy })
}

// ---- data --------------------------------------------------------------------
const hosts = ref<PostureHost[]>([])
const groups = ref<{ id: string; name: string; parent_id?: string | null }[]>([])
const loading = ref(true)
const unavailable = ref(false)
const error = ref('')
const notice = ref('')
const collectingAll = ref(false)
const collectingSel = ref(false)

async function reload() {
  loading.value = true; error.value = ''; unavailable.value = false
  try { hosts.value = (await api.get('/posture/hosts')).data || [] }
  catch (e: any) { if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, 'Could not load posture hosts.') }
  finally { loading.value = false }
}
async function loadGroups() {
  try { groups.value = (await api.get('/host-groups')).data || [] } catch { groups.value = [] }
}

const counts = computed(() => Object.fromEntries((Object.keys(match) as Show[]).map((k) => [k, hosts.value.filter(match[k]).length])) as Record<Show, number>)

// ---- group filter ------------------------------------------------------------
const groupId = ref('')
const groupById = computed(() => new Map(groups.value.map((g) => [g.id, g])))
function pathOf(id: string): string {
  const parts: string[] = []
  const seen = new Set<string>()
  let cur = groupById.value.get(id)
  while (cur && !seen.has(cur.id)) { seen.add(cur.id); parts.unshift(cur.name || cur.id); cur = cur.parent_id ? groupById.value.get(cur.parent_id) : undefined }
  return parts.join(' › ')
}
const groupChoices = computed(() => groups.value
  .map((g) => ({ id: g.id, label: pathOf(g.id), hasChildren: groups.value.some((c) => c.parent_id === g.id) }))
  .sort((a, b) => a.label.localeCompare(b.label)))
const groupScope = computed(() => {
  if (!groupId.value) return null
  const out = new Set([groupId.value])
  let grew = true
  while (grew) { grew = false; for (const g of groups.value) if (g.parent_id && out.has(g.parent_id) && !out.has(g.id)) { out.add(g.id); grew = true } }
  return out
})
const hostGroupIds = (h: PostureHost) => h.group_ids || (h.groups || []).map((g) => g.id)

// ---- tag selector ------------------------------------------------------------
const tagSel = ref('')
const tagSelError = computed(() => (tagSel.value.trim() ? parseSelector(tagSel.value).error : ''))

// ---- search (hostname and IP here; CVE and package through the findings API) --
const q = ref('')
const findingHosts = ref<Set<string> | null>(null)
const findingSearchPartial = ref(false)
const findingSearchNote = 'Hostname and IP are matched on this list. A CVE or package is matched on open findings, so a package that has no open finding is not found.'
let qTimer: ReturnType<typeof setTimeout> | undefined
let qSeq = 0
watch(q, (v) => {
  clearTimeout(qTimer)
  const s = v.trim()
  if (s.length < 3) { findingHosts.value = null; findingSearchPartial.value = false; return }
  qTimer = setTimeout(async () => {
    const seq = ++qSeq
    try {
      const r = (await api.get('/posture/findings', { params: { q: s, status: 'open', limit: 500 } })).data
      if (seq !== qSeq) return
      findingHosts.value = new Set((r.items || []).map((f: any) => f.host_id))
      findingSearchPartial.value = (r.total || 0) > (r.items || []).length
    } catch { if (seq === qSeq) { findingHosts.value = null; findingSearchPartial.value = false } }
  }, 300)
})
function matchesQuery(h: PostureHost, s: string) {
  if (!s) return true
  const text = `${h.name || ''} ${h.hostname} ${h.ip || ''} ${(h.ips || []).join(' ')}`.toLowerCase()
  return text.includes(s) || !!findingHosts.value?.has(h.host_id)
}

// ---- columns -----------------------------------------------------------------
type ColKey = 'name' | 'ip' | 'os' | 'findings' | 'sec' | 'reboot' | 'patched' | 'rollout' | 'group' | 'tags'
const ALL_COLS: { key: ColKey; label: string; title?: string; sortName: string }[] = [
  { key: 'name', label: 'Host', sortName: 'host' },
  { key: 'ip', label: 'IP address', sortName: 'IP address' },
  { key: 'os', label: 'OS', sortName: 'OS' },
  { key: 'findings', label: 'Findings (CVEs)', title: 'Open CVEs on the host', sortName: 'risk' },
  { key: 'sec', label: 'Security updates', title: 'Packages with a security update waiting / all pending packages', sortName: 'security updates' },
  { key: 'reboot', label: 'Reboot', sortName: 'reboot' },
  { key: 'patched', label: 'Last patched', sortName: 'days since patched' },
  { key: 'rollout', label: 'Rollout', sortName: 'rollout' },
  { key: 'group', label: 'Groups', sortName: 'group' },
  { key: 'tags', label: 'Tags', sortName: 'tags' },
]
const COLS = ALL_COLS.filter((c) => c.key !== 'name')   // the host column is always shown
const COLS_KEY = 'sr_posture_hosts_cols'
function loadHidden(): Record<string, boolean> {
  try { const raw = localStorage.getItem(COLS_KEY); if (raw) { const v = JSON.parse(raw); if (v && typeof v === 'object') return v } } catch { /* storage blocked */ }
  return { patched: true }
}
const hidden = reactive<Record<string, boolean>>(loadHidden())
function saveHidden() { try { localStorage.setItem(COLS_KEY, JSON.stringify(hidden)) } catch { /* storage blocked */ } }
function toggleCol(k: string) { hidden[k] = !hidden[k]; saveHidden() }
function showAllCols() { for (const k of Object.keys(hidden)) hidden[k] = false; saveHidden() }
const visibleCols = computed(() => ALL_COLS.filter((c) => c.key === 'name' || !hidden[c.key]))
const colsLabel = computed(() => `Columns · ${visibleCols.value.length} of ${ALL_COLS.length} shown`)
const colsOpen = ref(false)
const colsWrap = ref<HTMLElement | null>(null)
function onDocClick(e: MouseEvent) { if (colsOpen.value && colsWrap.value && !colsWrap.value.contains(e.target as Node)) colsOpen.value = false }

// ---- sorting -----------------------------------------------------------------
const sortKey = ref<ColKey>('findings')
const sortDir = ref<'asc' | 'desc'>('desc')
const DESC_FIRST: ColKey[] = ['findings', 'sec', 'patched', 'reboot']
function sortBy(k: ColKey) {
  if (sortKey.value === k) sortDir.value = sortDir.value === 'asc' ? 'desc' : 'asc'
  else { sortKey.value = k; sortDir.value = DESC_FIRST.includes(k) ? 'desc' : 'asc' }
}
const ariaSort = (k: ColKey) => (sortKey.value === k ? (sortDir.value === 'asc' ? 'ascending' : 'descending') : 'none')
const arrow = (k: ColKey) => (sortKey.value === k ? (sortDir.value === 'asc' ? '▲' : '▼') : '↕')
const sortLabel = computed(() => `${ALL_COLS.find((c) => c.key === sortKey.value)?.sortName}, ${sortDir.value === 'asc' ? 'ascending' : 'descending'}`)
function ipKey(ip?: string): string {
  if (!ip) return '~'
  const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/)
  return m ? m.slice(1).map((o) => o.padStart(3, '0')).join('.') : ip.toLowerCase()
}
const sortVal: Record<ColKey, (h: PostureHost) => (number | string)[]> = {
  name: (h) => [(h.name || h.hostname).toLowerCase()],
  ip: (h) => [ipKey(h.ip)],
  os: (h) => [distroLabel(h).toLowerCase()],
  findings: (h) => { const c = findingCounts(h); return [h.kev ? 1 : 0, c.critical, c.high, c.medium, c.low] },
  sec: (h) => (updatesKnown(h) ? [h.security_updates || 0, h.pending_updates || 0] : [-1, -1]),
  reboot: (h) => [h.reboot_required ? 1 : 0],
  patched: (h) => { const d = daysSincePatched(h); return [d === Infinity ? 1e9 : d] },
  rollout: (h) => [h.rollout ? label(h.rollout.status) : '~~~'],
  group: (h) => [groupPaths(h).toLowerCase() || '~'],
  tags: (h) => [tagList(h).join(',') || '~'],
}
function cmp(a: (number | string)[], b: (number | string)[]) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) { if (a[i] < b[i]) return -1; if (a[i] > b[i]) return 1 }
  return 0
}

// ---- rows --------------------------------------------------------------------
const shown = computed(() => {
  const s = q.value.trim().toLowerCase()
  const scope = groupScope.value
  const sel = tagSel.value.trim() && !tagSelError.value ? tagSel.value : ''
  const fn = sortVal[sortKey.value]
  const dir = sortDir.value === 'asc' ? 1 : -1
  return hosts.value
    .filter(match[show.value])
    .filter((h) => !scope || hostGroupIds(h).some((g) => scope.has(g)))
    .filter((h) => !sel || matchesSelector(sel, h.tags || {}))
    .filter((h) => matchesQuery(h, s))
    .map((h) => ({ h, k: fn(h) }))
    .sort((a, b) => cmp(a.k, b.k) * dir || (a.h.name || a.h.hostname).localeCompare(b.h.name || b.h.hostname))
    .map((x) => x.h)
})
const groupLeaf = (h: PostureHost) => {
  const g = h.groups || []
  if (!g.length) return '—'
  return leafOf(g[0].path || g[0].name) + (g.length > 1 ? ` +${g.length - 1}` : '')
}
const groupPaths = (h: PostureHost) => (h.groups || []).map((g) => g.path || g.name).join('\n')
const tagList = (h: PostureHost) => Object.keys(h.tags || {}).sort().map((k) => `${k}=${h.tags![k]}`)
const findLabel = (h: PostureHost) => { const c = findingCounts(h); return `${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low${h.kev ? ', known exploited' : ''}` }

// ---- selection ---------------------------------------------------------------
const picked = reactive<Record<string, boolean>>({})
const selected = computed(() => hosts.value.filter((h) => picked[h.host_id]).map((h) => h.host_id))
const selectedSec = computed(() => hosts.value.filter((h) => picked[h.host_id] && updatesKnown(h)).reduce((n, h) => n + (h.security_updates || 0), 0))
const allSelected = computed(() => shown.value.length > 0 && shown.value.every((h) => picked[h.host_id]))
const someSelected = computed(() => shown.value.some((h) => picked[h.host_id]))
function togglePick(id: string) { picked[id] = !picked[id] }
function toggleAll() { const v = !allSelected.value; for (const h of shown.value) picked[h.host_id] = v }
function clearSel() { for (const k of Object.keys(picked)) delete picked[k] }

// ---- actions -----------------------------------------------------------------
async function collectAll() {
  collectingAll.value = true; error.value = ''; notice.value = ''
  try {
    const r = (await api.post('/posture/collect')).data || {}
    const n = (r.job_run_ids || []).length, sk = (r.skipped || []).length
    notice.value = `Collection started (${n} ${n === 1 ? 'job' : 'jobs'})${sk ? `; ${sk} ${sk === 1 ? 'host was' : 'hosts were'} skipped` : ''}.`
    await reload()
  } catch (e: any) { error.value = detailOf(e, 'Collection failed.') } finally { collectingAll.value = false }
}
async function collectSelected() {
  collectingSel.value = true; error.value = ''; notice.value = ''
  const ids = [...selected.value]
  const results = await Promise.allSettled(ids.map((id) => api.post(`/posture/hosts/${id}/collect`)))
  const failed = results.map((r, i) => ({ r, id: ids[i] })).filter((x) => x.r.status === 'rejected')
  if (failed.length) {
    const first = failed[0]
    const name = hosts.value.find((h) => h.host_id === first.id)
    error.value = `Collection could not start on ${failed.length} of ${ids.length} hosts. ${name ? (name.name || name.hostname) + ': ' : ''}${detailOf((first.r as PromiseRejectedResult).reason, 'Collection failed.')}`
  }
  if (failed.length < ids.length) notice.value = `Collection started on ${ids.length - failed.length} ${ids.length - failed.length === 1 ? 'host' : 'hosts'}.`
  collectingSel.value = false
  await reload()
}

// Spreadsheets run a cell as a formula when it starts with = + - @, also after
// leading whitespace, tab or CR: prefix those with an apostrophe and always quote.
const FORMULA = /^[\s]*[=+\-@]|^[\t\r]/
function csvCell(v: string) {
  const risky = FORMULA.test(v)
  return risky || /[",\n\r]/.test(v) ? `"${(risky ? "'" : '') + v.replace(/"/g, '""')}"` : v
}
function exportCsv() {
  const cols = visibleCols.value
  const val = (h: PostureHost, k: ColKey): string => {
    const c = findingCounts(h)
    switch (k) {
      case 'name': return h.name || h.hostname
      case 'ip': return h.ip || ''
      case 'os': return distroLabel(h)
      case 'findings': return `${c.critical} critical / ${c.high} high / ${c.medium} medium / ${c.low} low${h.kev ? ' / KEV' : ''}`
      case 'sec': return updatesKnown(h) ? `${h.security_updates ?? 0} / ${h.pending_updates ?? 0}` : 'unknown'
      case 'reboot': return h.reboot_required ? 'Required' : 'No'
      case 'patched': return h.last_patched ? `${h.last_patched.name} (${h.last_patched.at})` : 'Never'
      case 'rollout': return h.rollout ? `${h.rollout.name} (${label(h.rollout.status)})` : ''
      case 'group': return (h.groups || []).map((g) => g.path || g.name).join('; ')
      case 'tags': return tagList(h).join(' ')
    }
  }
  const lines = [cols.map((c) => csvCell(c.label)).join(','), ...shown.value.map((h) => cols.map((c) => csvCell(val(h, c.key))).join(','))]
  const blob = new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' })
  const href = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = href; a.download = `hosts-${new Date().toISOString().slice(0, 10)}.csv`
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}

onMounted(() => { reload(); loadGroups(); document.addEventListener('click', onDocClick) })
onBeforeUnmount(() => { document.removeEventListener('click', onDocClick); clearTimeout(qTimer) })
</script>

<style scoped>
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.tile { text-align: left; cursor: pointer; font: inherit; color: inherit; display: flex; flex-direction: column; gap: 4px; padding: 14px 16px; }
.tile:hover { border-color: var(--border2); }
.tile.hot { border-color: color-mix(in srgb, var(--bad) 35%, var(--border)); background: color-mix(in srgb, var(--bad) 4%, var(--surface)); }
.tile.on { outline: 2px solid var(--primary); outline-offset: -1px; }
.tile .l { font-size: 12.5px; color: var(--muted); font-weight: 500; }
.tile .v { font-size: 26px; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .d { font-size: 12px; color: var(--muted); }
.countline { font-size: 12.5px; color: var(--muted); padding: 8px 16px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.selbar { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; padding: 8px 16px; border-bottom: 1px solid var(--border); background: color-mix(in srgb, var(--primary) 7%, transparent); font-size: 13px; }
.cols-wrap { position: relative; margin-left: auto; }
.cols-pop { position: absolute; right: 0; top: calc(100% + 6px); z-index: 20; padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; min-width: 210px; box-shadow: var(--shadow); }
.t.compact th { padding: 4px 8px; }
.t.compact td { padding: 5px 10px; font-size: 13px; }
.t.compact .ck { width: 34px; padding-right: 0; }
.sh { display: inline-flex; align-items: center; gap: 4px; min-height: 28px; padding: 0 4px; border: 0; background: transparent; font: inherit; font-weight: 500; color: inherit; cursor: pointer; border-radius: 5px; white-space: nowrap; }
.sh:hover { background: var(--hover); color: var(--text); }
.sevs { display: inline-flex; align-items: center; gap: 3px; }
.sev { display: inline-flex; align-items: center; justify-content: center; min-width: 22px; height: 20px; padding: 0 5px; border-radius: 5px; font-size: 11.5px; font-weight: 700; font-variant-numeric: tabular-nums; box-sizing: border-box; }
.sev.c { background: color-mix(in srgb, var(--bad) 72%, #000); color: #fff; }
.sev.h { background: color-mix(in srgb, var(--bad) 18%, transparent); color: var(--bad); }
.sev.m { background: color-mix(in srgb, var(--info) 16%, transparent); color: var(--info); }
.sev.l { background: color-mix(in srgb, var(--faint) 18%, transparent); color: var(--muted); }
.sev.z { background: transparent; color: var(--faint); font-weight: 500; opacity: .7; }
.sevs .b { margin-left: 4px; height: 20px; }
.tags1 { display: inline-flex; gap: 4px; }
.note { font-size: 12.5px; color: var(--muted); }
</style>
