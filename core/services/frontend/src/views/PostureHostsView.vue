<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1 hd">Hosts</h1>
          <p class="sub">Patch state and security findings for every Linux host you can see.</p>
        </div>
        <div v-if="!unavailable" class="acts">
          <button class="btn ib lg" type="button" aria-label="Export CSV" title="Export CSV" :disabled="!shown.length" @click="exportCsv">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v11M7 10l5 5 5-5" /><path d="M5 19h14" /></svg>
          </button>
          <button v-if="auth.isAdmin" class="btn ib lg" type="button" :aria-label="collectingAll ? 'Collecting all hosts…' : 'Collect all hosts now'" :title="collectingAll ? 'Collecting all hosts…' : 'Collect all hosts now'" :disabled="collectingAll" @click="collectAll">
            <svg :class="{ spin: collectingAll }" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36" /><path d="M21 3v6h-6" /></svg>
          </button>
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
            <div class="srch" style="flex:1 1 320px"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><label for="hq" class="vh">Search hosts</label><input id="hq" v-model="q" type="search" class="in" style="width:100%" placeholder="Search hostname, IP, CVE, tag or group, e.g. db-02, 10.20.2, CVE-2026-1043, env=prod" :title="searchNote" /></div>
            <span v-if="legacy" class="row" style="gap:6px"><span class="tag">{{ legacy.label }}</span><button class="btn sm g" type="button" @click="setShow('all')">Clear filter</button></span>
            <nav class="pager" aria-label="Host pages">
              <button type="button" class="pg" :disabled="atFirst" aria-label="Previous page" @click="goPage(startPage - 1)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15 6-6 6 6 6" /></svg></button>
              <button v-for="p in pageNums" :key="p" type="button" class="pg" :class="{ on: p >= startPage && p <= lastPage }" :aria-current="p >= startPage && p <= lastPage ? 'page' : undefined" :aria-label="`Page ${p}`" @click="goPage(p)">{{ p }}</button>
              <button type="button" class="pg" :disabled="atLast" aria-label="Next page" @click="goPage(lastPage + 1)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg></button>
              <span class="pgl">Page {{ startPage === lastPage ? startPage : `${startPage}–${lastPage}` }} of {{ pageCount }}</span>
            </nav>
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
          <div v-if="findingSearchPartial" class="countline">CVE and package matches come from the first 500 open findings only; type more of the name to narrow it.</div>

          <div v-if="auth.isAdmin && selected.length" class="selbar" role="region" aria-label="Selected hosts">
            <b>{{ selected.length }} {{ selected.length === 1 ? 'host' : 'hosts' }} selected</b>
            <span class="muted">{{ selectedSec }} security updates across them. Patching opens New rollout with these hosts filled in.</span>
            <span class="acts" style="margin-left:auto">
              <button class="btn sm" type="button" @click="clearSel">Clear</button>
              <button class="btn sm" type="button" :disabled="collectingSel" @click="collectSelected">{{ collectingSel ? 'Collecting…' : 'Collect now' }}</button>
              <router-link class="btn sm p" :to="{ path: '/patching/new', query: { host_ids: selected.join(',') } }">Patch selected</router-link>
            </span>
          </div>

          <div ref="scroller" class="tw scroller" @scroll.passive="onScroll"><table class="t compact hl">
            <colgroup>
              <col v-if="auth.isAdmin" style="width:36px" />
              <col style="width:52px" />
              <col v-for="c in visibleCols" :key="c.key" :style="{ width: colWidth(c.key) }" />
            </colgroup>
            <thead><tr>
              <th v-if="auth.isAdmin" class="ck"><input type="checkbox" class="chk" :checked="allSelected" :indeterminate.prop="someSelected && !allSelected" :disabled="!shown.length" aria-label="Select all shown hosts" @change="toggleAll" /></th>
              <th class="r sno">S.No</th>
              <th v-for="c in visibleCols" :key="c.key" :class="{ r: c.key === 'sec' }" :aria-sort="ariaSort(c.key)">
                <button type="button" class="sh" :title="c.title || undefined" @click="sortBy(c.key)">{{ c.label }} <span aria-hidden="true">{{ arrow(c.key) }}</span></button>
                <div v-if="c.key === 'findings'" class="sevkey"><span v-for="s in SEV4" :key="s" :class="['sev', 'k', SEV_CLS[s]]" :title="cap(s)">{{ s[0].toUpperCase() }}</span></div>
              </th>
            </tr></thead>
            <tbody>
              <tr v-for="(h, i) in visible" :key="h.host_id" :class="{ sel: picked[h.host_id] }">
                <td v-if="auth.isAdmin" class="ck"><input type="checkbox" class="chk" :checked="!!picked[h.host_id]" :aria-label="`Select ${h.name || h.hostname}`" @change="togglePick(h.host_id)" /></td>
                <td class="r num muted">{{ startI + i + 1 }}</td>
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
          </table>
            <div v-if="remaining > 0" class="more"><button class="btn sm" type="button" @click="loadMore">Load next {{ Math.min(PAGE, remaining) }} hosts</button></div>
          </div>
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!shown.length" class="empty-state"><b>No hosts to show</b>{{ hosts.length ? 'Nothing matches these filters.' : 'No host has reported facts yet. Use Collect all to gather them.' }}</div>

          <div class="callout note" style="--c:var(--faint);margin:12px 16px 16px">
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

const counts = computed(() => Object.fromEntries((Object.keys(match) as Show[]).map((k) => [k, hosts.value.filter(match[k]).length])) as Record<Show, number>)

// ---- one search box ----------------------------------------------------------
// Words separated by spaces or commas must all match. Each word is matched on the
// host's name, FQDN, IPs, OS, groups and tags here, and on its open findings
// (CVE or package) through the findings API.
const q = ref('')
const searchNote = 'Matches hostname, FQDN, IP, OS, group, tag (env=prod), CVE or package. Separate words with a space or comma: every word must match. CVE and package come from open findings.'
const terms = computed(() => [...new Set(q.value.trim().toLowerCase().split(/[\s,]+/).filter(Boolean))].slice(0, 6))
const termHosts = ref<Map<string, Set<string>>>(new Map())
const findingSearchPartial = ref(false)
let qTimer: ReturnType<typeof setTimeout> | undefined
let qSeq = 0
watch(terms, (ts) => {
  clearTimeout(qTimer)
  const look = ts.filter((t) => t.length >= 3)
  if (!look.length) { termHosts.value = new Map(); findingSearchPartial.value = false; return }
  qTimer = setTimeout(async () => {
    const seq = ++qSeq
    const res = await Promise.all(look.map((t) => api.get('/posture/findings', { params: { q: t, status: 'open', limit: 500 } })
      .then((r) => r.data).catch(() => null)))
    if (seq !== qSeq) return
    const m = new Map<string, Set<string>>()
    let partial = false
    res.forEach((r, i) => {
      if (!r) return
      m.set(look[i], new Set((r.items || []).map((f: any) => f.host_id)))
      if ((r.total || 0) > (r.items || []).length) partial = true
    })
    termHosts.value = m; findingSearchPartial.value = partial
  }, 300)
})
const hay = computed(() => new Map(hosts.value.map((h) => [h.host_id,
  [h.name, h.hostname, h.ip, ...(h.ips || []), distroLabel(h), groupPaths(h), ...tagList(h)].filter(Boolean).join(' ').toLowerCase()])))
function matchesQuery(h: PostureHost, ts: string[]) {
  const text = hay.value.get(h.host_id) || ''
  return ts.every((t) => text.includes(t) || !!termHosts.value.get(t)?.has(h.host_id))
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
// The table always fills the row: each shown column takes its share of the width,
// and a hidden column's share goes to the others in proportion.
const COL_SHARE: Record<ColKey, number> = { name: 12, ip: 10, os: 11, findings: 15, sec: 9, reboot: 7, patched: 12, rollout: 10, group: 9, tags: 13 }
const shareSum = computed(() => visibleCols.value.reduce((n, c) => n + COL_SHARE[c.key], 0))
const colWidth = (k: ColKey) => `${((COL_SHARE[k] / shareSum.value) * 100).toFixed(3)}%`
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
  const ts = terms.value
  const fn = sortVal[sortKey.value]
  const dir = sortDir.value === 'asc' ? 1 : -1
  return hosts.value
    .filter(match[show.value])
    .filter((h) => !ts.length || matchesQuery(h, ts))
    .map((h) => ({ h, k: fn(h) }))
    .sort((a, b) => cmp(a.k, b.k) * dir || (a.h.name || a.h.hostname).localeCompare(b.h.name || b.h.hostname))
    .map((x) => x.h)
})

// ---- paging: 20 rows a page, the next 20 load as the list scrolls --------------
const PAGE = 20
const startPage = ref(1)
const loaded = ref(PAGE)
const scroller = ref<HTMLElement | null>(null)
const pageCount = computed(() => Math.max(1, Math.ceil(shown.value.length / PAGE)))
const startI = computed(() => (Math.min(startPage.value, pageCount.value) - 1) * PAGE)
const visible = computed(() => shown.value.slice(startI.value, startI.value + loaded.value))
const remaining = computed(() => shown.value.length - startI.value - visible.value.length)
const lastPage = computed(() => Math.max(startPage.value, Math.ceil((startI.value + visible.value.length) / PAGE)))
const atFirst = computed(() => startPage.value <= 1)
const atLast = computed(() => lastPage.value >= pageCount.value)
// Two page numbers: where you are and the next one.
const pageNums = computed(() => {
  const first = Math.max(1, Math.min(startPage.value, pageCount.value - 1))
  return [first, first + 1].filter((p) => p <= pageCount.value)
})
function goPage(p: number) {
  startPage.value = Math.max(1, Math.min(pageCount.value, p)); loaded.value = PAGE
  if (scroller.value) scroller.value.scrollTop = 0
}
function loadMore() { if (remaining.value > 0) loaded.value += PAGE }
function onScroll(e: Event) {
  const el = e.target as HTMLElement
  if (el.scrollTop + el.clientHeight >= el.scrollHeight - 60) loadMore()
}
watch([terms, show, sortKey, sortDir, () => hosts.value.length], () => goPage(1))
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

onMounted(() => { reload(); document.addEventListener('click', onDocClick) })
onBeforeUnmount(() => { document.removeEventListener('click', onDocClick); clearTimeout(qTimer) })
</script>

<style scoped>
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.tile { text-align: left; cursor: pointer; font: inherit; color: inherit; display: flex; flex-direction: column; gap: 4px; padding: 14px 16px; }
.tile:hover { border-color: var(--border2); }
.tile.hot { border-color: color-mix(in srgb, var(--bad) 35%, var(--border)); background: color-mix(in srgb, var(--bad) 4%, var(--surface)); }
.tile.on { outline: 2px solid var(--primary); outline-offset: -1px; }
.hd { color: var(--primary-h); font-weight: 700; }
.btn.ib.lg { width: 40px; height: 40px; }
.spin { animation: hl-spin 1s linear infinite; }
@keyframes hl-spin { to { transform: rotate(360deg); } }
.tile .l { font-size: 12.5px; color: var(--primary-h); font-weight: 700; }
.pager { display: inline-flex; align-items: center; gap: 4px; font-size: 12.5px; color: var(--muted); }
.pg { min-width: 32px; height: 32px; display: inline-grid; place-items: center; border: 1px solid var(--border2); border-radius: 6px; background: var(--surface); color: var(--text); cursor: pointer; padding: 0 8px; font: 500 13px var(--font); }
.pg:hover:not(:disabled) { border-color: var(--primary); }
.pg:disabled { opacity: .4; cursor: default; }
.pg.on { background: var(--primary); border-color: var(--primary); color: #fff; font-weight: 600; }
.pgl { margin-left: 6px; white-space: nowrap; }
.scroller { max-height: max(420px, calc(100vh - 330px)); overflow: auto; }
.t.hl { width: 100%; table-layout: fixed; }
.t.hl thead th { position: sticky; top: 0; z-index: 2; background: color-mix(in srgb, var(--primary) 8%, var(--surface)); color: var(--primary-h); font-weight: 700; border-bottom: 2px solid color-mix(in srgb, var(--primary) 25%, var(--border)); vertical-align: bottom; }
.t.hl td { overflow: hidden; text-overflow: ellipsis; }
.t.hl .sno { padding-right: 8px; }
.t.hl .sh { color: var(--primary-h); font-weight: 700; }
.t.hl .sh:hover { background: color-mix(in srgb, var(--primary) 14%, transparent); color: var(--primary-h); }
.sevkey { display: flex; gap: 3px; padding: 0 0 2px 4px; }
.sev.k { min-width: 18px; height: 16px; font-size: 10px; padding: 0 3px; }
.more { display: flex; justify-content: center; padding: 10px; }
.tile .v { font-size: 26px; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .d { font-size: 12px; color: var(--muted); }
.countline { font-size: 12.5px; color: var(--muted); padding: 8px 16px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.selbar { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; padding: 8px 16px; border-bottom: 1px solid var(--border); background: color-mix(in srgb, var(--primary) 7%, transparent); font-size: 13px; }
.cols-wrap { position: relative; margin-left: auto; }
.cols-pop { position: absolute; right: 0; top: calc(100% + 6px); z-index: 20; padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; min-width: 210px; box-shadow: var(--shadow); }
.t.compact th { padding: 4px 6px; }
.t.compact td { padding: 5px 8px; font-size: 13px; }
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
