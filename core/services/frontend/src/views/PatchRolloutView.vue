<template>
  <AppShell>
    <div class="page">
      <p class="sub" style="margin:0 0 10px"><router-link class="lk" to="/patching">Patching</router-link> / {{ r?.name || 'Rollout' }}</p>
      <div class="ph" style="align-items:flex-start">
        <div style="min-width:0">
          <div class="row" style="flex-wrap:wrap;gap:12px">
            <h1 class="h1">{{ r?.name || 'Rollout' }}</h1>
            <span v-if="r" class="b" :class="statusKind">{{ headline }}</span>
          </div>
          <p v-if="r" class="sub">{{ summaryLine }}</p>
        </div>
        <div v-if="r" class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load(false)">↺</button>
          <div class="menu-wrap" @focusout="(e: FocusEvent) => { if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node)) evOpen = false }" @keydown.esc="evOpen = false">
            <button class="btn" type="button" aria-haspopup="true" :aria-expanded="evOpen" :disabled="exporting" @click="evOpen = !evOpen">{{ exporting ? 'Downloading…' : 'Evidence' }} <span aria-hidden="true">▾</span></button>
            <div v-if="evOpen" class="menu card" role="menu" @keydown.esc="evOpen = false">
              <button class="btn g" type="button" role="menuitem" @click="evidence('json')">Download JSON</button>
              <button class="btn g" type="button" role="menuitem" @click="evidence('csv')">Download CSV</button>
            </div>
          </div>
          <template v-if="auth.isAdmin">
            <button v-if="r.can_approve" class="btn p" type="button" :disabled="busy" @click="approve">Approve</button>
            <button v-for="a in rolloutActions" :key="a.key" class="btn" :class="a.danger ? 'd' : ''" type="button" :disabled="busy" :title="a.hint" @click="askReason('rollout', a.key, a.label)">{{ a.label }}</button>
          </template>
        </div>
      </div>

      <div v-if="loading && !r" class="card"><div class="empty-state">Loading…</div></div>
      <div v-else-if="!r" class="card"><div class="empty-state">
        <b>{{ down ? 'Posture service is not available' : 'Rollout not found' }}</b>
        {{ error || 'It may have been removed, or you may not be able to see any of its hosts.' }}
        <div style="margin-top:12px"><button class="btn" type="button" @click="load(true)">Retry</button> <router-link class="btn" to="/patching">Back to Patching</router-link></div>
      </div></div>

      <div v-else class="stack">
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>
        <div v-if="r.can_approve" class="callout" style="--c:var(--warn)" role="status">This rollout is waiting for approval. Review the plan, then approve or reject it.</div>
        <div v-if="r.change_id" class="callout" style="--c:var(--info)" role="status"><span>Runs under change request <router-link class="lk" :to="`/changes/${r.change_id}`">CR #{{ r.change_id }}</router-link>.
          {{ r.status === 'pending_approval' ? 'It is approved when the CR is approved by mail; it cannot be approved here.' : 'The CR follows this rollout and closes with its results.' }}</span></div>
        <div v-if="r.status === 'pending_approval' && r.approve_blocked_reason && !r.change_id" class="callout" style="--c:var(--warn)" role="status">You cannot approve this rollout: {{ r.approve_blocked_reason }}.</div>
        <div v-if="r.status === 'halted' && r.status_reason" class="callout" style="--c:var(--bad)" role="status">Halted: {{ r.status_reason }}</div>

        <!-- Waves -->
        <section class="waves" aria-label="Waves">
          <button v-for="w in waveCards" :key="w.index" type="button" class="card wave" :class="{ on: w.index === selWave }" :aria-pressed="w.index === selWave" @click="selectWave(w.index)">
            <span class="row" style="justify-content:space-between;gap:8px;align-items:flex-start">
              <span class="wv-t"><span class="wv-n">WAVE {{ w.index + 1 }}</span><b>{{ w.title }}</b></span>
              <span class="b" :class="w.kind">{{ w.state }}</span>
            </span>
            <span class="pbar" aria-hidden="true">
              <span :style="{ width: pct(w.done, w.total) + '%', background: 'var(--ok)' }"></span>
              <span :style="{ width: pct(w.running, w.total) + '%', background: 'var(--info)' }"></span>
              <span :style="{ width: pct(w.failed, w.total) + '%', background: 'var(--bad)' }"></span>
            </span>
            <span class="muted" style="font-size:13px">{{ w.detail }}</span>
          </button>
        </section>

        <div class="split">
          <!-- Hosts of the selected wave -->
          <section class="card main" :aria-label="`Hosts in the ${selName} wave`">
            <div class="card-header" style="flex-wrap:wrap;gap:10px">
              <h2 class="ct">{{ selName }} · {{ selRows.length }} host{{ selRows.length === 1 ? '' : 's' }}</h2>
              <span class="legend" aria-hidden="true">
                <span><i style="background:var(--ok)"></i>done</span><span><i style="background:var(--info)"></i>now</span>
                <span><i style="background:var(--bad)"></i>failed</span><span><i style="background:var(--border)"></i>to do</span>
              </span>
            </div>
            <div class="tw"><table class="t" style="min-width:860px">
              <thead><tr><th>Host</th><th>IP address</th><th>Steps: snapshot · drain · upgrade · reboot · checks · undrain</th><th>Now</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
              <tbody>
                <tr v-for="h in selRows" :key="h.host_id" :class="{ sel: selHost?.host_id === h.host_id }">
                  <td style="white-space:normal;min-width:180px">
                    <router-link class="nm mono" :to="`/posture/hosts/${h.host_id}`">{{ h.name || h.hostname }}</router-link>
                    <span v-if="h.fqdn && h.fqdn !== (h.name || h.hostname)" class="s2 mono">{{ h.fqdn }}</span>
                    <span v-if="metaOf(h)" class="s2">{{ metaOf(h) }}</span>
                  </td>
                  <td>
                    <span v-if="h.ip" class="row" style="gap:6px">
                      <span class="mono">{{ h.ip }}</span>
                      <button type="button" class="cp" :aria-label="copied === h.host_id ? `Copied ${h.ip}` : `Copy IP ${h.ip}`" :title="copied === h.host_id ? `Copied ${h.ip}` : `Copy IP ${h.ip}`" @click="copyIp(h)">
                        <svg v-if="copied === h.host_id" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--ok)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 5 5 9-10" /></svg>
                        <svg v-else width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V6a2 2 0 0 1 2-2h9" /></svg>
                      </button>
                    </span>
                    <span v-else class="muted">—</span>
                  </td>
                  <td>
                    <span class="steps" role="img" :aria-label="segmentsLabel(h)">
                      <span v-for="(s, i) in segments(h)" :key="i" :class="'sg ' + s" :title="`${SEGMENTS[i]}: ${s === 'todo' ? 'to do' : s}`"></span>
                    </span>
                  </td>
                  <td style="white-space:normal;max-width:300px;font-size:13px">
                    <span :style="{ color: h.status === 'failed' ? 'var(--bad)' : undefined }">{{ nowOf(h) }}</span>
                    <span v-if="h.drained || h.in_maintenance" class="s2">{{ [h.drained && 'Drained', h.in_maintenance && 'In maintenance'].filter(Boolean).join(' · ') }}</span>
                  </td>
                  <td class="r"><button class="btn sm" type="button" :aria-pressed="selHost?.host_id === h.host_id" :aria-label="`Log and checks for ${h.name || h.hostname}`" @click="selHostId = h.host_id">Log</button></td>
                </tr>
              </tbody>
            </table></div>
            <div v-if="!selRows.length" class="empty-state"><b>No hosts</b>{{ rows.length ? 'No host you can see is in this wave.' : 'You may not be able to see any host in this rollout.' }}</div>

            <!-- Selected host: checks, changes, runs, actions -->
            <div v-if="selHost" class="panel" aria-live="polite">
              <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
                <b>{{ selHost.name || selHost.hostname }} · {{ panelTitle }}</b>
                <span class="b" :class="panelState.kind">{{ panelState.text }}</span>
              </div>
              <div v-if="selHost.error" class="callout" style="--c:var(--bad)" role="status">{{ selHost.error }}</div>
              <div v-if="facts.length" class="facts">
                <div v-for="fct in facts" :key="fct.k"><div class="muted">{{ fct.k }}</div><div :class="fct.mono ? 'mono' : ''" :style="{ color: fct.bad ? 'var(--bad)' : undefined }">{{ fct.v }}</div></div>
              </div>
              <div v-for="g in checkGroups(selHost)" :key="g.phase">
                <h3 class="ct" style="margin-bottom:6px;font-size:13px">{{ g.phase === 'pre' ? 'Pre-checks' : g.phase === 'post' ? 'Post-checks' : label(g.phase) }}</h3>
                <ul class="plain"><li v-for="(c, i) in g.items" :key="i"><span class="b" :class="c.ok === true ? 'ok' : c.ok === false ? 'bad' : 'off'">{{ c.ok === true ? 'Pass' : c.ok === false ? 'Fail' : 'Not evaluated' }}</span> <b>{{ c.name }}</b><span v-if="c.detail" class="muted"> {{ c.detail }}</span></li></ul>
              </div>
              <div v-if="!checkGroups(selHost).length" class="muted" style="font-size:13px">No checks have run on this host yet.</div>
              <details v-if="selHost.changes?.length || selHost.packages?.length">
                <summary class="ct" style="font-size:13px;cursor:pointer">Packages: {{ selHost.packages?.length || 0 }} planned, {{ selHost.changes?.length || 0 }} changed</summary>
                <ul v-if="selHost.changes?.length" class="plain" style="margin-top:8px"><li v-for="c in selHost.changes" :key="c.name" class="mono">{{ c.name }}: {{ c.old || '(none)' }} → {{ c.new || '(none)' }}</li></ul>
                <ul v-else class="plain" style="margin-top:8px"><li v-for="p in selHost.packages" :key="p.name + p.arch" class="mono">{{ p.name }}<span v-if="p.arch">.{{ p.arch }}</span> {{ p.current }} → {{ p.target }}<span v-if="p.security" class="b bad" style="margin-left:6px">Security</span></li></ul>
              </details>
              <div v-if="selHost.held?.length"><span class="muted">Held back: </span><span v-for="x in selHost.held" :key="String(x)" class="tag mono" style="margin-right:4px">{{ typeof x === 'string' ? x : (x.name || JSON.stringify(x)) }}</span></div>
              <div v-if="selHost.findings?.length"><span class="muted">Findings addressed: </span><span v-for="fd in selHost.findings" :key="fd.id" class="tag mono" style="margin:0 4px 4px 0">{{ fd.cve }} {{ fd.package }}</span></div>
              <div v-if="selHost.repos?.length"><span class="muted">Mirrors: </span><span v-for="s in selHost.repos" :key="s" class="tag" style="margin-right:4px">{{ s }}</span></div>
              <div><span class="muted">Job runs: </span><template v-for="(rid, k) in selHost.runs" :key="k"><router-link v-if="rid" class="lk" style="margin-right:10px" :to="`/jobs/${rid}`">{{ label(String(k)) }}</router-link></template><span v-if="!Object.values(selHost.runs || {}).some(Boolean)" class="muted">none yet</span></div>
              <div class="muted" style="font-size:12.5px">Started {{ when(selHost.started_at) }}, finished {{ when(selHost.finished_at) }}<span v-if="selHost.attempt > 1"> · attempt {{ selHost.attempt }}</span></div>
              <div v-if="auth.isAdmin && hostActionsFor(selHost).length" class="acts">
                <button v-for="a in hostActionsFor(selHost)" :key="a.key" class="btn sm" type="button" :disabled="busy" :title="a.hint" @click="askReason('host', a.key, a.label, selHost)">{{ a.label }}</button>
              </div>
            </div>
          </section>

          <aside class="side">
            <section class="card pad">
              <h2 class="ct" style="margin-bottom:12px">Plan</h2>
              <dl class="dl">
                <dt>Plan hash</dt><dd class="mono" :title="r.plan_hash">{{ String(r.plan_hash || '').slice(0, 12) || '—' }}</dd>
                <dt>Requested</dt><dd>{{ r.created_by_name || '—' }}<span v-if="r.created_at" class="muted" :title="when(r.created_at)"> · {{ ago(r.created_at) }}</span></dd>
                <dt>Approved</dt><dd>
                  <template v-if="notRequired">not required (requested by an admin)</template>
                  <template v-else-if="r.approved_by_name">{{ r.approved_by_name }}<span v-if="r.approved_at" class="muted" :title="when(r.approved_at)"> · {{ ago(r.approved_at) }}</span></template>
                  <template v-else-if="r.status === 'pending_approval'">waiting for approval</template>
                  <template v-else>—</template>
                </dd>
                <dt>Window</dt><dd>{{ windowText }}</dd>
                <dt>Settings</dt><dd>{{ settingsSummary }}</dd>
                <dt>Drain hooks</dt><dd>{{ r.drain_hook ? `${r.drain_hook} / ${r.undrain_hook || '—'}` : 'none' }}</dd>
                <template v-if="r.feed_version"><dt>Feed version</dt><dd class="mono">{{ r.feed_version }}</dd></template>
              </dl>
              <details style="margin-top:6px">
                <summary class="muted" style="cursor:pointer;font-size:12.5px">All settings</summary>
                <div style="margin-top:8px"><span v-for="(v, k) in (r.config || {})" :key="k" class="tag" style="margin:0 4px 4px 0;white-space:normal;height:auto;min-height:22px">{{ k }}: {{ Array.isArray(v) ? (v.length ? v.join(', ') : 'none') : v === null ? 'none' : v }}</span></div>
              </details>
            </section>
            <section class="card pad">
              <h2 class="ct" style="margin-bottom:12px">Activity</h2>
              <ol class="act">
                <li v-for="(e, i) in shownEvents" :key="i"><span class="mono muted" :title="when(e.at)">{{ hhmm(e.at) }}</span><span>{{ eventText(e) }}</span></li>
              </ol>
              <div v-if="!events.length" class="muted" style="font-size:13px">No activity yet.</div>
              <button v-if="events.length > 12" class="btn sm g" type="button" style="margin-top:8px" @click="allEvents = !allEvents">{{ allEvents ? 'Show fewer' : `Show all ${events.length}` }}</button>
            </section>
          </aside>
        </div>
      </div>
      <span class="vh" aria-live="polite">{{ copied ? 'Copied' : '' }}</span>
    </div>

    <!-- Reason dialog -->
    <div v-if="dlg" class="modal-overlay" @click.self="dlg = null">
      <div class="modal" role="dialog" aria-modal="true" :aria-label="dlg.label" style="width:min(480px,96vw)">
        <div class="modal-header"><span>{{ dlg.label }}<span v-if="dlg.host" class="muted" style="font-weight:400;margin-left:8px">{{ dlg.host.name || dlg.host.hostname }}</span></span><button class="btn sm ib g" type="button" aria-label="Close" @click="dlg = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p v-if="dlg.hint" class="muted" style="margin:0">{{ dlg.hint }}</p>
          <label for="pr-reason" class="lbl">Reason (at least 3 characters)</label>
          <textarea id="pr-reason" v-model="reason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px"></textarea>
          <div v-if="dlgError" class="callout" style="--c:var(--bad)" role="alert">{{ dlgError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="dlg = null">Cancel</button><button class="btn p" type="button" :disabled="reason.trim().length < 3 || busy" @click="submitReason">{{ busy ? 'Working…' : dlg.label }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useConfirm } from '@/composables/useConfirm'
import { ago, detailOf, isDown, when, label, rolloutKind, downloadBlob, DAYS } from '@/composables/patchingUtil'
import { copyText, hhmm, inText, nowText, pct, SEGMENTS, segments, segmentsLabel, statusText, waveName } from '@/composables/rolloutUtil'

const auth = useAuthStore()
const route = useRoute()
const { confirm } = useConfirm()
let id = String(route.params.id)
const r = ref<any>(null)
const loading = ref(true)
const down = ref(false)
const error = ref('')
const notice = ref('')
const busy = ref(false)
const exporting = ref(false)
const evOpen = ref(false)

async function load(showSpinner = true) {
  if (showSpinner) loading.value = true
  const asked = id
  try {
    const d = (await api.get(`/posture/patches/${id}`)).data
    if (asked !== id) return
    r.value = d; error.value = ''; down.value = false
  } catch (e: any) {
    if (!r.value) { down.value = isDown(e) && e?.response?.status !== 404; error.value = detailOf(e, 'Could not load the rollout.') }
    else error.value = detailOf(e, 'Could not refresh the rollout.')
  } finally { loading.value = false }
}

// Poll every 5 s only while the engine is moving; stop on unmount.
let timer: ReturnType<typeof setInterval> | null = null
function stopPoll() { if (timer) { clearInterval(timer); timer = null } }
// A halted rollout can still be releasing or rolling back a host.
watch(() => r.value?.status === 'approved' || r.value?.status === 'running' || !!r.value?.counts?.running || !!r.value?.progress?.running, (moving) => {
  stopPoll()
  if (moving) timer = setInterval(() => load(false), 5000)
})
onMounted(() => load())
// The router reuses this component when only the id changes.
watch(() => route.params.id, (next) => {
  if (!next || String(next) === id) return
  id = String(next); r.value = null; error.value = ''; notice.value = ''
  pickedWave.value = null; selHostId.value = ''
  load()
})
onBeforeUnmount(stopPoll)

// Host rows: `host_rows` today; the contract calls the same list `hosts[]`.
const rows = computed<any[]>(() => (Array.isArray(r.value?.host_rows) ? r.value.host_rows : Array.isArray(r.value?.hosts) ? r.value.hosts : []))
const hostCount = computed(() => (typeof r.value?.hosts === 'number' ? r.value.hosts : rows.value.length))
const waveTotal = computed(() => {
  const w = r.value?.waves
  const n = Array.isArray(w) ? w.length : Number(w || 0)
  return Math.max(n, ...rows.value.map((h) => (h.wave ?? 0) + 1), 0)
})
const curWave = computed(() => Math.min(r.value?.current_wave || 0, Math.max(waveTotal.value - 1, 0)))

const statusKind = computed(() => (r.value?.status === 'approved' && /window/i.test(r.value?.waiting || '') ? 'warn' : rolloutKind(r.value?.status)))
const headline = computed(() => {
  const st = statusText(r.value)
  if (['running', 'paused', 'halted'].includes(r.value?.status) && waveTotal.value) {
    return `${st} · ${waveName(curWave.value, waveTotal.value)}, wave ${curWave.value + 1} of ${waveTotal.value}`
  }
  return st
})
const notRequired = computed(() => String(r.value?.approval || '').startsWith('not required'))
const summaryLine = computed(() => {
  const x = r.value
  const bits = [`${hostCount.value} host${hostCount.value === 1 ? '' : 's'}`, `${x.packages ?? 0} package${x.packages === 1 ? '' : 's'}`]
  if (x.window) bits.push(`window "${x.window.name}"${x.window.open_now ? ' open now' : ''}`)
  else bits.push('runs as soon as approved')
  if (notRequired.value) bits.push('approval not required (requested by an admin)')
  else if (x.approved_by_name) bits.push(`approved by ${x.approved_by_name}${x.approved_at ? ' ' + ago(x.approved_at) : ''}`)
  if (x.waiting) bits.push(x.waiting)
  return bits.join(' · ')
})
const windowText = computed(() => {
  const w = r.value?.window
  if (!w) return 'None (runs as soon as approved)'
  const days = (w.days || []).map((d: number) => DAYS[d]?.slice(0, 3)).join(', ')
  return `${w.name}: ${days} ${w.start || ''} ${w.timezone || ''}${w.duration_minutes ? `, ${w.duration_minutes} min` : ''}`.trim()
})
const settingsSummary = computed(() => {
  const c = r.value?.config || {}
  const bits: string[] = []
  if (c.versions) bits.push(c.versions === 'exact' ? 'exact versions' : 'approved versions or newer')
  if (c.reboot) bits.push(({ never: 'never reboot', if_required: 'reboot if required', always: 'always reboot' } as Record<string, string>)[c.reboot] || c.reboot)
  // Frozen plans from before the switches have no key; the engine reads that as on.
  const pre = c.pre_checks !== false, post = c.post_checks !== false
  bits.push(`pre-checks ${pre ? 'on' : 'basic'}`, `post-checks ${post ? 'on' : 'basic'}`)
  if (post && c.soak_minutes) bits.push(`${c.soak_minutes} min soak`)
  if (typeof c.max_failures === 'number') bits.push(c.max_failures === 0 ? 'stop on first failure' : `halt after ${c.max_failures} failed hosts`)
  if (c.rollback_on_failure) bits.push('roll back failed hosts')
  if (c.proxy && c.proxy !== 'host') bits.push(c.proxy === 'none' ? 'no package proxy' : 'package proxy override')
  return bits.join(' · ') || '—'
})

// ---- waves -------------------------------------------------------------------
interface WaveCard { index: number; title: string; state: string; kind: string; detail: string; total: number; done: number; running: number; failed: number; pending: number }
const waveCards = computed<WaveCard[]>(() => {
  const fromApi = Array.isArray(r.value?.waves) ? r.value.waves : []
  const out: WaveCard[] = []
  for (let i = 0; i < waveTotal.value; i++) {
    const hs = rows.value.filter((h) => h.wave === i)
    const a = fromApi.find((w: any) => w.index === i) || {}
    const n = (k: string) => hs.filter((h) => h.status === k).length
    const total = hs.length || a.total || 0
    const done = hs.length ? n('done') : a.done || 0
    const running = hs.length ? n('running') : a.running || 0
    const failed = hs.length ? n('failed') + n('rolled_back') : a.failed || 0
    const pending = hs.length ? n('pending') : a.pending || 0
    const cancelled = hs.length ? n('cancelled') : 0
    const skipped = hs.length ? n('skipped') + cancelled : 0
    const name = waveName(i, waveTotal.value)
    const groups: string[] = a.groups || [...new Set(hs.flatMap((h) => h.group_names || []))]
    const st = r.value?.status
    let state = 'Waiting', kind = 'off'
    if (total && cancelled === total) { state = st === 'rejected' ? 'Not run' : 'Cancelled'; kind = 'off' }
    else if (failed) { state = 'Failed'; kind = 'bad' }
    else if (running) { state = 'Running'; kind = 'info' }
    else if (total && done + skipped === total) { state = 'Done'; kind = 'ok' }
    else if (i === curWave.value && r.value?.soak_until && done) { state = 'Soaking'; kind = 'info' }
    else if (i < curWave.value) { state = 'Done'; kind = 'ok' }
    else if (st === 'cancelled' || st === 'rejected') { state = 'Not run'; kind = 'off' }
    let detail: string
    if (state === 'Waiting' || state === 'Not run' || state === 'Cancelled') detail = `${total} host${total === 1 ? '' : 's'}${groups.length ? ' · ' + groups.slice(0, 3).join(', ') : ''}`
    else if (state === 'Done') detail = `${done} of ${total} hosts${i < curWave.value || st === 'completed' ? ' · wave passed' : ''}`
    else if (state === 'Soaking') detail = `${done} of ${total} done · soak until ${hhmm(r.value.soak_until)}`
    else detail = [done && `${done} done`, running && `${running} running`, failed && `${failed} failed`, pending && `${pending} to do`].filter(Boolean).join(', ')
    out.push({ index: i, title: `${name} · ${total} host${total === 1 ? '' : 's'}`, state, kind, detail, total, done, running, failed, pending })
  }
  return out
})
const pickedWave = ref<number | null>(null)
const selWave = computed(() => (pickedWave.value != null && pickedWave.value < waveTotal.value ? pickedWave.value : curWave.value))
const selName = computed(() => (waveTotal.value ? waveName(selWave.value, waveTotal.value) : 'Hosts'))
const selRows = computed(() => rows.value.filter((h) => h.wave === selWave.value))
function selectWave(i: number) { pickedWave.value = i; selHostId.value = '' }

const metaOf = (h: any) => [(h.group_names || []).join(', '), h.production && 'production'].filter(Boolean).join(' · ')
function nowOf(h: any) {
  const firstPending = selRows.value.find((x) => x.status === 'pending')
  return nowText(h, h.status === 'pending' && firstPending?.host_id === h.host_id && selWave.value === curWave.value && ['running', 'approved'].includes(r.value?.status))
}

// ---- selected host -----------------------------------------------------------
const selHostId = ref('')
// Default: a failed host, else one that is moving, else the first.
const selHost = computed(() => {
  const list = selRows.value
  return list.find((h) => h.host_id === selHostId.value)
    || list.find((h) => h.status === 'failed') || list.find((h) => h.status === 'running') || list[0] || null
})
function checkGroups(h: any) {
  const m = new Map<string, any[]>()
  for (const c of h?.checks || []) { const p = c.phase || 'other'; if (!m.has(p)) m.set(p, []); m.get(p)!.push(c) }
  return [...m.entries()].map(([phase, items]) => ({ phase, items }))
}
const panelTitle = computed(() => {
  const g = checkGroups(selHost.value).map((x) => x.phase)
  if (g.includes('post')) return 'post-checks after the upgrade'
  if (g.includes('pre')) return 'pre-checks'
  return 'checks'
})
const panelState = computed(() => {
  const h = selHost.value
  const all = (h?.checks || []) as any[]
  const failed = all.filter((c) => c.ok === false).length
  if (failed) return { text: `${failed} failed`, kind: 'bad' }
  if (h?.status === 'running') return { text: 'in progress', kind: 'info' }
  if (all.length && h?.status === 'done') return { text: 'all passed', kind: 'ok' }
  if (all.length) return { text: `${all.filter((c) => c.ok === true).length} of ${all.length} passed`, kind: 'off' }
  return { text: label(h?.status || '') || '—', kind: 'off' }
})
// The canvas's summary row, built from the host's checks and changes.
const facts = computed(() => {
  const h = selHost.value
  if (!h) return []
  const out: { k: string; v: string; mono?: boolean; bad?: boolean }[] = []
  const kernel = (h.changes || []).find((c: any) => /^kernel(-core)?$|^linux-image/.test(c.name) && c.old && c.new)
  if (kernel) out.push({ k: 'Kernel', v: `${kernel.old} → ${kernel.new}`, mono: true })
  const post = ((h.checks || []) as any[]).filter((c) => c.phase === 'post')
  const pick = (re: RegExp, k: string) => {
    const c = post.find((x) => re.test(x.name))
    if (c) out.push({ k, v: c.detail || (c.ok ? 'ok' : 'failed'), bad: c.ok === false })
  }
  pick(/^services running$/, 'Services')
  pick(/^ports listening$/, 'Ports')
  const health = post.filter((c) => /^health /.test(c.name))
  if (health.length) out.push({ k: 'Health URLs', v: `${health.filter((c) => c.ok).length} of ${health.length} answer`, bad: health.some((c) => c.ok === false) })
  if (h.reboot && typeof h.reboot === 'object') out.push({ k: 'Reboot', v: h.reboot.needed ? (h.reboot.done ? 'rebooted' : 'needed') : 'not needed' })
  if (h.wave === curWave.value && r.value?.soak_until && h.status === 'done') out.push({ k: 'Soak', v: `until ${hhmm(r.value.soak_until)} (${inText(r.value.soak_until)})` })
  return out
})

// ---- copy IP -----------------------------------------------------------------
const copied = ref('')
let copyTimer: ReturnType<typeof setTimeout> | null = null
async function copyIp(h: any) {
  if (!(await copyText(h.ip))) { error.value = 'Could not copy to the clipboard.'; return }
  copied.value = h.host_id
  if (copyTimer) clearTimeout(copyTimer)
  copyTimer = setTimeout(() => { copied.value = '' }, 1500)
}

// ---- activity ----------------------------------------------------------------
const events = computed<any[]>(() => r.value?.events || [])
const allEvents = ref(false)
const shownEvents = computed(() => (allEvents.value ? events.value : events.value.slice(0, 12)))
const hostName = (hid: string, fallback = '') => { const h = rows.value.find((x) => x.host_id === hid); return h?.name || h?.hostname || fallback || hid }
function eventText(e: any) {
  const who = e.host_id ? `${hostName(e.host_id, e.host_name)}: ` : ''
  const by = e.by ? ` by ${e.by}` : ''
  return `${who}${label(String(e.event || '').replace(/^host_/, ''))}${by}${e.detail ? ` (${e.detail})` : ''}`
}

// ---- actions -----------------------------------------------------------------
// Which actions the API allows (see _decide / HOST_ACTIONS in patching.py).
const ROLLOUT_ACTIONS = [
  { key: 'reject', label: 'Reject', from: ['pending_approval'], danger: true, hint: 'Refuse this plan. It never runs.' },
  { key: 'pause', label: 'Pause', from: ['approved', 'running'], hint: 'Hosts already being patched finish; no new host starts until you resume.' },
  { key: 'resume', label: 'Resume', from: ['paused', 'halted'], hint: 'Carry on from where the rollout stopped.' },
  { key: 'cancel', label: 'Cancel rollout', from: ['pending_approval', 'approved', 'running', 'paused', 'halted'], danger: true, hint: 'Stop for good. Hosts not yet patched are left alone.' },
]
const rolloutActions = computed(() => ROLLOUT_ACTIONS.filter((a) => a.from.includes(r.value?.status)))
const HOST_ACTIONS = [
  { key: 'retry', label: 'Retry', from: ['failed'], hint: 'Run this host again from its pre-checks.' },
  { key: 'skip', label: 'Skip', from: ['pending', 'failed', 'rolled_back'], hint: 'Leave this host out.' },
  { key: 'rollback', label: 'Roll back', from: ['failed', 'done'], hint: 'Put the changed packages back.' },
  { key: 'release', label: 'Release', from: ['failed', 'rolled_back', 'skipped', 'cancelled'], hint: 'Undrain and end maintenance.' },
  { key: 'force_release', label: 'Force release', from: ['failed', 'rolled_back', 'skipped', 'cancelled'], hint: 'Only when Release cannot work: record that a person undrained this host and ended its maintenance by hand. Runs nothing.' },
]
function hostActionsFor(h: any) {
  const st = r.value?.status
  return HOST_ACTIONS.filter((a) => {
    if (!a.from.includes(h.status)) return false
    if ((a.key === 'retry' || a.key === 'rollback') && !['running', 'paused', 'halted'].includes(st)) return false
    if (a.key === 'rollback' && !(h.changes || []).some((c: any) => c.old && c.new)) return false
    if (a.key === 'release' && !r.value?.started_at) return false
    if (a.key === 'force_release' && !h.drained && !h.in_maintenance && !h.maintenance_id) return false
    return true
  })
}

async function approve() {
  if (!r.value) return
  const ok = await confirm(
    `Approve "${r.value.name}"?\n\nThis lets the rollout change ${hostCount.value} host${hostCount.value === 1 ? '' : 's'} and install ${r.value.packages} package update${r.value.packages === 1 ? '' : 's'}.\nPlan hash: ${String(r.value.plan_hash).slice(0, 12)}\n\nApproval applies only to this exact plan.`,
    { title: 'Approve rollout', confirmLabel: 'Approve' })
  if (!ok) return
  busy.value = true; error.value = ''; notice.value = ''
  try { await api.post(`/posture/patches/${id}/approve`, { plan_hash: r.value.plan_hash }); notice.value = 'Rollout approved.'; await load(false) }
  catch (e: any) { error.value = detailOf(e, 'Approval failed.'); await load(false) } finally { busy.value = false }
}

const dlg = ref<any>(null)
const reason = ref('')
const dlgError = ref('')
function askReason(kind: 'rollout' | 'host', key: string, lbl: string, host?: any) {
  const hint = kind === 'host' ? HOST_ACTIONS.find((a) => a.key === key)?.hint : ROLLOUT_ACTIONS.find((a) => a.key === key)?.hint
  dlg.value = { kind, key, label: lbl, host, hint }; reason.value = ''; dlgError.value = ''
}
async function submitReason() {
  const d = dlg.value
  if (!d || reason.value.trim().length < 3) return
  busy.value = true; dlgError.value = ''
  try {
    const url = d.kind === 'host' ? `/posture/patches/${id}/hosts/${d.host.host_id}/${d.key}` : `/posture/patches/${id}/${d.key}`
    await api.post(url, { reason: reason.value.trim() })
    dlg.value = null; notice.value = `${d.label} done.`; error.value = ''
    await load(false)
  } catch (e: any) { dlgError.value = detailOf(e, `${d.label} failed.`) } finally { busy.value = false }
}

async function evidence(format: 'json' | 'csv') {
  evOpen.value = false
  exporting.value = true; error.value = ''
  try { await downloadBlob(`/posture/patches/${id}/evidence`, { format }, `patch-evidence-${id.slice(0, 8)}.${format}`) }
  catch { error.value = 'Could not download the evidence file.' } finally { exporting.value = false }
}
</script>

<style scoped>
.waves { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
.wave { display: flex; flex-direction: column; gap: 10px; padding: 14px 16px; text-align: left; font: inherit; color: inherit; cursor: pointer; }
.wave:hover { border-color: var(--border2); }
.wave.on { border: 2px solid var(--primary); padding: 13px 15px; }
.wv-t { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
.wv-n { font-size: 11.5px; font-weight: 600; color: var(--muted); letter-spacing: .02em; }
.pbar { display: flex; height: 6px; border-radius: 3px; overflow: hidden; background: var(--surface2); border: 1px solid var(--border); }
.pbar > span { display: block; height: 100%; }
.split { display: flex; gap: 20px; flex-wrap: wrap; align-items: flex-start; }
.main { flex: 999 1 680px; min-width: 0; overflow: hidden; }
.side { flex: 1 1 300px; min-width: min(280px, 100%); display: flex; flex-direction: column; gap: 16px; }
.pad { padding: 16px 18px; }
.legend { display: inline-flex; gap: 14px; flex-wrap: wrap; font-size: 12.5px; color: var(--muted); font-weight: 400; }
.legend > span { display: inline-flex; align-items: center; gap: 6px; }
.legend i { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
.steps { display: inline-flex; gap: 4px; }
.sg { width: 30px; height: 10px; border-radius: 3px; background: var(--border); }
.sg.done { background: var(--ok); } .sg.now { background: var(--info); } .sg.failed { background: var(--bad); }
.cp { width: 28px; height: 28px; flex: none; display: inline-grid; place-items: center; border: 1px solid var(--border); border-radius: 6px; background: var(--surface); color: var(--muted); cursor: pointer; padding: 0; }
.cp:hover { color: var(--primary); border-color: var(--primary); }
.cp:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.panel { margin: 0 16px 16px; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; background: var(--surface2); display: flex; flex-direction: column; gap: 12px; font-size: 13.5px; }
.facts { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; font-size: 13px; }
.plain { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; }
.dl { margin: 0; }
.dl dt { font-size: 12.5px; color: var(--muted); }
.dl dd { margin: 0 0 10px; font-size: 13.5px; overflow-wrap: anywhere; }
.act { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
.act li { display: flex; gap: 10px; font-size: 13px; }
.act li > span:first-child { flex: none; }
.menu-wrap { position: relative; }
.menu { position: absolute; right: 0; top: calc(100% + 4px); z-index: 5; display: flex; flex-direction: column; padding: 4px; min-width: 160px; box-shadow: var(--shadow); }
.menu .btn { justify-content: flex-start; }
</style>
