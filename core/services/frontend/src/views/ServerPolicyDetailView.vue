<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <div class="crumbs"><RouterLink to="/server-policy">Server policy</RouterLink> /</div>
          <h1 class="h1">{{ pol?.name || 'Policy' }} <span v-if="pol" class="muted" style="font-weight:400">v{{ pol.current_version }}</span></h1>
          <p v-if="pol" class="sub">{{ pol.description || 'No description.' }}</p>
        </div>
        <div v-if="pol" class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="loadAll">↺</button>
          <button v-if="auth.isAdmin" class="btn" type="button" :disabled="!hosts.length" @click="checkAll">Check now</button>
          <button v-if="auth.isAdmin" class="btn p" type="button" :disabled="!hosts.length" @click="openApply()">Apply…</button>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state"><b>Posture service is not available</b>The posture service is not deployed or not reachable yet.</div></div>
      <div v-else class="stack">
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>
        <div class="tabs" role="tablist">
          <button v-for="t in TABS" :key="t.k" role="tab" :aria-selected="tab === t.k" :class="['tab', { on: tab === t.k }]" @click="setTab(t.k)">{{ t.l }}<span v-if="t.k === 'activity' && pendingReqs" class="cnt" style="margin-left:6px">{{ pendingReqs }}</span></button>
        </div>

        <!-- Compliance -->
        <section v-if="tab === 'hosts'" class="card">
          <div class="bar">
            <div class="seg" role="group" aria-label="Show">
              <button v-for="f in FILTERS" :key="f" type="button" class="btn sm" :class="{ p: show === f }" :aria-pressed="show === f" @click="show = f">{{ f === 'all' ? 'All' : policyStatusLabel(f) }} <span class="cnt">{{ f === 'all' ? hosts.length : counts[f] || 0 }}</span></button>
            </div>
            <span class="muted" style="font-size:12.5px">Drift is {{ pol?.drift_action === 'auto_fix' ? 'fixed automatically' + (approvalOn ? ' after a second admin approves' : '') : 'reported; an admin clicks Fix' }}.</span>
          </div>
          <div class="tw"><table class="t">
            <thead><tr><th>Host</th><th>Status</th><th class="r">Drift</th><th class="r">Errors</th><th>Checked</th><th>Applied</th><th>Running</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
            <tbody>
              <tr v-for="h in shownHosts" :key="h.host_id" style="cursor:pointer" tabindex="0" @click="openHost(h)" @keydown.enter="openHost(h)">
                <td><span class="nm">{{ h.hostname }}</span><span v-if="h.stale_version" class="s2">checked against v{{ h.version }}</span></td>
                <td><span class="b" :class="policyStatusKind(h.status)" :title="h.error || ''">{{ policyStatusLabel(h.status) }}</span><span v-if="h.warnings" class="s2">{{ h.warnings }} warning{{ h.warnings === 1 ? '' : 's' }}</span></td>
                <td class="r num">{{ h.drift || '—' }}</td>
                <td class="r num">{{ h.errors || '—' }}</td>
                <td class="muted">{{ h.checked_at ? ago(h.checked_at) : 'Never' }}</td>
                <td class="muted">{{ h.applied_at ? ago(h.applied_at) : '—' }}</td>
                <td><span v-for="x in h.running" :key="x" class="b info" style="margin-right:4px">{{ label(x.replace(':', ' ')) }}</span><span v-if="!h.running.length" class="muted">—</span></td>
                <td class="r" @click.stop>
                  <span v-if="auth.isAdmin" class="acts" style="justify-content:flex-end">
                    <button class="btn sm" type="button" :disabled="!!h.running.length" @click="checkHost(h)">Check now</button>
                    <button v-if="h.status === 'drift'" class="btn sm p" type="button" @click="openFix(h)">Fix…</button>
                  </span>
                </td>
              </tr>
            </tbody>
          </table></div>
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!shownHosts.length" class="empty-state"><b>No hosts</b>{{ hosts.length ? 'Nothing matches this filter.' : 'Assign the policy to a host group. Only enabled Linux hosts are covered.' }}</div>
        </section>

        <!-- Editor -->
        <section v-else-if="tab === 'editor'" class="card stack" style="gap:14px">
          <div v-if="!auth.isAdmin" class="callout" role="status">Read only: only admins edit policies.</div>
          <div class="grid2" style="grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px">
            <div><label for="ed-name" class="lbl">Name</label><input id="ed-name" v-model="ed.name" class="in" maxlength="200" style="width:100%" :disabled="!auth.isAdmin" /></div>
            <div><label for="ed-drift" class="lbl">When drift is found</label>
              <select id="ed-drift" v-model="ed.drift_action" class="in" style="width:100%" :disabled="!auth.isAdmin"><option value="report">Report it; an admin clicks Fix</option><option value="auto_fix">Fix it automatically{{ approvalOn ? ' (after approval)' : '' }}</option></select></div>
          </div>
          <div><label for="ed-desc" class="lbl">Description</label><input id="ed-desc" v-model="ed.description" class="in" maxlength="2000" style="width:100%" :disabled="!auth.isAdmin" /></div>

          <div class="row" style="gap:8px;flex-wrap:wrap;align-items:center">
            <div class="seg" role="group" aria-label="Editor view">
              <button v-for="m in (['sections', 'yaml', 'json'] as const)" :key="m" type="button" class="btn sm" :class="{ p: ed.mode === m }" :aria-pressed="ed.mode === m" @click="switchMode(m)">{{ m === 'sections' ? 'Sections' : m.toUpperCase() }}</button>
            </div>
            <span class="muted" style="font-size:12.5px">A section that is not included is not managed.</span>
          </div>

          <template v-if="ed.mode === 'sections'">
            <div class="row" style="gap:6px;flex-wrap:wrap">
              <button v-for="s in SECTIONS" :key="s" type="button" class="btn sm" :class="{ p: ed.section === s }" @click="ed.section = s">{{ SECTION_LABEL[s] }}<span v-if="ed.sections[s] !== null" class="cnt" style="margin-left:6px">on</span></button>
            </div>
            <div class="card" style="padding:12px">
              <p class="muted" style="margin:0 0 10px;font-size:13px">{{ SECTION_HELP[ed.section] }}</p>
              <template v-if="ed.sections[ed.section] === null">
                <div class="empty-state" style="padding:12px"><b>{{ SECTION_LABEL[ed.section] }} is not managed</b>
                  <div v-if="auth.isAdmin" style="margin-top:10px"><button class="btn sm p" type="button" @click="enableSection(ed.section)">Manage {{ SECTION_LABEL[ed.section] }}</button></div></div>
              </template>
              <template v-else>
                <label :for="'sec-' + ed.section" class="lbl">{{ SECTION_LABEL[ed.section] }} (YAML)</label>
                <textarea :id="'sec-' + ed.section" v-model="ed.sections[ed.section]" class="in mono" rows="14" spellcheck="false" style="height:auto;padding:8px 10px;width:100%" :disabled="!auth.isAdmin"></textarea>
                <div v-if="ed.section === 'sshd' && schema" class="hint">Keys: {{ Object.keys(schema.sshd || {}).join(', ') }}.</div>
                <div v-if="ed.section === 'password' && schema" class="hint"><span v-for="(keys, part) in schema.password" :key="part">{{ part }}: {{ Object.keys(keys).join(', ') }}. </span></div>
                <div v-if="auth.isAdmin" style="margin-top:8px"><button class="btn sm d" type="button" @click="ed.sections[ed.section] = null">Stop managing {{ SECTION_LABEL[ed.section] }}</button></div>
              </template>
            </div>
          </template>
          <template v-else>
            <label for="ed-raw" class="lbl">Whole policy ({{ ed.mode.toUpperCase() }})</label>
            <textarea id="ed-raw" v-model="ed.raw" class="in mono" rows="22" spellcheck="false" style="height:auto;padding:8px 10px;width:100%" :disabled="!auth.isAdmin"></textarea>
          </template>

          <div v-if="auth.isAdmin"><label for="ed-note" class="lbl">Change note <span class="muted">(kept with the new version)</span></label><input id="ed-note" v-model="ed.note" class="in" maxlength="1000" style="width:100%" /></div>
          <div v-if="edError" class="callout" style="--c:var(--bad);white-space:pre-wrap" role="alert">{{ edError }}</div>
          <div v-if="edInfo" class="callout" style="--c:var(--ok)" role="status">{{ edInfo }}</div>
          <div v-if="auth.isAdmin" class="row" style="gap:8px;justify-content:flex-end">
            <button class="btn" type="button" @click="resetEditor">Discard changes</button>
            <button class="btn" type="button" :disabled="edBusy" @click="validate">Validate</button>
            <button class="btn p" type="button" :disabled="edBusy || !ed.name.trim()" @click="save">{{ edBusy ? 'Saving…' : 'Save as new version' }}</button>
          </div>
        </section>

        <!-- Assignments -->
        <section v-else-if="tab === 'assign'" class="card">
          <div v-if="auth.isAdmin" class="bar">
            <label for="as-group" class="vh">Host group</label>
            <select id="as-group" v-model="assignGroup" class="in" style="width:auto;min-width:240px"><option value="">Assign to a host group…</option><option v-for="g in groups.filter((x) => !pol?.group_ids.includes(x.id))" :key="g.id" :value="g.id">{{ g.name }}</option></select>
            <button class="btn p sm" type="button" :disabled="!assignGroup" @click="assign">Assign</button>
            <span class="muted" style="font-size:12.5px">Child groups are included. Two policies that manage the same thing cannot share a host.</span>
          </div>
          <div class="tw"><table class="t">
            <thead><tr><th>Host group</th><th>Assigned by</th><th>When</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
            <tbody><tr v-for="a in pol?.assignments || []" :key="a.id">
              <td><span class="nm">{{ groupName(a.group_id) }}</span></td><td>{{ a.created_by_name || '—' }}</td><td class="muted">{{ a.created_at ? ago(a.created_at) : '—' }}</td>
              <td class="r"><button v-if="auth.isAdmin" class="btn sm d" type="button" @click="unassign(a)">Remove</button></td>
            </tr></tbody>
          </table></div>
          <div v-if="!pol?.assignments?.length" class="empty-state"><b>Not assigned</b>The policy covers no host until it is assigned to a host group.</div>
        </section>

        <!-- Versions -->
        <section v-else-if="tab === 'versions'" class="card">
          <p class="muted" style="margin:0 0 10px;font-size:13px">Versions never change once saved. Hosts always follow the latest version: checks and fixes use it, and a request for an older version can no longer be approved.</p>
          <div class="tw"><table class="t">
            <thead><tr><th>Version</th><th>Note</th><th>Drift</th><th>Saved by</th><th>When</th><th>Hash</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
            <tbody><tr v-for="v in pol?.versions || []" :key="v.version">
              <td class="num">v{{ v.version }}<span v-if="v.version === pol?.current_version" class="b ok" style="margin-left:6px">Current</span></td>
              <td style="white-space:normal;max-width:320px">{{ v.note || '—' }}</td><td>{{ v.drift_action === 'auto_fix' ? 'Auto-fix' : 'Report' }}</td>
              <td>{{ v.created_by_name || '—' }}</td><td class="muted">{{ v.created_at ? ago(v.created_at) : '—' }}</td>
              <td class="mono muted">{{ v.content_hash.slice(0, 12) }}</td>
              <td class="r"><button class="btn sm" type="button" @click="viewVersion(v.version)">View</button></td>
            </tr></tbody>
          </table></div>
          <pre v-if="versionView" class="code" style="margin-top:12px">{{ versionView }}</pre>
        </section>

        <!-- Activity -->
        <section v-else class="card stack" style="gap:16px">
          <PolicyRequestsTable :requests="pol?.requests || []" :host-names="hostNames" @changed="(m: string) => { notice = m; loadAll() }" @error="(m: string) => (error = m)" />
          <div class="tw"><table class="t">
            <thead><tr><th>When</th><th>Event</th><th>Host</th><th>By</th><th>Detail</th></tr></thead>
            <tbody><tr v-for="(e, i) in pol?.events || []" :key="i">
              <td class="muted">{{ when(e.at) }}</td><td>{{ label(e.event) }}</td><td>{{ e.host_id ? hostNames[e.host_id] || e.host_id.slice(0, 8) : '—' }}</td>
              <td>{{ e.by || '—' }}</td><td style="white-space:normal;max-width:420px">{{ e.detail || '—' }}</td>
            </tr></tbody>
          </table></div>
        </section>
      </div>
    </div>

    <!-- Host drift -->
    <div v-if="hostView" class="modal-overlay" @click.self="hostView = null">
      <div class="modal" role="dialog" aria-label="Host compliance" style="width:min(920px,96vw)">
        <div class="modal-header"><span>{{ hostView.hostname }} <span class="b" :class="policyStatusKind(hostView.status)" style="margin-left:8px">{{ policyStatusLabel(hostView.status) }}</span></span><button class="btn sm ib g" type="button" aria-label="Close" @click="hostView = null">×</button></div>
        <div class="modal-body stack" style="gap:12px;max-height:74vh;overflow:auto">
          <div v-if="hostView.error" class="callout" style="--c:var(--bad)" role="alert">{{ hostView.error }}</div>
          <div class="muted" style="font-size:13px">Checked {{ hostView.checked_at ? when(hostView.checked_at) : 'never' }}<span v-if="hostView.version"> against v{{ hostView.version }}</span>. Diffs go from what is on the host (−) to what the policy wants (+): Fix makes exactly that change.</div>
          <div v-for="(it, i) in hostView.items.filter((x: any) => x.status !== 'ok')" :key="i" class="card" style="padding:10px 12px">
            <div class="row" style="gap:8px;align-items:center"><span class="b" :class="itemKind(it.status)">{{ label(it.status) }}</span><span class="tag">{{ SECTION_LABEL[it.section] || it.section }}</span><span class="mono">{{ it.key }}</span></div>
            <div v-if="it.note" class="muted" style="margin-top:6px;font-size:13px">{{ it.note }}</div>
            <pre v-if="it.status === 'drift' && it.diff" class="code diff" style="margin-top:8px"><span v-for="(ln, j) in it.diff.split('\n')" :key="j" :class="ln.startsWith('+') && !ln.startsWith('+++') ? 'add' : ln.startsWith('-') && !ln.startsWith('---') ? 'del' : ''">{{ ln }}
</span></pre>
            <dl v-else-if="it.status === 'drift'" class="kv"><dt>On the host</dt><dd class="mono">{{ it.actual || '(missing)' }}</dd><dt>Policy</dt><dd class="mono">{{ it.expected || '(absent)' }}</dd></dl>
          </div>
          <div v-if="!hostView.items.some((x: any) => x.status !== 'ok')" class="empty-state" style="padding:12px">{{ hostView.status === 'unknown' ? 'Not checked yet.' : 'Everything matches the policy.' }}</div>
          <details v-if="hostView.items.some((x: any) => x.status === 'ok')"><summary class="muted">{{ hostView.items.filter((x: any) => x.status === 'ok').length }} item(s) match</summary>
            <ul style="margin:6px 0 0;padding-left:18px;font-size:13px"><li v-for="(it, i) in hostView.items.filter((x: any) => x.status === 'ok')" :key="i"><span class="tag">{{ SECTION_LABEL[it.section] || it.section }}</span> <span class="mono">{{ it.key }}</span></li></ul></details>
          <details v-if="hostView.unmanaged_accounts.length"><summary class="muted">{{ hostView.unmanaged_accounts.length }} local account(s) not managed by this policy (never touched)</summary>
            <div style="margin-top:6px"><span v-for="u in hostView.unmanaged_accounts" :key="u.name" class="tag" style="margin:0 4px 4px 0">{{ u.name }} ({{ u.uid }})</span></div></details>
          <details><summary class="muted">Runs on this host</summary>
            <div class="tw"><table class="t">
              <thead><tr><th>Kind</th><th>Trigger</th><th>Status</th><th>Version</th><th>By</th><th>When</th><th>Changes / backup</th></tr></thead>
              <tbody><tr v-for="r in hostView.runs" :key="r.id">
                <td>{{ label(r.kind) }}</td><td>{{ label(r.trigger) }}</td><td><span class="b" :class="opKind(r.status)" :title="r.error || ''">{{ label(r.status) }}</span></td>
                <td class="num">v{{ r.version }}</td><td>{{ r.requested_by_name || '—' }}</td><td class="muted">{{ when(r.created_at) }}</td>
                <td style="white-space:normal;max-width:300px"><span v-for="(c, j) in r.changes" :key="j" class="s2">{{ c.section }} {{ c.key }}: {{ c.detail }}</span><span v-if="r.backup" class="s2 mono">backup {{ r.backup }}</span><RouterLink v-if="r.job_run_id" :to="`/jobs/${r.job_run_id}`" class="s2">Output</RouterLink></td>
              </tr></tbody>
            </table></div></details>
        </div>
        <div class="modal-footer">
          <button class="btn" type="button" @click="hostView = null">Close</button>
          <template v-if="auth.isAdmin"><button class="btn" type="button" @click="checkHost(hostView)">Check now</button><button v-if="hostView.status === 'drift'" class="btn p" type="button" @click="openFix(hostView)">Fix…</button></template>
        </div>
      </div>
    </div>

    <!-- Apply / Fix (reason) -->
    <div v-if="act" class="modal-overlay" @click.self="act = null">
      <div class="modal" role="dialog" :aria-label="act.title" style="width:min(560px,96vw)">
        <div class="modal-header"><span>{{ act.title }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="act = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p class="muted" style="margin:0">{{ act.hint }}</p>
          <div v-if="act.kind === 'apply'">
            <span class="lbl">Hosts</span>
            <label class="row" style="gap:8px;font-size:13.5px"><input v-model="act.scope" type="radio" value="all" /> Every covered host ({{ hosts.length }})</label>
            <label class="row" style="gap:8px;font-size:13.5px"><input v-model="act.scope" type="radio" value="drift" :disabled="!counts.drift" /> Hosts with drift ({{ counts.drift || 0 }})</label>
          </div>
          <div class="callout" :style="approvalOn ? '--c:var(--warn)' : ''" role="status">{{ approvalOn ? 'Second-admin approval is on: this waits until another admin approves it. Admins who created or edited this policy cannot approve.' : 'Runs at once. Every changed file is backed up first; a host where any check fails is left unchanged.' }}</div>
          <label for="act-reason" class="ct">Reason (at least 3 characters)</label>
          <textarea id="act-reason" v-model="act.reason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px"></textarea>
          <div v-if="actError" class="callout" style="--c:var(--bad)" role="alert">{{ actError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="act = null">Cancel</button><button class="btn p" type="button" :disabled="act.reason.trim().length < 3 || actBusy" @click="submitAct">{{ actBusy ? 'Working…' : act.title }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import yaml from 'js-yaml'
import AppShell from '@/components/layout/AppShell.vue'
import PolicyRequestsTable from '@/components/policy/PolicyRequestsTable.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useConfirm } from '@/composables/useConfirm'
import { ago, detailOf, isDown, label, opKind, when } from '@/composables/patchingUtil'
import { itemKind, policyStatusKind, policyStatusLabel, SECTION_EXAMPLE, SECTION_HELP, SECTION_LABEL, SECTIONS, type Section } from '@/composables/serverPolicy'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const { confirm } = useConfirm()
const pid = computed(() => String(route.params.id))

type Tab = 'hosts' | 'editor' | 'assign' | 'versions' | 'activity'
const TABS: { k: Tab; l: string }[] = [
  { k: 'hosts', l: 'Compliance' }, { k: 'editor', l: 'Editor' }, { k: 'assign', l: 'Assignments' }, { k: 'versions', l: 'Versions' }, { k: 'activity', l: 'Requests & activity' },
]
const isTab = (v: string): v is Tab => TABS.some((t) => t.k === v)
const tab = ref<Tab>(isTab(String(route.query.tab || '')) ? (route.query.tab as Tab) : 'hosts')
function setTab(t: Tab) { tab.value = t; router.replace({ query: t === 'hosts' ? {} : { tab: t } }) }
const FILTERS = ['all', 'drift', 'error', 'compliant', 'unknown'] as const
const show = ref<(typeof FILTERS)[number]>('all')

const loading = ref(false); const unavailable = ref(false); const error = ref(''); const notice = ref('')
const pol = ref<any>(null); const hosts = ref<any[]>([]); const counts = ref<Record<string, number>>({})
const schema = ref<any>(null)
const groups = ref<{ id: string; name: string }[]>([])
const approvalOn = computed(() => !!schema.value?.approval_required)
const groupName = (id: string) => groups.value.find((g) => g.id === id)?.name || id
const hostNames = computed(() => Object.fromEntries(hosts.value.map((h) => [h.host_id, h.hostname])))
const shownHosts = computed(() => (show.value === 'all' ? hosts.value : hosts.value.filter((h) => h.status === show.value)))
const pendingReqs = computed(() => (pol.value?.requests || []).filter((r: any) => r.status === 'pending_approval').length)

async function loadAll() {
  loading.value = true; error.value = ''; unavailable.value = false
  try {
    const [p, h] = await Promise.all([api.get(`/posture/policies/${pid.value}`), api.get(`/posture/policies/${pid.value}/hosts`)])
    const fresh = !pol.value || pol.value.current_version !== p.data.current_version
    pol.value = p.data; hosts.value = h.data?.items || []; counts.value = h.data?.counts || {}
    if (fresh && !dirty.value) resetEditor()
  } catch (e: any) {
    // A 404 with a detail is "no such policy"; a bare 404 or 5xx means the service is not there.
    if (e?.response?.status === 404 && typeof e?.response?.data?.detail === 'string') error.value = e.response.data.detail
    else if (isDown(e)) unavailable.value = true
    else error.value = detailOf(e, 'Could not load the policy.')
  } finally { loading.value = false }
}
onMounted(async () => {
  loadAll()
  try { schema.value = (await api.get('/posture/policies/schema')).data } catch { schema.value = null }
  try { groups.value = ((await api.get('/host-groups')).data || []).map((g: any) => ({ id: g.id, name: g.name || g.id })) } catch { groups.value = [] }
})
let timer: number | undefined
watch(hosts, (hs) => {
  window.clearTimeout(timer)
  if (hs.some((h) => h.running.length)) timer = window.setTimeout(() => { if (!dirty.value || tab.value !== 'editor') loadAll() }, 5000)
})

// ── check / fix / apply ──────────────────────────────────────────────────────
async function checkAll() {
  error.value = ''; notice.value = ''
  try { const d = (await api.post(`/posture/policies/${pid.value}/check`)).data; notice.value = `Check scheduled on ${d.scheduled} host${d.scheduled === 1 ? '' : 's'}.`; loadAll() }
  catch (e: any) { error.value = detailOf(e, 'Could not schedule the check.') }
}
async function checkHost(h: any) {
  error.value = ''; notice.value = ''
  try { await api.post(`/posture/policies/${pid.value}/hosts/${h.host_id}/check`); notice.value = `Check scheduled on ${h.hostname}.`; loadAll() }
  catch (e: any) { error.value = detailOf(e, 'Could not schedule the check.') }
}
const act = ref<{ kind: 'apply' | 'fix'; title: string; hint: string; host?: any; scope: 'all' | 'drift'; reason: string } | null>(null)
const actBusy = ref(false); const actError = ref('')
function openApply() {
  act.value = { kind: 'apply', title: `Apply v${pol.value.current_version}`, hint: 'Makes the covered hosts match this version. A check runs on each host right after.', scope: counts.value.drift ? 'drift' : 'all', reason: '' }
  actError.value = ''
}
function openFix(h: any) {
  act.value = { kind: 'fix', title: `Fix ${h.hostname}`, hint: `Puts back what policy v${pol.value.current_version} wants on ${h.hostname}. A check runs right after.`, host: h, scope: 'all', reason: '' }
  actError.value = ''
}
async function submitAct() {
  const a = act.value
  if (!a) return
  actBusy.value = true; actError.value = ''
  try {
    const r = a.kind === 'fix'
      ? (await api.post(`/posture/policies/${pid.value}/hosts/${a.host.host_id}/fix`, { reason: a.reason.trim() })).data
      : (await api.post(`/posture/policies/${pid.value}/apply`, { reason: a.reason.trim(), host_ids: a.scope === 'drift' ? hosts.value.filter((h) => h.status === 'drift').map((h) => h.host_id) : [] })).data
    act.value = null; hostView.value = null
    notice.value = r.status === 'pending_approval' ? 'Waiting for a second admin to approve.' : 'Started. Hosts are changed one by one and checked again.'
    loadAll()
  } catch (e: any) { actError.value = detailOf(e, 'Could not start it.') } finally { actBusy.value = false }
}

// ── host drift view ──────────────────────────────────────────────────────────
const hostView = ref<any>(null)
async function openHost(h: any) {
  try { hostView.value = (await api.get(`/posture/policies/${pid.value}/hosts/${h.host_id}`)).data }
  catch (e: any) { error.value = detailOf(e, 'Could not load the host.') }
}

// ── editor ───────────────────────────────────────────────────────────────────
const ed = reactive({
  name: '', description: '', drift_action: 'report', note: '', mode: 'sections' as 'sections' | 'yaml' | 'json',
  section: 'users' as Section, sections: {} as Record<Section, string | null>, raw: '', base: '',
})
const edError = ref(''); const edInfo = ref(''); const edBusy = ref(false)
const dump = (v: unknown) => yaml.dump(v, { lineWidth: 120, noRefs: true, sortKeys: false })
function resetEditor() {
  const p = pol.value
  if (!p) return
  ed.name = p.name; ed.description = p.description || ''; ed.drift_action = p.drift_action; ed.note = ''
  for (const s of SECTIONS) ed.sections[s] = p.content?.[s] == null ? null : dump(p.content[s])
  ed.section = (SECTIONS.find((s) => ed.sections[s] !== null) || 'users') as Section
  ed.raw = ed.mode === 'json' ? JSON.stringify(p.content, null, 2) : dump(p.content)
  ed.base = JSON.stringify([ed.name, ed.description, ed.drift_action, p.content])
  edError.value = ''; edInfo.value = ''
}
function enableSection(s: Section) { ed.sections[s] = dump(SECTION_EXAMPLE[s]) }
// Throws with a readable message when the text does not parse.
function collect(): Record<string, unknown> {
  if (ed.mode !== 'sections') {
    const v = ed.mode === 'json' ? JSON.parse(ed.raw) : yaml.load(ed.raw, { schema: yaml.JSON_SCHEMA })
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('The policy must be a mapping of sections.')
    return v as Record<string, unknown>
  }
  const out: Record<string, unknown> = {}
  for (const s of SECTIONS) {
    const t = ed.sections[s]
    if (t === null) continue
    try { out[s] = yaml.load(t, { schema: yaml.JSON_SCHEMA }) ?? null } catch (e: any) { throw new Error(`${SECTION_LABEL[s]}: ${e.message?.split('\n')[0]}`) }
    if (out[s] === null) throw new Error(`${SECTION_LABEL[s]}: empty. Stop managing the section instead, or give an empty list.`)
  }
  return out
}
const dirty = computed(() => {
  if (!pol.value) return false
  try { return JSON.stringify([ed.name, ed.description, ed.drift_action, collect()]) !== ed.base } catch { return true }
})
function switchMode(m: 'sections' | 'yaml' | 'json') {
  if (m === ed.mode) return
  let c: Record<string, unknown>
  try { c = collect() } catch (e: any) { edError.value = `Fix this before switching views: ${e.message}`; return }
  edError.value = ''
  ed.mode = m
  if (m === 'sections') for (const s of SECTIONS) ed.sections[s] = c[s] == null ? null : dump(c[s])
  else ed.raw = m === 'json' ? JSON.stringify(c, null, 2) : dump(c)
}
async function validate() {
  edError.value = ''; edInfo.value = ''
  let c: Record<string, unknown>
  try { c = collect() } catch (e: any) { edError.value = e.message; return }
  try {
    const d = (await api.post('/posture/policies/validate', { content: c })).data
    edInfo.value = d.content_hash === pol.value.content_hash ? 'Valid. Same content as the current version.' : `Valid. Manages: ${d.sections.map((s: string) => SECTION_LABEL[s] || s).join(', ')}.`
  } catch (e: any) { edError.value = detailOf(e, 'The policy is not valid.') }
}
async function save() {
  edError.value = ''; edInfo.value = ''
  let c: Record<string, unknown>
  try { c = collect() } catch (e: any) { edError.value = e.message; return }
  if (!(await confirm(`Save this as a new version of "${ed.name}"? Hosts follow the latest version: the next check compares them with it${ed.drift_action === 'auto_fix' ? ', and drift is fixed automatically' : ''}. Requests waiting for approval are cancelled.`,
    { title: 'Save policy', confirmLabel: 'Save' }))) return
  edBusy.value = true
  try {
    const p = (await api.put(`/posture/policies/${pid.value}`, { name: ed.name.trim(), description: ed.description.trim(), drift_action: ed.drift_action, content: c, note: ed.note.trim(), expect_version: pol.value.current_version })).data
    const same = p.current_version === pol.value.current_version
    pol.value = null
    await loadAll()
    resetEditor()
    edInfo.value = same ? 'Saved. The content did not change, so there is no new version.' : `Saved as version ${p.current_version}.`
  } catch (e: any) {
    edError.value = e?.response?.status === 409 ? detailOf(e, 'Someone saved a newer version. Reload, then make your change again.') : detailOf(e, 'Could not save the policy.')
  } finally { edBusy.value = false }
}

// ── versions ─────────────────────────────────────────────────────────────────
const versionView = ref('')
async function viewVersion(v: number) {
  try { const d = (await api.get(`/posture/policies/${pid.value}/versions/${v}`)).data; versionView.value = `# v${d.version} ${d.content_hash}\n` + dump(d.content) }
  catch (e: any) { error.value = detailOf(e, 'Could not load the version.') }
}

// ── assignments ──────────────────────────────────────────────────────────────
const assignGroup = ref('')
async function assign() {
  error.value = ''; notice.value = ''
  try {
    const d = (await api.post(`/posture/policies/${pid.value}/assignments`, { group_id: assignGroup.value })).data
    notice.value = `Assigned to ${groupName(assignGroup.value)}: ${d.hosts} host${d.hosts === 1 ? '' : 's'} added.`; assignGroup.value = ''; loadAll()
  } catch (e: any) { error.value = detailOf(e, 'Could not assign the policy.') }
}
async function unassign(a: any) {
  if (!(await confirm(`Stop applying this policy to "${groupName(a.group_id)}"? Nothing on the hosts is changed back.`, { title: 'Remove assignment', confirmLabel: 'Remove', danger: true }))) return
  try { await api.delete(`/posture/policies/${pid.value}/assignments/${a.id}`); notice.value = 'Assignment removed.'; loadAll() }
  catch (e: any) { error.value = detailOf(e, 'Could not remove the assignment.') }
}
</script>

<style scoped>
.crumbs { font-size: 12.5px; color: var(--muted, #888); margin-bottom: 4px }
.code { background: var(--bg-2, rgba(127, 127, 127, .08)); border-radius: 6px; padding: 10px 12px; font: 12.5px/1.5 var(--mono, ui-monospace, monospace); white-space: pre-wrap; word-break: break-all; margin: 0; max-height: 360px; overflow: auto }
.diff .add { color: var(--ok, #2e8b57) }
.diff .del { color: var(--bad, #c0392b) }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 8px 0 0; font-size: 13px }
.kv dt { color: var(--muted, #888) }
.kv dd { margin: 0; white-space: pre-wrap; word-break: break-all }
</style>
