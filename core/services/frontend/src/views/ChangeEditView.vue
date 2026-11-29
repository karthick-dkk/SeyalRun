<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">{{ editId ? `Edit CR #${editId}` : 'Raise a change request' }}</h1>
          <p class="sub">Pick the activity, then describe it. Fields marked <span class="ml">MAIL</span> go into every CR mail as written; Preview mail shows them before you submit. Times in {{ tzLabel() }}.</p>
        </div>
      </div>

      <div v-if="loadError" class="callout" style="--c:var(--bad)" role="alert">{{ loadError }}</div>
      <div v-if="editLive" class="callout" style="--c:var(--warn)" role="status">This CR was already submitted. Saving makes a new revision: every approval link is cancelled and everyone is asked again.</div>

      <div class="layout">
        <div class="stack main">
          <section v-if="preview" class="card mailpv" aria-labelledby="pv-h">
            <div class="pv-top"><h2 id="pv-h" class="ct">Mail preview · as the team gets it</h2><button class="btn sm" type="button" @click="preview = false">Close preview</button></div>
            <dl class="pv-head"><dt>To</dt><dd>{{ previewTo }}</dd><dt>Subject</dt><dd><b>{{ subject }}</b></dd></dl>
            <div class="pv-body">
              <p class="pv-first"><span class="lk">#{{ editId || 'new' }}</span> {{ f.title || 'CR name' }}</p>
              <table class="pv-kv"><tbody><tr v-for="r in mailFields" :key="r.l"><th scope="row">{{ r.l }}</th><td>{{ r.v || '-' }}</td></tr></tbody></table>
              <p class="hint" style="margin:0">The CR number is given when you submit. Approval, reminder, start, update and completion mails all use this subject and these fields.</p>
            </div>
          </section>

          <section class="card pad stack" style="gap:16px" aria-labelledby="s1">
            <h2 id="s1" class="ct">1 · What is changing</h2>
            <div class="cards5" role="group" aria-label="Activity">
              <button v-for="a in ACTIVITIES" :key="a.k" type="button" class="opt" :class="{ on: f.activity === a.k }" :aria-pressed="f.activity === a.k" @click="f.activity = a.k">
                <b>{{ a.l }}</b><span class="muted">{{ a.s }}</span>
              </button>
            </div>
            <fieldset class="fs0">
              <legend class="lbl">Change type</legend>
              <div class="cards3">
                <button v-for="t in TYPES" :key="t.k" type="button" class="opt" :class="{ on: f.change_type === t.k }" :aria-pressed="f.change_type === t.k"
                        :disabled="!!allowedTypes.length && !allowedTypes.includes(t.k)" @click="f.change_type = t.k">
                  <span class="row" style="justify-content:space-between;gap:8px"><b>{{ t.l }}</b><span class="b" :class="t.kind">{{ t.tag }}</span></span>
                  <span class="muted">{{ t.s }}</span>
                </button>
              </div>
            </fieldset>
            <div class="g2">
              <div><label class="lbl" for="f-title">CR name <span class="ml">MAIL</span></label><input id="f-title" v-model="f.title" class="in w" maxlength="300" /></div>
              <div><label class="lbl" for="f-owner">Owner <span class="ml">MAIL</span></label>
                <select id="f-owner" v-model="f.owner_id" class="in w"><option value="">Me ({{ auth.user?.username }})</option>
                  <option v-for="u in people.users" :key="u.id" :value="u.id">{{ u.display_name || u.username }}</option></select></div>
            </div>
            <div><label class="lbl" for="f-purpose">Purpose <span class="ml">MAIL</span></label><textarea id="f-purpose" v-model="f.purpose" class="in w ta" rows="3" maxlength="8000"></textarea></div>
            <div class="stack" style="gap:8px">
              <span class="lbl" style="margin:0">Hosts</span>
              <div class="chips">
                <span v-for="h in chosenHosts" :key="h.host_id" class="chip"><span class="mono">{{ h.hostname }}</span><button class="x" type="button" :aria-label="`Remove ${h.hostname}`" @click="toggleHost(h.host_id)">×</button></span>
                <span v-if="!f.host_ids.length" class="muted" style="font-size:13px">No hosts. Manual work may have none.</span>
              </div>
              <label class="vh" for="f-hq">Find hosts</label>
              <input id="f-hq" v-model="hostQ" class="in" style="max-width:340px" placeholder="Find a host to add" />
              <ul v-if="hostQ.trim()" class="hl" aria-label="Matching hosts">
                <li v-for="h in hostMatches" :key="h.host_id"><label class="ckr"><input type="checkbox" class="chk" :checked="f.host_ids.includes(h.host_id)" @change="toggleHost(h.host_id)" /><span class="mono">{{ h.hostname }}</span><span class="muted">{{ h.ip || '' }}</span></label></li>
                <li v-if="!hostMatches.length" class="muted" style="padding:6px 8px">No match</li>
              </ul>
              <span class="hint" style="margin:0">{{ policyLine }}</span>
            </div>
          </section>

          <section class="card pad stack" style="gap:16px" aria-labelledby="s2">
            <h2 id="s2" class="ct">2 · Impact and risk</h2>
            <div class="g2">
              <div><label class="lbl" for="f-svc">Services affected</label><input id="f-svc" v-model="f.services" class="in w" maxlength="2000" /></div>
              <div><label class="lbl" for="f-users">Who notices</label>
                <select id="f-users" v-model="f.users_notice" class="in w"><option value="none">Nobody (redundant)</option><option value="internal">Internal users</option><option value="customer">Customers</option></select></div>
            </div>
            <div class="riskbox" :class="risk">
              <span class="muted" style="font-size:12.5px;font-weight:600">Risk, worked out from the answers <span class="ml">MAIL</span></span>
              <span class="row" style="gap:10px"><span class="b" :class="RISK_KIND[risk]">{{ cap(risk) }}</span><span style="font-size:13px">{{ riskWhy }}</span></span>
            </div>
          </section>

          <section class="card pad stack" style="gap:16px" aria-labelledby="s3">
            <h2 id="s3" class="ct">3 · Activity time</h2>
            <div class="g3">
              <div><label class="lbl" for="f-win">Maintenance window</label>
                <select id="f-win" v-model="f.window_id" class="in w"><option value="">None</option><option v-for="w in windows" :key="w.id" :value="w.id">{{ w.name }} · {{ dayList(w.days) }} {{ w.start }} {{ w.timezone }}</option></select></div>
              <div><label class="lbl" for="f-start">Planned start ({{ tzLabel() }})</label><input id="f-start" v-model="startInput" type="datetime-local" class="in w" /></div>
              <div><label class="lbl" for="f-end">Planned end ({{ tzLabel() }})</label><input id="f-end" v-model="endInput" type="datetime-local" class="in w" /></div>
            </div>
            <span class="hint" style="margin:0">Mail shows: <b>{{ activityTime || 'Not set' }}</b><template v-if="noticeText"> · {{ noticeText }}</template></span>
          </section>

          <section class="card pad stack" style="gap:16px" aria-labelledby="s4">
            <h2 id="s4" class="ct">4 · Plan and checks</h2>
            <div><label class="lbl" for="f-plan">Plan <span class="ml">MAIL</span></label><textarea id="f-plan" v-model="f.plan" class="in w ta" rows="4" maxlength="20000"></textarea></div>
            <div class="g-dt">
              <fieldset class="fs0">
                <legend class="lbl">Downtime required <span class="ml">MAIL</span></legend>
                <div class="seg big" role="group" aria-label="Downtime required">
                  <button type="button" :class="{ on: f.downtime_required }" :aria-pressed="f.downtime_required" @click="f.downtime_required = true">Yes</button>
                  <button type="button" :class="{ on: !f.downtime_required }" :aria-pressed="!f.downtime_required" @click="f.downtime_required = false">NA</button>
                </div>
              </fieldset>
              <div><label class="lbl" for="f-dt">{{ f.downtime_required ? 'How long, and what is down' : 'Downtime' }}</label>
                <input id="f-dt" class="in w" :value="f.downtime_required ? f.downtime : 'NA · no downtime'" :disabled="!f.downtime_required" maxlength="2000" @input="f.downtime = ($event.target as HTMLInputElement).value" /></div>
            </div>
            <div class="g3">
              <div><label class="lbl" for="f-pre">Pre-check</label><textarea id="f-pre" v-model="f.pre_check" class="in w ta" rows="5" maxlength="8000"></textarea><span class="hint">Before the change. A failure stops the CR.</span></div>
              <div><label class="lbl" for="f-post">Post-check</label><textarea id="f-post" v-model="f.post_check" class="in w ta" rows="5" maxlength="8000"></textarea><span class="hint">Right after each host.</span></div>
              <div><label class="lbl" for="f-hc">Health check</label><textarea id="f-hc" v-model="f.health_check" class="in w ta" rows="5" maxlength="8000"></textarea><span class="hint">After the whole change, before the CR closes.</span></div>
            </div>
            <div><label class="lbl" for="f-rb">Rollback <span class="ml">MAIL</span></label><textarea id="f-rb" v-model="f.rollback" class="in w ta" rows="3" maxlength="8000"></textarea></div>
          </section>
          <div v-if="saveError" class="callout" style="--c:var(--bad)" role="alert">{{ saveError }}</div>
        </div>

        <aside class="stack side">
          <button class="btn w" type="button" :aria-pressed="preview" @click="preview = !preview">{{ preview ? 'Hide mail preview' : 'Preview mail' }}</button>
          <div class="row" style="gap:8px">
            <button class="btn p" style="flex:1" type="button" :disabled="saving || !f.title.trim()" @click="save(true)">{{ saving ? 'Saving…' : submitLabel }}</button>
            <button v-if="!editLive" class="btn" type="button" :disabled="saving || !f.title.trim()" @click="save(false)">Save draft</button>
          </div>
          <section class="card pad stack" style="gap:12px" aria-labelledby="ppl-h">
            <div class="row" style="justify-content:space-between"><h2 id="ppl-h" class="ct">Who is involved</h2><span class="b off">{{ match?.policy ? 'from policy' : 'no policy' }}</span></div>
            <div v-for="p in involved" :key="p.role" class="who">
              <span class="av" :class="p.kind" aria-hidden="true">{{ p.short }}</span>
              <div><span class="muted r">{{ p.role }}</span><b>{{ p.who || 'Nobody' }}</b><span v-if="p.note" class="muted n">{{ p.note }}</span></div>
            </div>
            <span v-if="match && match.may_raise === false" class="callout" style="--c:var(--bad)">Policy {{ match.policy?.name }} does not let you raise this change.</span>
          </section>
          <section class="card pad stack" style="gap:8px" aria-labelledby="ml-h">
            <h2 id="ml-h" class="ct">Mails SeyalRun sends</h2>
            <ul class="mails"><li v-for="m in mailList" :key="m">{{ m }}</li></ul>
          </section>
          <span class="hint" style="margin:0">You cannot approve a CR you raised or own. Approvers decide by signed mail links only.</span>
        </aside>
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
import { dayList, detailOf } from '@/composables/patchingUtil'
import { ACTIVITIES, ACTIVITY_LABEL, RISK_KIND, TYPES, TYPE_LABEL } from '@/composables/changes'
import { fmtRange, fromZoneInput, toZoneInput, tzLabel } from '@/composables/timezone'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const editId = computed(() => (route.params.id ? Number(route.params.id) : null))
const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : '')

const f = reactive({
  title: '', activity: 'reboot', change_type: 'normal', owner_id: '', purpose: '', services: '', users_notice: 'internal',
  downtime_required: true, downtime: '', plan: '', pre_check: '', post_check: '', health_check: '', rollback: '',
  window_id: '', host_ids: [] as string[], group_ids: [] as string[],
})
const startInput = ref(''); const endInput = ref('')
const preview = ref(false)
const people = ref<{ users: any[]; groups: any[] }>({ users: [], groups: [] })
const hosts = ref<any[]>([]); const windows = ref<any[]>([])
const hostQ = ref('')
const loadError = ref(''); const saveError = ref(''); const saving = ref(false)
const status = ref('draft')
const editLive = computed(() => !!editId.value && ['review', 'approval', 'scheduled'].includes(status.value))

const chosenHosts = computed(() => f.host_ids.map((id) => hosts.value.find((h) => h.host_id === id) || { host_id: id, hostname: id }))
const hostMatches = computed(() => {
  const q = hostQ.value.trim().toLowerCase()
  return hosts.value.filter((h) => (h.hostname || '').toLowerCase().includes(q) || (h.ip || '').includes(q)).slice(0, 30)
})
function toggleHost(id: string) { f.host_ids = f.host_ids.includes(id) ? f.host_ids.filter((x) => x !== id) : [...f.host_ids, id] }

const risk = computed(() => (f.change_type === 'emergency' || f.users_notice === 'customer' ? 'high' : f.users_notice === 'internal' ? 'medium' : 'low'))
const riskWhy = computed(() => [ACTIVITY_LABEL[f.activity]?.toLowerCase(), `${f.host_ids.length} host${f.host_ids.length === 1 ? '' : 's'}`,
  { none: 'nobody notices', internal: 'internal users notice', customer: 'customers notice' }[f.users_notice], f.change_type === 'emergency' ? 'emergency' : ''].filter(Boolean).join(' · '))
const startIso = computed(() => fromZoneInput(startInput.value))
const endIso = computed(() => fromZoneInput(endInput.value))
const activityTime = computed(() => (startIso.value ? fmtRange(startIso.value, endIso.value) : ''))
const ownerName = computed(() => {
  if (!f.owner_id) return auth.user?.username || ''
  const u = people.value.users.find((x) => x.id === f.owner_id)
  return u ? (u.display_name || u.username) : ''
})
const subject = computed(() => `CR #${editId.value || 'NEW'} || ${f.title.trim() || 'CR name'}`)
const mailFields = computed(() => [
  { l: 'Purpose', v: f.purpose },
  { l: 'Downtime', v: f.downtime_required ? (f.downtime.trim() || 'Yes') : 'NA' },
  { l: 'Risk', v: `${cap(risk.value)} · ${TYPE_LABEL[f.change_type]} change` },
  { l: 'Activity Time', v: activityTime.value || 'Not set' },
  { l: 'Plan', v: f.plan },
  { l: 'Rollback', v: f.rollback },
  { l: 'Owner', v: ownerName.value },
])

// ---- policy: who is involved ----------------------------------------------------
const match = ref<any>(null)
let mTimer: ReturnType<typeof setTimeout> | null = null
async function loadMatch() {
  try { match.value = (await api.get('/changes/policies/match', { params: { activity: f.activity, host_ids: f.host_ids.join(',') } })).data } catch { match.value = null }
}
watch(() => [f.activity, f.host_ids.join(',')], () => { if (mTimer) clearTimeout(mTimer); mTimer = setTimeout(loadMatch, 300) })
onBeforeUnmount(() => { if (mTimer) clearTimeout(mTimer) })
const allowedTypes = computed<string[]>(() => match.value?.policy?.allowed_types || [])
watch(allowedTypes, (t) => { if (t.length && !t.includes(f.change_type)) f.change_type = t.includes('normal') ? 'normal' : t[0] })
const names = (us: any[] = []) => us.map((u) => u.name).join(', ')
const policyLine = computed(() => match.value?.policy
  ? `Policy ${match.value.policy.name} applies${match.value.policy.required ? '' : ' (CR optional)'}. You can only add hosts you may change.`
  : 'No CR policy matches yet: nobody is asked to approve. An admin sets policies in CR settings.')
const involved = computed(() => {
  const p = match.value?.people
  const rows: any[] = [
    { role: 'RAISED BY', who: `${auth.user?.username || ''} (you)`, short: 'ME', kind: 'off' },
    { role: 'OWNER', who: ownerName.value, short: 'OW', kind: 'off', note: 'Runs the change and answers for it.' },
  ]
  if (f.change_type === 'standard') rows.push({ role: 'APPROVAL', who: 'Pre-approved', short: 'OK', kind: 'ok', note: 'Standard change: no approval step.' })
  else {
    if (f.change_type === 'normal' && p?.consulted?.length) rows.push({ role: 'CONSULTED · L3', who: names(p.consulted), short: 'L3', kind: 'warn', note: `Answers before approval starts. No answer in ${match.value.policy.consult_hours} h counts as no objection.` })
    ;(p?.steps || []).forEach((s: any, i: number) => rows.push({ role: `APPROVER ${i + 1} · ${(s.name || '').toUpperCase()}${f.change_type === 'emergency' ? ' (AFTER)' : ''}`, who: names(s.users), short: String(i + 1), kind: 'info', note: i ? 'Asked after the step before agrees.' : 'Any one person of this step decides for it.' }))
  }
  rows.push({ role: 'NOTIFIED · L1', who: names(p?.notify), short: 'L1', kind: 'off', note: 'Mail and bell at start, on each update and at the end.' })
  return rows
})
const previewTo = computed(() => names(match.value?.people?.notify) || 'L1 notify list (from policy)')
const mailList = computed(() => f.change_type === 'standard'
  ? ['Reminder to you, 30 min before start', 'Activity started', 'Activity updates while it runs', 'Activity completed, with results']
  : ['Review request to L3 (No objection / Object links)', 'Approval request with Approve, Reject, Propose new time links', 'Reminder to you, 30 min before start', 'Activity started and each activity update', 'Activity completed, with results'])
const noticeText = computed(() => (f.change_type === 'normal' && match.value?.policy?.notice_hours ? `needs ${match.value.policy.notice_hours} h notice` : ''))
const submitLabel = computed(() => (editLive.value ? 'Save and ask again' : f.change_type === 'emergency' ? 'Raise and start now' : f.change_type === 'standard' ? 'Schedule' : 'Submit for review'))

// ---- load and save --------------------------------------------------------------
function csv(v: unknown): string[] { return typeof v === 'string' ? v.split(',').map((x) => x.trim()).filter((x) => /^[A-Za-z0-9-]{1,64}$/.test(x)) : [] }
onMounted(async () => {
  const jobs = [
    api.get('/changes/people').then((r) => (people.value = r.data || { users: [], groups: [] })).catch(() => {}),
    api.get('/posture/hosts').then((r) => (hosts.value = r.data || [])).catch(() => {}),
    api.get('/posture/patch-windows').then((r) => (windows.value = r.data?.items || r.data || [])).catch(() => {}),
  ]
  if (editId.value) {
    try {
      const c = (await api.get(`/changes/${editId.value}`)).data
      for (const k of Object.keys(f) as (keyof typeof f)[]) if (c[k] !== undefined && c[k] !== null) (f as any)[k] = c[k]
      f.owner_id = c.owner_id || ''; f.window_id = c.window_id || ''
      startInput.value = toZoneInput(c.planned_start); endInput.value = toZoneInput(c.planned_end)
      status.value = c.status
    } catch (e: any) { loadError.value = detailOf(e, 'Could not load the change request.') }
  } else {
    const q = route.query
    if (typeof q.activity === 'string' && ACTIVITIES.some((a) => a.k === q.activity)) f.activity = q.activity
    if (typeof q.title === 'string') f.title = q.title.slice(0, 300)
    if (typeof q.plan === 'string') f.plan = q.plan.slice(0, 20000)
    f.host_ids = csv(q.host_ids)
    if (typeof q.window_id === 'string') f.window_id = q.window_id
  }
  await Promise.all(jobs)
  loadMatch()
})

async function save(submit: boolean) {
  saving.value = true; saveError.value = ''
  const body = { ...f, owner_id: f.owner_id || null, window_id: f.window_id || null, planned_start: startIso.value, planned_end: endIso.value, submit }
  try {
    const c = editId.value ? (await api.put(`/changes/${editId.value}`, body)).data : (await api.post('/changes', body)).data
    const back = typeof route.query.return === 'string' && route.query.return.startsWith('/patching/new') ? route.query.return : ''
    if (back) router.push({ path: '/patching/new', query: { ...Object.fromEntries(new URLSearchParams(back.split('?')[1] || '')), change_id: String(c.id) } })
    else router.push(`/changes/${c.id}`)
  } catch (e: any) { saveError.value = detailOf(e, 'Could not save the change request.') } finally { saving.value = false }
}
</script>

<style scoped>
.pad { padding: 16px 18px; }
.page > * + * { margin-top: 16px; }
.layout { display: flex; gap: 20px; flex-wrap: wrap; align-items: flex-start; }
.main { flex: 999 1 640px; min-width: 0; gap: 16px; }
.side { flex: 1 1 320px; min-width: 280px; gap: 14px; position: sticky; top: 12px; }
.w { width: 100%; box-sizing: border-box; }
.ta { height: auto; padding: 8px 10px; line-height: 1.5; resize: vertical; }
.ml { font-size: 10.5px; font-weight: 700; letter-spacing: .04em; color: var(--link); background: color-mix(in srgb, var(--link) 12%, transparent); border-radius: 4px; padding: 1px 5px; margin-left: 4px; vertical-align: 1px; }
.cards5 { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
.cards3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
.opt { display: flex; flex-direction: column; gap: 5px; padding: 10px 12px; border: 1px solid var(--border2); border-radius: 9px; background: var(--surface); text-align: left; font: inherit; color: var(--text); cursor: pointer; min-height: 70px; }
.opt .muted { font-size: 12.5px; line-height: 1.4; }
.opt.on { border-color: var(--primary); box-shadow: inset 0 0 0 1px var(--primary); background: color-mix(in srgb, var(--primary) 6%, var(--surface)); }
.opt:disabled { opacity: .45; cursor: not-allowed; }
.fs0 { border: 0; margin: 0; padding: 0; min-width: 0; }
.g2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; }
.g3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }
.g-dt { display: grid; grid-template-columns: 200px minmax(0, 1fr); gap: 14px; align-items: end; }
.seg.big > button { height: 38px; flex: 1; justify-content: center; font-size: 14px; }
.seg.big { display: flex; }
.seg.big > .on { background: var(--primary); color: #fff; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.chip { display: inline-flex; align-items: center; gap: 6px; padding: 2px 4px 2px 10px; border: 1px solid var(--border); border-radius: 8px; font-size: 13px; }
.x { width: 26px; height: 26px; border: 0; background: transparent; color: var(--muted); border-radius: 6px; cursor: pointer; font-size: 15px; }
.hl { list-style: none; margin: 0; padding: 4px; border: 1px solid var(--border); border-radius: 8px; max-height: 220px; overflow: auto; max-width: 480px; }
.ckr { display: flex; gap: 10px; align-items: center; padding: 6px 8px; cursor: pointer; font-size: 13.5px; }
.riskbox { display: flex; flex-direction: column; gap: 6px; padding: 12px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface2); }
.riskbox.medium { border-color: color-mix(in srgb, var(--warn) 40%, var(--border)); }
.riskbox.high { border-color: color-mix(in srgb, var(--bad) 45%, var(--border)); }
.who { display: flex; gap: 12px; align-items: flex-start; }
.who > div { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.who .r { font-size: 11.5px; font-weight: 600; letter-spacing: .02em; }
.who .n { font-size: 12.5px; line-height: 1.45; }
.av { width: 32px; height: 32px; flex: none; border-radius: 999px; display: inline-grid; place-items: center; font-size: 11.5px; font-weight: 700; background: var(--hover); color: var(--muted); }
.av.info { background: color-mix(in srgb, var(--info) 16%, transparent); color: var(--info); }
.av.warn { background: color-mix(in srgb, var(--warn) 16%, transparent); color: var(--warn); }
.av.ok { background: color-mix(in srgb, var(--ok) 16%, transparent); color: var(--ok); }
.mails { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 5px; font-size: 13px; line-height: 1.45; }
.mailpv { border: 2px solid var(--primary); overflow: hidden; }
.pv-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 10px 14px; border-bottom: 1px solid var(--border); background: color-mix(in srgb, var(--primary) 6%, var(--surface)); }
.pv-head { display: grid; grid-template-columns: 70px minmax(0, 1fr); gap: 6px 12px; margin: 0; padding: 12px 16px; border-bottom: 1px solid var(--border); font-size: 13px; }
.pv-head dt { color: var(--muted); font-weight: 600; }
.pv-head dd { margin: 0; }
.pv-body { padding: 16px; display: flex; flex-direction: column; gap: 12px; }
.pv-first { margin: 0; font-size: 16.5px; font-weight: 700; }
.pv-first .lk { text-decoration: underline; }
.pv-kv { border-collapse: collapse; width: 100%; font-size: 13.5px; border: 1px solid var(--border); }
.pv-kv th { text-align: left; width: 130px; padding: 7px 12px; background: var(--surface2); color: var(--muted); font-weight: 600; vertical-align: top; border-bottom: 1px solid var(--border); }
.pv-kv td { padding: 7px 12px; white-space: pre-line; border-bottom: 1px solid var(--border); }
@media (max-width: 720px) { .g-dt { grid-template-columns: minmax(0, 1fr); } .side { position: static; } }
</style>
