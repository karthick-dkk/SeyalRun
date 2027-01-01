<template>
  <section class="card">
    <div class="sh">
      <div>
        <h2 class="h2">Scans run by SeyalRun</h2>
        <p class="muted fs">SeyalRun runs the OpenSCAP scanner that is installed on a host, and stores the result. It changes no settings on the host.</p>
      </div>
    </div>
    <div v-if="auth.isAdmin && plan" class="plan">
      <div>
        <b>{{ plan.enabled ? `Every ${plan.every_days === 1 ? 'day' : `${plan.every_days} days`} at ${clock(plan.hour)}` : 'No schedule' }}</b>
        <span class="muted fs">{{ plan.enabled ? ` ${plan.timezone}. CIS Level ${plan.level}, ${scopeText(plan.group_ids)}. Next run ${fmtTime(plan.next_run_at)}.` : ' Hosts are scanned only when you ask for it.' }}</span>
      </div>
      <button class="btn sm" type="button" @click="editPlan">{{ plan.enabled ? 'Change schedule' : 'Set a schedule' }}</button>
    </div>
    <div v-if="error" class="callout m" style="--c:var(--bad)" role="alert">{{ error }}</div>
    <div v-if="notice" class="callout m" style="--c:var(--ok)" role="status">{{ notice }}</div>
    <div v-if="latest.length" class="tw"><table class="t">
      <thead><tr><th>Host</th><th>Profile</th><th>State</th><th>Last change</th><th>Started by</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
      <tbody>
        <tr v-for="s in latest" :key="s.id">
          <td><router-link class="lk" :to="`/posture/hosts/${s.host_id}`">{{ s.hostname || s.host_id }}</router-link></td>
          <td>CIS Level {{ s.level }}</td>
          <td style="white-space:normal;max-width:520px"><span class="b" :class="STATE[s.status].kind">{{ STATE[s.status].label }}</span>
            <span v-if="s.error" class="s2 why">{{ s.error }}</span></td>
          <td class="muted" :title="fmtTime(changed(s))">{{ ago(changed(s)) }}</td>
          <td class="muted">{{ s.trigger === 'schedule' ? 'Schedule' : s.requested_by_name || '—' }}</td>
          <td class="r">
            <button v-if="auth.isAdmin && s.status === 'scheduled'" class="btn sm" type="button" :aria-label="`Cancel the scan of ${s.hostname}`" @click="cancel(s)">Cancel</button>
            <router-link v-else-if="auth.isAdmin && s.status === 'awaiting_approval'" class="lk" to="/approvals">Approvals</router-link>
            <button v-else-if="auth.isAdmin && s.status === 'failed'" class="btn sm" type="button" :aria-label="`Scan ${s.hostname} again`" @click="again(s)">Scan again</button>
          </td>
        </tr>
      </tbody>
    </table></div>
    <div v-else class="empty-state"><b>SeyalRun has not scanned a host yet</b>{{ auth.isAdmin ? 'The host needs OpenSCAP and the SCAP Security Guide content for its distribution. If something is missing, the scan says what to install.' : 'An admin can start a scan.' }}
      <div v-if="auth.isAdmin" style="margin-top:12px"><button class="btn" type="button" @click="open = true">Scan now</button></div></div>

    <div v-if="open" class="modal-overlay" @click.self="open = false">
      <div class="modal" role="dialog" aria-label="Scan now" style="width:min(560px,96vw)">
        <div class="modal-header"><span>Scan now</span><button class="btn sm ib g" type="button" aria-label="Close" @click="open = false">×</button></div>
        <div class="modal-body stack" style="gap:14px">
          <div><label for="sc-level" class="lbl">Profile</label>
            <select id="sc-level" v-model.number="level" class="in" style="width:100%"><option v-for="l in LEVELS" :key="l.v" :value="l.v">{{ l.t }}</option></select></div>
          <fieldset><legend class="lbl">Host groups <span class="muted">(child groups included)</span></legend>
            <div class="glist"><label v-for="g in groups" :key="g.id" class="row g8"><input v-model="pickGroups" type="checkbox" class="chk" :value="g.id" /> {{ g.name }}</label><span v-if="!groups.length" class="muted">There are no host groups.</span></div></fieldset>
          <fieldset><legend class="lbl">Hosts</legend>
            <input v-if="hosts.length > 8" v-model="find" class="in" type="search" placeholder="Find a host" aria-label="Find a host" style="width:100%;margin-bottom:6px" />
            <div class="glist"><label v-for="h in shown" :key="h.id" class="row g8"><input v-model="pickHosts" type="checkbox" class="chk" :value="h.id" /> {{ h.name }}</label><span v-if="!shown.length" class="muted">No Linux host found.</span></div></fieldset>
          <div v-if="formError" class="callout" style="--c:var(--bad)" role="alert">{{ formError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="open = false">Cancel</button><button class="btn p" type="button" :disabled="busy || !(pickGroups.length + pickHosts.length)" @click="start">{{ busy ? 'Starting…' : 'Start scan' }}</button></div>
      </div>
    </div>

    <div v-if="form" class="modal-overlay" @click.self="form = null">
      <div class="modal" role="dialog" aria-label="Scan schedule" style="width:min(560px,96vw)">
        <div class="modal-header"><span>Scan schedule</span><button class="btn sm ib g" type="button" aria-label="Close" @click="form = null">×</button></div>
        <div class="modal-body stack" style="gap:14px">
          <label class="row g8"><input v-model="form.enabled" type="checkbox" class="chk" /> Scan on a schedule</label>
          <div class="two">
            <div><label for="sp-every" class="lbl">Every</label>
              <select id="sp-every" v-model.number="form.every_days" class="in" style="width:100%"><option v-for="d in everyOptions" :key="d" :value="d">{{ d === 1 ? 'day' : `${d} days` }}</option></select></div>
            <div><label for="sp-hour" class="lbl">At ({{ form.timezone }})</label>
              <select id="sp-hour" v-model.number="form.hour" class="in" style="width:100%"><option v-for="h in 24" :key="h" :value="h - 1">{{ clock(h - 1) }}</option></select></div>
          </div>
          <div><label for="sp-level" class="lbl">Profile</label>
            <select id="sp-level" v-model.number="form.level" class="in" style="width:100%"><option v-for="l in LEVELS" :key="l.v" :value="l.v">{{ l.t }}</option></select></div>
          <fieldset><legend class="lbl">Host groups <span class="muted">(none picked: every enabled Linux host)</span></legend>
            <div class="glist"><label v-for="g in groups" :key="g.id" class="row g8"><input v-model="form.group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.name }}</label><span v-if="!groups.length" class="muted">There are no host groups.</span></div></fieldset>
          <p class="hint" style="margin:0">Scheduled scans run in the name of whoever saved the schedule last. Results older than 90 days do not count, so scan at least that often.</p>
          <div v-if="formError" class="callout" style="--c:var(--bad)" role="alert">{{ formError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="form = null">Cancel</button><button class="btn p" type="button" :disabled="busy" @click="savePlan">{{ busy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { fmtTime } from '@/composables/timezone'
import { ago, detailOf } from '@/composables/patchingUtil'
import { plural } from '@/components/posture/compliance'

interface Scan {
  id: string; host_id: string; hostname: string; level: number; trigger: string; status: string; error: string
  requested_by_name: string; created_at: string; started_at: string | null; finished_at: string | null
}
interface Plan { enabled: boolean; level: number; group_ids: string[]; every_days: number; hour: number; next_run_at: string | null; timezone: string }

const STATE: Record<string, { label: string; kind: string }> = {
  scheduled: { label: 'Waiting', kind: 'pend' }, queued: { label: 'Starting', kind: 'info' }, running: { label: 'Scanning', kind: 'info' },
  awaiting_approval: { label: 'Waiting for approval', kind: 'pend' }, done: { label: 'Result stored', kind: 'ok' },
  failed: { label: 'No result', kind: 'bad' }, cancelled: { label: 'Cancelled', kind: 'off' },
}
const LEVELS = [{ v: 2, t: 'CIS Level 2 - Server (includes Level 1)' }, { v: 1, t: 'CIS Level 1 - Server' }]
const LIVE = ['scheduled', 'queued', 'running', 'awaiting_approval']

/** Whether the "Scan now" dialog is open. */
const open = defineModel<boolean>('open', { default: false })
/** A scan ended: there may be a new result. */
const emit = defineEmits<{ stored: [] }>()

const auth = useAuthStore()
const scans = ref<Scan[]>([]); const plan = ref<Plan | null>(null)
const error = ref(''); const notice = ref('')
const latest = computed(() => {
  const seen = new Set<string>()
  return scans.value.filter((s) => !seen.has(s.host_id) && seen.add(s.host_id))
})
const changed = (s: Scan) => s.finished_at || s.started_at || s.created_at
const clock = (h: number) => `${String(h).padStart(2, '0')}:00`
const scopeText = (ids: string[]) => (ids.length ? ids.map((i) => groups.value.find((g) => g.id === i)?.name || i).join(', ') : 'every enabled Linux host')

let timer: ReturnType<typeof setTimeout> | undefined
let gone = false
async function load() {
  clearTimeout(timer)
  const before = scans.value.filter((s) => LIVE.includes(s.status)).map((s) => s.id)
  try {
    scans.value = (await api.get('/posture/compliance/scans')).data.items
    if (before.some((id) => scans.value.find((s) => s.id === id)?.status === 'done')) emit('stored')
  } catch (e: any) { error.value = detailOf(e, 'Could not load the scans.') }
  if (!gone && scans.value.some((s) => LIVE.includes(s.status))) timer = setTimeout(load, 5000)
}
async function loadPlan() {
  if (!auth.isAdmin) return
  try { plan.value = (await api.get('/posture/compliance/schedule')).data } catch (e: any) { error.value = detailOf(e, 'Could not load the schedule.') }
}
onMounted(() => { load(); loadPlan(); loadGroups() })
onUnmounted(() => { gone = true; clearTimeout(timer) })

const groups = ref<{ id: string; name: string }[]>([]); const hosts = ref<{ id: string; name: string }[]>([])
async function loadGroups() {
  if (!auth.isAdmin) return
  try { groups.value = ((await api.get('/host-groups')).data || []).map((g: any) => ({ id: g.id, name: g.name || g.id })) } catch { groups.value = [] }
}

const level = ref(2); const pickGroups = ref<string[]>([]); const pickHosts = ref<string[]>([]); const find = ref('')
const busy = ref(false); const formError = ref('')
const shown = computed(() => {
  const s = find.value.trim().toLowerCase()
  return hosts.value.filter((h) => !s || h.name.toLowerCase().includes(s) || pickHosts.value.includes(h.id))
})
watch(open, async (on) => {
  if (!on) return
  pickGroups.value = []; pickHosts.value = []; find.value = ''; formError.value = ''
  try { hosts.value = ((await api.get('/hosts')).data || []).filter((h: any) => h.os_type !== 'windows' && h.enabled !== false).map((h: any) => ({ id: h.id, name: h.hostname || h.name || h.id })) }
  catch (e: any) { formError.value = detailOf(e, 'Could not load the hosts.') }
}, { immediate: true })

async function request(body: { host_ids?: string[]; group_ids?: string[]; level: number }) {
  const d = (await api.post('/posture/compliance/scans', body)).data
  const more = [d.already_waiting.length && `${plural(d.already_waiting.length, 'host')} already had a scan waiting or running`,
    d.not_scannable.length && `${plural(d.not_scannable.length, 'host')} cannot be scanned (not an enabled Linux host)`].filter(Boolean)
  notice.value = `Started ${plural(d.items.length, 'scan')}.${more.length ? ` ${more.join('; ')}.` : ''}`
  await load()
}
async function start() {
  busy.value = true; formError.value = ''; error.value = ''; notice.value = ''
  try { await request({ host_ids: pickHosts.value, group_ids: pickGroups.value, level: level.value }); open.value = false }
  catch (e: any) { formError.value = detailOf(e, 'Could not start the scan.') } finally { busy.value = false }
}
async function again(s: Scan) {
  error.value = ''; notice.value = ''
  try { await request({ host_ids: [s.host_id], level: s.level }) } catch (e: any) { error.value = detailOf(e, 'Could not start the scan.') }
}
async function cancel(s: Scan) {
  error.value = ''; notice.value = ''
  try { await api.delete(`/posture/compliance/scans/${s.id}`); notice.value = `Cancelled the scan of ${s.hostname}.` }
  catch (e: any) { error.value = detailOf(e, 'Could not cancel the scan.') }
  await load()
}

const form = ref<Plan | null>(null)
const everyOptions = computed(() => [...new Set([1, 7, 14, 30, 60, 90, form.value?.every_days ?? 7])].sort((a, b) => a - b))
function editPlan() { if (plan.value) { form.value = { ...plan.value, group_ids: [...plan.value.group_ids], enabled: true }; formError.value = '' } }
async function savePlan() {
  if (!form.value) return
  busy.value = true; formError.value = ''; error.value = ''; notice.value = ''
  const { enabled, level: lv, group_ids, every_days, hour } = form.value
  try {
    plan.value = (await api.put('/posture/compliance/schedule', { enabled, level: lv, group_ids, every_days, hour })).data
    form.value = null; notice.value = enabled ? 'Schedule saved.' : 'The schedule is off.'
  } catch (e: any) { formError.value = detailOf(e, 'Could not save the schedule.') } finally { busy.value = false }
}
</script>

<style scoped>
.h2 { font-size: 15px; font-weight: 600; margin: 0; }
.sh { padding: 14px 16px 10px; }
.sh p { margin: 4px 0 0; }
.fs { font-size: 12.5px; }
.plan { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; margin: 0 16px 14px; padding: 10px 12px; border-radius: 6px; background: var(--surface2); }
.m { margin: 0 16px 12px; }
.why { display: block; margin-top: 4px; overflow-wrap: anywhere; }
.g8 { gap: 8px; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
.glist { display: flex; flex-direction: column; gap: 6px; max-height: 170px; overflow: auto; }
</style>
