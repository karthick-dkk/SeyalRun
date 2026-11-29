<template>
  <AppShell>
    <div class="page">
      <div v-if="loadError" class="callout" style="--c:var(--bad)" role="alert">{{ loadError }}</div>
      <div v-else-if="!cr" class="empty-state">Loading…</div>
      <div v-else class="stack" style="gap:16px">
        <div class="ph">
          <div style="min-width:0">
            <p class="sub" style="margin:0 0 4px"><router-link class="lk" to="/changes">Change requests</router-link> / CR #{{ cr.id }}</p>
            <h1 class="h1">#{{ cr.id }} {{ cr.title }}</h1>
            <p class="sub row" style="gap:8px;flex-wrap:wrap">
              <span class="b" :class="STATUS_KIND[cr.status]">{{ cr.status_name }}</span>
              <span class="b" :class="RISK_KIND[cr.risk]">{{ cap(cr.risk) }} risk</span>
              <span>{{ TYPE_LABEL[cr.change_type] }} change · {{ cr.activity_name }} · revision {{ cr.revision }}</span>
            </p>
          </div>
          <div class="acts">
            <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
            <router-link v-if="can.edit" class="btn" :to="`/changes/${cr.id}/edit`">Edit</router-link>
            <button v-if="can.postpone" class="btn" type="button" @click="openPostpone">Postpone</button>
            <button v-if="can.resend" class="btn" type="button" :disabled="busy" @click="act('resend')">Send links again</button>
            <button v-if="can.cancel" class="btn" type="button" @click="modal = 'cancel'">Cancel CR</button>
            <button v-if="can.submit" class="btn p" type="button" :disabled="busy" @click="act('submit')">Submit</button>
            <button v-if="can.start" class="btn p" type="button" :disabled="busy" @click="act('start')">Start activity</button>
            <button v-if="can.complete" class="btn p" type="button" @click="modal = 'complete'">Complete</button>
          </div>
        </div>

        <div v-if="actError" class="callout" style="--c:var(--bad)" role="alert">{{ actError }}</div>
        <div v-if="cr.status_reason" class="callout" :style="{ '--c': ['rejected', 'failed', 'cancelled'].includes(cr.status) ? 'var(--bad)' : 'var(--info)' }" role="status">{{ cr.status_reason }}</div>
        <div v-if="cr.rollout" class="callout" style="--c:var(--info)" role="status">
          <span>Linked patch rollout <router-link class="lk" :to="`/patching/${cr.rollout.id}`">{{ cr.rollout.name }}</router-link> · {{ label(cr.rollout.status) }}.
          The CR starts and completes with it; approving this CR approves the rollout.</span>
        </div>

        <!-- Lifecycle -->
        <section class="card pad" aria-label="Lifecycle">
          <ol class="lc">
            <li v-for="(s, i) in steps" :key="i" :class="s.st"><span class="pt" aria-hidden="true">{{ s.st === 'done' ? '✓' : s.st === 'bad' ? '✕' : i + 1 }}</span>
              <span class="lt"><b>{{ s.l }}</b><span class="muted">{{ stepNote(s) }}</span></span></li>
          </ol>
          <p v-if="waiting.length" class="hint" style="margin:12px 0 0">Waiting on {{ waiting.join(', ') }} · mail links expire {{ fmtTime(cr.waiting_on[0]?.expires_at) }}.</p>
        </section>

        <div class="layout">
          <div class="stack main">
            <section class="card pad stack" style="gap:12px" aria-labelledby="mail-h">
              <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap"><h2 id="mail-h" class="ct">What the mails say</h2><span class="muted mono" style="font-size:12.5px">{{ cr.mail_subject }}</span></div>
              <table class="pv-kv"><tbody><tr v-for="r in cr.mail_fields" :key="r.label"><th scope="row">{{ r.label }}</th><td>{{ r.value || '-' }}</td></tr></tbody></table>
              <dl class="kv">
                <dt>Services affected</dt><dd>{{ cr.services || '—' }}</dd>
                <dt>Hosts</dt><dd>{{ cr.host_ids.length ? `${cr.host_ids.length} host${cr.host_ids.length === 1 ? '' : 's'}` : 'None' }}</dd>
                <dt>Window</dt><dd>{{ cr.window?.name || 'None' }}</dd>
                <dt>Pre-check</dt><dd class="pl">{{ cr.pre_check || '—' }}</dd>
                <dt>Post-check</dt><dd class="pl">{{ cr.post_check || '—' }}</dd>
                <dt>Health check</dt><dd class="pl">{{ cr.health_check || '—' }}</dd>
              </dl>
            </section>

            <!-- Activity updates: above results -->
            <section v-if="can.update || cr.updates.length" class="card pad stack" style="gap:12px" aria-labelledby="upd-h">
              <div class="row" style="justify-content:space-between"><h2 id="upd-h" class="ct">CR activity updates</h2><span class="muted" style="font-size:12.5px">{{ cr.updates.length }} sent · mail, bell and audit trail</span></div>
              <form v-if="can.update" class="stack upd-form" style="gap:10px" @submit.prevent="sendUpdate">
                <div class="seg" role="group" aria-label="Update status">
                  <button v-for="s in UPDATE_STATUSES" :key="s.k" type="button" :class="{ on: upd.status === s.k }" :aria-pressed="upd.status === s.k" @click="upd.status = s.k"><span class="sd" :style="{ background: s.color }"></span>{{ s.l }}</button>
                </div>
                <label class="vh" for="upd-msg">Update message</label>
                <textarea id="upd-msg" v-model="upd.message" class="in ta" rows="3" maxlength="4000" placeholder="What happened, what is next, any delay"></textarea>
                <div class="row" style="gap:10px;flex-wrap:wrap;justify-content:space-between">
                  <span class="row" style="gap:10px;flex-wrap:wrap;font-size:13px"><span class="muted">Send to</span>
                    <label v-for="r in ROLES" :key="r.k" class="row" style="gap:5px"><input v-model="upd.roles" type="checkbox" class="chk" :value="r.k" />{{ r.l }}</label></span>
                  <button class="btn p" type="submit" :disabled="busy || !upd.message.trim()">Send update</button>
                </div>
                <span v-if="updSent" class="hint" style="margin:0">Sent to {{ updSent }}.</span>
              </form>
              <ul class="ul">
                <li v-for="u in cr.updates" :key="u.id"><span class="b" :class="UPDATE_KIND[u.status]">{{ u.status_name }}</span>
                  <div><p class="pl" style="margin:0">{{ u.message }}</p><span class="muted" style="font-size:12.5px">{{ u.by }} · {{ fmtTime(u.at) }} · {{ u.recipients }} recipient{{ u.recipients === 1 ? '' : 's' }}</span></div></li>
              </ul>
            </section>

            <section v-if="['completed', 'failed'].includes(cr.status)" class="card pad stack" style="gap:12px" aria-labelledby="res-h">
              <h2 id="res-h" class="ct">Results</h2>
              <p class="row" style="gap:8px;margin:0"><span class="b" :class="cr.result.outcome === 'success' ? 'ok' : 'bad'">{{ cr.result.outcome === 'success' ? 'Success' : 'Failed' }}</span><span class="pl">{{ cr.result.note }}</span></p>
              <div v-if="(cr.result.hosts || []).length" class="tw"><table class="t">
                <thead><tr><th>Host</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody><tr v-for="h in cr.result.hosts" :key="h.host"><td class="mono">{{ h.host }}</td><td><span class="b" :class="/ok|done|success/.test(h.status) ? 'ok' : /fail|error/.test(h.status) ? 'bad' : 'off'">{{ label(h.status) }}</span></td><td class="muted">{{ h.detail }}</td></tr></tbody>
              </table></div>
            </section>

            <section class="card" aria-labelledby="aud-h">
              <div class="bar"><h2 id="aud-h" class="ct">Audit trail</h2>
                <span class="row" style="gap:10px">
                  <span class="b" :class="cr.chain.ok ? 'ok' : 'bad'">{{ cr.chain.ok ? `Chain verified · ${cr.chain.entries} entries` : `Chain broken at entry ${cr.chain.broken_at}` }}</span>
                  <button class="btn sm" type="button" @click="csv">Download CSV</button>
                </span></div>
              <div class="tw"><table class="t">
                <thead><tr><th>Time ({{ tzLabel() }})</th><th>Event</th><th>By</th><th>Detail</th><th>Hash</th></tr></thead>
                <tbody><tr v-for="e in [...cr.events].reverse()" :key="e.id">
                  <td class="muted" style="white-space:nowrap">{{ fmtTime(e.at) }}</td><td>{{ EVENT_LABEL[e.event] || label(e.event) }}</td><td>{{ e.by }}</td><td class="pl">{{ e.detail }}</td><td class="mono muted">{{ e.hash }}</td>
                </tr></tbody>
              </table></div>
            </section>
          </div>

          <aside class="stack side">
            <section class="card pad stack" style="gap:10px" aria-labelledby="ppl-h">
              <h2 id="ppl-h" class="ct">People</h2>
              <dl class="kv sm">
                <dt>Raised by</dt><dd>{{ cr.raised_by_name }}</dd>
                <dt>Owner</dt><dd>{{ cr.owner_name || cr.raised_by_name }}</dd>
                <template v-if="cr.people.consulted.length"><dt>L3 consulted</dt><dd>{{ names(cr.people.consulted) }}</dd></template>
                <template v-for="(s, i) in cr.people.steps" :key="i"><dt>{{ s.name || `Approver ${i + 1}` }}</dt><dd>{{ names(s.users) || 'Nobody' }}</dd></template>
                <dt>L1 notified</dt><dd>{{ names(cr.people.notify) || 'Nobody' }}</dd>
              </dl>
            </section>
            <section v-if="cr.decisions.length" class="card pad stack" style="gap:10px" aria-labelledby="dec-h">
              <h2 id="dec-h" class="ct">Decisions</h2>
              <ul class="ul">
                <li v-for="(d, i) in cr.decisions" :key="i"><span class="b" :class="DECISION_KIND[d.decision] || 'off'">{{ DECISION_LABEL[d.decision] || label(d.decision) }}</span>
                  <div><b>{{ d.user_name }}</b> <span class="muted">{{ d.step === -1 ? 'L3 review' : cr.people.steps[d.step]?.name || `step ${d.step + 1}` }} · rev {{ d.revision }}</span>
                    <p v-if="d.proposed_start" class="pl" style="margin:2px 0 0">Proposed {{ fmtTime(d.proposed_start) }}</p>
                    <p v-if="d.note" class="pl" style="margin:2px 0 0">{{ d.note }}</p>
                    <span class="muted" style="font-size:12.5px">{{ fmtTime(d.at) }} · by {{ d.via }}</span></div></li>
              </ul>
            </section>
            <section class="card pad stack" style="gap:10px" aria-labelledby="ml-h">
              <h2 id="ml-h" class="ct">Mails sent</h2>
              <ul v-if="cr.mails.length" class="ul">
                <li v-for="(m, i) in [...cr.mails].reverse()" :key="i"><span class="b" :class="m.failed && !m.sent ? 'bad' : m.failed || !m.sent ? 'warn' : 'ok'">{{ m.sent }} sent</span>
                  <div><b>{{ MAIL_LABEL[m.kind] || label(m.kind) }}</b><span class="muted" style="display:block;font-size:12.5px">{{ fmtTime(m.at) }}<template v-if="m.failed"> · {{ m.failed }} failed</template><template v-if="m.detail"> · {{ m.detail }}</template></span></div></li>
              </ul>
              <span v-else class="muted" style="font-size:13px">No mail yet.</span>
            </section>
          </aside>
        </div>
      </div>

      <!-- modals -->
      <div v-if="modal" class="mbg" @click.self="modal = ''">
        <div class="card pad stack modal" role="dialog" aria-modal="true" :aria-label="modalTitle" style="gap:14px">
          <h2 class="ct">{{ modalTitle }}</h2>
          <template v-if="modal === 'postpone'">
            <p class="muted" style="margin:0;font-size:13px">Everyone on the CR is told. {{ cr?.change_type === 'standard' ? '' : 'Approvals start again: every link already sent stops working.' }}</p>
            <div class="row" style="gap:12px;flex-wrap:wrap">
              <div><label class="lbl" for="pp-s">New start ({{ tzLabel() }})</label><input id="pp-s" v-model="pp.start" type="datetime-local" class="in" /></div>
              <div><label class="lbl" for="pp-e">New end ({{ tzLabel() }})</label><input id="pp-e" v-model="pp.end" type="datetime-local" class="in" /></div>
            </div>
            <div><label class="lbl" for="pp-n">Reason</label><input id="pp-n" v-model="pp.note" class="in" style="width:100%" maxlength="2000" /></div>
          </template>
          <template v-else-if="modal === 'complete'">
            <div class="seg" role="group" aria-label="Outcome">
              <button type="button" :class="{ on: done.outcome === 'success' }" @click="done.outcome = 'success'">Success</button>
              <button type="button" :class="{ on: done.outcome === 'failed' }" @click="done.outcome = 'failed'">Failed</button>
            </div>
            <div><label class="lbl" for="dn-n">Result for the team</label><textarea id="dn-n" v-model="done.note" class="in ta" style="width:100%" rows="4" maxlength="4000"></textarea></div>
          </template>
          <template v-else>
            <p class="muted" style="margin:0;font-size:13px">Every open mail link stops working and everyone on the CR is told.</p>
            <div><label class="lbl" for="cn-r">Reason</label><input id="cn-r" v-model="cancelReason" class="in" style="width:100%" maxlength="2000" /></div>
          </template>
          <div class="row" style="justify-content:flex-end;gap:8px">
            <button class="btn" type="button" @click="modal = ''">Close</button>
            <button class="btn p" type="button" :disabled="busy || (modal === 'postpone' && !pp.start)" @click="confirmModal">{{ modal === 'postpone' ? 'Postpone and tell everyone' : modal === 'complete' ? 'Complete CR' : 'Cancel CR' }}</button>
          </div>
        </div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { detailOf, downloadBlob, label } from '@/composables/patchingUtil'
import { EVENT_LABEL, lifecycle, MAIL_EVENTS, RISK_KIND, ROLES, STATUS_KIND, TYPE_LABEL, UPDATE_KIND, UPDATE_STATUSES } from '@/composables/changes'
import { fmtTime, fromZoneInput, toZoneInput, tzLabel } from '@/composables/timezone'

const route = useRoute()
const id = computed(() => Number(route.params.id))
const cr = ref<any>(null)
const loadError = ref(''); const actError = ref(''); const busy = ref(false)
const modal = ref<'' | 'postpone' | 'complete' | 'cancel'>('')
const pp = reactive({ start: '', end: '', note: '' })
const done = reactive({ outcome: 'success', note: '' })
const cancelReason = ref('')
const upd = reactive({ status: 'ok', message: '', roles: [] as string[] })
const updSent = ref('')
const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : '')
const names = (us: any[] = []) => us.map((u) => u.name).join(', ')
const MAIL_LABEL: Record<string, string> = { ...Object.fromEntries(MAIL_EVENTS.map((m) => [m.k, m.l])), review: 'L3 review request', approval: 'Approval request' }
const DECISION_KIND: Record<string, string> = { approve: 'ok', no_objection: 'ok', reject: 'bad', objection: 'bad', propose: 'warn' }
const DECISION_LABEL: Record<string, string> = { approve: 'Approved', no_objection: 'No objection', reject: 'Rejected', objection: 'Objected', propose: 'New time' }
const can = computed(() => cr.value?.can || {})
const steps = computed(() => (cr.value ? lifecycle(cr.value) : []))
const modalTitle = computed(() => ({ postpone: 'Postpone the change', complete: 'Complete the change', cancel: 'Cancel the change', '': '' })[modal.value])
const waiting = computed(() => {
  if (!cr.value) return []
  const all = [...cr.value.people.consulted, ...cr.value.people.steps.flatMap((s: any) => s.users)]
  return [...new Set((cr.value.waiting_on || []).map((w: any) => all.find((u: any) => u.id === w.user_id)?.name).filter(Boolean))] as string[]
})
function stepNote(s: { l: string; st: string; s?: string }) {
  if (s.s) return s.s
  if (s.l === 'Scheduled' && cr.value.planned_start) return fmtTime(cr.value.planned_start)
  if (s.l === 'In progress' && cr.value.started_at) return fmtTime(cr.value.started_at)
  if (['Completed', 'Failed'].includes(s.l) && cr.value.finished_at) return fmtTime(cr.value.finished_at)
  return s.st === 'now' ? 'now' : ''
}

async function load() {
  try {
    cr.value = (await api.get(`/changes/${id.value}`)).data; loadError.value = ''
    if (!upd.roles.length) upd.roles = [...(cr.value.people.mail_events?.update || ['raiser', 'owner', 'approvers', 'notify'])]
  } catch (e: any) { loadError.value = detailOf(e, 'Could not load the change request.') }
}
async function act(what: string, body: Record<string, any> = {}) {
  busy.value = true; actError.value = ''
  try { await api.post(`/changes/${id.value}/${what}`, body); modal.value = ''; await load(); return true } catch (e: any) { actError.value = detailOf(e, 'That did not work.'); modal.value = ''; return false } finally { busy.value = false }
}
function openPostpone() {
  pp.start = toZoneInput(cr.value.planned_start); pp.end = toZoneInput(cr.value.planned_end); pp.note = ''
  modal.value = 'postpone'
}
function confirmModal() {
  if (modal.value === 'postpone') act('postpone', { planned_start: fromZoneInput(pp.start), planned_end: fromZoneInput(pp.end), note: pp.note.trim() })
  else if (modal.value === 'complete') act('complete', { outcome: done.outcome, note: done.note.trim() })
  else act('cancel', { reason: cancelReason.value.trim() })
}
async function sendUpdate() {
  busy.value = true; actError.value = ''; updSent.value = ''
  try {
    const r = (await api.post(`/changes/${id.value}/updates`, { status: upd.status, message: upd.message.trim(), roles: upd.roles })).data
    updSent.value = `${r.recipients} recipient${r.recipients === 1 ? '' : 's'}`; upd.message = ''
    await load()
  } catch (e: any) { actError.value = detailOf(e, 'Could not send the update.') } finally { busy.value = false }
}
function csv() { downloadBlob(`/changes/${id.value}/audit.csv`, {}, `CR-${id.value}-audit.csv`).catch(() => { actError.value = 'Could not download the audit trail.' }) }

onMounted(async () => { await load(); if (route.query.postpone === '1' && can.value.postpone) openPostpone() })
watch(id, load)
</script>

<style scoped>
.pad { padding: 16px 18px; }
.page > * + * { margin-top: 16px; }
.layout { display: flex; gap: 20px; flex-wrap: wrap; align-items: flex-start; }
.main { flex: 999 1 620px; min-width: 0; gap: 16px; }
.side { flex: 1 1 300px; min-width: 260px; gap: 14px; }
.lc { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 10px 0; }
.lc li { display: flex; align-items: flex-start; gap: 8px; flex: 1 1 120px; min-width: 120px; position: relative; padding-right: 10px; }
.lc .pt { width: 26px; height: 26px; flex: none; border-radius: 999px; display: inline-grid; place-items: center; font-size: 12px; font-weight: 700; border: 2px solid var(--border2); color: var(--muted); background: var(--surface); }
.lc .lt { display: flex; flex-direction: column; gap: 1px; font-size: 13px; min-width: 0; }
.lc .lt .muted { font-size: 12px; }
.lc .done .pt { background: var(--ok); border-color: var(--ok); color: #fff; }
.lc .now .pt { border-color: var(--pend); color: var(--pend); box-shadow: 0 0 0 3px color-mix(in srgb, var(--pend) 18%, transparent); }
.lc .bad .pt { background: var(--bad); border-color: var(--bad); color: #fff; }
.lc .todo .lt b { color: var(--muted); font-weight: 500; }
.bar { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; justify-content: space-between; padding: 12px 14px; border-bottom: 1px solid var(--border); }
.pl { white-space: pre-line; overflow-wrap: anywhere; }
.pv-kv { border-collapse: collapse; width: 100%; font-size: 13.5px; border: 1px solid var(--border); }
.pv-kv th { text-align: left; width: 130px; padding: 7px 12px; background: var(--surface2); color: var(--muted); font-weight: 600; vertical-align: top; border-bottom: 1px solid var(--border); }
.pv-kv td { padding: 7px 12px; white-space: pre-line; border-bottom: 1px solid var(--border); overflow-wrap: anywhere; }
.kv.sm { grid-template-columns: 110px minmax(0, 1fr); font-size: 13px; }
.ta { height: auto; padding: 8px 10px; line-height: 1.5; resize: vertical; width: 100%; box-sizing: border-box; }
.sd { width: 8px; height: 8px; border-radius: 999px; margin-right: 6px; display: inline-block; }
.upd-form { padding: 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface2); }
.ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 12px; }
.ul li { display: flex; gap: 10px; align-items: flex-start; font-size: 13.5px; }
.ul li > .b { flex: none; min-width: 72px; justify-content: center; }
.mbg { position: fixed; inset: 0; background: rgba(0, 0, 0, .45); display: grid; place-items: center; z-index: 50; padding: 16px; }
.modal { width: min(520px, 100%); }
</style>
