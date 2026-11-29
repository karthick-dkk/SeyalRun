<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <p class="sub" style="margin:0 0 4px"><router-link class="lk" to="/changes">Change requests</router-link> / Settings</p>
          <h1 class="h1">CR settings</h1>
          <p class="sub">A policy decides, per activity and host group, whether a CR is needed, who may raise it, who L3 reviews, the approval steps and who hears about it. The most specific enabled policy wins (lower priority number first).</p>
        </div>
        <div class="acts"><button v-if="!editing" class="btn p" type="button" @click="startNew">New policy</button></div>
      </div>
      <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>

      <section v-if="!editing" class="card">
        <div class="tw"><table class="t">
          <thead><tr><th>Policy</th><th>Applies to</th><th>CR</th><th>Types</th><th>Approval steps</th><th>Notice</th><th></th></tr></thead>
          <tbody>
            <tr v-for="p in policies" :key="p.id">
              <td><span class="nm">{{ p.name }}</span><span class="s2">priority {{ p.priority }}<template v-if="!p.enabled"> · disabled</template></span></td>
              <td>{{ p.activity === 'any' ? 'Any activity' : ACTIVITY_LABEL[p.activity] }}<span class="s2">{{ p.group_ids.length ? p.group_ids.map(groupName).join(', ') : 'All hosts' }}</span></td>
              <td><span class="b" :class="p.required ? 'warn' : 'off'">{{ p.required ? 'Required' : 'Optional' }}</span></td>
              <td>{{ p.allowed_types.map((t: string) => TYPE_LABEL[t]).join(', ') }}</td>
              <td>{{ p.approver_steps.length ? p.approver_steps.map((s: any, i: number) => s.name || `Step ${i + 1}`).join(' → ') : 'None' }}</td>
              <td>{{ p.notice_hours }} h</td>
              <td style="text-align:right;white-space:nowrap"><button class="btn sm" type="button" @click="startEdit(p)">Edit</button> <button class="btn sm g" type="button" @click="remove(p)">Delete</button></td>
            </tr>
          </tbody>
        </table></div>
        <div v-if="!policies.length" class="empty-state"><b>No CR policies yet</b>Without a policy, a CR has no approvers and patch rollouts never need one. Create a policy to switch change management on.</div>
      </section>

      <div v-else class="stack" style="gap:16px">
        <section class="card pad stack" style="gap:14px" aria-labelledby="p1">
          <h2 id="p1" class="ct">{{ form.id ? 'Edit policy' : 'New policy' }}</h2>
          <div class="g3">
            <div><label class="lbl" for="p-name">Name</label><input id="p-name" v-model="form.name" class="in w" maxlength="200" /></div>
            <div><label class="lbl" for="p-act">Activity</label>
              <select id="p-act" v-model="form.activity" class="in w"><option value="any">Any activity</option><option v-for="a in ACTIVITIES" :key="a.k" :value="a.k">{{ a.l }}</option></select></div>
            <div><label class="lbl" for="p-pri">Priority (lower wins)</label><input id="p-pri" v-model.number="form.priority" type="number" min="0" max="10000" class="in w" /></div>
          </div>
          <div class="stack" style="gap:6px">
            <span class="lbl" style="margin:0">Host groups (none = all hosts)</span>
            <div class="row" style="gap:10px;flex-wrap:wrap">
              <label v-for="g in hostGroups" :key="g.id" class="row ck"><input v-model="form.group_ids" type="checkbox" class="chk" :value="g.id" />{{ g.name }}</label>
              <span v-if="!hostGroups.length" class="muted" style="font-size:13px">No host groups.</span>
            </div>
          </div>
          <div class="row" style="gap:18px;flex-wrap:wrap">
            <label class="row ck"><input v-model="form.required" type="checkbox" class="chk" />CR required (patch rollouts on these hosts need a CR)</label>
            <label class="row ck"><input v-model="form.enabled" type="checkbox" class="chk" />Enabled</label>
          </div>
          <div class="row" style="gap:14px;flex-wrap:wrap">
            <span class="lbl" style="margin:0">Change types allowed</span>
            <label v-for="t in TYPES" :key="t.k" class="row ck"><input v-model="form.allowed_types" type="checkbox" class="chk" :value="t.k" />{{ t.l }}</label>
          </div>
          <div class="g3">
            <div><label class="lbl" for="p-nh">Notice for Normal changes (hours)</label><input id="p-nh" v-model.number="form.notice_hours" type="number" min="0" max="1440" class="in w" /></div>
            <div><label class="lbl" for="p-ch">L3 answer time (hours, then no objection)</label><input id="p-ch" v-model.number="form.consult_hours" type="number" min="1" max="336" class="in w" /></div>
            <div><label class="lbl" for="p-eh">Mail links expire after (hours)</label><input id="p-eh" v-model.number="form.expiry_hours" type="number" min="1" max="720" class="in w" /></div>
          </div>
        </section>

        <section class="card pad stack" style="gap:16px" aria-labelledby="p2">
          <h2 id="p2" class="ct">People</h2>
          <div class="g2">
            <div><span class="lbl">Who may raise (empty = any operator)</span><PeoplePicker id="pk-r" v-model="form.raisers" label="raisers" :users="people.users" :groups="people.groups" empty-text="Any operator" /></div>
            <div><span class="lbl">Default owners (empty = the raiser)</span><PeoplePicker id="pk-o" v-model="form.owners" label="owners" :users="people.users" :groups="people.groups" empty-text="The raiser" /></div>
            <div><span class="lbl">L3 consulted (Normal changes, before approval)</span><PeoplePicker id="pk-c" v-model="form.consulted" label="L3 consulted" :users="people.users" :groups="people.groups" empty-text="No L3 review" /></div>
            <div><span class="lbl">L1 notified</span><PeoplePicker id="pk-n" v-model="form.notify" label="notified" :users="people.users" :groups="people.groups" /></div>
          </div>
          <div class="stack" style="gap:10px">
            <span class="lbl" style="margin:0">Approval steps, in order · any one person of a step decides for it</span>
            <div v-for="(s, i) in form.approver_steps" :key="i" class="stp">
              <span class="num" aria-hidden="true">{{ i + 1 }}</span>
              <div class="stack" style="gap:8px;flex:1;min-width:0">
                <div class="row" style="gap:8px;flex-wrap:wrap"><label class="vh" :for="`st-${i}`">Step {{ i + 1 }} name</label><input :id="`st-${i}`" v-model="s.name" class="in" placeholder="e.g. Manager" maxlength="80" style="max-width:220px" />
                  <button class="btn sm g" type="button" :disabled="i === 0" :aria-label="`Move step ${i + 1} up`" @click="move(i, -1)">↑</button>
                  <button class="btn sm g" type="button" :disabled="i === form.approver_steps.length - 1" :aria-label="`Move step ${i + 1} down`" @click="move(i, 1)">↓</button>
                  <button class="btn sm g" type="button" @click="form.approver_steps.splice(i, 1)">Remove</button></div>
                <PeoplePicker :id="`pk-s${i}`" v-model="form.approver_steps[i]" :label="`step ${i + 1}`" :users="people.users" :groups="people.groups" empty-text="Nobody yet" />
              </div>
            </div>
            <button class="btn sm" type="button" style="align-self:flex-start" :disabled="form.approver_steps.length >= 6" @click="form.approver_steps.push({ name: '', user_ids: [], group_ids: [] })">Add approval step</button>
            <span class="hint" style="margin:0">The raiser and the owner are never asked to approve their own CR.</span>
          </div>
        </section>

        <section class="card" aria-labelledby="p3">
          <div class="bar"><h2 id="p3" class="ct">Who gets which mail</h2><span class="muted" style="font-size:12.5px">Every mail also goes to the bell of the same people.</span></div>
          <div class="tw"><table class="t">
            <thead><tr><th>Event</th><th v-for="r in ROLE_COLS" :key="r.k" style="text-align:center">{{ r.l }}</th></tr></thead>
            <tbody>
              <tr v-for="e in MAIL_EVENTS" :key="e.k">
                <td>{{ e.l }}</td>
                <td v-for="r in ROLE_COLS" :key="r.k" style="text-align:center"><input type="checkbox" class="chk" :aria-label="`${e.l}: ${r.l}`" :checked="(form.mail_events[e.k] || []).includes(r.k)" @change="toggleMail(e.k, r.k)" /></td>
              </tr>
            </tbody>
          </table></div>
          <p class="hint" style="margin:0;padding:10px 14px">L3 review and approval requests always go to the people asked, with their own signed links.</p>
        </section>

        <div class="row" style="justify-content:flex-end;gap:8px">
          <button class="btn" type="button" @click="editing = false">Cancel</button>
          <button class="btn p" type="button" :disabled="saving || !form.name.trim() || !form.allowed_types.length" @click="save">{{ saving ? 'Saving…' : 'Save policy' }}</button>
        </div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import AppShell from '@/components/layout/AppShell.vue'
import PeoplePicker from '@/components/changes/PeoplePicker.vue'
import api from '@/api/client'
import { detailOf } from '@/composables/patchingUtil'
import { ACTIVITIES, ACTIVITY_LABEL, emptySpec, MAIL_EVENTS, TYPES, TYPE_LABEL } from '@/composables/changes'

const ROLE_COLS = [
  { k: 'raiser', l: 'Raiser' }, { k: 'owner', l: 'Owner' }, { k: 'consulted', l: 'L3' }, { k: 'approvers', l: 'Approvers' }, { k: 'notify', l: 'L1' },
]
const policies = ref<any[]>([]); const defaults = ref<Record<string, string[]>>({})
const people = ref<{ users: any[]; groups: any[] }>({ users: [], groups: [] })
const hostGroups = ref<any[]>([])
const error = ref(''); const saving = ref(false); const editing = ref(false)
const blank = () => ({
  id: '', name: '', activity: 'any', group_ids: [] as string[], required: true, allowed_types: ['standard', 'normal', 'emergency'],
  notice_hours: 24, expiry_hours: 72, consult_hours: 24, raisers: emptySpec(), owners: emptySpec(), consulted: emptySpec(),
  approver_steps: [] as { name: string; user_ids: string[]; group_ids: string[] }[], notify: emptySpec(),
  mail_events: {} as Record<string, string[]>, priority: 100, enabled: true,
})
const form = reactive(blank())
const groupName = (id: string) => hostGroups.value.find((g) => g.id === id)?.name || id
const clone = (v: any) => JSON.parse(JSON.stringify(v))

function startNew() { Object.assign(form, blank(), { mail_events: clone(defaults.value) }); editing.value = true }
function startEdit(p: any) {
  Object.assign(form, blank(), clone(p))
  for (const k of ['raisers', 'owners', 'consulted', 'notify'] as const) form[k] = { ...emptySpec(), ...(p[k] || {}) }
  form.approver_steps = (p.approver_steps || []).map((s: any) => ({ name: s.name || '', user_ids: s.user_ids || [], group_ids: s.group_ids || [] }))
  editing.value = true
}
function move(i: number, d: number) { const a = form.approver_steps; [a[i], a[i + d]] = [a[i + d], a[i]] }
function toggleMail(ev: string, role: string) {
  const cur = form.mail_events[ev] || []
  form.mail_events = { ...form.mail_events, [ev]: cur.includes(role) ? cur.filter((r) => r !== role) : [...cur, role] }
}

async function load() {
  try {
    const d = (await api.get('/changes/policies')).data
    policies.value = d.policies || []
    defaults.value = d.default_mail_events || {}
    error.value = ''
  } catch (e: any) { error.value = detailOf(e, 'Could not load CR policies.') }
}
async function save() {
  saving.value = true; error.value = ''
  const { id, ...body } = clone(form)
  try {
    if (id) await api.put(`/changes/policies/${id}`, body); else await api.post('/changes/policies', body)
    editing.value = false; await load()
  } catch (e: any) { error.value = detailOf(e, 'Could not save the policy.') } finally { saving.value = false }
}
async function remove(p: any) {
  if (!confirm(`Delete policy ${p.name}? CRs already raised keep their people.`)) return
  try { await api.delete(`/changes/policies/${p.id}`); await load() } catch (e: any) { error.value = detailOf(e, 'Could not delete the policy.') }
}
onMounted(() => {
  load()
  api.get('/changes/people').then((r) => (people.value = r.data || { users: [], groups: [] })).catch(() => {})
  api.get('/host-groups').then((r) => (hostGroups.value = r.data || [])).catch(() => {})
})
</script>

<style scoped>
.pad { padding: 16px 18px; }
.page > * + * { margin-top: 16px; }
.w { width: 100%; box-sizing: border-box; }
.g2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 18px; }
.g3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; }
.ck { gap: 6px; font-size: 13.5px; cursor: pointer; }
.stp { display: flex; gap: 12px; align-items: flex-start; padding: 12px; border: 1px solid var(--border); border-radius: 8px; }
.num { width: 26px; height: 26px; flex: none; border-radius: 999px; display: inline-grid; place-items: center; font-size: 12px; font-weight: 700; background: color-mix(in srgb, var(--info) 16%, transparent); color: var(--info); }
.bar { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; justify-content: space-between; padding: 12px 14px; border-bottom: 1px solid var(--border); }
</style>
