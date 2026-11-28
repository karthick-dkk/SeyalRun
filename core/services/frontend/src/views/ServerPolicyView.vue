<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">Server policy</h1>
          <p class="sub">Desired state for local accounts, sudoers, sshd, password rules and file permissions on Linux hosts, with drift checks.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
          <button v-if="auth.isAdmin && !unavailable && tab === 'policies'" class="btn p" type="button" @click="openNew">New policy</button>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="load">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <div class="tabs" role="tablist">
          <button v-for="t in TABS" :key="t.k" role="tab" :aria-selected="tab === t.k" :class="['tab', { on: tab === t.k }]" @click="setTab(t.k)">{{ t.l }}<span v-if="t.k === 'requests' && pendingCount" class="cnt" style="margin-left:6px">{{ pendingCount }}</span></button>
        </div>
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>
        <div v-if="schema" class="hint" style="margin:0">
          Nightly check at <span class="mono">{{ schema.nightly?.time }}</span> {{ schema.nightly?.timezone }}, one host every {{ schema.nightly?.stagger_seconds }} s.
          {{ schema.approval_required ? 'Second-admin approval is on: applies and fixes wait for another admin.' : 'Second-admin approval is off: an admin\'s apply or fix runs at once.' }}
        </div>

        <section v-if="tab === 'policies'" class="card">
          <div class="tw"><table class="t">
            <thead><tr><th>Name</th><th>Version</th><th>Manages</th><th>Drift</th><th>Assigned to</th><th>Compliance</th><th>Waiting</th><th>Updated</th></tr></thead>
            <tbody>
              <tr v-for="p in policies" :key="p.id" style="cursor:pointer" tabindex="0" @click="router.push(`/server-policy/${p.id}`)" @keydown.enter="router.push(`/server-policy/${p.id}`)">
                <td><span class="nm">{{ p.name }}</span><span v-if="p.description" class="s2" style="white-space:normal;max-width:340px">{{ p.description }}</span></td>
                <td class="num">v{{ p.current_version }}</td>
                <td><span v-for="s in p.sections" :key="s" class="tag" style="margin-right:4px">{{ SECTION_LABEL[s] || s }}</span></td>
                <td><span class="b" :class="p.drift_action === 'auto_fix' ? 'warn' : 'off'">{{ p.drift_action === 'auto_fix' ? 'Auto-fix' : 'Report' }}</span></td>
                <td><span v-for="g in p.group_ids" :key="g" class="tag" style="margin-right:4px">{{ groupName(g) }}</span><span v-if="!p.group_ids.length" class="muted">Not assigned</span></td>
                <td>
                  <span v-if="p.counts?.compliant" class="b ok" style="margin-right:4px">{{ p.counts.compliant }} compliant</span>
                  <span v-if="p.counts?.drift" class="b warn" style="margin-right:4px">{{ p.counts.drift }} drift</span>
                  <span v-if="p.counts?.error" class="b bad" style="margin-right:4px">{{ p.counts.error }} error</span>
                  <span v-if="p.counts?.unknown" class="b off">{{ p.counts.unknown }} not checked</span>
                  <span v-if="!Object.values(p.counts || {}).some(Boolean)" class="muted">—</span>
                </td>
                <td><span v-if="p.pending_requests" class="b pend">{{ p.pending_requests }} waiting</span><span v-else class="muted">—</span></td>
                <td class="muted">{{ p.updated_at ? ago(p.updated_at) : '—' }}</td>
              </tr>
            </tbody>
          </table></div>
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!policies.length" class="empty-state"><b>No server policies</b>{{ auth.isAdmin ? 'Create a policy, then assign it to host groups.' : 'No policies have been created yet.' }}</div>
        </section>

        <section v-else class="card">
          <div class="bar">
            <label class="vh" for="rq-status">Status</label>
            <select id="rq-status" v-model="rqStatus" class="in" style="width:auto" @change="loadRequests"><option value="">All statuses</option><option v-for="s in REQUEST_STATUSES" :key="s" :value="s">{{ label(s) }}</option></select>
          </div>
          <PolicyRequestsTable :requests="requests" :host-names="hostNames" show-policy @changed="onChanged" @error="(m: string) => (error = m)" />
          <div v-if="loading" class="empty-state">Loading…</div>
        </section>
      </div>
    </div>

    <!-- New policy -->
    <div v-if="nw" class="modal-overlay" @click.self="nw = null">
      <div class="modal" role="dialog" aria-label="New policy" style="width:min(560px,96vw)">
        <div class="modal-header"><span>New policy</span><button class="btn sm ib g" type="button" aria-label="Close" @click="nw = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <div><label for="nw-name" class="lbl">Name</label><input id="nw-name" v-model="nw.name" class="in" maxlength="200" style="width:100%" /></div>
          <div><label for="nw-desc" class="lbl">Description</label><textarea id="nw-desc" v-model="nw.description" class="in" rows="2" maxlength="2000" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
          <div><label for="nw-start" class="lbl">Start from</label>
            <select id="nw-start" v-model="nw.start" class="in" style="width:100%">
              <option value="sudoers">sudoers rules only</option><option value="sshd">sshd hardening</option><option value="password">Password and lockout rules</option><option value="accounts">Local accounts and groups</option>
            </select>
            <div class="hint">You can add every other section in the editor afterwards.</div></div>
          <div v-if="nwError" class="callout" style="--c:var(--bad)" role="alert">{{ nwError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="nw = null">Cancel</button><button class="btn p" type="button" :disabled="!nw.name.trim() || nwBusy" @click="createPolicy">{{ nwBusy ? 'Creating…' : 'Create' }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import PolicyRequestsTable from '@/components/policy/PolicyRequestsTable.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { ago, detailOf, isDown, label } from '@/composables/patchingUtil'
import { SECTION_LABEL, STARTERS } from '@/composables/serverPolicy'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

type Tab = 'policies' | 'requests'
const TABS: { k: Tab; l: string }[] = [{ k: 'policies', l: 'Policies' }, { k: 'requests', l: 'Apply requests' }]
const REQUEST_STATUSES = ['pending_approval', 'approved', 'done', 'rejected', 'cancelled']
const tab = ref<Tab>(route.query.tab === 'requests' ? 'requests' : 'policies')
function setTab(t: Tab) { tab.value = t; router.replace({ query: t === 'policies' ? {} : { tab: t } }) }
watch(tab, () => load())

const loading = ref(false); const unavailable = ref(false); const error = ref(''); const notice = ref('')
const policies = ref<any[]>([]); const requests = ref<any[]>([]); const rqStatus = ref('pending_approval')
const pendingCount = ref(0)
const schema = ref<any>(null)
const groups = ref<{ id: string; name: string }[]>([])
const hostList = ref<{ host_id: string; hostname: string }[]>([])
const groupName = (id: string) => groups.value.find((g) => g.id === id)?.name || id
const hostNames = computed(() => Object.fromEntries(hostList.value.map((h) => [h.host_id, h.hostname])))

async function guard(fn: () => Promise<void>, what: string) {
  loading.value = true; error.value = ''; unavailable.value = false
  try { await fn() } catch (e: any) { if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, `Could not load ${what}.`) } finally { loading.value = false }
}
const loadPolicies = () => guard(async () => {
  const d = (await api.get('/posture/policies')).data
  policies.value = d?.items || []
  pendingCount.value = policies.value.reduce((n, p) => n + (p.pending_requests || 0), 0)
}, 'policies')
const loadRequests = () => guard(async () => {
  requests.value = (await api.get('/posture/policy-requests', { params: rqStatus.value ? { status: rqStatus.value } : {} })).data?.items || []
}, 'requests')
function load() { return tab.value === 'policies' ? loadPolicies() : loadRequests() }
function onChanged(msg: string) { notice.value = msg; loadRequests() }

onMounted(async () => {
  load()
  try { schema.value = (await api.get('/posture/policies/schema')).data } catch { schema.value = null }
  try { groups.value = ((await api.get('/host-groups')).data || []).map((g: any) => ({ id: g.id, name: g.name || g.id })) } catch { groups.value = [] }
  try { hostList.value = (await api.get('/posture/hosts')).data || [] } catch { hostList.value = [] }
  if (tab.value === 'requests') loadPolicies().then(() => loadRequests())
})

const nw = ref<{ name: string; description: string; start: keyof typeof STARTERS } | null>(null)
const nwBusy = ref(false); const nwError = ref('')
function openNew() { nw.value = { name: '', description: '', start: 'sudoers' }; nwError.value = '' }
async function createPolicy() {
  if (!nw.value) return
  nwBusy.value = true; nwError.value = ''
  try {
    const p = (await api.post('/posture/policies', { name: nw.value.name.trim(), description: nw.value.description.trim(), drift_action: 'report', content: STARTERS[nw.value.start] })).data
    nw.value = null
    router.push({ path: `/server-policy/${p.id}`, query: { tab: 'editor' } })
  } catch (e: any) { nwError.value = detailOf(e, 'Could not create the policy.') } finally { nwBusy.value = false }
}
</script>
