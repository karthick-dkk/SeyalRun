<template>
  <AppShell>
    <div class="page">
      <div class="ph">
        <div>
          <h1 class="h1">Change requests</h1>
          <p class="sub">Every change across modules: raise, consult, approve by mail, run in its window, tell the team, keep the record. Times in {{ tzLabel() }}.</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
          <router-link v-if="auth.isAdmin" class="btn" to="/changes/settings">CR settings</router-link>
          <router-link v-if="auth.can('changes.raise')" class="btn p" to="/changes/new">Raise CR</router-link>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Change requests are not available</b>The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="load">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div class="tiles" role="list">
          <button v-for="t in tiles" :key="t.k" type="button" role="listitem" class="tile card" :class="{ on: scope === t.scope && status === t.status }" @click="pick(t.scope, t.status)">
            <span class="muted">{{ t.l }}</span>
            <b :style="{ color: t.n ? t.color : undefined }">{{ t.n }}</b>
            <span v-if="t.s" class="muted" style="font-size:12.5px">{{ t.s }}</span>
          </button>
        </div>

        <section class="card">
          <div class="bar">
            <div class="seg" role="group" aria-label="Filter">
              <button v-for="f in FILTERS" :key="f.l" type="button" :class="{ on: scope === f.scope && status === f.status }" :aria-pressed="scope === f.scope && status === f.status" @click="pick(f.scope, f.status)">{{ f.l }}</button>
            </div>
            <label class="vh" for="cr-q">Search</label>
            <input id="cr-q" v-model="q" class="in" placeholder="Search CR number or name" style="max-width:280px" @keydown.enter="load" />
          </div>
          <div class="tw"><table class="t">
            <thead><tr><th>CR</th><th>Change</th><th>Type</th><th>Risk</th><th>Status</th><th>Approvals</th><th>Activity time</th><th>Owner</th></tr></thead>
            <tbody>
              <tr v-for="c in rows" :key="c.id" style="cursor:pointer" tabindex="0" @click="open(c.id)" @keydown.enter="open(c.id)">
                <td class="mono"><router-link class="lk" :to="`/changes/${c.id}`" @click.stop>#{{ c.id }}</router-link></td>
                <td><span class="nm">{{ c.title }}</span><span class="s2">{{ ACTIVITY_LABEL[c.activity] || c.activity }}<template v-if="c.needs_me"> · <b style="color:var(--pend)">needs you</b></template></span></td>
                <td>{{ TYPE_LABEL[c.change_type] }}</td>
                <td><span class="b" :class="RISK_KIND[c.risk]">{{ cap(c.risk) }}</span></td>
                <td><span class="b" :class="STATUS_KIND[c.status]">{{ STATUS_LABEL[c.status] || c.status }}</span></td>
                <td>
                  <span v-if="c.change_type === 'standard'" class="muted">pre-approved</span>
                  <span v-else class="dots" :aria-label="dotsLabel(c)">
                    <span v-for="(d, i) in dots(c)" :key="i" class="dot" :class="d.st" :title="d.l"></span>
                  </span>
                </td>
                <td class="muted" style="white-space:nowrap">{{ c.planned_start ? fmtRange(c.planned_start, c.planned_end) : '—' }}</td>
                <td>{{ c.owner_name || c.raised_by_name }}</td>
              </tr>
            </tbody>
          </table></div>
          <div v-if="loading" class="empty-state">Loading…</div>
          <div v-else-if="!rows.length" class="empty-state"><b>No change requests here</b>{{ auth.can('changes.raise') ? 'Raise one for a reboot, a patch rollout, a policy, a playbook or manual work.' : 'Change requests you are part of show here.' }}</div>
        </section>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { detailOf, isDown } from '@/composables/patchingUtil'
import { ACTIVITY_LABEL, lifecycle, RISK_KIND, STATUS_KIND, STATUS_LABEL, TYPE_LABEL } from '@/composables/changes'
import { fmtRange, fmtTime, tzLabel } from '@/composables/timezone'

const auth = useAuthStore()
const router = useRouter()
const FILTERS = [
  { l: 'All', scope: 'all', status: '' },
  { l: 'Needs me', scope: 'needs_me', status: '' },
  { l: 'Raised by me', scope: 'mine', status: '' },
  { l: 'Waiting', scope: 'all', status: 'draft,review,approval' },
  { l: 'Scheduled', scope: 'all', status: 'scheduled' },
  { l: 'In progress', scope: 'all', status: 'in_progress' },
  { l: 'Closed', scope: 'all', status: 'completed,failed,rejected,cancelled' },
]
const scope = ref('all'); const status = ref(''); const q = ref('')
const rows = ref<any[]>([]); const sum = ref<any>({})
const loading = ref(false); const error = ref(''); const unavailable = ref(false)
const cap = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : '')

const tiles = computed(() => [
  { k: 'me', l: 'Waiting for my approval', n: sum.value.needs_me || 0, color: 'var(--pend)', scope: 'needs_me', status: '' },
  { k: 'rv', l: 'L3 review', n: sum.value.review || 0, color: 'var(--warn)', scope: 'all', status: 'review' },
  { k: 'ap', l: 'Waiting for approval', n: sum.value.approval || 0, color: 'var(--pend)', scope: 'all', status: 'approval' },
  { k: 'sc', l: 'Scheduled, next 7 days', n: sum.value.scheduled_week || 0, color: 'var(--info)', scope: 'all', status: 'scheduled',
    s: sum.value.next_start ? `next: ${fmtTime(sum.value.next_start)}` : '' },
  { k: 'ip', l: 'In progress', n: sum.value.in_progress || 0, color: 'var(--info)', scope: 'all', status: 'in_progress' },
  { k: 'fl', l: 'Failed, last 30 days', n: sum.value.failed_30d || 0, color: 'var(--bad)', scope: 'all', status: 'failed' },
])

function dots(c: any) { return lifecycle(c).filter((s) => !['Raised', 'Scheduled', 'In progress', 'Completed', 'Failed', 'Rejected', 'Cancelled'].includes(s.l)) }
function dotsLabel(c: any) { return dots(c).map((d) => `${d.l}: ${d.st === 'done' ? 'agreed' : d.st === 'now' ? 'waiting' : d.st === 'bad' ? 'rejected' : 'not yet'}`).join(', ') }
function pick(s: string, st: string) { scope.value = s; status.value = st; load() }
function open(id: number) { router.push(`/changes/${id}`) }

async function load() {
  loading.value = true; error.value = ''; unavailable.value = false
  try {
    const [l, s] = await Promise.all([
      api.get('/changes', { params: { scope: scope.value, status: status.value || undefined, q: q.value.trim() || undefined } }),
      api.get('/changes/summary'),
    ])
    rows.value = l.data?.changes || []; sum.value = s.data || {}
  } catch (e: any) {
    if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, 'Could not load change requests.')
  } finally { loading.value = false }
}
onMounted(load)
</script>

<style scoped>
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.tile { display: flex; flex-direction: column; gap: 4px; padding: 14px 16px; text-align: left; cursor: pointer; font: inherit; color: inherit; border: 1px solid var(--border); }
.tile b { font-size: 24px; font-weight: 700; }
.tile.on { border-color: var(--primary); box-shadow: inset 0 0 0 1px var(--primary); }
.bar { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; justify-content: space-between; padding: 12px 14px; border-bottom: 1px solid var(--border); }
.dots { display: inline-flex; gap: 5px; align-items: center; }
.dot { width: 11px; height: 11px; border-radius: 999px; border: 2px solid var(--border2); box-sizing: border-box; }
.dot.done { background: var(--ok); border-color: var(--ok); }
.dot.now { border-color: var(--pend); background: color-mix(in srgb, var(--pend) 25%, transparent); }
.dot.bad { background: var(--bad); border-color: var(--bad); }
</style>
