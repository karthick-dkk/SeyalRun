<template>
  <div>
    <div class="tw"><table class="t">
      <thead><tr><th v-if="showPolicy">Policy</th><th>Kind</th><th>Version</th><th>Hosts</th><th>Status</th><th>Reason</th><th>Requested by</th><th>Approved by</th><th>Created</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
      <tbody>
        <tr v-for="r in requests" :key="r.id">
          <td v-if="showPolicy"><RouterLink :to="`/server-policy/${r.policy_id}`" class="nm">{{ r.policy_name || r.policy_id }}</RouterLink></td>
          <td>{{ KIND_LABEL[r.kind] || r.kind }}</td>
          <td class="num">v{{ r.version }}</td>
          <td style="white-space:normal;max-width:240px"><span v-for="h in r.host_ids.slice(0, 4)" :key="h" class="tag" style="margin-right:4px">{{ hostNames[h] || h.slice(0, 8) }}</span><span v-if="r.host_ids.length > 4" class="muted">+{{ r.host_ids.length - 4 }}</span></td>
          <td><span class="b" :class="requestKind(r.status)">{{ label(r.status) }}</span></td>
          <td style="white-space:normal;max-width:260px">{{ r.reason }}<span v-if="r.decided_reason" class="s2">{{ r.decided_reason }}</span></td>
          <td>{{ r.requested_by_name || '—' }}</td>
          <td>{{ r.approved_by_name || '—' }}<span v-if="r.approval && r.approval.startsWith('not required')" class="muted" :title="r.approval"> (no second admin)</span></td>
          <td class="muted">{{ r.created_at ? ago(r.created_at) : '—' }}</td>
          <td class="r">
            <span v-if="r.status === 'pending_approval' && auth.isAdmin" class="acts" style="justify-content:flex-end">
              <button class="btn sm p" type="button" :disabled="!r.can_approve" :title="r.approve_blocked_reason ? 'You cannot approve this: ' + r.approve_blocked_reason : ''" @click="approve(r)">Approve</button>
              <button class="btn sm" type="button" @click="openReason(r, 'reject')">Reject</button>
              <button class="btn sm g" type="button" @click="openReason(r, 'cancel')">Cancel</button>
            </span>
          </td>
        </tr>
      </tbody>
    </table></div>
    <div v-if="!requests.length" class="empty-state"><b>No requests</b>Applies and fixes that need a second admin wait here.</div>

    <div v-if="dlg" class="modal-overlay" @click.self="dlg = null">
      <div class="modal" role="dialog" :aria-label="dlg.title" style="width:min(480px,96vw)">
        <div class="modal-header"><span>{{ dlg.title }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="dlg = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <label for="prq-reason" class="ct">Reason (at least 3 characters)</label>
          <textarea id="prq-reason" v-model="reason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px"></textarea>
          <div v-if="dlgError" class="callout" style="--c:var(--bad)" role="alert">{{ dlgError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="dlg = null">Back</button><button class="btn p d" type="button" :disabled="reason.trim().length < 3 || busy" @click="submit">{{ busy ? 'Working…' : dlg.title }}</button></div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useConfirm } from '@/composables/useConfirm'
import { ago, detailOf, label } from '@/composables/patchingUtil'
import { KIND_LABEL, requestKind } from '@/composables/serverPolicy'

defineProps<{ requests: any[]; hostNames: Record<string, string>; showPolicy?: boolean }>()
const emit = defineEmits<{ (e: 'changed', msg: string): void; (e: 'error', msg: string): void }>()
const auth = useAuthStore()
const { confirm } = useConfirm()

async function approve(r: any) {
  const n = r.host_ids.length
  const ok = await confirm(`Approve ${KIND_LABEL[r.kind] || r.kind} of version ${r.version} on ${n} host${n === 1 ? '' : 's'}? Requested by ${r.requested_by_name}: "${r.reason}". Files are backed up before they change.`,
    { title: 'Approve change', confirmLabel: 'Approve', danger: true })
  if (!ok) return
  try {
    await api.post(`/posture/policy-requests/${r.id}/approve`, { content_hash: r.content_hash })
    emit('changed', 'Approved. The change runs host by host now.')
  } catch (e: any) { emit('error', detailOf(e, 'Could not approve the request.')) }
}

const dlg = ref<{ r: any; action: 'reject' | 'cancel'; title: string } | null>(null)
const reason = ref(''); const busy = ref(false); const dlgError = ref('')
function openReason(r: any, action: 'reject' | 'cancel') {
  dlg.value = { r, action, title: action === 'reject' ? 'Reject request' : 'Cancel request' }; reason.value = ''; dlgError.value = ''
}
async function submit() {
  const d = dlg.value
  if (!d) return
  busy.value = true; dlgError.value = ''
  try {
    await api.post(`/posture/policy-requests/${d.r.id}/${d.action}`, { reason: reason.value.trim() })
    dlg.value = null
    emit('changed', d.action === 'reject' ? 'Request rejected.' : 'Request cancelled.')
  } catch (e: any) { dlgError.value = detailOf(e, 'Could not update the request.') } finally { busy.value = false }
}
</script>
