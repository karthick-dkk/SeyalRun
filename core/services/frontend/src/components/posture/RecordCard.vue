<template>
  <div class="card rc">
    <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap">
      <span><span class="b" :class="REC_STATE[record.state].kind">{{ REC_STATE[record.state].label }}</span> <b>{{ KIND[record.kind].label }}</b>
        <span v-if="record.valid_until" class="muted"> until {{ record.valid_until }}</span></span>
      <span v-if="auth.isAdmin" class="acts">
        <template v-if="record.state === 'pending' && record.created_by !== auth.user?.id">
          <button class="btn sm" type="button" :disabled="busy" @click="decide(false)">Reject</button>
          <button class="btn sm p" type="button" :disabled="busy" @click="decide(true)">Approve</button>
        </template>
        <button v-if="record.state === 'active' || (record.state === 'pending' && record.created_by === auth.user?.id)" class="btn sm" type="button" :disabled="busy" @click="end">{{ record.state === 'pending' ? 'Withdraw' : 'End' }}</button>
      </span>
    </div>
    <div v-if="where" class="s2" style="display:block"><router-link class="lk" :to="`/compliance/${encodeURIComponent(record.framework)}?control=${encodeURIComponent(record.control_id)}`">{{ record.title }}</router-link> <span class="muted">{{ FW[record.framework] ? `${FW[record.framework]} ${record.control_id}` : `${record.framework.split(':').slice(1).join(', ')}, ${shortRule(record.control_id)}` }}</span></div>
    <div class="tx">{{ record.text }}</div>
    <div v-if="record.evidence" class="tx muted">Evidence: <a v-if="isUrl(record.evidence)" class="lk" :href="record.evidence" target="_blank" rel="noopener noreferrer">{{ record.evidence }}</a><template v-else>{{ record.evidence }}</template></div>
    <div class="muted sm">{{ record.created_by_name }}, {{ fmtTime(record.created_at) }}<template v-if="record.decided_by_name">. {{ record.state === 'rejected' ? 'Rejected' : 'Approved' }} by {{ record.decided_by_name }}{{ record.decided_note ? `: ${record.decided_note}` : '' }}</template><template v-if="record.ended_by_name">. Ended by {{ record.ended_by_name }}, {{ fmtTime(record.ended_at) }}</template></div>
    <div v-if="record.state === 'pending' && record.created_by === auth.user?.id" class="hint" style="margin:0">Another admin has to approve it. Until then it does not count.</div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { fmtTime } from '@/composables/timezone'
import { useConfirm } from '@/composables/useConfirm'
import { detailOf } from '@/composables/patchingUtil'
import { KIND, REC_STATE, shortRule, type Rec } from './compliance'

const props = defineProps<{ record: Rec; where?: boolean }>()
const emit = defineEmits<{ changed: []; error: [string] }>()
const auth = useAuthStore()
const { confirm } = useConfirm()
const busy = ref(false)
const FW: Record<string, string> = { pci_dss: 'PCI DSS', iso27001: 'ISO 27001', soc2: 'SOC 2' }
// Evidence is free text that people typed: only a plain http(s) address becomes a link.
const isUrl = (s: string) => /^https?:\/\/\S+$/i.test(s)

async function run(fn: () => Promise<unknown>, what: string) {
  busy.value = true
  try { await fn(); emit('changed') } catch (e: any) { emit('error', detailOf(e, what)) } finally { busy.value = false }
}
const decide = (approve: boolean) => run(() => api.post(`/posture/compliance/records/${props.record.id}/decision`, { approve }), 'Could not save the decision.')
async function end() {
  if (await confirm(`It stops counting at once and stays in the history.`, { title: `End this ${KIND[props.record.kind].label.toLowerCase()}?`, confirmLabel: 'End', danger: true }))
    await run(() => api.delete(`/posture/compliance/records/${props.record.id}`), 'Could not end it.')
}
</script>

<style scoped>
.rc { padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.tx { white-space: pre-wrap; overflow-wrap: anywhere; }
.sm { font-size: 12.5px; }
</style>
