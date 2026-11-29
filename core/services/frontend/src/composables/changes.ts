// Shared helpers for the change request views. Values mirror posture-service changes_core.py.
export const ACTIVITIES = [
  { k: 'reboot', l: 'Server reboot', s: 'Restart hosts, with checks' },
  { k: 'patching', l: 'Patching rollout', s: 'Packages in waves, from a rollout plan' },
  { k: 'policy', l: 'Server policy', s: 'Apply a policy version' },
  { k: 'playbook', l: 'Playbook run', s: 'Run an Automation playbook' },
  { k: 'manual', l: 'Manual work', s: 'Done by people; SeyalRun tracks it' },
]
export const ACTIVITY_LABEL: Record<string, string> = Object.fromEntries(ACTIVITIES.map((a) => [a.k, a.l]))
export const TYPES = [
  { k: 'standard', l: 'Standard', tag: 'pre-approved', kind: 'off', s: 'A routine change. No approval step; the team is still told.' },
  { k: 'normal', l: 'Normal', tag: 'needs approval', kind: 'info', s: 'Planned change. L3 reviews, then each approval step agrees before the window.' },
  { k: 'emergency', l: 'Emergency', tag: 'approve after', kind: 'bad', s: 'Service is down now. Runs at once; the approvers decide afterwards.' },
]
export const TYPE_LABEL: Record<string, string> = Object.fromEntries(TYPES.map((t) => [t.k, t.l]))
export const STATUS_KIND: Record<string, string> = {
  draft: 'off', review: 'warn', approval: 'pend', scheduled: 'info', in_progress: 'info',
  completed: 'ok', failed: 'bad', rejected: 'bad', cancelled: 'off',
}
export const STATUS_LABEL: Record<string, string> = {
  draft: 'Draft', review: 'L3 review', approval: 'Waiting for approval', scheduled: 'Approved, scheduled',
  in_progress: 'In progress', completed: 'Completed', failed: 'Failed', rejected: 'Rejected', cancelled: 'Cancelled',
}
export const RISK_KIND: Record<string, string> = { low: 'off', medium: 'warn', high: 'bad' }
export const UPDATE_STATUSES = [
  { k: 'ok', l: 'On track', color: 'var(--ok)' },
  { k: 'warn', l: 'Delayed', color: 'var(--warn)' },
  { k: 'bad', l: 'Issue', color: 'var(--bad)' },
  { k: 'info', l: 'Info', color: 'var(--link)' },
]
export const UPDATE_KIND: Record<string, string> = { ok: 'ok', warn: 'warn', bad: 'bad', info: 'info' }
export const ROLES = [
  { k: 'raiser', l: 'Raised by' }, { k: 'owner', l: 'Owner' }, { k: 'approvers', l: 'Approvers' },
  { k: 'consulted', l: 'L3 consulted' }, { k: 'notify', l: 'L1 notified' },
]
export const MAIL_EVENTS: { k: string; l: string }[] = [
  { k: 'submitted', l: 'CR raised' }, { k: 'approved', l: 'Approved' }, { k: 'rejected', l: 'Rejected' },
  { k: 'proposed', l: 'New time proposed' }, { k: 'objection', l: 'L3 objection' }, { k: 'postponed', l: 'Postponed' },
  { k: 'reminder', l: 'Reminder, 30 min before start' }, { k: 'started', l: 'Activity started' },
  { k: 'update', l: 'Activity update' }, { k: 'completed', l: 'Activity completed, with results' },
  { k: 'cancelled', l: 'Cancelled' },
]
export const EVENT_LABEL: Record<string, string> = {
  created: 'Created', edited: 'Edited', submitted: 'Submitted', revised: 'New revision', review_requested: 'L3 review asked',
  no_objection: 'No objection', objection: 'Objection', approval_requested: 'Approval asked', step_approved: 'Step approved',
  approved: 'Approved', approved_after: 'Approved afterwards', rejected: 'Rejected', time_proposed: 'New time proposed',
  postponed: 'Postponed', links_resent: 'Links sent again', reminder_sent: 'Reminder sent', started: 'Started',
  update_sent: 'Update sent', completed: 'Completed', failed: 'Failed', cancelled: 'Cancelled',
  rollout_linked: 'Rollout linked', rollout_approved: 'Rollout approved', rollout_not_approved: 'Rollout not approved',
}

export type Spec = { user_ids: string[]; group_ids: string[] }
export const emptySpec = (): Spec => ({ user_ids: [], group_ids: [] })

/** Lifecycle steps for the stepper: done | now | todo | bad. */
export function lifecycle(cr: any): { l: string; st: string; s?: string }[] {
  const steps: { l: string; st: string; s?: string }[] = []
  const order = ['draft', 'review', 'approval', 'scheduled', 'in_progress', 'completed']
  const at = cr.status === 'failed' ? 5 : cr.status === 'rejected' ? 2 : order.indexOf(cr.status)
  const people = cr.people || {}
  const mark = (i: number) => (at > i ? 'done' : at === i ? 'now' : 'todo')
  steps.push({ l: 'Raised', st: 'done', s: cr.raised_by_name })
  if (cr.change_type === 'normal' && (people.consulted || []).length) steps.push({ l: 'L3 review', st: mark(1) })
  if (cr.change_type !== 'standard') {
    ;(people.steps || []).forEach((s: any, i: number) => {
      let st = at > 2 ? 'done' : at < 2 ? 'todo' : i < cr.current_step ? 'done' : i === cr.current_step ? 'now' : 'todo'
      if (cr.change_type === 'emergency') st = cr.approved_at ? 'done' : i < cr.current_step ? 'done' : i === cr.current_step && cr.status === 'in_progress' ? 'now' : st
      if (cr.status === 'rejected' && i === cr.current_step) st = 'bad'
      steps.push({ l: s.name || `Approver ${i + 1}`, st })
    })
  }
  if (cr.status === 'rejected' || cr.status === 'cancelled') { steps.push({ l: STATUS_LABEL[cr.status], st: 'bad' }); return steps }
  steps.push({ l: 'Scheduled', st: mark(3) })
  steps.push({ l: 'In progress', st: mark(4) })
  steps.push({ l: cr.status === 'failed' ? 'Failed' : 'Completed', st: cr.status === 'failed' ? 'bad' : cr.status === 'completed' ? 'done' : 'todo' })
  return steps
}
