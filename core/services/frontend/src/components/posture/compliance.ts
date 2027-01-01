// Shared by the Frameworks page and the page of one framework.

export const STATUSES = ['failing', 'incomplete', 'not_assessed', 'needs_review', 'accepted', 'passing', 'not_applicable'] as const
export type Status = typeof STATUSES[number]

export const STATUS: Record<Status, { label: string; kind: string; help: string }> = {
  failing: { label: 'Failing', kind: 'bad', help: 'A rule fails on at least one host in scope.' },
  incomplete: { label: 'Incomplete', kind: 'warn', help: 'A host in scope has no result, an unfinished one, or one that is too old.' },
  not_assessed: { label: 'Not assessed', kind: 'off', help: 'No scan covers this control yet.' },
  needs_review: { label: 'Needs review', kind: 'pend', help: 'The scans are clean, but scans alone cannot prove this control. A person has to confirm it.' },
  accepted: { label: 'Accepted', kind: 'warn', help: 'It fails or is incomplete, and an approved exception accepts that for now. It does not count as passing.' },
  passing: { label: 'Passing', kind: 'ok', help: 'Every host in scope passes, or a person attested the control.' },
  not_applicable: { label: 'Not applicable', kind: 'off', help: 'It applies to none of the hosts, or two admins agreed that it does not apply.' },
}

export const RESULT: Record<string, { label: string; kind: string }> = {
  pass: { label: 'Pass', kind: 'ok' }, fail: { label: 'Fail', kind: 'bad' }, error: { label: 'Error', kind: 'warn' },
  unknown: { label: 'Unknown', kind: 'warn' }, notchecked: { label: 'Not checked', kind: 'warn' },
  notapplicable: { label: 'Not applicable', kind: 'off' }, informational: { label: 'Informational', kind: 'off' },
}

export interface Framework {
  key: string; label: string; kind: 'standard' | 'benchmark'; level: number | null; controls: number
  counts: Record<Status, number>; score: number | null; hosts_in_scope: number; group_ids: string[]
}
export interface Control {
  id: string; title: string; group: string; coverage: 'full' | 'partial' | 'manual'; severity: string | null
  status: Status; scan_status: Status; hosts_assessed: number; hosts_failing: number; records: Rec[]
}
export interface Run {
  id: string; host_id: string; hostname: string; benchmark_version: string; profile_title: string; profile_id: string; level: number | null
  target: string; evaluated_at: string; counts: Record<string, number>; fresh: boolean; current: boolean; imported_by_name: string
}

export type Kind = 'owner' | 'not_applicable' | 'attestation' | 'exception'
export interface Rec {
  id: string; framework: string; control_id: string; title: string; kind: Kind; state: 'pending' | 'active' | 'rejected' | 'ended' | 'expired'
  text: string; evidence: string; valid_until: string | null; created_by: string; created_by_name: string; created_at: string
  decided_by_name: string | null; decided_note: string | null; decided_at: string | null; ended_by_name: string | null; ended_at: string | null
}
export const KIND: Record<Kind, { label: string; add: string; text: string; help: string; approval?: boolean }> = {
  owner: { label: 'Owner', add: 'Set owner', text: 'Person or team', help: 'Who answers for this control.' },
  attestation: { label: 'Attestation', add: 'Attest', text: 'What was checked, and how', help: 'You state that the control holds. It never hides a failing or incomplete scan.' },
  not_applicable: { label: 'Not applicable', add: 'Not applicable', text: 'Why it does not apply', help: 'The control leaves the score. Another admin has to approve this.', approval: true },
  exception: { label: 'Exception', add: 'Ask for exception', text: 'Why it is accepted, and what limits the risk', help: 'The control shows as accepted, not as passing. Another admin has to approve this.', approval: true },
}
export const REC_STATE: Record<Rec['state'], { label: string; kind: string }> = {
  pending: { label: 'Waiting for approval', kind: 'pend' }, active: { label: 'In force', kind: 'ok' }, rejected: { label: 'Rejected', kind: 'bad' },
  ended: { label: 'Ended', kind: 'off' }, expired: { label: 'Expired', kind: 'warn' },
}
export const recOf = (c: Control, kind: Kind) => c.records?.find((r) => r.kind === kind)

/** One line per control. A cell that a spreadsheet would run as a formula gets a leading apostrophe. */
export function toCsv(items: Control[]): string {
  const cell = (v: unknown) => {
    let s = String(v ?? '')
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
    return `"${s.replace(/"/g, '""')}"`
  }
  const head = ['Control', 'Group', 'Title', 'Status', 'Status from scans', 'Hosts failing', 'Hosts with a result', 'Owner', 'Decision', 'Reason', 'Evidence', 'Valid until', 'By', 'Approved by']
  const rows = items.map((c) => {
    // the decision that made the status what it is, not every one on the control
    const kind = ({ not_applicable: 'not_applicable', accepted: 'exception', passing: c.scan_status === 'passing' ? undefined : 'attestation' } as Partial<Record<string, Kind>>)[c.status]
    const d = kind ? recOf(c, kind) : undefined
    return [c.id, c.group, c.title, STATUS[c.status].label, STATUS[c.scan_status].label, c.hosts_failing, c.hosts_assessed, recOf(c, 'owner')?.text,
      d && KIND[d.kind].label, d?.text, d?.evidence, d?.valid_until, d?.created_by_name, d?.decided_by_name]
  })
  return '\ufeff' + [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n'
}
export function saveFile(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`
export const shortRule = (id: string) => id.split('content_rule_').pop() || id
