// Shared by the Frameworks page and the page of one framework.

export const STATUSES = ['failing', 'incomplete', 'not_assessed', 'needs_review', 'passing', 'not_applicable'] as const
export type Status = typeof STATUSES[number]

export const STATUS: Record<Status, { label: string; kind: string; help: string }> = {
  failing: { label: 'Failing', kind: 'bad', help: 'A rule fails on at least one host in scope.' },
  incomplete: { label: 'Incomplete', kind: 'warn', help: 'A host in scope has no result, an unfinished one, or one that is too old.' },
  not_assessed: { label: 'Not assessed', kind: 'off', help: 'No scan covers this control yet.' },
  needs_review: { label: 'Needs review', kind: 'pend', help: 'The scans are clean, but scans alone cannot prove this control. A person has to confirm it.' },
  passing: { label: 'Passing', kind: 'ok', help: 'Every host in scope passes.' },
  not_applicable: { label: 'Not applicable', kind: 'off', help: 'The rule applies to none of the hosts.' },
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
  status: Status; hosts_assessed: number; hosts_failing: number
}
export interface Run {
  id: string; host_id: string; hostname: string; benchmark_version: string; profile_title: string; profile_id: string; level: number | null
  target: string; evaluated_at: string; counts: Record<string, number>; fresh: boolean; current: boolean; imported_by_name: string
}

export const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`
export const shortRule = (id: string) => id.split('content_rule_').pop() || id
