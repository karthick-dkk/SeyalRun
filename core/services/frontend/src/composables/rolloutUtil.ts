// Helpers for the rollout list, the new-rollout wizard and the rollout detail view.
// Wave names and the 6-step bar are frontend only (see docs/PATCHING-REDESIGN-CONTRACT.md).
import { label } from '@/composables/patchingUtil'

/** Wave 1 "Canary", wave 2 "Pilot", the last of 3+ "Final batch", the ones between "Main batch" (numbered if more than one). */
export function waveName(index: number, total: number): string {
  if (index === 0) return 'Canary'
  if (index === 1) return 'Pilot'
  if (total >= 3 && index === total - 1) return 'Final batch'
  const middle = total - 3
  return middle > 1 ? `Main batch ${index - 1}` : 'Main batch'
}

// The engine's STEPS (rollout_engine.py) folded into the six steps the UI shows.
export const SEGMENTS = ['snapshot', 'drain', 'upgrade', 'reboot', 'checks', 'undrain'] as const
const SEGMENT_OF: Record<string, number> = {
  repos: 0, precheck: 0, maintenance: 1, drain: 1, patch: 2, facts: 2, rollback: 2,
  reboot: 3, postcheck: 4, rescan: 4, undrain: 5, release: 5,
}
export type Seg = 'done' | 'now' | 'failed' | 'todo'

/** Step where a failed host stopped: the engine writes errors as "<step>: <reason>". */
function failedStep(h: any): string {
  const m = /^([a-z]+):/.exec(String(h?.error || ''))
  if (m && m[1] in SEGMENT_OF) return m[1]
  return String(h?.step || '')
}

export function segments(h: any): Seg[] {
  const all = (s: Seg) => SEGMENTS.map(() => s)
  const st = h?.status
  if (st === 'done') return all('done')
  if (st === 'pending' || st === 'cancelled' || (st === 'skipped' && !h?.step)) return all('todo')
  const step = st === 'failed' || st === 'rolled_back' ? failedStep(h) : String(h?.step || '')
  if (step === 'finish') return all(st === 'failed' || st === 'rolled_back' ? 'failed' : 'done')
  const at = SEGMENT_OF[step]
  if (at === undefined) return all('todo')
  const cur: Seg = st === 'running' ? 'now' : st === 'failed' || st === 'rolled_back' ? 'failed' : 'todo'
  return SEGMENTS.map((_, i) => (i < at ? 'done' : i === at ? cur : 'todo'))
}
export function segmentsLabel(h: any): string {
  return segments(h).map((s, i) => `${SEGMENTS[i]} ${s === 'todo' ? 'to do' : s}`).join(', ')
}

const STEP_NOW: Record<string, string> = {
  repos: 'Setting up repositories', precheck: 'Running pre-checks', maintenance: 'Starting Zabbix maintenance',
  drain: 'Draining', patch: 'Upgrading', facts: 'Reading package versions', reboot: 'Rebooting, waiting for SSH',
  postcheck: 'Running post-checks', rescan: 'Rescanning the host', undrain: 'Undraining', release: 'Ending maintenance',
  rollback: 'Rolling back packages', finish: 'Finishing',
}
export function nowText(h: any, next = false): string {
  switch (h?.status) {
    case 'pending': return next ? 'Next' : 'To do'
    case 'running': {
      const base = STEP_NOW[h.step] || (h.step ? label(h.step) : 'Starting')
      return h.step === 'patch' && h.packages?.length ? `Upgrading ${h.packages.length} package${h.packages.length === 1 ? '' : 's'}` : base
    }
    case 'done': return h.changes?.length ? `Done, ${h.changes.length} package${h.changes.length === 1 ? '' : 's'} changed` : 'Done'
    case 'failed': return h.error ? `Failed: ${h.error}` : 'Failed'
    case 'rolled_back': return 'Rolled back'
    case 'skipped': return h.error ? `Skipped: ${h.error}` : 'Skipped'
    case 'cancelled': return 'Cancelled'
    default: return label(h?.status || '') || '—'
  }
}

export const SCOPE_SHORT: Record<string, string> = {
  security: 'Security updates', all: 'All updates', findings: 'From findings', packages: 'Named packages',
}

/** "Waiting for approval", "Waiting for window", or the status as words. */
export function statusText(r: any): string {
  if (r?.status === 'pending_approval') return 'Waiting for approval'
  if (r?.status === 'approved' && /window/i.test(r?.waiting || '')) return 'Waiting for window'
  return label(r?.status || '')
}

export interface Progress { done: number; running: number; failed: number; skipped: number; pending: number; total: number }
/** The API's `progress`, or the same numbers from the older `counts`. */
export function progressOf(r: any): Progress {
  const p = r?.progress
  if (p && typeof p.total === 'number') {
    return { done: p.done || 0, running: p.running || 0, failed: p.failed || 0, skipped: p.skipped || 0, pending: p.pending || 0, total: p.total || 0 }
  }
  const c = r?.counts || {}
  const done = c.done || 0, running = c.running || 0, failed = (c.failed || 0) + (c.rolled_back || 0)
  const skipped = (c.skipped || 0) + (c.cancelled || 0), pending = c.pending || 0
  const total = typeof r?.hosts === 'number' ? r.hosts : done + running + failed + skipped + pending
  return { done, running, failed, skipped, pending, total }
}
export const pct = (n: number, total: number) => (total > 0 ? Math.max(0, Math.min(100, (n / total) * 100)) : 0)

export function progressText(r: any): string {
  const p = progressOf(r)
  const waves = Array.isArray(r?.waves) ? r.waves.length : Number(r?.waves || 0)
  const wave = Math.min((r?.current_wave || 0) + 1, Math.max(waves, 1))
  const bits = [p.done && `${p.done} done`, p.running && `${p.running} running`, p.failed && `${p.failed} failed`].filter(Boolean).join(', ')
  switch (r?.status) {
    case 'pending_approval': return 'Not started'
    case 'approved': return r?.started_at ? `Wave ${wave} of ${waves}${bits ? ' · ' + bits : ''}` : 'Approved, not started'
    case 'completed': return waves > 1 ? `All ${waves} waves done` : 'Done'
    case 'rejected': return 'Not started'
    case 'cancelled': return r?.started_at ? `Stopped after wave ${wave}${bits ? ' · ' + bits : ''}` : 'Not started'
    default: return `Wave ${wave} of ${waves}${bits ? ' · ' + bits : ''}`
  }
}

/** "in 2 d 11 h" / "in 40 min" / "now". */
export function inText(iso?: string | null): string {
  if (!iso) return ''
  const m = Math.round((new Date(iso).getTime() - Date.now()) / 60000)
  if (m <= 0) return 'now'
  if (m < 60) return `in ${m} min`
  const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60)
  return d ? `in ${d} d${h ? ` ${h} h` : ''}` : `in ${h} h${m % 60 ? ` ${m % 60} min` : ''}`
}

/** "Sun 02:00 UTC", in the window's own time zone when the browser knows it. */
export function windowTime(iso?: string | null, tz?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  try {
    const s = d.toLocaleString('en-GB', { weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: tz || 'UTC' })
    return `${s.replace(',', '')} ${tz || 'UTC'}`
  } catch {
    return d.toLocaleString()
  }
}

export const hhmm = (iso?: string | null) =>
  iso ? new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '—'

/** Copy to the clipboard; falls back to a hidden textarea where the async API is blocked (iframes). */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(text); return true }
  } catch { /* fall through */ }
  try {
    const ta = document.createElement('textarea')
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0'
    document.body.appendChild(ta); ta.select()
    const ok = document.execCommand('copy')
    ta.remove()
    return ok
  } catch { return false }
}
