// Shared by the Posture dashboard, the hosts list and the host page.

export interface PostureHost {
  host_id: string
  hostname: string
  name?: string
  os_family?: string
  distro?: string
  distro_version?: string
  kernel?: string
  arch?: string
  packages_installed?: number
  pending_updates?: number
  pending_updates_known?: boolean
  security_updates?: number
  reboot_required?: boolean
  reboot_method?: string
  collected_at?: string | null
  status: 'ok' | 'stale' | 'failed' | 'never'
  last_error?: string | null
  // Patching redesign (docs/PATCHING-REDESIGN-CONTRACT.md). Optional: an older
  // posture-service does not send them, and the views must still render.
  ip?: string
  ips?: string[]
  group_ids?: string[]
  groups?: { id: string; name: string; path: string }[]
  tags?: Record<string, string>
  findings?: { critical: number; high: number; medium: number; low: number }
  kev?: boolean
  last_patched?: { rollout_id: string; name: string; at: string } | null
  rollout?: { id: string; name: string; status: string } | null
  window?: { id: string; name: string } | null
}

export const SEV4 = ['critical', 'high', 'medium', 'low'] as const
export type Sev4 = typeof SEV4[number]
export const findingCounts = (h: any): Record<Sev4, number> => ({
  critical: h?.findings?.critical || 0, high: h?.findings?.high || 0,
  medium: h?.findings?.medium || 0, low: h?.findings?.low || 0,
})
/** "Production › prod-web" -> "prod-web". */
export const leafOf = (path: string) => (path || '').split('›').map((s) => s.trim()).filter(Boolean).pop() || path
/** Days since the last patch, or Infinity when never patched. */
export function daysSincePatched(h: any): number {
  const at = h?.last_patched?.at
  if (!at) return Infinity
  return Math.max(0, Math.floor((Date.now() - new Date(at).getTime()) / 86400000))
}

// Older API versions do not send the flag: a missing one counts as known.
export const updatesKnown = (h: any) => !h || !h.collected_at || h.pending_updates_known !== false
export const distroLabel = (h: any) => [h.distro, h.distro_version].filter(Boolean).join(' ') || h.os_family || '—'
export const statusKind = (s: string) => ({ ok: 'ok', stale: 'warn', failed: 'bad', never: 'off' } as Record<string, string>)[s] || 'off'
export const statusLabel = (s: string) => ({ ok: 'Fresh', stale: 'Stale', failed: 'Failed', never: 'Never collected' } as Record<string, string>)[s] || s

export const SEVS = ['critical', 'high', 'medium', 'low', 'unknown']
export const cap = (x: string) => (x ? x.charAt(0).toUpperCase() + x.slice(1) : '')
// Severity is always shown as a word as well as a colour.
export const sevKind = (s: string) => ({ critical: 'bad', high: 'warn', medium: 'info', low: 'ok', unknown: 'off' } as Record<string, string>)[s] || 'off'
export const fStatusKind = (s: string) => ({ open: 'warn', fixed: 'ok', accepted: 'pend' } as Record<string, string>)[s] || 'off'

// 404 / 502 / 503 mean the posture service is not deployed (or not up) yet: friendly empty state.
export const isDown = (e: any) => [404, 502, 503, 504].includes(e?.response?.status) || (!e?.response && !!e?.request)
export const detailOf = (e: any, fallback: string) => e?.response?.data?.detail || fallback

export function ago(iso: string) {
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} d ago`
}
