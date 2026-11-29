// SeyalRun shows every time in one zone: the platform's default time zone, IST
// (Asia/Kolkata) unless an admin changed it. Times travel as UTC ISO strings; only
// what people read is converted. installTimezone() makes toLocaleString() and
// friends use that zone when a caller does not name one, so every existing screen
// follows without each call site changing. A caller that passes timeZone (the
// patch-window calendar uses 'UTC' for date arithmetic) keeps its own.
export const DEFAULT_TZ = 'Asia/Kolkata'
let zone = DEFAULT_TZ

export function appTz(): string { return zone }

export function setAppTz(name: string | null | undefined) {
  const z = (name || '').trim() || DEFAULT_TZ
  try { new Intl.DateTimeFormat('en-GB', { timeZone: z }); zone = z } catch { zone = DEFAULT_TZ }
}

/** "IST" for Asia/Kolkata, else the zone's short name. */
export function tzLabel(d: Date = new Date()): string {
  if (zone === 'Asia/Kolkata') return 'IST'
  const part = new Intl.DateTimeFormat('en-US', { timeZone: zone, timeZoneName: 'short' }).formatToParts(d).find((p) => p.type === 'timeZoneName')
  return part?.value || zone
}

let installed = false
export function installTimezone() {
  if (installed) return
  installed = true
  const P = Date.prototype as any
  for (const m of ['toLocaleString', 'toLocaleDateString', 'toLocaleTimeString']) {
    const orig = P[m]
    P[m] = function (this: Date, locales?: any, options?: Intl.DateTimeFormatOptions) {
      return orig.call(this, locales, { ...(options || {}), timeZone: options?.timeZone || zone })
    }
  }
}

function parts(d: Date): Record<string, number> {
  const out: Record<string, number> = {}
  for (const p of new Intl.DateTimeFormat('en-GB', {
    timeZone: zone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).formatToParts(d)) if (p.type !== 'literal') out[p.type] = Number(p.value)
  return out
}

/** UTC ISO → the value of an <input type="datetime-local"> in the app zone. */
export function toZoneInput(iso?: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const p = parts(d)
  const z = (n: number) => String(n).padStart(2, '0')
  return `${p.year}-${z(p.month)}-${z(p.day)}T${z(p.hour)}:${z(p.minute)}`
}

/** <input type="datetime-local"> value in the app zone → UTC ISO. */
export function fromZoneInput(v: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(v || '')
  if (!m) return null
  const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5])
  // The zone's offset at that moment (two passes settle a DST edge).
  let t = wall
  for (let i = 0; i < 2; i++) {
    const p = parts(new Date(t))
    const asUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second)
    t = wall - (asUtc - t)
  }
  return new Date(t).toISOString()
}

const WD = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
const MO = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const z2 = (n: number) => String(n).padStart(2, '0')

/** "Tue 01 Dec 2026, 02:00 IST" (built from parts: the same in every browser). */
export function fmtTime(iso?: string | null, withDate = true): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const p = parts(d)
  const hm = `${z2(p.hour)}:${z2(p.minute)}`
  if (!withDate) return `${hm} ${tzLabel(d)}`
  const wd = WD[new Date(Date.UTC(p.year, p.month - 1, p.day)).getUTCDay()]
  return `${wd} ${z2(p.day)} ${MO[p.month - 1]} ${p.year}, ${hm} ${tzLabel(d)}`
}

export function fmtRange(start?: string | null, end?: string | null): string {
  if (!start) return '—'
  if (!end) return fmtTime(start)
  const sameDay = toZoneInput(start).slice(0, 10) === toZoneInput(end).slice(0, 10)
  if (!sameDay) return `${fmtTime(start)} – ${fmtTime(end)}`
  const a = fmtTime(start), lab = ` ${tzLabel(new Date(start))}`
  return `${a.slice(0, a.length - lab.length)}–${fmtTime(end, false)}`
}
