// Host tags — the same format the backend enforces (core/libs/hosttags).
// Checked here only to explain a mistake before the request; the API is the gate.

export type Tags = Record<string, string>

export const TAG_KEY_RE = /^[a-z0-9][a-z0-9_.-]{0,62}$/
export const TAG_VALUE_RE = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/

export function tagPairError(key: string, value: string): string {
  if (!TAG_KEY_RE.test(key)) return 'Key: lower-case letters, digits, _ . - (starts with a letter or digit, max 63).'
  if (!TAG_VALUE_RE.test(value)) return 'Value: letters, digits, _ . : / - (starts with a letter or digit, max 128).'
  return ''
}

/** "env=prod, app=payments" -> canonical "app=payments,env=prod", or an error. */
export function parseSelector(text: string): { canonical: string; error: string } {
  const parts = text.split(',').map(p => p.trim())
  if (!text.trim() || parts.some(p => !p)) return { canonical: '', error: 'Use key=value pairs separated by commas.' }
  const pairs: Tags = {}
  for (const part of parts) {
    const i = part.indexOf('=')
    if (i < 0) return { canonical: '', error: `"${part}" is not key=value.` }
    const k = part.slice(0, i).trim()
    const v = part.slice(i + 1).trim()
    const err = tagPairError(k, v)
    if (err) return { canonical: '', error: err }
    if (k in pairs) return { canonical: '', error: `Key "${k}" appears twice — a host has one value per key.` }
    pairs[k] = v
  }
  return { canonical: Object.keys(pairs).sort().map(k => `${k}=${pairs[k]}`).join(','), error: '' }
}

export function matchesSelector(selector: string, tags: Tags): boolean {
  const { canonical, error } = parseSelector(selector)
  if (error || !canonical) return false
  return canonical.split(',').every(p => {
    const i = p.indexOf('=')
    return tags[p.slice(0, i)] === p.slice(i + 1)
  })
}
