// The control list behind Server policy → Controls. data/controls.json is built by ops/gen-control-list.py and
// loaded only when it is needed. Pure helpers: what is selected, and the policy content it makes.
import { SECTION_LABEL } from '@/composables/serverPolicy'

/** [rule, CIS sections, level, value of the policy setting when there is one] */
export type DistroRule = [string, string[], 1 | 2, (string | number)?]
export interface Distro { key: string; label: string; benchmark: string; profiles: Record<'1' | '2', string>; rules: DistroRule[] }
export interface ControlData {
  distros: Distro[]
  /** t: title, c: the standards' controls it supports, s: where a policy sets it, such as sshd.settings.MaxAuthTries */
  rules: Record<string, { t: string; c: Record<string, string[]>; s?: string }>
  standards: { key: string; label: string; controls: [string, string, string, 'partial' | 'manual'][] }[]
}
export interface Setting { where: string; value: string | number }
export interface ControlRow { id: string; number: string; title: string; note: string; manual: boolean; rules: number; settings: Setting[] }

let data: Promise<ControlData> | null = null
export function loadControls(): Promise<ControlData> {
  data ??= import('@/data/controls.json').then((m) => m.default as unknown as ControlData).catch((e) => { data = null; throw e })
  return data
}

/** "sshd MaxAuthTries 4", "/etc/issue mode 0644" */
export function settingText({ where, value }: Setting): string {
  const [section, ...rest] = where.split('.')
  if (section === 'files') { const field = rest.pop(); return `${rest.join('.')} ${field} ${value}` }
  return `${section === 'password' ? rest[0] : SECTION_LABEL[section] || section} ${rest[1]} ${value}`
}

/** Puts one setting into a policy's content. The same as put() in ops/gen-control-list.py. */
export function addSetting(content: Record<string, any>, { where, value }: Setting) {
  const dot = where.indexOf('.')
  const section = where.slice(0, dot), rest = where.slice(dot + 1)
  if (section === 'files') {
    const at = rest.lastIndexOf('.')
    const path = rest.slice(0, at)
    const files: Record<string, unknown>[] = (content.files ??= [])
    let entry = files.find((f) => f.path === path)
    if (!entry) files.push((entry = { path }))
    entry[rest.slice(at + 1)] = value
  } else {
    const [part, key] = rest.split('.')
    const sec = (content[section] ??= {}); (sec[part] ??= {})[key] = value
  }
}

const settingOf = (d: ControlData, r: DistroRule): Setting | null => (r[3] === undefined ? null : { where: d.rules[r[0]].s!, value: r[3] })

/** Every setting a policy can take from one distribution's CIS profile. Level 2 includes level 1. */
export function baseline(d: ControlData, distro: Distro, level: 1 | 2): Setting[] {
  return distro.rules.filter((r) => r[2] <= level).map((r) => settingOf(d, r)).filter((s): s is Setting => !!s)
}

/** The rows of one framework ("cis" or a standard's key), for one distribution and level. */
export function rowsOf(d: ControlData, framework: string, distro: Distro, level: 1 | 2): ControlRow[] {
  const rules = distro.rules.filter((r) => r[2] <= level)
  if (framework === 'cis') {
    return rules.map((r) => { const s = settingOf(d, r); return { id: r[0], number: r[1].join(', '), title: d.rules[r[0]].t, note: `Level ${r[2]}`, manual: false, rules: 1, settings: s ? [s] : [] } })
  }
  const by = new Map<string, DistroRule[]>()
  for (const r of rules) for (const c of d.rules[r[0]].c[framework] || []) by.set(c, [...(by.get(c) || []), r])
  return (d.standards.find((s) => s.key === framework)?.controls || []).map(([id, title, group, coverage]) => {
    const mine = by.get(id) || []
    return { id, number: id, title, note: group, manual: coverage === 'manual', rules: mine.length, settings: mine.map((r) => settingOf(d, r)).filter((s): s is Setting => !!s) }
  })
}

/** sudo commands as typed: one per line. */
export const commandLines = (text: string) => [...new Set(text.split('\n').map((l) => l.trim().replace(/\s+/g, ' ')).filter(Boolean))]
