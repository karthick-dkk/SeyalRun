/** The host group tree, for pages that list something by group. Ids in, ids out; cycle-safe. */
export interface HostGroup { id: string; name: string; parent_id?: string | null }
/** '' = everything; UNGROUPED = whatever is in no known group; otherwise a group id. */
export const UNGROUPED = '__ungrouped__'

/** Parent id ('' = top level) -> its groups, by name. A group whose parent is gone sits at the top level. */
export function childrenOf(groups: HostGroup[]): Map<string, HostGroup[]> {
  const known = new Set(groups.map(g => g.id))
  const m = new Map<string, HostGroup[]>()
  for (const g of groups) {
    const p = g.parent_id && known.has(g.parent_id) ? g.parent_id : ''
    if (!m.has(p)) m.set(p, [])
    m.get(p)!.push(g)
  }
  for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
  return m
}

/** Does something in `ids` belong to the selection? A group includes the groups below it. */
export function groupMatcher(groups: HostGroup[], selected: string): (ids: string[]) => boolean {
  if (!selected) return () => true
  const known = new Set(groups.map(g => g.id))
  if (selected === UNGROUPED) return ids => !ids.some(id => known.has(id))
  const kids = childrenOf(groups)
  const all = new Set<string>()
  const stack = [selected]
  while (stack.length) {
    const cur = stack.pop()!
    if (all.has(cur)) continue
    all.add(cur)
    for (const k of kids.get(cur) || []) stack.push(k.id)
  }
  return ids => ids.some(id => all.has(id))
}

/** Whether the group panel is shown, kept in this browser and shared by every page that has one. */
const KEY = 'sr.hostgroups.hidden'
export function readNavShown(): boolean { try { return localStorage.getItem(KEY) !== '1' } catch { return true } }
export function saveNavShown(on: boolean) { try { on ? localStorage.removeItem(KEY) : localStorage.setItem(KEY, '1') } catch { /* private mode */ } }
