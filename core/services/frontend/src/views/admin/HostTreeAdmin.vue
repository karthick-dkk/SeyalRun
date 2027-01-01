<template>
  <p class="ht-intro">
    Access rules on a group also cover the groups below it. Viewers can see a group's hosts, but cannot log in,
    transfer files or reveal credentials.
  </p>
  <div v-if="error" class="ht-error ht-banner" role="alert">{{ error }}</div>
  <div class="ht">
    <section class="card ht-tree" aria-label="Host groups">
      <div class="ht-bar">
        <input v-model="filter" class="input" type="search" placeholder="Filter groups" aria-label="Filter groups" />
        <button class="btn btn-primary" type="button" @click="openCreate(null)">New group</button>
      </div>
      <div v-if="loading && !groups.length" class="empty-cell">Loading…</div>
      <div v-else-if="!groups.length" class="empty-state"><b>No host groups yet</b>Create one to organise hosts and the access to them.</div>
      <div v-else-if="!visibleRows.length" class="empty-state"><b>No group matches "{{ filter.trim() }}"</b></div>
      <template v-else>
        <div class="ht-cols ht-head" aria-hidden="true"><span>Group</span><span>Tags</span><span>Viewers</span><span>Hosts</span></div>
        <ul class="ht-list" role="tree" aria-label="Host groups">
          <li v-for="row in visibleRows" :key="row.g.id" role="treeitem" :aria-level="row.depth + 1"
            :aria-expanded="row.hasKids ? isExpanded(row.g.id) : undefined" :aria-selected="selectedId === row.g.id">
            <div class="ht-cols ht-row" :class="{ on: selectedId === row.g.id }" @click="selectedId = row.g.id">
              <span class="ht-cell" :style="{ paddingLeft: row.depth * 18 + 'px' }">
                <button v-if="row.hasKids" class="ht-twisty" type="button" :disabled="!!filter.trim()"
                  :aria-label="(isExpanded(row.g.id) ? 'Collapse ' : 'Expand ') + row.g.name" @click.stop="toggle(row.g.id)">
                  <svg :class="{ open: isExpanded(row.g.id) }" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg>
                </button>
                <span v-else-if="nested" class="ht-twisty" />
                <svg class="ht-folder" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h4.6l2.2 2.5h8.2A1.5 1.5 0 0 1 21 9v8.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z" /></svg>
                <button class="ht-name" type="button" :title="pathLabel(row.g)">{{ row.g.name }}</button>
              </span>
              <span class="ht-num" :class="{ zero: !tagCount(row.g) }" :title="tagTitle(row.g) || undefined" :aria-label="`${tagCount(row.g)} tags`">{{ tagCount(row.g) || '–' }}</span>
              <span class="ht-num" :class="{ zero: !viewersOf(row.g.id).length }" :aria-label="`${viewersOf(row.g.id).length} viewers`">{{ viewersOf(row.g.id).length || '–' }}</span>
              <span class="ht-num" :class="{ zero: !directHosts(row.g.id) }" :aria-label="`${directHosts(row.g.id)} hosts`">{{ directHosts(row.g.id) || '–' }}</span>
            </div>
          </li>
        </ul>
      </template>
    </section>

    <div v-if="selected" class="card ht-detail">
      <div class="ht-dhead">
        <div class="ht-dtitle">
          <h2 class="ct">{{ selected.name }}</h2>
          <div class="ht-sub">{{ hostsLine(selected.id) }}</div>
        </div>
        <div class="ht-inline">
          <button class="btn btn-sm" type="button" @click="openCreate(selected.id)">Add subgroup</button>
          <button class="btn btn-sm btn-danger-outline" type="button" :disabled="busy" @click="removeGroup(selected)">Delete</button>
        </div>
      </div>
      <div class="card-body">
        <div class="form-group">
          <label class="form-label" for="ht-parent">Parent group</label>
          <div class="ht-inline">
            <select id="ht-parent" v-model="parentDraft" class="input">
              <option value="">None (top level)</option>
              <option v-for="p in parentChoices" :key="p.id" :value="p.id">{{ p.label }}</option>
            </select>
            <button class="btn" type="button" :disabled="busy || parentDraft === (selected.parent_id || '')" @click="saveParent">Move</button>
          </div>
        </div>
        <h3 class="ht-section">Tags</h3>
        <p class="ht-note">Apply to this group's hosts and to every group below it.</p>
        <TagEditor v-model="tagsDraft" :disabled="busy" />
        <p v-if="Object.keys(inheritedTags.tags).length" class="text-muted-sm ht-inherited">
          Inherited from above:
          <TagChips :tags="inheritedTags.tags" :sources="inheritedTags.sources" :group-names="groupNames" show-source />
          <br />A tag set here, or on a host, overrides an inherited one with the same key.
        </p>
        <div v-if="tagsDirty" class="ht-inline ht-add">
          <button class="btn btn-primary btn-sm" type="button" :disabled="busy" @click="saveTags">Save tags</button>
          <button class="btn btn-sm" type="button" :disabled="busy" @click="tagsDraft = { ...(selected.tags || {}) }">Discard</button>
        </div>

        <h3 class="ht-section">Viewers</h3>
        <table v-if="viewersOf(selected.id).length" class="table">
          <tbody>
            <tr v-for="v in viewersOf(selected.id)" :key="v.id">
              <td>
                <span class="badge" :class="v.user_id ? 'badge-gray' : 'badge-blue'">{{ v.user_id ? 'User' : 'Group' }}</span>
                {{ v.user_id ? userName(v.user_id) : groupName(v.user_group_id) }}
              </td>
              <td class="ht-right"><button class="btn btn-sm" type="button" :disabled="busy" @click="removeViewer(v)">Remove</button></td>
            </tr>
          </tbody>
        </table>
        <div v-else class="text-muted-sm ht-none">No viewers on this group.</div>
        <p v-if="inheritedViewers.length" class="text-muted-sm">
          Viewers from a parent group: {{ inheritedViewers.join(', ') }}
        </p>

        <div class="ht-inline ht-add">
          <select v-model="addKind" class="input ht-kind" aria-label="Viewer type">
            <option value="user">User</option>
            <option value="group">User group</option>
          </select>
          <select v-model="addId" class="input" aria-label="Viewer">
            <option value="">Choose…</option>
            <option v-for="o in addChoices" :key="o.id" :value="o.id">{{ o.label }}</option>
          </select>
          <button class="btn" type="button" :disabled="busy || !addId" @click="addViewer">Add viewer</button>
        </div>
      </div>
    </div>

    <div class="card ht-tagviewers">
      <div class="ht-dhead">
        <div class="ht-dtitle">
          <h2 class="ct">Viewers by tag</h2>
          <div class="ht-sub">Let someone see every host that carries all the tags you enter, wherever it sits in the tree.</div>
        </div>
      </div>
      <div class="card-body">
        <table v-if="tagViewers.length" class="table">
          <thead><tr><th>Tags</th><th>Viewer</th><th>Matches</th><th aria-label="Actions"></th></tr></thead>
          <tbody>
            <tr v-for="v in tagViewers" :key="v.id">
              <td><TagChips :tags="selectorTags(v.tag_selector || '')" /></td>
              <td>
                <span class="badge" :class="v.user_id ? 'badge-gray' : 'badge-blue'">{{ v.user_id ? 'User' : 'Group' }}</span>
                {{ v.user_id ? userName(v.user_id) : groupName(v.user_group_id) }}
              </td>
              <td class="text-muted-sm">{{ plural(matchingHosts(v.tag_selector || ''), 'host') }}</td>
              <td class="ht-right"><button class="btn btn-sm" type="button" :disabled="busy" @click="removeViewer(v)">Remove</button></td>
            </tr>
          </tbody>
        </table>
        <div v-else class="text-muted-sm ht-none">No viewers by tag.</div>
        <div class="ht-inline ht-add">
          <input v-model="tagSel" class="input" placeholder="env=prod,app=payments" aria-label="Tag selector" maxlength="2000" />
          <select v-model="tagKind" class="input ht-kind" aria-label="Viewer type">
            <option value="user">User</option>
            <option value="group">User group</option>
          </select>
          <select v-model="tagWho" class="input" aria-label="Viewer">
            <option value="">Choose…</option>
            <option v-for="o in principalChoices(tagKind)" :key="o.id" :value="o.id">{{ o.label }}</option>
          </select>
          <button class="btn" type="button" :disabled="busy || !tagWho || !!tagSelParsed.error" @click="addTagViewer">Add viewer</button>
        </div>
        <div v-if="tagSel.trim()" class="text-muted-sm ht-add">
          <span v-if="tagSelParsed.error" class="ht-error-inline">{{ tagSelParsed.error }}</span>
          <span v-else>Matches {{ plural(matchingHosts(tagSelParsed.canonical), 'host') }} now.</span>
        </div>
      </div>
    </div>

    <div v-if="createOpen" class="modal-overlay" @click.self="createOpen = false">
      <form class="modal" @submit.prevent="createGroup" @click.stop>
        <div class="modal-header">New host group</div>
        <div class="modal-body">
          <div class="form-group">
            <label class="form-label" for="ht-new-name">Name</label>
            <input id="ht-new-name" v-model="createForm.name" class="input" required maxlength="200" />
          </div>
          <div class="form-group">
            <label class="form-label" for="ht-new-parent">Parent</label>
            <select id="ht-new-parent" v-model="createForm.parent_id" class="input">
              <option value="">None (top level)</option>
              <option v-for="p in allChoices" :key="p.id" :value="p.id">{{ p.label }}</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Tags</label>
            <TagEditor v-model="createForm.tags" :disabled="busy" />
          </div>
          <div v-if="createError" class="ht-error">{{ createError }}</div>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn" @click="createOpen = false">Cancel</button>
          <button type="submit" class="btn btn-primary" :disabled="busy || !createForm.name.trim()">Create</button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import api from '@/api/client'
import TagChips from '@/components/common/TagChips.vue'
import TagEditor from '@/components/common/TagEditor.vue'
import { matchesSelector, parseSelector, type Tags } from '@/components/common/tags'

interface Group { id: string; name: string; description?: string; parent_id: string | null; tags?: Tags }
interface Viewer {
  id: string; host_group_id: string | null; tag_selector: string | null; user_id: string | null; user_group_id: string | null
}

const groups = ref<Group[]>([])
const viewers = ref<Viewer[]>([])
const hosts = ref<any[]>([])
const users = ref<any[]>([])
const userGroups = ref<any[]>([])
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const selectedId = ref<string | null>(null)
const collapsed = reactive(new Set<string>())
const filter = ref('')
const parentDraft = ref('')
const addKind = ref<'user' | 'group'>('user')
const addId = ref('')
const createOpen = ref(false)
const createError = ref('')
const createForm = reactive<{ name: string; parent_id: string; tags: Tags }>({ name: '', parent_id: '', tags: {} })
const tagsDraft = ref<Tags>({})
const tagSel = ref('')
const tagKind = ref<'user' | 'group'>('group')
const tagWho = ref('')

const byId = computed(() => new Map(groups.value.map(g => [g.id, g])))
const kids = computed(() => {
  const m = new Map<string, Group[]>()
  for (const g of groups.value) {
    // A parent that no longer exists is shown at the top level rather than lost.
    const p = g.parent_id && byId.value.has(g.parent_id) ? g.parent_id : ''
    if (!m.has(p)) m.set(p, [])
    m.get(p)!.push(g)
  }
  for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
  return m
})

function descendantsOf(id: string): Set<string> {
  const out = new Set<string>()
  const stack = [id]
  while (stack.length) {
    const cur = stack.pop()!
    if (out.has(cur)) continue
    out.add(cur)
    for (const k of kids.value.get(cur) || []) stack.push(k.id)
  }
  return out
}

/** While filtering: the groups whose name matches, plus their ancestors so each keeps its place. */
const kept = computed(() => {
  const q = filter.value.trim().toLowerCase()
  if (!q) return null
  const out = new Set<string>()
  for (const g of groups.value) {
    if (!g.name.toLowerCase().includes(q)) continue
    let cur: Group | undefined = g
    while (cur && !out.has(cur.id)) { out.add(cur.id); cur = cur.parent_id ? byId.value.get(cur.parent_id) : undefined }
  }
  return out
})
const nested = computed(() => groups.value.some(g => g.parent_id && byId.value.has(g.parent_id)))
const isExpanded = (id: string) => !!kept.value || !collapsed.has(id)

/** Depth-first rows; a collapsed node hides its subtree, except while filtering. Cycle-safe. */
const visibleRows = computed(() => {
  const rows: { g: Group; depth: number; hasKids: boolean }[] = []
  const seen = new Set<string>()
  const walk = (parent: string, depth: number) => {
    for (const g of kids.value.get(parent) || []) {
      if (seen.has(g.id) || (kept.value && !kept.value.has(g.id))) continue
      seen.add(g.id)
      const hasKids = (kids.value.get(g.id) || []).some(k => !kept.value || kept.value.has(k.id))
      rows.push({ g, depth, hasKids })
      if (hasKids && isExpanded(g.id)) walk(g.id, depth + 1)
    }
  }
  walk('', 0)
  return rows
})

function pathLabel(g: Group): string {
  const parts: string[] = []
  const seen = new Set<string>()
  let cur: Group | undefined = g
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id)
    parts.unshift(cur.name)
    cur = cur.parent_id ? byId.value.get(cur.parent_id) : undefined
  }
  return parts.join(' / ')
}
const allChoices = computed(() => groups.value.map(g => ({ id: g.id, label: pathLabel(g) })).sort((a, b) => a.label.localeCompare(b.label)))

const selected = computed(() => (selectedId.value ? byId.value.get(selectedId.value) ?? null : null))
// A group cannot move under itself or anything below it — the server refuses it too.
const parentChoices = computed(() => {
  if (!selected.value) return []
  const blocked = descendantsOf(selected.value.id)
  return allChoices.value.filter(c => !blocked.has(c.id))
})
watch(selected, (g) => { parentDraft.value = g?.parent_id || ''; addId.value = ''; tagsDraft.value = { ...(g?.tags || {}) } })

const groupNames = computed(() => Object.fromEntries(groups.value.map(g => [g.id, g.name])))
const tagTitle = (g: Group) => Object.entries(g.tags || {}).map(([k, v]) => `${k}=${v}`).join(', ')
const sameTags = (a: Tags, b: Tags) => {
  const ka = Object.keys(a), kb = Object.keys(b)
  return ka.length === kb.length && ka.every(k => a[k] === b[k])
}
const tagsDirty = computed(() => !!selected.value && !sameTags(tagsDraft.value, selected.value.tags || {}))
/** What the selected group inherits from its ancestors — nearest ancestor wins (same rule as the server). */
const inheritedTags = computed(() => {
  const tags: Tags = {}
  const sources: Record<string, string> = {}
  const seen = new Set<string>()
  let cur = selected.value?.parent_id ? byId.value.get(selected.value.parent_id) : undefined
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id)
    for (const [k, v] of Object.entries(cur.tags || {})) if (!(k in tags)) { tags[k] = v; sources[k] = cur.id }
    cur = cur.parent_id ? byId.value.get(cur.parent_id) : undefined
  }
  return { tags, sources }
})
const tagViewers = computed(() => viewers.value.filter(v => !!v.tag_selector))
const tagSelParsed = computed(() => parseSelector(tagSel.value))
const selectorTags = (sel: string): Tags => Object.fromEntries(sel.split(',').filter(Boolean).map(p => {
  const i = p.indexOf('=')
  return [p.slice(0, i), p.slice(i + 1)]
}))
const matchingHosts = (sel: string) => (sel ? hosts.value.filter(h => matchesSelector(sel, h.effective_tags || {})).length : 0)
const principalChoices = (kind: 'user' | 'group') => (kind === 'user'
  ? users.value.map(u => ({ id: u.id, label: u.display_name ? `${u.username} — ${u.display_name}` : u.username }))
  : userGroups.value.map(g => ({ id: g.id, label: g.name }))).sort((a, b) => a.label.localeCompare(b.label))
watch(tagKind, () => { tagWho.value = '' })

const directHosts = (gid: string) => hosts.value.filter(h => (h.group_ids || []).includes(gid)).length
function subtreeHosts(gid: string): number {
  const all = descendantsOf(gid)
  return hosts.value.filter(h => (h.group_ids || []).some((x: string) => all.has(x))).length
}
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
function hostsLine(gid: string): string {
  const own = directHosts(gid), all = subtreeHosts(gid)
  return (kids.value.get(gid) || []).length ? `${plural(own, 'host')} in this group, ${all} with its subgroups` : plural(own, 'host')
}
const tagCount = (g: Group) => Object.keys(g.tags || {}).length
const viewersOf = (gid: string) => viewers.value.filter(v => v.host_group_id === gid)
const userName = (id: string | null) => users.value.find(u => u.id === id)?.username || id || '—'
const groupName = (id: string | null) => userGroups.value.find(g => g.id === id)?.name || id || '—'

const inheritedViewers = computed(() => {
  if (!selected.value) return []
  const out: string[] = []
  const seen = new Set<string>([selected.value.id])
  let cur = selected.value.parent_id ? byId.value.get(selected.value.parent_id) : undefined
  while (cur && !seen.has(cur.id)) {
    seen.add(cur.id)
    for (const v of viewersOf(cur.id)) out.push(`${v.user_id ? userName(v.user_id) : groupName(v.user_group_id)} (${cur.name})`)
    cur = cur.parent_id ? byId.value.get(cur.parent_id) : undefined
  }
  return out
})

const addChoices = computed(() => {
  const gid = selectedId.value
  const existing = new Set(viewersOf(gid || '').map(v => (addKind.value === 'user' ? v.user_id : v.user_group_id)))
  const list = addKind.value === 'user'
    ? users.value.map(u => ({ id: u.id, label: u.display_name ? `${u.username} — ${u.display_name}` : u.username }))
    : userGroups.value.map(g => ({ id: g.id, label: g.name }))
  return list.filter(o => !existing.has(o.id)).sort((a, b) => a.label.localeCompare(b.label))
})
watch(addKind, () => { addId.value = '' })

function toggle(id: string) { collapsed.has(id) ? collapsed.delete(id) : collapsed.add(id) }
const detail = (e: any, fallback: string) => {
  const d = e?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [g, v, h, u, ug] = await Promise.all([
      api.get('/host-groups'),
      api.get('/authorizations/host-group-viewers'),
      api.get('/hosts').catch(() => ({ data: [] })),
      api.get('/users').catch(() => ({ data: [] })),
      api.get('/users/groups').catch(() => ({ data: [] })),
    ])
    groups.value = g.data || []
    viewers.value = v.data || []
    hosts.value = h.data || []
    users.value = u.data || []
    userGroups.value = ug.data || []
    if (!selectedId.value || !byId.value.has(selectedId.value)) selectedId.value = (kids.value.get('') || [])[0]?.id ?? null
  } catch (e: any) {
    error.value = detail(e, 'Could not load the host tree.')
  } finally {
    loading.value = false
  }
}

async function run(fn: () => Promise<unknown>, fallback: string) {
  busy.value = true
  error.value = ''
  try { await fn(); await load() } catch (e: any) { error.value = detail(e, fallback) } finally { busy.value = false }
}

const saveParent = () => selected.value && run(
  () => api.put(`/host-groups/${selected.value!.id}`, { parent_id: parentDraft.value || null }), 'Move failed.')

function removeGroup(g: Group) {
  if (!confirm(`Delete host group "${g.name}"? Hosts stay, but lose this group.`)) return
  run(async () => { await api.delete(`/host-groups/${g.id}`); selectedId.value = null }, 'Delete failed.')
}

const addViewer = () => selected.value && addId.value && run(() => api.post('/authorizations/host-group-viewers', {
  host_group_id: selected.value!.id,
  user_ids: addKind.value === 'user' ? [addId.value] : [],
  user_group_ids: addKind.value === 'group' ? [addId.value] : [],
}), 'Could not add the viewer.')

const saveTags = () => selected.value && run(
  () => api.put(`/host-groups/${selected.value!.id}`, { tags: tagsDraft.value }), 'Could not save the tags.')

const addTagViewer = () => tagWho.value && !tagSelParsed.value.error && run(async () => {
  await api.post('/authorizations/host-group-viewers', {
    tag_selector: tagSelParsed.value.canonical,
    user_ids: tagKind.value === 'user' ? [tagWho.value] : [],
    user_group_ids: tagKind.value === 'group' ? [tagWho.value] : [],
  })
  tagSel.value = ''
  tagWho.value = ''
}, 'Could not add the viewer.')

const removeViewer = (v: Viewer) => run(() => api.delete(`/authorizations/host-group-viewers/${v.id}`), 'Could not remove the viewer.')

function openCreate(parentId: string | null) {
  createForm.name = ''
  createForm.parent_id = parentId || ''
  createForm.tags = {}
  createError.value = ''
  createOpen.value = true
}
async function createGroup() {
  busy.value = true
  createError.value = ''
  try {
    const r = await api.post('/host-groups', {
      name: createForm.name.trim(), parent_id: createForm.parent_id || null, tags: createForm.tags,
    })
    createOpen.value = false
    if (createForm.parent_id) collapsed.delete(createForm.parent_id)
    await load()
    selectedId.value = r.data?.id ?? selectedId.value
  } catch (e: any) {
    createError.value = detail(e, 'Create failed.')
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.ht-intro { margin: -12px 0 18px; max-width: 78ch; color: var(--muted); font-size: 13.5px; line-height: 1.5; }
.ht { display: grid; grid-template-columns: minmax(360px, 1fr) minmax(360px, 1.15fr); gap: 16px; align-items: start; }
@media (max-width: 1080px) { .ht { grid-template-columns: minmax(0, 1fr); } }
.ht-bar { display: flex; gap: 8px; padding: 12px 16px; border-bottom: 1px solid var(--border); }
.ht-bar .btn { flex: none; }
.ht-error { color: var(--danger); font-size: 13px; }
.ht-banner { margin-bottom: 12px; }
/* Header and rows share one grid, so the counts line up whatever the nesting. */
.ht-cols { display: grid; grid-template-columns: minmax(0, 1fr) 48px 60px 48px; gap: 8px; align-items: center; padding: 0 16px; }
.ht-head { height: 34px; font-size: 12px; font-weight: 500; color: var(--muted); border-bottom: 1px solid var(--border); }
.ht-head span:not(:first-child) { text-align: right; }
.ht-list { list-style: none; margin: 0; padding: 0; max-height: 70vh; overflow: auto; }
.ht-list li + li .ht-row { border-top: 1px solid var(--border); }
.ht-row { height: 42px; cursor: pointer; font-size: 13.5px; }
.ht-row:hover { background: var(--hover); }
.ht-row.on { background: var(--hover); box-shadow: inset 3px 0 0 var(--primary); }
.ht-row.on .ht-name { font-weight: 600; }
.ht-row.on .ht-folder { color: var(--link); }
.ht-cell { display: flex; align-items: center; gap: 8px; min-width: 0; }
.ht-twisty { flex: 0 0 20px; width: 20px; height: 20px; display: inline-flex; align-items: center; justify-content: center; padding: 0; background: none; border: 0; border-radius: 4px; color: var(--muted); cursor: pointer; }
.ht-twisty svg { transition: transform .15s ease; }
.ht-twisty svg.open { transform: rotate(90deg); }
@media (prefers-reduced-motion: reduce) { .ht-twisty svg { transition: none; } }
.ht-folder { flex: none; color: var(--faint); }
.ht-name { min-width: 0; padding: 0; background: none; border: 0; font: inherit; color: var(--text); text-align: left; cursor: pointer; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ht-name:focus-visible, .ht-twisty:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; border-radius: 4px; }
.ht-num { text-align: right; font-variant-numeric: tabular-nums; color: var(--text); }
.ht-num.zero { color: var(--faint); }
.ht-dhead { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding: 13px 16px; border-bottom: 1px solid var(--border); }
.ht-dtitle { min-width: 0; }
.ht-dtitle .ct { overflow-wrap: anywhere; }
.ht-sub { margin-top: 3px; font-size: 12.5px; line-height: 1.45; color: var(--muted); }
.ht-inline { display: flex; gap: 8px; align-items: center; }
.ht-inline > .btn { flex: none; }
.ht-inline > .input { min-width: 0; }
.ht-kind { flex: 0 0 130px; width: 130px; }
.ht-add { margin-top: 12px; }
@media (max-width: 720px) { .ht-add { flex-wrap: wrap; } }
.ht-section { font-weight: 600; font-size: 13.5px; margin: 20px 0 6px; padding-top: 18px; border-top: 1px solid var(--border); }
.ht-note { margin: 0 0 10px; font-size: 12.5px; color: var(--muted); }
.ht-none { padding: 4px 0; }
.ht-right { text-align: right; }
.ht-tagviewers { grid-column: 1 / -1; }
.ht-inherited { margin-top: 8px; line-height: 1.8; }
.ht-error-inline { color: var(--danger); }
</style>
