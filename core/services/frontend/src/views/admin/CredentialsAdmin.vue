<template>
  <div class="stack">
    <!-- Credentials card, beside the host groups its accounts are used in -->
    <div :class="{ 'with-groups': hostGroups.length && navShown }">
    <HostGroupNav v-if="hostGroups.length && navShown" v-model="group" :groups="hostGroups" :items="credItems"
      all-label="All credentials" none-label="No host group" @hide="setNav(false)" />
    <section class="card cr-list">
      <div class="ch">
        <h2 class="ct">Credentials <span class="cnt">{{ shownCreds.length }}</span></h2>
        <button v-if="hostGroups.length && !navShown" class="btn sm" type="button" @click="setNav(true)">Host groups</button>
        <button class="btn p sm" type="button" @click="openCreateCred">+ Credential</button>
      </div>
      <div class="tw">
        <table class="t">
          <thead>
            <tr><th>Name / username</th><th>Type</th><th>Strength</th><th>Scope</th><th>Flags</th><th>Hosts</th><th class="r"><span class="vh">Actions</span></th></tr>
          </thead>
          <tbody>
            <tr v-for="c in shownCreds" :key="c.id" :class="{ sel: activeCredId === c.id }">
              <td><span class="nm">{{ c.name || '—' }}</span><div class="muted cr-user">{{ c.username }}</div></td>
              <td><span class="tag">{{ c.secret_type }}</span></td>
              <td>
                <span v-if="c.strength_score != null" class="badge" :class="strengthClass(c.strength_score)">{{ strengthLabel(c.strength_score) }}</span>
                <span class="muted" v-else>—</span>
              </td>
              <td class="muted">{{ c.credential_scope }}</td>
              <td>
                <span class="row" style="gap:4px">
                  <span v-if="c.is_default" class="b ok">Default</span>
                  <span v-if="c.is_push_account" class="b warn" title="Push account for its linked hosts">Push</span>
                  <span v-if="c.is_sudo" class="b info" title="May escalate via sudo">sudo</span>
                  <span class="muted" v-if="!c.is_default && !c.is_push_account && !c.is_sudo">—</span>
                </span>
              </td>
              <td>
                <span v-if="c.host_ids?.length" class="tag">{{ c.host_ids.length }} host{{ c.host_ids.length > 1 ? 's' : '' }}</span>
                <span class="muted" v-else>—</span>
              </td>
              <td class="r">
                <span class="acts" style="justify-content:flex-end;flex-wrap:nowrap;gap:6px">
                  <button class="btn sm" type="button" @click="openReveal(c)"><svg class="icon-inline" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg> View</button>
                  <button class="btn sm" type="button" @click="openRotation(c)">↻ Rotate</button>
                  <button class="btn sm" type="button" @click="openEditCred(c)">✎ Edit</button>
                  <button class="btn sm d" type="button" @click="removeCred(c)">Delete</button>
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="empty-state" v-if="!credentials.length && !loading"><b>No credentials yet</b>Add a credential to broker access to hosts.</div>
      <div class="empty-state" v-else-if="!shownCreds.length && !loading"><b>No credentials in this group</b>None of its hosts has an account yet.</div>
      <div class="empty-state" v-if="loading">Loading…</div>
    </section>
    </div>

    <!-- Templates card -->
    <section class="card">
      <div class="ch">
        <h2 class="ct">Credential templates <span class="cnt">{{ templates.length }}</span></h2>
        <button class="btn p sm" type="button" @click="openCreateTemplate">+ Template</button>
      </div>
      <div class="tw">
        <table class="t">
          <thead>
            <tr><th>Name</th><th>Type</th><th>Secret</th><th>Default username</th><th>Push</th><th>Rotation (days)</th><th>Description</th><th class="r"><span class="vh">Actions</span></th></tr>
          </thead>
          <tbody>
            <tr v-for="t in templates" :key="t.id" :class="{ sel: activeTemplateId === t.id }">
              <td><span class="nm">{{ t.name }}</span></td>
              <td><span class="tag">{{ t.secret_type }}</span></td>
              <td>
                <span v-if="t.has_secret" class="b ok">Stored</span>
                <span class="muted" v-else>—</span>
              </td>
              <td class="muted">{{ t.default_username || '—' }}</td>
              <td>
                <span v-if="t.push_enabled" class="b ok">Enabled</span>
                <span class="muted" v-else>—</span>
              </td>
              <td class="muted">{{ t.rotation_days ?? '—' }}</td>
              <td class="muted">{{ t.description || '—' }}</td>
              <td class="r">
                <span class="acts" style="justify-content:flex-end;flex-wrap:nowrap;gap:6px">
                  <button class="btn sm" type="button" @click="openEditTemplate(t)">✎ Edit</button>
                  <button class="btn sm d" type="button" @click="removeTemplate(t)">Delete</button>
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="empty-state" v-if="!templates.length && !loadingTemplates"><b>No credential templates yet</b></div>
      <div class="empty-state" v-if="loadingTemplates">Loading…</div>
    </section>

    <!-- ── Credential panel ──────────────────────────────────────────────── -->
    <SlidePanel
      v-model="showCredPanel"
      :title="editingCred ? 'Edit Credential' : 'Add Credential'"
      :subtitle="editingCred ? (editingCred.name || editingCred.username) : undefined"
      :width="460"
      @close="closeCredPanel"
    >
      <div class="fp-form">
        <div class="fp-field">
          <label class="fp-label">Name</label>
          <input v-model="credForm.name" class="fp-input" placeholder="e.g. prod-db-svc" />
        </div>
        <div class="fp-field">
          <label class="fp-label">Username</label>
          <input v-model="credForm.username" class="fp-input" placeholder="e.g. svc_db" />
        </div>
        <div class="fp-field">
          <label class="fp-label">Template <span class="fp-opt">(optional)</span></label>
          <select v-model="credForm.template_id" class="fp-input">
            <option value="">— No Template —</option>
            <option v-for="t in templates" :key="t.id" :value="t.id">{{ t.name }}</option>
          </select>
        </div>

        <div class="fp-section-head">Secret</div>
        <div class="fp-field">
          <div class="fp-toggle-group">
            <button :class="['fp-toggle', credForm.secret_type === 'password' && 'active']" @click="credForm.secret_type = 'password'">Password</button>
            <button :class="['fp-toggle', credForm.secret_type === 'ssh_key' && 'active']" @click="credForm.secret_type = 'ssh_key'">SSH Key</button>
            <button :class="['fp-toggle', credForm.secret_type === 'vault_path' && 'active']" @click="credForm.secret_type = 'vault_path'">Vault</button>
          </div>
        </div>
        <div v-if="credForm.secret_type === 'password'" class="fp-field">
          <label class="fp-label">Password</label>
          <input v-model="credForm.password" type="password" class="fp-input" placeholder="••••••••" autocomplete="new-password" />
        </div>
        <template v-else-if="credForm.secret_type === 'ssh_key'">
          <div class="fp-field">
            <label class="fp-label">Private Key</label>
            <textarea v-model="credForm.private_key" class="fp-input fp-textarea" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
          </div>
          <div class="fp-field">
            <label class="fp-label">Passphrase <span class="fp-opt">(optional)</span></label>
            <input v-model="credForm.passphrase" type="password" class="fp-input" placeholder="••••••••" />
          </div>
        </template>
        <div v-else class="fp-field">
          <label class="fp-label">Vault Path</label>
          <input v-model="credForm.vault_path" class="fp-input" placeholder="secret/data/prod/db" />
        </div>
        <div class="fp-hint">
          <span v-if="editingCred">Leave blank to keep the current secret unchanged.</span>
          <span v-else-if="seedTemplate">Leave blank to copy the secret from template <strong>{{ seedTemplate.name }}</strong>. It is re-encrypted under this account's own key.</span>
          <span v-else>Secret is write-only and stored encrypted.</span>
        </div>

        <div class="fp-section-head">Linked Hosts</div>
        <div class="fp-field">
          <AsyncPicker v-model="credForm.hosts" :search-fn="searchHosts" :multiple="true" placeholder="Search and select hosts…" />
        </div>

        <div class="fp-section-head">Options</div>
        <div class="fp-field">
          <label class="fp-label">Scope</label>
          <div class="fp-toggle-group">
            <button :class="['fp-toggle', credForm.credential_scope === 'host' && 'active']" @click="credForm.credential_scope = 'host'">Host</button>
            <button :class="['fp-toggle', credForm.credential_scope === 'template' && 'active']" @click="credForm.credential_scope = 'template'">Template</button>
          </div>
        </div>
        <div class="fp-field">
          <label class="fp-checkbox">
            <input type="checkbox" v-model="credForm.is_default" />
            <span class="fp-checkbox-label">Default credential for its scope</span>
          </label>
        </div>
        <div class="fp-field">
          <label class="fp-checkbox">
            <input type="checkbox" v-model="credForm.is_sudo" />
            <span class="fp-checkbox-label">Sudo enabled <span class="text-muted-normal">— may escalate (runs privileged commands via sudo)</span></span>
          </label>
        </div>
        <div class="fp-field">
          <label class="fp-checkbox">
            <input type="checkbox" v-model="credForm.is_push_account" />
            <span class="fp-checkbox-label">Push account <span class="text-muted-normal">— use this account to create/manage users on its linked hosts</span></span>
          </label>
        </div>
        <div v-if="credForm.is_push_account && !credForm.is_sudo && credForm.username !== 'root'" style="font-size:11px;color:var(--warn,#d29922);margin:-4px 0 8px">
          ⚠ A non-root push account should also have <b>Sudo enabled</b>, otherwise account creation will fail with “Permission denied”.
        </div>

        <div v-if="credError" class="fp-error">{{ credError }}</div>
      </div>

      <template #footer>
        <button class="btn" @click="closeCredPanel">Cancel</button>
        <button class="btn btn-primary" @click="saveCred" :disabled="savingCred">{{ savingCred ? 'Saving…' : (editingCred ? 'Save' : 'Create') }}</button>
      </template>
    </SlidePanel>

    <!-- ── Template panel ───────────────────────────────────────────────── -->
    <SlidePanel
      v-model="showTemplatePanel"
      :title="editingTemplate ? 'Edit Template' : 'Add Credential Template'"
      :subtitle="editingTemplate?.name"
      :width="420"
      @close="closeTemplatePanel"
    >
      <div class="fp-form">
        <div class="fp-field">
          <label class="fp-label">Name</label>
          <input v-model="templateForm.name" class="fp-input" placeholder="e.g. linux-service-account" />
        </div>
        <div class="fp-field">
          <label class="fp-label">Secret Type</label>
          <div class="fp-toggle-group">
            <button :class="['fp-toggle', templateForm.secret_type === 'password' && 'active']" @click="templateForm.secret_type = 'password'">Password</button>
            <button :class="['fp-toggle', templateForm.secret_type === 'ssh_key' && 'active']" @click="templateForm.secret_type = 'ssh_key'">SSH Key</button>
            <button :class="['fp-toggle', templateForm.secret_type === 'vault_path' && 'active']" @click="templateForm.secret_type = 'vault_path'">Vault</button>
          </div>
        </div>
        <div class="fp-field">
          <label class="fp-label">Description</label>
          <input v-model="templateForm.description" class="fp-input" placeholder="Optional description" />
        </div>
        <div class="fp-field">
          <label class="fp-label">Default Username</label>
          <input v-model="templateForm.default_username" class="fp-input" placeholder="e.g. svc_default" />
        </div>

        <div class="fp-section-head">Secret <span class="fp-opt">(optional)</span></div>
        <div v-if="templateForm.secret_type === 'password'" class="fp-field">
          <label class="fp-label">Password</label>
          <input v-model="templateForm.password" type="password" class="fp-input" placeholder="••••••••" autocomplete="new-password" />
        </div>
        <template v-else-if="templateForm.secret_type === 'ssh_key'">
          <div class="fp-field">
            <label class="fp-label">Private Key</label>
            <textarea v-model="templateForm.private_key" class="fp-input fp-textarea" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
          </div>
          <div class="fp-field">
            <label class="fp-label">Passphrase <span class="fp-opt">(optional)</span></label>
            <input v-model="templateForm.passphrase" type="password" class="fp-input" placeholder="••••••••" />
          </div>
        </template>
        <div v-else class="fp-field">
          <label class="fp-label">Vault Path</label>
          <input v-model="templateForm.vault_path" class="fp-input" placeholder="secret/data/prod/db" />
        </div>
        <div class="fp-hint">
          <span v-if="editingTemplate && editingTemplate.has_secret">A secret is stored. Leave blank to keep it unchanged.</span>
          <span v-else>Seed material — creating an account from this template copies the secret into that account and re-encrypts it under the account's own key. Leave blank for a defaults-only template.</span>
        </div>
        <div class="fp-field">
          <label class="fp-checkbox">
            <input type="checkbox" v-model="templateForm.push_enabled" />
            <span class="fp-checkbox-label">Account push enabled</span>
          </label>
        </div>
        <div class="fp-field">
          <label class="fp-label">Rotation (days) <span class="fp-opt">(optional)</span></label>
          <input v-model.number="templateForm.rotation_days" type="number" min="1" class="fp-input" placeholder="e.g. 90" />
        </div>
        <div v-if="templateError" class="fp-error">{{ templateError }}</div>
      </div>
      <template #footer>
        <button class="btn" @click="closeTemplatePanel">Cancel</button>
        <button class="btn btn-primary" @click="saveTemplate" :disabled="savingTemplate">{{ savingTemplate ? 'Saving…' : (editingTemplate ? 'Save' : 'Create') }}</button>
      </template>
    </SlidePanel>

    <!-- ── Reveal Secret modal (MFA-gated, Feature 6) ─────────────────────── -->
    <div v-if="reveal.visible" class="modal-overlay" style="z-index:520" @click.self="closeReveal">
      <div class="modal" style="width:min(440px,94vw)">
        <div class="modal-header">View Secret — {{ reveal.cred?.name || reveal.cred?.username }}<button class="btn btn-sm btn-icon" @click="closeReveal">✕</button></div>
        <div class="modal-body">
          <!-- Step 1: MFA code (MFA is mandatory to reveal — see reveal.error if not enabled) -->
          <div v-if="reveal.needCode && !reveal.secret">
            <p v-if="reveal.mfaMethod === 'email'" style="font-size:13px;color:var(--text2);margin:0 0 10px">
              Enter the 6-digit code emailed to you.
              <button class="btn btn-sm" style="margin-left:6px" :disabled="reveal.busy" @click="sendRevealCode">{{ reveal.codeSent ? 'Resend' : 'Send code' }}</button>
            </p>
            <p v-else style="font-size:13px;color:var(--text2);margin:0 0 10px">Enter your 6-digit authenticator code to reveal this secret.</p>
            <input v-model="reveal.code" class="fp-input" inputmode="numeric" maxlength="6" placeholder="123456" style="text-align:center;letter-spacing:6px;font-size:18px" @keyup.enter="doReveal" />
          </div>
          <div class="u-c-text2_fs-13" v-else-if="!reveal.secret && !reveal.error">Revealing…</div>

          <!-- Step 2: revealed secret -->
          <div v-if="reveal.secret">
            <div v-for="(val, key) in reveal.secret" :key="key" class="reveal-row">
              <div class="reveal-key">{{ key }}</div>
              <code class="reveal-val" :class="{ blurred: reveal.blurred }" @click="reveal.blurred = false">{{ val }}</code>
            </div>
            <div style="font-size:11px;color:var(--text2);margin-top:8px">
              Auto-clears in {{ reveal.countdown }}s. Click a value to unblur.
            </div>
          </div>

          <div v-if="reveal.error" class="fp-error">{{ reveal.error }}</div>
        </div>
        <div class="modal-footer">
          <button class="btn" @click="closeReveal">Close</button>
          <button v-if="reveal.needCode && !reveal.secret" class="btn btn-primary" :disabled="reveal.busy || reveal.code.length < 6" @click="doReveal">{{ reveal.busy ? 'Verifying…' : 'Reveal' }}</button>
        </div>
      </div>
    </div>

    <!-- ── Rotation panel (Feature 10) ────────────────────────────────────── -->
    <SlidePanel
      v-model="showRotationPanel"
      title="Rotation"
      :subtitle="rotation.cred ? (rotation.cred.name || rotation.cred.username) : undefined"
      :width="420"
      @close="closeRotation"
    >
      <div class="fp-form">
        <div class="fp-section-head">Policy</div>
        <div class="fp-field">
          <label class="fp-label">Rotate every (days)</label>
          <input v-model.number="rotation.form.rotation_days" type="number" min="1" class="fp-input" />
        </div>
        <div class="fp-field">
          <label class="fp-label">Mode</label>
          <div class="fp-toggle-group">
            <button :class="['fp-toggle', rotation.form.rotation_mode === 'auto' && 'active']" @click="rotation.form.rotation_mode = 'auto'">Auto</button>
            <button :class="['fp-toggle', rotation.form.rotation_mode === 'manual' && 'active']" @click="rotation.form.rotation_mode = 'manual'">Manual</button>
          </div>
        </div>
        <div class="fp-field">
          <label class="fp-checkbox">
            <input type="checkbox" v-model="rotation.form.enabled" />
            <span class="fp-checkbox-label">Policy enabled</span>
          </label>
        </div>
        <div class="fp-field" style="flex-direction:row;gap:16px">
          <div><div class="fp-label">Last rotated</div><div class="text-sm">{{ fmtDate(rotation.policy?.last_rotated_at) }}</div></div>
          <div><div class="fp-label">Next due</div><div class="text-sm">{{ fmtDate(rotation.policy?.next_rotation_due) }}</div></div>
        </div>
        <button class="btn btn-sm" :disabled="rotation.savingPolicy" @click="saveRotationPolicy">{{ rotation.savingPolicy ? 'Saving…' : 'Save Policy' }}</button>

        <div class="fp-section-head" style="margin-top:14px">Manual Rotation</div>
        <p style="font-size:12px;color:var(--text2);margin:0">Generates a new secret on the target hosts via an Account/Rotate job and archives the old one.</p>
        <button class="btn btn-sm btn-primary" :disabled="rotation.rotating" @click="doRotate">{{ rotation.rotating ? 'Dispatching…' : '↻ Rotate Now' }}</button>

        <div class="fp-section-head" style="margin-top:14px">History (last 5)</div>
        <div v-if="rotation.history.length" class="rot-history">
          <div v-for="h in rotation.history.slice(0,5)" :key="h.id" class="rot-history-row">
            <span>{{ fmtDate(h.rotated_at) }}</span>
            <span class="text-muted">{{ h.rotated_by ? 'by user' : 'system' }}</span>
          </div>
        </div>
        <div class="text-muted-sm" v-else>No rotations recorded yet.</div>

        <div v-if="rotation.error" class="fp-error">{{ rotation.error }}</div>
      </div>
      <template #footer>
        <button class="btn" @click="closeRotation">Close</button>
      </template>
    </SlidePanel>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import AsyncPicker, { type PickerItem } from '@/components/common/AsyncPicker.vue'
import HostGroupNav from '@/components/common/HostGroupNav.vue'
import SlidePanel from '@/components/common/SlidePanel.vue'
import api from '@/api/client'
import { groupMatcher, readNavShown, saveNavShown, type HostGroup } from '@/composables/hostGroups'
import { useConfirm } from '@/composables/useConfirm'

const { confirm } = useConfirm()

const credentials = ref<any[]>([])
const templates = ref<any[]>([])
const hosts = ref<any[]>([])
const loading = ref(false)

// Host group panel: a credential is in the groups of the hosts it is linked to.
const hostGroups = ref<HostGroup[]>([])
const group = ref('')
const navShown = ref(readNavShown())
function setNav(on: boolean) { navShown.value = on; saveNavShown(on); if (!on) group.value = '' }
const credGroups = computed(() => {
  const byHost = new Map<string, string[]>(hosts.value.map(h => [h.id, h.group_ids || []]))
  return new Map<string, string[]>(credentials.value.map(c => [c.id, (c.host_ids || []).flatMap((id: string) => byHost.get(id) || [])]))
})
const credItems = computed(() => [...credGroups.value.values()])
const shownCreds = computed(() => {
  if (!group.value) return credentials.value
  const inGroup = groupMatcher(hostGroups.value, group.value)
  return credentials.value.filter(c => inGroup(credGroups.value.get(c.id) || []))
})
const loadingTemplates = ref(false)

const templateById = computed(() => new Map(templates.value.map(t => [t.id, t])))
function templateName(id: string | null) {
  if (!id) return '—'
  return templateById.value.get(id)?.name ?? id
}

async function loadCredentials() {
  loading.value = true
  try { const { data } = await api.get('/credentials'); credentials.value = data }
  finally { loading.value = false }
}
async function loadTemplates() {
  loadingTemplates.value = true
  try { const { data } = await api.get('/credential-templates'); templates.value = data }
  finally { loadingTemplates.value = false }
}
async function loadHosts() {
  try { const { data } = await api.get('/hosts'); hosts.value = data } catch {}
  try { const { data } = await api.get('/host-groups'); hostGroups.value = data || [] } catch { /* no groups to show */ }
}

// ── Credential panel ───────────────────────────────────────────────────────
const showCredPanel = ref(false)
const editingCred = ref<any>(null)
const activeCredId = ref<string | null>(null)
const credForm = reactive({
  name: '', username: '', template_id: '', secret_type: 'password',
  password: '', private_key: '', passphrase: '', vault_path: '',
  credential_scope: 'host', is_default: false, is_sudo: false, is_push_account: false,
  hosts: [] as PickerItem[],
})
const credError = ref('')
const savingCred = ref(false)

function openCreateCred() {
  editingCred.value = null
  activeCredId.value = null
  Object.assign(credForm, {
    name: '', username: '', template_id: '', secret_type: 'password',
    password: '', private_key: '', passphrase: '', vault_path: '',
    credential_scope: 'host', is_default: false, is_sudo: false, is_push_account: false, hosts: [],
  })
  credError.value = ''
  showCredPanel.value = true
}

function openEditCred(c: any) {
  editingCred.value = c
  activeCredId.value = c.id
  const hostById = new Map(hosts.value.map(h => [h.id, h]))
  Object.assign(credForm, {
    name: c.name || '', username: c.username, template_id: c.template_id || '', secret_type: c.secret_type,
    password: '', private_key: '', passphrase: '', vault_path: '',
    credential_scope: c.credential_scope, is_default: c.is_default,
    is_sudo: !!c.is_sudo, is_push_account: !!c.is_push_account,
    hosts: (c.host_ids || []).map((id: string) => ({ id, label: hostById.get(id)?.name || id, sublabel: hostById.get(id)?.ip })),
  })
  credError.value = ''
  showCredPanel.value = true
}

function closeCredPanel() { showCredPanel.value = false; editingCred.value = null; activeCredId.value = null }

/** Pull whichever secret fields match `form.secret_type` into the API's dict shape.
 *  An empty result means "no secret supplied", which every write path reads as
 *  "leave the stored one alone" (credential PUT, template create and PUT alike). */
function secretFrom(form: { secret_type: string; password?: string; private_key?: string; passphrase?: string; vault_path?: string }): Record<string, any> {
  if (form.secret_type === 'password') {
    return form.password ? { password: form.password } : {}
  }
  if (form.secret_type === 'ssh_key') {
    if (!form.private_key) return {}
    const s: Record<string, any> = { private_key: form.private_key }
    if (form.passphrase) s.passphrase = form.passphrase
    return s
  }
  return form.vault_path ? { path: form.vault_path } : {}
}

const REQUIRED_SECRET_LABEL: Record<string, string> = {
  password: 'Password is required',
  ssh_key: 'Private key is required',
  vault_path: 'Vault path is required',
}

/** The template chosen for this account, if it carries a secret to seed from. */
const seedTemplate = computed(() =>
  templates.value.find((t: any) => t.id === credForm.template_id && t.has_secret) || null,
)

function buildSecret(isEdit: boolean): Record<string, any> | null {
  const secret = secretFrom(credForm)
  if (Object.keys(secret).length) return secret
  if (isEdit) return {}            // blank on edit = keep the stored secret
  // On create, blank is legitimate when an Account Template supplies the secret:
  // the backend copies it into this account and re-encrypts it under the account's
  // own key. Without this branch the form rejected exactly the flow templates exist for.
  if (seedTemplate.value) return {}
  credError.value = REQUIRED_SECRET_LABEL[credForm.secret_type] || 'A secret is required'
  return null
}

async function saveCred() {
  credError.value = ''
  const isEdit = !!editingCred.value
  const secret = buildSecret(isEdit)
  if (secret === null) return
  savingCred.value = true
  try {
    const payload = {
      name: credForm.name,
      template_id: credForm.template_id || null,
      username: credForm.username,
      secret_type: credForm.secret_type,
      secret,
      credential_scope: credForm.credential_scope,
      is_default: credForm.is_default,
      is_sudo: credForm.is_sudo,
      is_push_account: credForm.is_push_account,
      host_ids: credForm.hosts.map(h => h.id),
    }
    if (editingCred.value) {
      await api.put(`/credentials/${editingCred.value.id}`, payload)
    } else {
      await api.post('/credentials', payload)
    }
    closeCredPanel()
    loadCredentials()
  } catch (e: any) {
    credError.value = e?.response?.data?.detail || 'Failed to save credential'
  } finally {
    savingCred.value = false
  }
}

async function removeCred(c: any) {
  if (!await confirm(`Delete credential "${c.name || c.username}"?`, { title: 'Delete Credential', danger: true, confirmLabel: 'Delete' })) return
  try {
    await api.delete(`/credentials/${c.id}`)
    loadCredentials()
  } catch (e: any) {
    alert(e?.response?.data?.detail || 'Failed to delete credential')
  }
}

async function searchHosts(query: string): Promise<PickerItem[]> {
  const selected = new Set(credForm.hosts.map(h => h.id))
  const q = query.trim().toLowerCase()
  return hosts.value
    .filter(h => !selected.has(h.id))
    .filter(h => !q || h.name.toLowerCase().includes(q) || h.ip.includes(q))
    .slice(0, 20)
    .map(h => ({ id: h.id, label: h.name, sublabel: h.ip }))
}

// ── Template panel ─────────────────────────────────────────────────────────
const showTemplatePanel = ref(false)
const editingTemplate = ref<any>(null)
const activeTemplateId = ref<string | null>(null)
const templateForm = reactive({
  name: '', secret_type: 'password', description: '', default_username: '',
  password: '', private_key: '', passphrase: '', vault_path: '',
  push_enabled: false, rotation_days: null as number | null,
})
const templateError = ref('')
const savingTemplate = ref(false)

function openCreateTemplate() {
  editingTemplate.value = null
  activeTemplateId.value = null
  Object.assign(templateForm, { name: '', secret_type: 'password', description: '', default_username: '',
    password: '', private_key: '', passphrase: '', vault_path: '', push_enabled: false, rotation_days: null })
  templateError.value = ''
  showTemplatePanel.value = true
}

function openEditTemplate(t: any) {
  editingTemplate.value = t
  activeTemplateId.value = t.id
  Object.assign(templateForm, {
    // Secret fields stay blank: the API never returns a stored secret, and blank
    // means "keep it" on save. Prefilling would be a lie about what is stored.
    password: '', private_key: '', passphrase: '', vault_path: '',
    name: t.name, secret_type: t.secret_type, description: t.description || '',
    default_username: t.default_username || '', push_enabled: t.push_enabled, rotation_days: t.rotation_days,
  })
  templateError.value = ''
  showTemplatePanel.value = true
}

function closeTemplatePanel() { showTemplatePanel.value = false; editingTemplate.value = null; activeTemplateId.value = null }

async function saveTemplate() {
  savingTemplate.value = true
  templateError.value = ''
  try {
    const payload = {
      name: templateForm.name,
      secret_type: templateForm.secret_type,
      description: templateForm.description,
      default_username: templateForm.default_username,
      default_params: editingTemplate.value?.default_params || {},
      push_enabled: templateForm.push_enabled,
      rotation_days: templateForm.rotation_days || null,
      // {} means "leave the stored secret alone" — same contract as the credential PUT.
      secret: secretFrom(templateForm),
    }
    if (editingTemplate.value) {
      await api.put(`/credential-templates/${editingTemplate.value.id}`, payload)
    } else {
      await api.post('/credential-templates', payload)
    }
    closeTemplatePanel()
    loadTemplates()
  } catch (e: any) {
    templateError.value = e?.response?.data?.detail || 'Failed to save template'
  } finally {
    savingTemplate.value = false
  }
}

async function removeTemplate(t: any) {
  if (!await confirm(`Delete credential template "${t.name}"?`, { title: 'Delete Template', danger: true, confirmLabel: 'Delete' })) return
  try {
    await api.delete(`/credential-templates/${t.id}`)
    loadTemplates()
  } catch (e: any) {
    alert(e?.response?.data?.detail || 'Failed to delete template')
  }
}

// ── Password strength (Feature 9) ───────────────────────────────────────────
function strengthLabel(s: number): string {
  return ['Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'][s] ?? '—'
}
function strengthClass(s: number): string {
  return ['badge-red', 'badge-red', 'badge-yellow', 'badge-green', 'badge-blue'][s] ?? 'badge-gray'
}

function fmtDate(iso?: string | null): string {
  return iso ? new Date(iso).toLocaleString() : '—'
}

// ── Reveal secret (MFA-mandatory — see auth.py::mfa_verify) ─────────────────
const reveal = reactive<any>({
  visible: false, cred: null, needCode: false, mfaMethod: '', codeSent: false, code: '', secret: null,
  blurred: true, countdown: 30, busy: false, error: '', timer: null as any,
})
async function openReveal(c: any) {
  Object.assign(reveal, {
    visible: true, cred: c, needCode: false, mfaMethod: '', codeSent: false,
    code: '', secret: null, blurred: true, countdown: 30, busy: false, error: '',
  })
  let enabled = false
  try {
    const { data } = await api.get('/auth/mfa/status')
    enabled = !!data.enabled
    reveal.mfaMethod = data.method || ''
  } catch { /* treat as not enabled */ }
  if (!enabled) {
    reveal.error = 'Enable MFA in Security settings to reveal credentials.'
    return
  }
  reveal.needCode = true
  if (reveal.mfaMethod === 'email') await sendRevealCode()
}
async function sendRevealCode() {
  reveal.busy = true; reveal.error = ''
  try {
    await api.post('/auth/mfa/reveal/request-code')
    reveal.codeSent = true
  } catch (e: any) {
    reveal.error = e?.response?.data?.detail || 'Failed to send code'
  } finally {
    reveal.busy = false
  }
}
async function doReveal() {
  reveal.busy = true; reveal.error = ''
  try {
    // reveal token is bound to this specific credential + the current user
    const verify = await api.post('/auth/mfa/verify', { totp_code: reveal.code, credential_id: reveal.cred.id })
    const token = verify.data.reveal_token
    const { data } = await api.get(`/credentials/${reveal.cred.id}/reveal`, { headers: { 'X-Reveal-Token': token } })
    reveal.secret = data.secret
    reveal.blurred = true
    reveal.countdown = 30
    if (reveal.timer) clearInterval(reveal.timer)
    reveal.timer = setInterval(() => {
      reveal.countdown -= 1
      if (reveal.countdown <= 0) { reveal.secret = null; reveal.blurred = true; clearInterval(reveal.timer); reveal.timer = null }
    }, 1000)
  } catch (e: any) {
    reveal.error = e?.response?.data?.detail || 'Failed to reveal secret'
  } finally {
    reveal.busy = false
  }
}
function closeReveal() {
  if (reveal.timer) clearInterval(reveal.timer)
  Object.assign(reveal, { visible: false, cred: null, secret: null, code: '', error: '', timer: null })
}

// ── Rotation (Feature 10) ───────────────────────────────────────────────────
const showRotationPanel = ref(false)
const rotation = reactive<any>({
  cred: null, policy: null, history: [] as any[],
  form: { rotation_days: 90, rotation_mode: 'auto', enabled: false },
  savingPolicy: false, rotating: false, error: '',
})
async function openRotation(c: any) {
  rotation.cred = c; rotation.error = ''; rotation.history = []; rotation.policy = null
  showRotationPanel.value = true
  try {
    const [p, h] = await Promise.all([
      api.get(`/credentials/${c.id}/rotation-policy`),
      api.get(`/credentials/${c.id}/history`),
    ])
    rotation.policy = p.data
    rotation.form = { rotation_days: p.data.rotation_days || 90, rotation_mode: p.data.rotation_mode || 'auto', enabled: !!p.data.enabled }
    rotation.history = h.data
  } catch (e: any) {
    rotation.error = e?.response?.data?.detail || 'Failed to load rotation policy'
  }
}
function closeRotation() { showRotationPanel.value = false; rotation.cred = null }
async function saveRotationPolicy() {
  rotation.savingPolicy = true; rotation.error = ''
  try {
    const { data } = await api.put(`/credentials/${rotation.cred.id}/rotation-policy`, rotation.form)
    rotation.policy = data
  } catch (e: any) {
    rotation.error = e?.response?.data?.detail || 'Failed to save policy'
  } finally { rotation.savingPolicy = false }
}
async function doRotate() {
  rotation.rotating = true; rotation.error = ''
  try {
    await api.post(`/credentials/${rotation.cred.id}/rotate`, {})
    const h = await api.get(`/credentials/${rotation.cred.id}/history`)
    rotation.history = h.data
    loadCredentials()
  } catch (e: any) {
    rotation.error = e?.response?.data?.detail || 'Rotation failed (configure a rotate_secret template in Automation)'
  } finally { rotation.rotating = false }
}

onMounted(() => { loadCredentials(); loadTemplates(); loadHosts() })
</script>

<style scoped>
.cr-list .t :is(th, td) { padding-left: 8px; padding-right: 8px; }
.cr-list .t :is(th, td):first-child { padding-left: 16px; }
.cr-list .t :is(th, td):last-child { padding-right: 16px; }
.cr-user { font-size: 12.5px; }
.row-active td { background: rgba(88, 166, 255, 0.04); }

.fp-form { display: flex; flex-direction: column; gap: 10px; }
.fp-section-head {
  font-size: 10px; font-weight: 600; text-transform: uppercase;
  letter-spacing: 0.08em; color: var(--text2); margin-top: 6px; padding-bottom: 4px;
  border-bottom: 1px solid var(--border);
}
.fp-opt { font-size: 10px; font-weight: 400; text-transform: none; letter-spacing: 0; }
.fp-field { display: flex; flex-direction: column; gap: 5px; }
.fp-label { font-size: 12px; color: var(--text2); font-weight: 500; }
.fp-input {
  padding: 7px 10px; background: var(--bg3); border: 1px solid var(--border);
  border-radius: 5px; color: var(--text); font-size: 13px; outline: none;
  width: 100%; box-sizing: border-box;
}
.fp-input:focus { border-color: var(--accent2); }
.fp-textarea { resize: vertical; min-height: 100px; font-family: var(--font-mono, monospace); font-size: 11px; }
.fp-error { font-size: 12px; color: var(--danger); padding: 4px 0; }
.fp-hint { font-size: 11px; color: var(--text2); }

.fp-toggle-group { display: flex; background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }
.fp-toggle {
  flex: 1; padding: 5px 0; font-size: 12px; font-weight: 500;
  background: transparent; border: none; color: var(--text2); cursor: pointer;
  transition: color 0.15s, background 0.15s;
}
.fp-toggle.active { background: var(--primary); color: #fff; }
.fp-toggle:hover:not(.active) { color: var(--text); }

.fp-checkbox { display: flex; align-items: center; gap: 6px; cursor: pointer; }
.fp-checkbox input[type="checkbox"] { width: 14px; height: 14px; accent-color: var(--accent2); }
.fp-checkbox-label { font-size: 12px; color: var(--text); }

/* Reveal secret */
.reveal-row { display: flex; flex-direction: column; gap: 3px; margin-bottom: 10px; }
.reveal-key { font-size: 11px; color: var(--text2); text-transform: uppercase; letter-spacing: 0.05em; }
.reveal-val {
  display: block; background: var(--bg3); border: 1px solid var(--border); border-radius: 6px;
  padding: 9px 11px; font-family: var(--font-mono, monospace); font-size: 12px; color: var(--text);
  word-break: break-all; white-space: pre-wrap; cursor: pointer; transition: filter 0.15s;
}
.reveal-val.blurred { filter: blur(5px); }

/* Rotation history */
.rot-history { display: flex; flex-direction: column; gap: 4px; }
.rot-history-row { display: flex; justify-content: space-between; font-size: 12px; padding: 5px 0; border-bottom: 1px solid var(--border); }
</style>
