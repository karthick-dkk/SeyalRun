<template>
  <div class="mods">
    <div v-if="loadError" class="mod-error" role="alert">{{ loadError }}</div>

    <section class="mods-list" aria-label="Modules">
      <article v-for="m in modules" :key="m.key" class="card mod-card">
        <div class="mod-main">
          <div class="mod-head">
            <h2 class="mod-name">{{ m.label }}</h2>
            <span :class="['badge', m.enabled ? 'badge-green' : 'badge-gray']">{{ m.enabled ? 'On' : 'Off' }}</span>
          </div>
          <p class="mod-desc">{{ m.description }}</p>
        </div>
        <div class="mod-side">
          <button type="button" role="switch" :aria-checked="m.enabled" :aria-label="`${m.label} module`"
                  :class="['mod-switch', m.enabled ? 'on' : 'off']" @click="ask(m)"></button>
          <span class="mod-when">{{ whenLine(m) }}</span>
        </div>
      </article>
    </section>

    <section class="mods-list" aria-labelledby="mods-int">
      <h2 id="mods-int" class="mods-sub">Integrations</h2>
      <div class="card">
        <div v-for="(m, i) in integrations" :key="m.key" :class="['int-row', i > 0 && 'int-row-sep']">
          <div class="int-text">
            <div class="int-name">{{ m.label }}</div>
            <div class="int-desc">{{ m.description }}</div>
          </div>
          <span :class="['badge', m.enabled ? 'badge-green' : 'badge-gray']">{{ m.enabled ? 'On' : 'Off' }}</span>
          <button type="button" role="switch" :aria-checked="m.enabled" :aria-label="m.label"
                  :class="['mod-switch', m.enabled ? 'on' : 'off']" @click="ask(m)"></button>
        </div>
      </div>
    </section>

    <p class="mods-foot">Every change here asks for a reason and is written to the audit log.
      The same switches are available on the server: <code>seyalrunctl modules</code>.</p>

    <div v-if="target" class="modal-overlay" @click.self="close">
      <div class="modal mod-dialog" role="dialog" aria-modal="true" aria-labelledby="mod-dt" @click.stop>
        <div class="modal-header">
          <span id="mod-dt">{{ target.enabled ? 'Switch off' : 'Switch on' }} {{ target.label }}?</span>
          <button class="btn btn-sm" type="button" aria-label="Close" @click="close">✕</button>
        </div>
        <form class="modal-body" @submit.prevent="submit">
          <template v-if="target.enabled">
            <p class="text-muted-sm">Nothing is deleted. Switching it back on restores everything below.</p>
            <h3 class="mod-h3">What stops, for everyone, right away</h3>
            <ul class="mod-stops">
              <li v-for="line in effects.stops" :key="line">{{ line }}</li>
              <li>API calls and AI-agent tools for it are refused.</li>
            </ul>
            <div v-if="effects.alsoTitle" class="mod-also" role="note">
              <h3 class="mod-h3">{{ effects.alsoTitle }}</h3>
              <p>{{ effects.also }}</p>
            </div>
          </template>
          <p v-else class="text-muted-sm">{{ target.label }} comes back with the data it had when it was switched off.</p>

          <div class="form-group">
            <label class="form-label" for="mod-why">Reason <span class="text-muted-sm">(required, kept in the audit log)</span></label>
            <textarea id="mod-why" v-model="reason" class="input" rows="3" minlength="3" maxlength="500" required />
          </div>
          <div class="form-group">
            <label class="form-label" for="mod-pw">Your password, to confirm</label>
            <input id="mod-pw" v-model="password" class="input" type="password" autocomplete="current-password" />
            <span class="text-muted-sm">Leave empty if you sign in with single sign-on and have no SeyalRun password.</span>
          </div>
          <div v-if="error" class="mod-error" role="alert">{{ error }}</div>
          <div class="mod-actions">
            <button class="btn" type="button" @click="close">{{ target.enabled ? 'Keep it on' : 'Cancel' }}</button>
            <button :class="['btn', target.enabled ? 'btn-danger' : 'btn-primary']" type="submit" :disabled="saving || reason.trim().length < 3">
              {{ saving ? 'Saving…' : (target.enabled ? `Switch off ${target.label}` : `Switch on ${target.label}`) }}
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import api from '@/api/client'
import { fmtTime } from '@/composables/timezone'
import { useAuthStore } from '@/stores/auth'

interface ModuleRow {
  key: string; label: string; description: string; kind: 'module' | 'integration'
  enabled: boolean; changed_by: string; changed_at: string; reason: string
}

// What switching each module off means for the people using it. Shown in the
// confirm dialog, not on the list: the list stays short, the decision gets the detail.
const EFFECTS: Record<string, { stops: string[]; alsoTitle?: string; also?: string }> = {
  patching: {
    stops: [
      'Patching leaves the menu, and its pages show "This module is switched off".',
      'Rollouts that are running pause where they are and carry on when it is switched back on. Nothing starts at its window.',
      'Zabbix maintenance set for a paused rollout is not extended and may run out.',
    ],
  },
  posture: {
    stops: [
      'Findings, scans and feeds leave the menu, and their pages show "This module is switched off".',
      'Feeds and scan results are not imported.',
    ],
    alsoTitle: 'Patching keeps working',
    also: 'Rollouts are planned from the package list instead of from findings.',
  },
  compliance: {
    stops: [
      'Frameworks leaves the menu, and its pages show "This module is switched off".',
      'CIS scan results are not imported. Results already imported are kept.',
    ],
  },
  changes: {
    stops: [
      'Change requests leaves the menu, and its pages show "This module is switched off".',
      'Change requests waiting for approval stay as they are. Approval links in mails already sent stop working until the module is on again.',
      'Reminder and expiry mails for change requests are not sent.',
    ],
    alsoTitle: 'This also changes Patching',
    also: 'New patch rollouts cannot be linked to a change request, and no change-request policy is enforced. ' +
      'Rollouts already waiting for a change request do not start by themselves: a different admin has to approve each one.',
  },
  server_policy: {
    stops: [
      'Server policy leaves the menu, and its pages show "This module is switched off".',
      'Nightly checks do not run and nothing is applied or fixed on hosts.',
    ],
  },
  zabbix: {
    stops: [
      'Webhooks from Zabbix are refused, so triggers no longer start jobs.',
      'Trigger Bindings leaves the menu. Hosts and users can no longer be synced from Zabbix.',
      'Sign-in from the Zabbix frontend module stops, including its Terminal links.',
    ],
    alsoTitle: 'Hosts stay as they are',
    also: 'Hosts already imported are kept and are managed in SeyalRun only.',
  },
  mcp: { stops: ['AI agents can no longer use SeyalRun: every MCP call is refused.', 'MCP leaves the menu.'] },
  log_shipping: {
    stops: ['Nothing is sent to Elasticsearch or S3. Logs stay on this server.'],
    alsoTitle: 'Nothing is lost',
    also: 'Shipping continues from where it stopped when this is switched back on.',
  },
  jumpserver: { stops: ['Signing in with a JumpServer access token is refused.'] },
}

const auth = useAuthStore()
const rows = ref<ModuleRow[]>([])
const loadError = ref('')
const target = ref<ModuleRow | null>(null)
const reason = ref('')
const password = ref('')
const error = ref('')
const saving = ref(false)

const modules = computed(() => rows.value.filter((m) => m.kind === 'module'))
const integrations = computed(() => rows.value.filter((m) => m.kind === 'integration'))
const effects = computed(() => (target.value && EFFECTS[target.value.key]) || { stops: [] })

function whenLine(m: ModuleRow): string {
  if (!m.changed_at) return 'On since install'
  return `Switched ${m.enabled ? 'on' : 'off'} by ${m.changed_by || 'an administrator'} · ${fmtTime(m.changed_at)}`
}

async function load() {
  try {
    const { data } = await api.get('/integrations/modules')
    rows.value = data.modules || []
    loadError.value = ''
  } catch (e: any) {
    loadError.value = e?.response?.data?.detail || 'Could not load the modules.'
  }
}

function ask(m: ModuleRow) {
  target.value = m
  reason.value = ''
  password.value = ''
  error.value = ''
}
function close() {
  if (!saving.value) target.value = null
}

async function submit() {
  if (!target.value) return
  saving.value = true
  error.value = ''
  try {
    const { data } = await api.put(`/integrations/modules/${target.value.key}`, {
      enabled: !target.value.enabled, reason: reason.value.trim(), password: password.value,
    })
    rows.value = data.modules || []
    target.value = null
    // The menu follows at once, for this browser; everyone else within seconds.
    await auth.loadNav()
  } catch (e: any) {
    error.value = e?.response?.data?.detail || 'Could not change the module.'
  } finally {
    saving.value = false
    password.value = ''
  }
}

onMounted(load)
</script>

<style scoped>
.mods { display: flex; flex-direction: column; gap: 24px; max-width: 1100px; }
/* .fp-error is scoped to other pages, so it does not reach this one. */
.mod-error { color: var(--danger); font-size: 13.5px; font-weight: 600; margin-top: 8px; }
.mods-sub { margin: 0; font-size: 19px; font-weight: 700; }
.mods-list { display: flex; flex-direction: column; gap: 12px; }
.mod-card { padding: 18px 20px; display: flex; gap: 20px; flex-wrap: wrap; align-items: flex-start; }
.mod-main { flex: 999 1 420px; min-width: 0; display: flex; flex-direction: column; gap: 8px; }
.mod-head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.mod-name { margin: 0; font-size: 16px; font-weight: 600; }
.mod-desc { margin: 0; font-size: 14px; color: var(--text2); }
.mod-side { flex: 1 1 200px; display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
.mod-when { font-size: 12.5px; color: var(--text2); text-align: right; }
.int-row { display: flex; align-items: center; gap: 16px; padding: 12px 20px; flex-wrap: wrap; }
.int-row-sep { border-top: 1px solid var(--border); }
.int-text { flex: 999 1 320px; min-width: 0; }
.int-name { font-weight: 600; font-size: 15px; }
.int-desc { font-size: 13px; color: var(--text2); }
.mods-foot { margin: 0; font-size: 13px; color: var(--text2); }
/* The switch is 52x30 inside a 44px-tall hit area (margin), so it is easy to hit. */
.mod-switch { position: relative; width: 52px; height: 30px; margin: 7px 0; border-radius: 999px; border: 0; padding: 0; cursor: pointer; flex: none; }
.mod-switch::after { content: ""; position: absolute; top: 3px; width: 24px; height: 24px; border-radius: 50%; background: #fff; box-shadow: 0 1px 2px rgba(0, 0, 0, .35); transition: left .12s; }
.mod-switch.on { background: var(--accent, #2459c9); }
.mod-switch.on::after { left: 25px; }
.mod-switch.off { background: #6b7690; }
.mod-switch.off::after { left: 3px; }
.mod-switch:focus-visible { outline: 2px solid var(--accent, #2459c9); outline-offset: 3px; }
.mod-dialog { max-width: 640px; width: 100%; }
.mod-h3 { margin: 12px 0 6px; font-size: 14px; font-weight: 700; }
.mod-stops { margin: 0 0 4px; padding-left: 20px; display: flex; flex-direction: column; gap: 6px; font-size: 14px; }
.mod-also { margin: 12px 0; padding: 4px 14px 12px; border-radius: 8px; border: 1px solid color-mix(in srgb, var(--warn) 45%, transparent); background: color-mix(in srgb, var(--warn) 12%, transparent); }
.mod-also p { margin: 0; font-size: 14px; }
.mod-actions { display: flex; justify-content: flex-end; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
</style>
