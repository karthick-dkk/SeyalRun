<template>
  <AppShell>
    <div class="page">
      <div><router-link class="lk" to="/posture/hosts">← Hosts</router-link></div>

      <div v-if="loading && !host" class="card" style="margin-top:12px"><div class="empty-state">Loading…</div></div>
      <div v-else-if="unavailable && !host" class="card" style="margin-top:12px"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="load">Retry</button></div>
      </div></div>
      <div v-else-if="missing" class="card" style="margin-top:12px"><div class="empty-state"><b>Host not found</b>It does not exist or you cannot see it. <router-link class="lk" to="/posture/hosts">Back to the hosts</router-link></div></div>
      <div v-else-if="!host && error" class="callout" style="--c:var(--bad);margin-top:12px" role="alert">{{ error }} <button class="btn sm" type="button" style="margin-left:auto" @click="load">Retry</button></div>

      <template v-else-if="host">
        <!-- Header -->
        <div class="ph hh">
          <div class="stack" style="gap:6px">
            <div class="row" style="flex-wrap:wrap;gap:8px">
              <h1 class="h1 mono-h">{{ host.name || host.hostname }}</h1>
              <span v-if="atRisk" class="b bad">At risk</span>
              <span v-if="host.reboot_required" class="b warn">Reboot required</span>
              <span class="b" :class="statusKind(host.status)" :title="host.last_error || ''">{{ statusLabel(host.status) }}</span>
            </div>
            <div class="row meta" style="flex-wrap:wrap;gap:4px 10px">
              <span v-if="host.hostname" class="mono">{{ host.hostname }}</span>
              <span v-if="primaryIp" class="row" style="gap:4px"><span class="mono">{{ primaryIp }}</span>
                <button class="btn sm ib g" type="button" :aria-label="copied ? `Copied ${primaryIp}` : `Copy IP ${primaryIp}`" :title="copied ? `Copied ${primaryIp}` : `Copy IP ${primaryIp}`" @click="copyIp">
                  <svg v-if="copied" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--ok)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12 5 5 9-10" /></svg>
                  <svg v-else width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V6a2 2 0 0 1 2-2h9" /></svg>
                </button>
              </span>
              <span class="muted">· {{ [distroLabel(host), host.arch, host.production ? 'production' : ''].filter((x) => x && x !== '—').join(' · ') }}</span>
            </div>
            <div class="row" style="flex-wrap:wrap;gap:6px 12px">
              <TagChips v-if="Object.keys(effectiveTags).length" :tags="effectiveTags" :sources="tagSources" :group-names="groupNameMap" />
              <span v-if="groupPathList.length" class="muted" style="font-size:12.5px">Groups: {{ groupPathList.join(', ') }}</span>
            </div>
          </div>
          <div class="acts">
            <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="load">↺</button>
            <button v-if="auth.isAdmin" class="btn" type="button" :disabled="collecting" @click="collect">{{ collecting ? 'Collecting…' : 'Collect now' }}</button>
            <button v-if="canTerminal" class="btn" type="button" @click="openTerminal">Open terminal</button>
            <button v-if="auth.isAdmin" class="btn" type="button" @click="rebooting = true">Reboot</button>
            <router-link v-if="auth.isAdmin" class="btn p" :to="{ path: '/patching/new', query: { host_ids: hostId } }">Patch this host</router-link>
          </div>
        </div>

        <div class="stack">
          <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
          <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>

          <!-- Halted in a live rollout -->
          <div v-if="halted" class="callout halt" style="--c:var(--bad)" role="alert">
            <span class="b bad">Halted</span>
            <span style="flex:1 1 320px">In rollout <router-link class="lk" :to="`/patching/${halted.rollout.id}`">{{ halted.rollout.name }}</router-link><template v-if="halted.row?.error">: {{ halted.row.error }}</template><template v-else>.</template>
              <template v-if="halted.row?.drained || halted.row?.in_maintenance"> The host is still {{ [halted.row.drained ? 'drained' : '', halted.row.in_maintenance ? 'in Zabbix maintenance' : ''].filter(Boolean).join(' and ') }}.</template></span>
            <span v-if="auth.isAdmin" class="acts">
              <button v-if="canRetry" class="btn sm" type="button" @click="askHostAction('retry', 'Retry host')">Retry host</button>
              <button v-if="canRelease" class="btn sm" type="button" @click="askHostAction('release', 'Release host')">Release host</button>
            </span>
          </div>

          <div v-if="host.last_error" class="callout" style="--c:var(--bad)" role="alert">Last collection failed: {{ host.last_error }}</div>
          <div v-if="!updatesKnown(host)" class="callout" style="--c:var(--warn)" role="alert">The last scan could not list this host's updates, so the counts below are unknown. Collect again.</div>
          <div v-if="host.reboot_required" class="callout" style="--c:var(--warn)" role="status">
            <span>This host needs a reboot to finish applying updates<template v-if="host.reboot_method"> (detected by {{ host.reboot_method }})</template>.</span>
            <button v-if="auth.isAdmin" class="btn sm" type="button" style="margin-left:auto" @click="rebooting = true">Reboot now</button>
          </div>

          <!-- Summary -->
          <section class="tiles" aria-label="Summary">
            <div class="card stat"><span class="l">Open findings</span><span class="v" :style="openFindings.length ? 'color:var(--bad)' : ''">{{ findingsLoaded ? openTotal : '—' }}</span><span class="d">{{ sevCounts.critical }} critical · {{ sevCounts.high }} high</span></div>
            <div class="card stat"><span class="l">Known exploited</span><span class="v" :style="kevCount ? 'color:var(--bad)' : ''">{{ findingsLoaded ? kevCount : '—' }}</span><span class="d">CISA KEV list</span></div>
            <div class="card stat"><span class="l">Security updates</span><span class="v">{{ updatesKnown(host) ? (host.security_updates ?? '—') : '?' }}</span><span class="d">of {{ updatesKnown(host) ? (host.pending_updates ?? 0) : '?' }} pending</span></div>
            <div class="card stat"><span class="l">Last patched</span><span class="v sm">{{ host.last_patched ? shortDate(host.last_patched.at) : 'Never' }}</span><span class="d">{{ host.last_patched ? host.last_patched.name : 'No completed rollout changed it' }}</span></div>
            <router-link v-if="policy" class="card stat lnk" :to="policy.to"><span class="l">Server policy</span><span class="v sm" :style="policy.drift ? 'color:var(--warn)' : ''">{{ policy.value }}</span><span class="d">{{ policy.sub }}</span></router-link>
            <div class="card stat"><span class="l">Collected</span><span class="v sm">{{ host.collected_at ? ago(host.collected_at) : 'Never' }}</span><span class="d" :title="host.collected_at ? new Date(host.collected_at).toLocaleString() : ''">{{ host.packages_installed ? `${host.packages_installed.toLocaleString()} packages` : 'Use Collect now' }}</span></div>
          </section>

          <div v-if="(host.warnings || []).length" class="callout" style="--c:var(--warn)">
            <span><b>Warnings from the last collection</b><br /><span v-for="w in host.warnings" :key="w" style="display:block">{{ w }}</span></span>
          </div>

          <div class="layout">
            <section class="card main" aria-label="Host details">
              <div class="tabs" role="tablist" aria-label="Host sections" style="padding:0 8px">
                <button v-for="t in TABS" :id="`tab-${t.key}`" :key="t.key" type="button" role="tab" :aria-selected="tab === t.key" :aria-controls="`panel-${t.key}`" :class="['tab', { on: tab === t.key }]" @click="tab = t.key">{{ t.label }} <span v-if="t.count() !== ''" class="cnt">{{ t.count() }}</span></button>
              </div>

              <!-- Findings -->
              <div v-if="tab === 'findings'" id="panel-findings" role="tabpanel" aria-labelledby="tab-findings">
                <div class="bar">
                  <div class="srch" style="flex:1 1 220px;max-width:320px"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><label for="fq" class="vh">Search findings</label><input id="fq" v-model="fq" type="search" class="in" style="width:100%" placeholder="Search CVE or package" /></div>
                  <div class="pills" role="group" aria-label="Severity filter">
                    <button v-for="s in sevFilters" :key="s.key" type="button" class="pill" :class="{ on: sev === s.key }" :aria-pressed="sev === s.key" @click="sev = s.key">{{ s.label }}</button>
                  </div>
                  <label class="row" style="gap:6px;font-size:13px"><input v-model="hasFix" type="checkbox" class="chk" /> Has a fix</label>
                </div>
                <div v-if="auth.isAdmin && pickedFindings.length" class="selbar" role="region" aria-label="Selected findings">
                  <b>{{ pickedFindings.length }} {{ pickedFindings.length === 1 ? 'finding' : 'findings' }} selected</b>
                  <span class="muted">Updates only the affected packages on this host, using the rollout checks.</span>
                  <span class="acts" style="margin-left:auto">
                    <router-link class="btn sm p" :to="{ path: '/patching/new', query: { finding_ids: pickedFindings.join(',') } }">Fix selected</router-link>
                    <button class="btn sm" type="button" @click="openAccept">Accept risk…</button>
                  </span>
                </div>
                <div class="tw"><table class="t compact">
                  <thead><tr>
                    <th v-if="auth.isAdmin" class="ck"><span class="vh">Select</span></th>
                    <th>CVE</th><th>Severity</th><th>Package</th><th>Installed → fixed in</th><th class="r">Risk</th><th>First seen</th><th>Status</th>
                  </tr></thead>
                  <tbody>
                    <tr v-for="f in shownFindings" :key="f.id" :class="{ sel: fPicked[f.id] }">
                      <td v-if="auth.isAdmin" class="ck"><input type="checkbox" class="chk" :checked="!!fPicked[f.id]" :disabled="!f.fixed_version" :aria-label="`Select ${f.cve_id}`" :title="f.fixed_version ? '' : 'No fixed package yet'" @change="fPicked[f.id] = !fPicked[f.id]" /></td>
                      <td class="cve"><span class="mono nm">{{ f.cve_id }}</span> <span v-if="f.kev" class="b bad nd" title="Listed in CISA Known Exploited Vulnerabilities">KEV</span><span v-if="f.summary" class="s2 ttl" :title="f.summary">{{ f.summary }}</span></td>
                      <td><span class="b" :class="sevKind(f.severity)">{{ cap(f.severity) }}</span></td>
                      <td class="mono">{{ f.package }}</td>
                      <td class="mono"><span class="muted">{{ f.installed_version }}</span> → <span :style="f.fixed_version ? 'color:var(--ok);font-weight:500' : ''" :class="{ muted: !f.fixed_version }">{{ f.fixed_version || '—' }}</span></td>
                      <td class="r num"><b>{{ f.risk_score ?? '—' }}</b></td>
                      <td class="muted">{{ f.first_seen ? ago(f.first_seen) : '—' }}</td>
                      <td><span class="b" :class="findingState(f).kind" :title="f.status === 'accepted' && f.status_reason ? f.status_reason : ''">{{ findingState(f).label }}</span></td>
                    </tr>
                  </tbody>
                </table></div>
                <div v-if="!findingsLoaded" class="empty-state">{{ findingsError || 'Loading…' }}</div>
                <div v-else-if="!findings.length" class="empty-state"><b>No open findings</b>No vulnerability is matched to this host's packages.</div>
                <div v-else-if="!shownFindings.length" class="empty-state">Nothing matches these filters.</div>
                <div class="foot"><span>Showing {{ shownFindings.length }} of {{ findings.length }} · sorted by risk</span>
                  <router-link v-if="findingsPartial" class="lk" :to="{ path: '/posture', query: { host: hostId } }">All findings for this host</router-link></div>
              </div>

              <!-- Pending / installed packages -->
              <div v-else-if="tab === 'pending' || tab === 'installed'" :id="`panel-${tab}`" role="tabpanel" :aria-labelledby="`tab-${tab}`">
                <div class="bar"><div class="srch" style="flex:1 1 240px;max-width:360px"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-3.5-3.5" /></svg><label for="ph-q" class="vh">Filter packages</label><input id="ph-q" v-model="pq" class="in" placeholder="Filter packages…" /></div>
                  <label v-if="tab === 'pending'" class="row" style="gap:6px;font-size:13px"><input v-model="securityOnly" type="checkbox" class="chk" /> Security only</label>
                </div>
                <div class="tw" style="max-height:560px;overflow:auto">
                  <table v-if="tab === 'pending'" class="t compact">
                    <thead><tr><th>Package</th><th>Arch</th><th>Current</th><th>Available</th><th>From</th><th>Security</th></tr></thead>
                    <tbody><tr v-for="p in pendingShown" :key="p.name + p.arch + p.available"><td class="mono">{{ p.name }}</td><td class="muted">{{ p.arch }}</td><td class="mono muted">{{ p.current }}</td><td class="mono">{{ p.available }}</td><td class="muted">{{ p.source }}</td><td><span v-if="p.security" class="b bad">Security</span></td></tr></tbody>
                  </table>
                  <table v-else class="t compact">
                    <thead><tr><th>Package</th><th>Version</th><th>Arch</th></tr></thead>
                    <tbody><tr v-for="p in installedShown" :key="p.name + p.arch"><td class="mono">{{ p.name }}</td><td class="mono muted">{{ p.version }}</td><td class="muted">{{ p.arch }}</td></tr></tbody>
                  </table>
                </div>
                <div v-if="tab === 'pending' && !pendingShown.length" class="empty-state">{{ updatesKnown(host) ? (pq || securityOnly ? 'Nothing matches.' : 'Nothing pending.') : 'Unknown until the next successful collection.' }}</div>
                <div v-if="tab === 'installed' && !installedShown.length" class="empty-state">{{ pq ? 'Nothing matches.' : 'No package list collected.' }}</div>
              </div>

              <!-- Patch history -->
              <div v-else-if="tab === 'history'" id="panel-history" role="tabpanel" aria-labelledby="tab-history">
                <div class="tw"><table class="t compact">
                  <thead><tr><th>Rollout</th><th>When</th><th class="r">Packages</th><th>Host result</th><th>Rollout status</th></tr></thead>
                  <tbody><tr v-for="p in history" :key="p.rollout_id">
                    <td><router-link class="lk" :to="`/patching/${p.rollout_id}`">{{ p.name }}</router-link></td>
                    <td class="muted" :title="p.at ? new Date(p.at).toLocaleString() : ''">{{ p.at ? ago(p.at) : '—' }}</td>
                    <td class="r num">{{ p.packages ?? '—' }}</td>
                    <td><span class="b" :class="hostKind(p.host_status)">{{ label(p.host_status) }}</span></td>
                    <td><span class="b" :class="rolloutKind(p.status)">{{ label(p.status) }}</span></td>
                  </tr></tbody>
                </table></div>
                <div v-if="historyError" class="empty-state">{{ historyError }}</div>
                <div v-else-if="!history.length" class="empty-state"><b>No patch history</b>No rollout has included this host yet.</div>
              </div>

              <!-- Operations -->
              <div v-else id="panel-ops" role="tabpanel" aria-labelledby="tab-ops" style="padding:16px">
                <HostPackageOps :host-id="hostId" :hostname="host.name || host.hostname" />
              </div>
            </section>

            <aside class="side">
              <section class="card" style="padding:16px" aria-labelledby="facts-h">
                <h2 id="facts-h" class="h2" style="font-size:14px;margin-bottom:12px">Host</h2>
                <dl class="kv side-kv">
                  <template v-for="f in facts" :key="f.k"><dt>{{ f.k }}</dt><dd :class="{ mono: f.mono }">{{ f.v }}</dd></template>
                </dl>
              </section>
              <section class="card" style="padding:16px" aria-labelledby="hist-h">
                <h2 id="hist-h" class="h2" style="font-size:14px;margin-bottom:10px">Patch history</h2>
                <ol class="hist">
                  <li v-for="p in history.slice(0, 5)" :key="p.rollout_id">
                    <span><router-link class="lk" :to="`/patching/${p.rollout_id}`">{{ p.name }}</router-link><br /><span class="muted" style="font-size:12px">{{ p.at ? shortDate(p.at) : '—' }} · {{ p.packages ?? 0 }} {{ p.packages === 1 ? 'package' : 'packages' }}</span></span>
                    <span class="b" :class="hostKind(p.host_status)">{{ label(p.host_status) }}</span>
                  </li>
                </ol>
                <div v-if="historyError" class="muted" style="font-size:12.5px">{{ historyError }}</div>
                <div v-else-if="!history.length" class="muted" style="font-size:12.5px">No rollout has included this host yet.</div>
                <button v-else-if="history.length > 5" class="btn sm g" type="button" style="margin-top:6px" @click="tab = 'history'">All patch history</button>
              </section>
            </aside>
          </div>
        </div>
      </template>
    </div>

    <RebootHostDialog v-if="rebooting && host" :host-id="hostId" :hostname="host.name || host.hostname" @close="rebooting = false" @queued="onQueued" />

    <!-- Accept risk -->
    <div v-if="accepting" class="modal-overlay" @click.self="accepting = false">
      <div class="modal" role="dialog" aria-label="Accept risk" style="width:min(520px,96vw)">
        <div class="modal-header"><span>Accept risk</span><button class="btn sm ib g" type="button" aria-label="Close" @click="accepting = false">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p style="margin:0">{{ pickedFindings.length }} {{ pickedFindings.length === 1 ? 'finding is' : 'findings are' }} marked as risk accepted on this host. They stay listed and can be opened again.</p>
          <div><label for="ar-reason" class="lbl">Reason</label>
            <textarea id="ar-reason" v-model="acceptReason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px;width:100%" placeholder="Why is this risk acceptable? For example: service not exposed"></textarea></div>
          <div v-if="acceptError" class="callout" style="--c:var(--bad)" role="alert">{{ acceptError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="accepting = false">Cancel</button><button class="btn p" type="button" :disabled="!acceptReason.trim() || acceptBusy" @click="submitAccept">{{ acceptBusy ? 'Saving…' : 'Accept risk' }}</button></div>
      </div>
    </div>

    <!-- Rollout host action -->
    <div v-if="hostAct" class="modal-overlay" @click.self="hostAct = null">
      <div class="modal" role="dialog" :aria-label="hostAct.label" style="width:min(480px,96vw)">
        <div class="modal-header"><span>{{ hostAct.label }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="hostAct = null">×</button></div>
        <div class="modal-body stack" style="gap:12px">
          <p style="margin:0">{{ hostAct.hint }}</p>
          <div><label for="ha-reason" class="lbl">Reason (at least 3 characters)</label>
            <textarea id="ha-reason" v-model="hostActReason" class="in" rows="3" maxlength="1000" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
          <div v-if="hostActError" class="callout" style="--c:var(--bad)" role="alert">{{ hostActError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="hostAct = null">Cancel</button><button class="btn p" type="button" :disabled="hostActReason.trim().length < 3 || hostActBusy" @click="submitHostAction">{{ hostActBusy ? 'Working…' : hostAct.label }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import HostPackageOps from '@/components/patching/HostPackageOps.vue'
import RebootHostDialog from '@/components/posture/RebootHostDialog.vue'
import TagChips from '@/components/common/TagChips.vue'
import api, { markInternalConnect, terminalUrl } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { matchesSelector } from '@/components/common/tags'
import { dayList, hostKind, label, rolloutKind } from '@/composables/patchingUtil'
import { ago, cap, detailOf, distroLabel, isDown, sevKind, statusKind, statusLabel, updatesKnown } from '@/components/posture/posture'

const auth = useAuthStore()
const route = useRoute()
const hostId = computed(() => String(route.params.id))

const host = ref<any>(null)
const inv = ref<any>(null)          // inventory host: tag sources, Zabbix link (best effort)
const groups = ref<{ id: string; name: string; parent_id?: string | null }[]>([])
const loading = ref(true)
const unavailable = ref(false)
const missing = ref(false)
const error = ref('')
const notice = ref('')
const collecting = ref(false)
const rebooting = ref(false)

// ---- tabs --------------------------------------------------------------------
type Tab = 'findings' | 'pending' | 'installed' | 'history' | 'ops'
const tab = ref<Tab>('findings')
const TABS: { key: Tab; label: string; count: () => number | string }[] = [
  { key: 'findings', label: 'Security findings', count: () => (findingsLoaded.value ? openTotal.value : '') },
  { key: 'pending', label: 'Pending updates', count: () => (updatesKnown(host.value) ? (host.value?.packages_pending || []).length : '?') },
  { key: 'installed', label: 'Installed', count: () => (host.value?.packages_installed ?? 0).toLocaleString() },
  { key: 'history', label: 'Patch history', count: () => history.value.length },
  { key: 'ops', label: 'Operations', count: () => '' },
]

// ---- header ------------------------------------------------------------------
const primaryIp = computed(() => host.value?.ip || inv.value?.ip || '')
const ipList = computed<string[]>(() => {
  const l = host.value?.ips?.length ? host.value.ips : [primaryIp.value]
  return l.filter(Boolean)
})
const effectiveTags = computed<Record<string, string>>(() => host.value?.tags || inv.value?.effective_tags || {})
const tagSources = computed<Record<string, string | null> | undefined>(() => inv.value?.tag_sources || undefined)
const groupNameMap = computed(() => Object.fromEntries(groups.value.map((g) => [g.id, g.name])))
const groupPathList = computed<string[]>(() => {
  if (host.value?.groups?.length) return host.value.groups.map((g: any) => g.path || g.name)
  return (inv.value?.group_ids || []).map((id: string) => groupNameMap.value[id]).filter(Boolean)
})
const atRisk = computed(() => !!host.value?.kev || kevCount.value > 0 || sevCounts.value.critical > 0 || (host.value?.findings?.critical || 0) > 0)
const copied = ref(false)
async function copyIp() {
  try { await navigator.clipboard.writeText(primaryIp.value) } catch { /* clipboard blocked: nothing to do */ }
  copied.value = true
  setTimeout(() => { copied.value = false }, 1500)
}

// Terminal: the same check the Hosts page uses (terminal-service /ssh/hosts lists the
// hosts the caller can open a session on).
const connectable = ref<Set<string> | null>(null)
const canTerminal = computed(() => !auth.isKiosk && auth.can('terminal') && !!connectable.value?.has(hostId.value))
function openTerminal() {
  markInternalConnect(hostId.value)   // in-app click → the new tab may honour a remembered login
  window.open(terminalUrl(`host_id=${hostId.value}&autoconnect=1`), '_blank')
}

// ---- findings ----------------------------------------------------------------
const findings = ref<any[]>([])
const findingsLoaded = ref(false)
const findingsError = ref('')
const findingsPartial = ref(false)
const openTotal = ref(0)
const fq = ref('')
const sev = ref('all')
const hasFix = ref(false)
const fPicked = reactive<Record<string, boolean>>({})
const openFindings = computed(() => findings.value.filter((f) => f.status === 'open'))
const sevCounts = computed(() => {
  const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }
  for (const f of openFindings.value) c[f.severity] = (c[f.severity] || 0) + 1
  return c
})
const kevCount = computed(() => openFindings.value.filter((f) => f.kev).length)
const sevFilters = computed(() => {
  const all = findings.value
  const n = (s: string) => all.filter((f) => f.severity === s).length
  return [{ key: 'all', label: `All ${all.length}` }, ...['critical', 'high', 'medium', 'low', 'unknown'].filter((s) => s !== 'unknown' || n(s)).map((s) => ({ key: s, label: `${cap(s)} ${n(s)}` }))]
})
const shownFindings = computed(() => {
  const s = fq.value.trim().toLowerCase()
  return findings.value.filter((f) => (sev.value === 'all' || f.severity === sev.value) && (!hasFix.value || !!f.fixed_version)
    && (!s || `${f.cve_id} ${f.package} ${f.summary || ''}`.toLowerCase().includes(s)))
})
const pickedFindings = computed(() => findings.value.filter((f) => fPicked[f.id] && f.fixed_version).map((f) => f.id))
function findingState(f: any): { label: string; kind: string } {
  if (f.status === 'accepted') return { label: 'Risk accepted', kind: 'pend' }
  if (f.status === 'fixed') return { label: 'Fixed', kind: 'ok' }
  if (!f.fixed_version) return { label: 'No fix yet', kind: 'off' }
  return { label: 'Open', kind: 'bad' }
}
async function loadFindings() {
  findingsLoaded.value = false; findingsError.value = ''
  try {
    const get = (status: string) => api.get('/posture/findings', { params: { host_id: hostId.value, status, sort: 'risk', limit: 500 } }).then((r) => r.data)
    const [open, acc] = await Promise.all([get('open'), get('accepted').catch(() => ({ items: [], total: 0 }))])
    const items = [...(open.items || []), ...(acc.items || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0))
    findings.value = items
    openTotal.value = open.total ?? (open.items || []).length
    findingsPartial.value = (open.total || 0) > (open.items || []).length || (acc.total || 0) > (acc.items || []).length
    findingsLoaded.value = true
  } catch (e: any) { findings.value = []; openTotal.value = 0; findingsError.value = detailOf(e, 'Could not load the findings.') }
  for (const k of Object.keys(fPicked)) delete fPicked[k]
}

const accepting = ref(false)
const acceptReason = ref('')
const acceptBusy = ref(false)
const acceptError = ref('')
function openAccept() { accepting.value = true; acceptReason.value = ''; acceptError.value = '' }
async function submitAccept() {
  const ids = [...pickedFindings.value]
  acceptBusy.value = true; acceptError.value = ''
  const res = await Promise.allSettled(ids.map((id) => api.post(`/posture/findings/${id}/status`, { status: 'accepted', reason: acceptReason.value.trim() })))
  acceptBusy.value = false
  const bad = res.filter((r) => r.status === 'rejected') as PromiseRejectedResult[]
  if (bad.length === ids.length) { acceptError.value = detailOf(bad[0].reason, 'Could not accept the risk.'); return }
  accepting.value = false
  notice.value = bad.length ? `Risk accepted on ${ids.length - bad.length} of ${ids.length} findings. ${detailOf(bad[0].reason, '')}` : `Risk accepted on ${ids.length} ${ids.length === 1 ? 'finding' : 'findings'}.`
  await loadFindings()
}

// ---- packages ----------------------------------------------------------------
const pq = ref('')
const securityOnly = ref(false)
const pendingShown = computed(() => {
  const s = pq.value.trim().toLowerCase()
  return (host.value?.packages_pending || []).filter((p: any) => (!securityOnly.value || p.security) && (!s || p.name.toLowerCase().includes(s)))
})
const installedShown = computed(() => {
  const s = pq.value.trim().toLowerCase()
  return (host.value?.packages_installed_list || []).filter((p: any) => !s || p.name.toLowerCase().includes(s))
})

// ---- patch history -----------------------------------------------------------
const history = ref<any[]>([])
const historyError = ref('')
async function loadHistory() {
  historyError.value = ''
  try { history.value = (await api.get(`/posture/hosts/${hostId.value}/patch-history`)).data || [] }
  catch (e: any) { history.value = []; historyError.value = e?.response?.status === 404 ? 'Patch history is not available on this server yet.' : detailOf(e, 'Could not load the patch history.') }
}

// ---- server policy (posture-service GET /posture/hosts/{id}/policies) --------
const policies = ref<any[] | null>(null)
const policy = computed(() => {
  const items = policies.value
  if (!items || !items.length) return null
  const drift = items.reduce((n, p) => n + (p.drift || 0), 0)
  const errs = items.reduce((n, p) => n + (p.errors || 0), 0)
  const worst = items.find((p) => p.drift || p.errors) || items[0]
  const value = drift ? `${drift} drift` : errs ? `${errs} ${errs === 1 ? 'error' : 'errors'}` : items.every((p) => p.status === 'compliant') ? 'Compliant' : label(worst.status || 'unknown')
  return { drift: drift + errs, value, sub: items.length === 1 ? worst.name : `${worst.name} and ${items.length - 1} more`, to: `/server-policy/${worst.policy_id}` }
})

// ---- halted rollout ----------------------------------------------------------
const rolloutDetail = ref<any>(null)
const halted = computed(() => {
  const r = host.value?.rollout
  if (!r || r.status !== 'halted') return null
  const row = (rolloutDetail.value?.hosts || []).find((h: any) => h.host_id === hostId.value) || null
  return { rollout: r, row }
})
const canRetry = computed(() => halted.value?.row?.status === 'failed')
const canRelease = computed(() => ['failed', 'rolled_back', 'skipped', 'cancelled'].includes(halted.value?.row?.status) && !!rolloutDetail.value?.started_at)
async function loadRollout() {
  rolloutDetail.value = null
  const r = host.value?.rollout
  if (!r || r.status !== 'halted') return
  try { rolloutDetail.value = (await api.get(`/posture/patches/${r.id}`)).data } catch { rolloutDetail.value = null }
}
const HOST_HINTS: Record<string, string> = {
  retry: 'Run this host again from its pre-checks.',
  release: 'Undrain the host and end its maintenance.',
}
const hostAct = ref<{ key: string; label: string; hint: string } | null>(null)
const hostActReason = ref('')
const hostActBusy = ref(false)
const hostActError = ref('')
function askHostAction(key: string, lbl: string) { hostAct.value = { key, label: lbl, hint: HOST_HINTS[key] }; hostActReason.value = ''; hostActError.value = '' }
async function submitHostAction() {
  const a = hostAct.value
  const r = host.value?.rollout
  if (!a || !r) return
  hostActBusy.value = true; hostActError.value = ''
  try {
    await api.post(`/posture/patches/${r.id}/hosts/${hostId.value}/${a.key}`, { reason: hostActReason.value.trim() })
    hostAct.value = null; notice.value = `${a.label}: requested.`
    await load()
  } catch (e: any) { hostActError.value = detailOf(e, 'The action failed.') } finally { hostActBusy.value = false }
}

// ---- side panel facts --------------------------------------------------------
const windows = ref<any[]>([])
const mirrors = ref<any[]>([])
const proxies = ref<any[] | null>(null)
function groupScope(ids: string[]): Set<string> {
  // A host is in its groups and, for matching, in every ancestor of them.
  const byId = new Map(groups.value.map((g) => [g.id, g]))
  const out = new Set<string>()
  for (const id of ids) { let cur = byId.get(id); out.add(id); const seen = new Set<string>(); while (cur?.parent_id && !seen.has(cur.parent_id)) { seen.add(cur.parent_id); out.add(cur.parent_id); cur = byId.get(cur.parent_id) } }
  return out
}
const hostGroupIds = computed<string[]>(() => {
  if (host.value?.group_ids?.length) return host.value.group_ids
  if (host.value?.groups?.length) return host.value.groups.map((g: any) => g.id)
  return inv.value?.group_ids || []
})
const packageSource = computed(() => {
  const h = host.value
  if (!h) return ''
  const fam = h.distro_family === 'debian' ? 'deb' : h.distro_family === 'suse' ? 'zypp' : 'rpm'
  const mine = new Set(hostGroupIds.value)
  const mirror = mirrors.value.find((m) => m.enabled && m.family === fam && (m.group_ids || []).some((g: string) => mine.has(g)))
  const proxyName = (id: string | null | undefined) => (id ? (proxies.value || []).find((p) => p.id === id)?.name || 'a proxy' : '')
  if (mirror) return `Mirror ${mirror.slug} · ${mirror.proxy_id ? `through ${proxyName(mirror.proxy_id)}` : 'direct'}`
  let via = ''
  if (proxies.value) {
    const scope = groupScope(hostGroupIds.value)
    const hit = proxies.value.filter((p) => p.enabled && ((p.group_ids || []).some((g: string) => scope.has(g)) || (p.tag_selectors || []).some((s: string) => matchesSelector(s, effectiveTags.value))))
      .sort((a, b) => a.name.localeCompare(b.name))[0]
    via = hit ? ` · through ${hit.name}` : ' · direct'
  }
  return `Host's own repositories${via}`
})
const windowText = computed(() => {
  const w = host.value?.window
  if (!w) return ''
  const full = windows.value.find((x) => x.id === w.id)
  return full ? `${w.name} · ${dayList(full.days)} ${full.start} ${full.timezone}` : w.name
})
const facts = computed(() => {
  const h = host.value
  if (!h) return []
  const out: { k: string; v: string; mono?: boolean }[] = []
  if (h.hostname) out.push({ k: 'Hostname', v: h.hostname, mono: true })
  if (ipList.value.length) out.push({ k: ipList.value.length > 1 ? 'IP addresses' : 'IP address', v: ipList.value.join(' · '), mono: true })
  out.push({ k: 'OS · kernel', v: [distroLabel(h), h.kernel].filter((x) => x && x !== '—').join(' · ') || '—' })
  if (packageSource.value) out.push({ k: 'Package source', v: packageSource.value })
  if (windowText.value) out.push({ k: 'Maintenance window', v: windowText.value })
  const peers: string[] = h.cluster_peers || []
  if (peers.length) out.push({ k: 'Cluster peers', v: `${peers.join(', ')} (never in the same wave)` })
  if (inv.value?.zabbix_hostid) out.push({ k: 'Zabbix', v: 'Linked' })
  return out
})

const shortDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

// ---- loading -----------------------------------------------------------------
async function load() {
  loading.value = true; error.value = ''; missing.value = false; unavailable.value = false
  try {
    host.value = (await api.get(`/posture/hosts/${hostId.value}`)).data
  } catch (e: any) {
    const st = e?.response?.status
    if (st === 403 || st === 404) { missing.value = true; host.value = null }
    else if (isDown(e)) { unavailable.value = true }
    else error.value = detailOf(e, 'Could not load this host.')
    return
  } finally { loading.value = false }
  const side = [
    loadFindings(), loadHistory(), loadRollout(),
    api.get(`/hosts/${hostId.value}`).then((r) => { inv.value = r.data }).catch(() => { inv.value = null }),
    api.get(`/posture/hosts/${hostId.value}/policies`).then((r) => { policies.value = r.data?.items || [] }).catch(() => { policies.value = null }),
    api.get('/posture/patch-windows').then((r) => { windows.value = r.data || [] }).catch(() => { windows.value = [] }),
    api.get('/posture/patch-repos').then((r) => { mirrors.value = r.data || [] }).catch(() => { mirrors.value = [] }),
  ]
  if (auth.isAdmin) side.push(api.get('/posture/patch-proxies').then((r) => { proxies.value = r.data || [] }).catch(() => { proxies.value = null }))
  if (!groups.value.length) side.push(api.get('/host-groups').then((r) => { groups.value = r.data || [] }).catch(() => { groups.value = [] }))
  if (connectable.value === null && !auth.isKiosk && auth.can('terminal')) {
    side.push(api.get('/ssh/hosts').then((r) => { connectable.value = Array.isArray(r.data) ? new Set(r.data.map((x: any) => x.id)) : null }).catch(() => { connectable.value = null }))
  }
  await Promise.all(side)
}
onMounted(load)
watch(hostId, () => { tab.value = 'findings'; notice.value = ''; load() })

async function collect() {
  collecting.value = true; error.value = ''
  try { await api.post(`/posture/hosts/${hostId.value}/collect`); notice.value = 'Collection started.'; await load() }
  catch (e: any) { error.value = detailOf(e, 'Collection failed.') } finally { collecting.value = false }
}
function onQueued(msg: string) { rebooting.value = false; notice.value = msg; tab.value = 'ops' }
</script>

<style scoped>
.hh { margin: 12px 0 20px; align-items: flex-start; }
.mono-h { font-family: var(--font-mono); font-size: 21px; }
.meta { font-size: 13px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
.stat .d { font-size: 12.5px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.stat .v.sm { font-size: 20px; line-height: 1.4; }
.stat.lnk { color: inherit; text-decoration: none; }
.stat.lnk:hover { border-color: var(--border2); }
.callout { align-items: center; }
.halt { flex-wrap: wrap; }
.layout { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 20px; align-items: start; }
@media (max-width: 1100px) { .layout { grid-template-columns: minmax(0, 1fr); } }
.side { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
.side-kv { grid-template-columns: 120px minmax(0, 1fr); font-size: 13px; }
.side-kv dd { overflow-wrap: anywhere; }
.hist { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
.hist li { display: flex; justify-content: space-between; gap: 10px; align-items: flex-start; font-size: 13px; }
.selbar { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; padding: 8px 16px; border-bottom: 1px solid var(--border); background: color-mix(in srgb, var(--primary) 7%, transparent); font-size: 13px; }
.pills { display: flex; gap: 6px; flex-wrap: wrap; }
.pill { min-height: 30px; padding: 0 12px; border-radius: 999px; font: inherit; font-size: 12.5px; font-weight: 500; cursor: pointer; border: 1px solid var(--border2); background: var(--surface); color: var(--text); }
.pill.on { border-color: var(--primary); background: color-mix(in srgb, var(--primary) 12%, transparent); color: var(--primary); font-weight: 600; }
.t.compact th { padding: 6px 10px; }
.t.compact td { padding: 6px 10px; font-size: 13px; }
.t.compact .ck { width: 34px; padding-right: 0; }
.cve .ttl { max-width: 340px; overflow: hidden; text-overflow: ellipsis; font-size: 12px; }
</style>
