<template>
  <AppShell>
    <div class="page">
      <div><router-link class="lk" to="/patching">← Patching</router-link></div>
      <div class="ph" style="margin-top:12px">
        <div>
          <h1 class="h1">Patching settings</h1>
          <p class="sub">Reusable rules for rollouts: what to install and how (baselines), when hosts may be touched (windows), and where packages come from (mirrors and proxies).</p>
        </div>
        <div class="acts">
          <button class="btn ib" type="button" aria-label="Refresh" title="Refresh" @click="loadAll">↺</button>
        </div>
      </div>

      <div v-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="loadAll">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <nav class="tabs" aria-label="Settings sections">
          <router-link v-for="s in SECTIONS" :key="s.id" class="tab" :class="{ on: route.hash === '#' + s.id }" :to="{ hash: '#' + s.id }">{{ s.label }}</router-link>
        </nav>
        <div v-if="error" class="callout" style="--c:var(--bad)" role="alert">{{ error }}</div>
        <div v-if="notice" class="callout" style="--c:var(--ok)" role="status">{{ notice }}</div>

        <!-- Baselines -->
        <section id="baselines" class="sect" aria-labelledby="h-bl">
          <div class="sh">
            <h2 id="h-bl" class="h2">Baselines</h2>
            <button v-if="auth.isAdmin" class="btn p" type="button" @click="openBaseline()">New baseline</button>
          </div>
          <div class="cards">
            <article v-for="b in baselines" :key="b.id" class="card cardp">
              <div class="row" style="justify-content:space-between;align-items:flex-start">
                <div style="min-width:0"><h3 class="h3">{{ b.name }}</h3><p v-if="b.description" class="muted desc">{{ b.description }}</p></div>
                <span class="b info nd">{{ SCOPE_SHORT[b.config?.scope] || label(b.config?.scope || '') }}</span>
              </div>
              <dl class="kv small">
                <dt>Waves</dt><dd>{{ wavesText(b.config || {}) }}</dd>
                <dt>Reboot</dt><dd>{{ REBOOT_TEXT[b.config?.reboot] || label(b.config?.reboot || '') }}</dd>
                <dt>Checks</dt><dd>{{ checksText(b.config || {}) }}</dd>
                <dt>Used by</dt><dd>{{ usedBy(b) }}</dd>
              </dl>
              <div v-if="auth.isAdmin" class="acts">
                <button class="btn sm" type="button" @click="openBaseline(b)">Edit</button>
                <router-link class="btn sm" :to="{ path: '/patching/new', query: { baseline_id: b.id } }">Use in new rollout</router-link>
                <button class="btn sm d" type="button" @click="removeItem('patch-baselines', b.id, b.name, 'baseline', loadBaselines)">Delete</button>
              </div>
            </article>
          </div>
          <div v-if="loading && !baselines.length" class="card"><div class="empty-state">Loading…</div></div>
          <div v-else-if="!baselines.length" class="card"><div class="empty-state"><b>No baselines</b>A baseline is a saved set of patching settings you can reuse for rollouts.</div></div>
        </section>

        <!-- Maintenance windows -->
        <section id="windows" class="sect" aria-labelledby="h-wn">
          <div class="sh">
            <div><h2 id="h-wn" class="h2">Maintenance windows</h2><p class="sub">Times are shown in each window's own timezone. A rollout only touches hosts while its window is open. A server belongs to one window.</p></div>
            <button v-if="auth.isAdmin" class="btn p" type="button" @click="openWindow()">New window</button>
          </div>
          <div class="cards">
            <article v-for="(w, i) in windows" :key="w.id" class="card cardp">
              <div class="row" style="justify-content:space-between">
                <span class="row" style="gap:8px;min-width:0"><span class="wdot" :style="{ background: winColor(i) }" aria-hidden="true"></span><b class="ell">{{ w.name }}</b></span>
                <span v-if="w.open_now" class="b ok">Open now</span><span v-else class="b off">Closed</span>
              </div>
              <div class="row" style="gap:8px;align-items:baseline">
                <span class="big num">{{ w.servers ?? '—' }}</span>
                <span class="muted ell" :title="(w.group_names || []).join(', ')">servers<template v-if="(w.group_names || []).length"> · {{ w.group_names.join(', ') }}</template></span>
              </div>
              <dl class="kv small">
                <dt>When</dt><dd>{{ whenText(w) }}</dd>
                <template v-if="w.open_now"><dt>Closes</dt><dd>{{ atText(w.closes_at || w.open_until, w.timezone) }}</dd></template>
                <template v-else><dt>Opens</dt><dd>{{ atText(w.next_open, w.timezone) }}</dd></template>
              </dl>
              <div class="acts">
                <button v-if="auth.isAdmin" class="btn sm" type="button" @click="openWindow(w)">Edit</button>
                <button class="btn sm" type="button" @click="openWinHosts(w)">Hosts</button>
                <button v-if="auth.isAdmin" class="btn sm d" type="button" @click="removeItem('patch-windows', w.id, w.name, 'window', loadWindows)">Delete</button>
              </div>
            </article>
          </div>
          <div v-if="loading && !windows.length" class="card"><div class="empty-state">Loading…</div></div>
          <div v-else-if="!windows.length" class="card"><div class="empty-state"><b>No maintenance windows</b>A window says when a rollout may touch hosts.</div></div>

          <!-- Month calendar -->
          <div v-if="windows.length" class="card">
            <div class="bar" style="justify-content:space-between">
              <div class="row" style="gap:6px;flex-wrap:wrap">
                <button class="btn sm ib" type="button" aria-label="Previous month" title="Previous month" @click="setOff(calOff - 1)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15 6-6 6 6 6" /></svg></button>
                <label for="calm" class="vh">Month</label>
                <select id="calm" class="in" style="width:auto;height:28px" :value="calOff" @change="setOff(Number(($event.target as HTMLSelectElement).value))">
                  <option v-for="m in monthOpts" :key="m.v" :value="m.v">{{ m.label }}</option>
                </select>
                <button class="btn sm ib" type="button" aria-label="Next month" title="Next month" @click="setOff(calOff + 1)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 6 6 6-6 6" /></svg></button>
                <button class="btn sm" type="button" @click="setOff(0)">Today</button>
              </div>
              <span class="muted" style="font-size:12.5px" aria-live="polite">{{ cal.summary }}</span>
            </div>
            <div class="tw">
              <table class="cal">
                <caption class="vh">Maintenance windows in {{ cal.title }}</caption>
                <thead><tr><th v-for="d in WEEKDAYS" :key="d" scope="col">{{ d }}</th></tr></thead>
                <tbody>
                  <tr v-for="(row, ri) in cal.rows" :key="ri">
                    <td v-for="(c, ci) in row" :key="ci" :class="{ out: !c.inMonth, past: c.past && c.inMonth, wk: ci >= 5 }" :aria-label="c.aria">
                      <div v-if="c.inMonth" class="dh">
                        <span :class="['dn', { today: c.today }]">{{ c.n }}<span v-if="c.today" class="vh"> (today)</span></span>
                        <span v-if="c.total" class="dt num">{{ c.total }} {{ c.total === 1 ? 'server' : 'servers' }}</span>
                      </div>
                      <span v-for="ch in c.chips" :key="ch.id" class="chip" :style="{ '--wc': ch.color }" :title="ch.title">{{ ch.label }}</span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="foot">Each chip is one window opening that day: start time, in the window's own timezone ({{ tzList }}), and the servers it covers. The number at the top right of a day is how many servers can be patched that day.</div>
          </div>
        </section>

        <!-- Mirrors -->
        <section id="mirrors" class="sect" aria-labelledby="h-mr">
          <div class="sh">
            <div><h2 id="h-mr" class="h2">Mirrors</h2><p class="sub">Package repositories that hosts in the chosen groups use instead of their own. Without a mirror, hosts patch from their own configured repositories.</p></div>
            <button v-if="auth.isAdmin" class="btn p" type="button" @click="openMirror()">New mirror</button>
          </div>
          <div class="card">
            <div class="tw"><table class="t">
              <thead><tr><th>Slug</th><th>Family</th><th>URL</th><th>Key</th><th>Groups</th><th>Reached through</th><th>State</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
              <tbody>
                <tr v-for="m in mirrors" :key="m.id">
                  <td><span class="nm">{{ m.slug }}</span></td>
                  <td><span class="tag">{{ m.family }}</span><span v-if="m.family === 'deb' && m.suite" class="muted mono"> {{ m.suite }}<template v-if="m.components"> {{ m.components }}</template></span></td>
                  <td class="mono">{{ m.base_url }}</td>
                  <td><span v-if="(m.gpg_key || '').trim()" class="b ok nd" title="ASCII-armoured OpenPGP public key">Key set</span><span v-else class="b warn nd">No key</span></td>
                  <td><span v-for="g in m.group_ids" :key="g" class="tag" style="margin-right:4px" :title="groupPath(g)">{{ groupName(g) }}</span><span v-if="!(m.group_ids || []).length" class="muted">—</span></td>
                  <td>{{ reachedThrough(m) }}</td>
                  <td><span v-if="m.enabled" class="b ok">Enabled</span><span v-else class="b off">Disabled</span></td>
                  <td class="r"><template v-if="auth.isAdmin"><button class="btn sm" type="button" @click="openMirror(m)">Edit</button> <button class="btn sm d" type="button" @click="removeItem('patch-repos', m.id, m.slug, 'mirror', loadMirrors)">Delete</button></template></td>
                </tr>
              </tbody>
            </table></div>
            <div v-if="loading && !mirrors.length" class="empty-state">Loading…</div>
            <div v-else-if="!mirrors.length" class="empty-state"><b>No mirrors</b>Without a mirror, hosts patch from their own configured repositories.</div>
          </div>
        </section>

        <!-- Package proxies -->
        <section v-if="auth.isAdmin" id="proxies" class="sect" aria-labelledby="h-px">
          <div class="sh">
            <div><h2 id="h-px" class="h2">Package proxies</h2><p class="sub">An HTTP proxy the package manager uses to reach its repositories. A host uses the enabled proxy whose groups or tags match it.</p></div>
            <button v-if="proxiesState === 'ok'" class="btn p" type="button" @click="openProxy()">New proxy</button>
          </div>
          <div class="card">
            <template v-if="proxiesState === 'ok'">
              <div class="tw"><table class="t">
                <thead><tr><th>Name</th><th>URL</th><th>Families</th><th>Mode</th><th>Login</th><th>Applies to</th><th class="r">Hosts</th><th>Mirrors through it</th><th>State</th><th class="r"><span class="vh">Actions</span></th></tr></thead>
                <tbody>
                  <tr v-for="p in proxies" :key="p.id">
                    <td><span class="nm">{{ p.name }}</span></td>
                    <td class="mono">{{ p.url }}</td>
                    <td>{{ (p.families || []).map(famLabel).join(', ') || '—' }}</td>
                    <td>{{ p.mode === 'rollout' ? 'Only during rollouts' : 'Kept on the host' }}</td>
                    <td>{{ p.credential_name || (p.credential_id ? 'Vault credential' : 'None') }}</td>
                    <td><span v-for="g in p.group_ids || []" :key="g" class="tag" style="margin-right:4px" :title="groupPath(g)">{{ groupName(g) }}</span><span v-for="s in p.tag_selectors || []" :key="s" class="tag" style="margin-right:4px" title="Tag selector">{{ s }}</span><span v-if="!(p.group_ids || []).length && !(p.tag_selectors || []).length" class="muted">No host by default</span></td>
                    <td class="r num">{{ p.hosts ?? '—' }}</td>
                    <td><span v-for="s in p.mirrors || []" :key="s" class="tag" style="margin-right:4px">{{ s }}</span><span v-if="!(p.mirrors || []).length" class="muted">—</span></td>
                    <td><span v-if="p.enabled" class="b ok">Enabled</span><span v-else class="b off">Disabled</span></td>
                    <td class="r"><button class="btn sm" type="button" @click="openProxy(p)">Edit</button> <button class="btn sm d" type="button" @click="removeItem('patch-proxies', p.id, p.name, 'proxy', loadProxies)">Delete</button></td>
                  </tr>
                </tbody>
              </table></div>
              <div v-if="!proxies.length" class="empty-state"><b>No package proxies</b>Hosts reach their repositories directly.</div>
            </template>
            <div v-else-if="proxiesState === 'loading'" class="empty-state">Loading…</div>
            <div v-else-if="proxiesState === 'missing'" class="empty-state"><b>Package proxies are not available yet</b>This posture service does not support package proxies. Update it to manage them here.</div>
            <div v-else class="empty-state"><b>Could not load the package proxies</b>{{ proxiesError }} <div style="margin-top:12px"><button class="btn" type="button" @click="loadProxies">Retry</button></div></div>
          </div>
        </section>
      </div>
    </div>

    <!-- Baseline editor (moved from PatchingView) -->
    <div v-if="bl" class="modal-overlay" @click.self="bl = null">
      <div class="modal" role="dialog" :aria-label="bl.id ? 'Edit baseline' : 'New baseline'" style="width:min(820px,96vw)">
        <div class="modal-header"><span>{{ bl.id ? 'Edit baseline' : 'New baseline' }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="bl = null">×</button></div>
        <div class="modal-body stack" style="gap:16px;max-height:72vh;overflow:auto">
          <div><label for="bl-name" class="lbl">Name</label><input id="bl-name" v-model="bl.name" class="in" maxlength="200" style="width:100%" /></div>
          <div><label for="bl-desc" class="lbl">Description</label><textarea id="bl-desc" v-model="bl.description" class="in" rows="2" maxlength="2000" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
          <div><span class="lbl">Default host groups <span class="muted">(used when a rollout names no hosts)</span></span>
            <div class="card pick"><label v-for="g in groupChoices" :key="g.id" class="row" style="gap:8px;font-size:13px"><input v-model="bl.group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.label }}</label><div v-if="!groups.length" class="muted">No groups.</div></div></div>

          <fieldset class="fs"><legend>What to patch</legend>
            <div style="max-width:320px"><label for="bc-scope" class="lbl">Scope</label>
              <select id="bc-scope" v-model="bl.cfg.scope" class="in" style="width:100%"><option v-for="s in SCOPES" :key="s" :value="s">{{ SCOPE_TEXT[s] }}</option></select></div>
            <div class="grid2" style="grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:12px">
              <div><label for="bc-inc" class="lbl">Include (one pattern per line)</label><textarea id="bc-inc" v-model="bl.text.include" class="in mono" rows="3" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
              <div><label for="bc-exc" class="lbl">Exclude (one pattern per line)</label><textarea id="bc-exc" v-model="bl.text.exclude" class="in mono" rows="3" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
            </div>
            <div class="hint">Patterns may use * and ?. "Named packages" needs at least one include pattern. "Findings" only works for rollouts started from findings.</div>
          </fieldset>

          <fieldset class="fs"><legend>Waves</legend>
            <div class="nums"><div v-for="k in WAVE_KEYS" :key="k"><label :for="'bc-' + k" class="lbl">{{ NUM[k].l }}</label><input :id="'bc-' + k" v-model.number="bl.cfg[k]" type="number" class="in" style="width:100%" :min="RANGES[k][0]" :max="RANGES[k][1]" /><div class="hint">{{ RANGES[k][0] }} to {{ RANGES[k][1] }}. {{ NUM[k].h }}</div></div></div>
            <div style="margin-top:12px"><span class="lbl">Cluster groups <span class="muted">(two hosts of one cluster never share a wave)</span></span>
              <div class="card pick"><label v-for="g in groupChoices" :key="g.id" class="row" style="gap:8px;font-size:13px"><input v-model="bl.cfg.cluster_group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.label }}</label><div v-if="!groups.length" class="muted">No groups.</div></div></div>
          </fieldset>

          <fieldset class="fs"><legend>Checks</legend>
            <div class="hint" style="margin:0 0 10px">Basic checks always run: free space and a consistent package database before; back on SSH, the same services running and the same ports listening after.</div>
            <div class="nums"><div v-for="k in CHECK_KEYS" :key="k"><label :for="'bc-' + k" class="lbl">{{ NUM[k].l }}</label><input :id="'bc-' + k" v-model.number="bl.cfg[k]" type="number" class="in" style="width:100%" :min="RANGES[k][0]" :max="RANGES[k][1]" /><div class="hint">{{ RANGES[k][0] }} to {{ RANGES[k][1] }}. {{ NUM[k].h }}</div></div></div>
            <template v-if="'pre_checks' in defaults">
            <label class="row" style="gap:8px;margin-top:12px;font-size:13.5px"><input v-model="bl.cfg.pre_checks" type="checkbox" class="chk" /> Optional pre-checks (Zabbix problems, cluster peers, open sessions, repositories reachable, health URLs)</label>
            <label class="row" style="gap:8px;margin-top:8px;font-size:13.5px"><input v-model="bl.cfg.post_checks" type="checkbox" class="chk" /> Optional post-checks (health URLs again, no new Zabbix problems during the soak, ignored services)</label>
            <div class="hint">With post-checks off there is no soak wait.</div>
            </template>
            <label class="row" style="gap:8px;margin-top:12px;font-size:13.5px"><input v-model="bl.cfg.block_on_sessions" type="checkbox" class="chk" /> Stop if someone has an open session on the host</label>
            <div class="grid2" style="grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:12px">
              <div><label for="bc-health" class="lbl">Health check URLs (one per line)</label><textarea id="bc-health" v-model="bl.text.health_urls" class="in mono" rows="3" style="height:auto;padding:8px 10px;width:100%" placeholder="https://host.example/health"></textarea></div>
              <div><label for="bc-ign" class="lbl">Services to ignore (one per line)</label><textarea id="bc-ign" v-model="bl.text.ignore_services" class="in mono" rows="3" style="height:auto;padding:8px 10px;width:100%"></textarea></div>
            </div>
          </fieldset>

          <fieldset class="fs"><legend>Reboot</legend>
            <div class="nums">
              <div><label for="bc-ver" class="lbl">Versions</label><select id="bc-ver" v-model="bl.cfg.versions" class="in" style="width:100%"><option value="exact">Exactly the approved versions</option><option value="at_least">The approved versions or newer</option></select></div>
              <div><label for="bc-reboot" class="lbl">Reboot policy</label><select id="bc-reboot" v-model="bl.cfg.reboot" class="in" style="width:100%"><option v-for="s in REBOOTS" :key="s" :value="s">{{ REBOOT_TEXT[s] }}</option></select></div>
              <div><label for="bc-rbw" class="lbl">{{ NUM.reboot_wait_seconds.l }}</label><input id="bc-rbw" v-model.number="bl.cfg.reboot_wait_seconds" type="number" class="in" style="width:100%" :min="RANGES.reboot_wait_seconds[0]" :max="RANGES.reboot_wait_seconds[1]" /><div class="hint">{{ RANGES.reboot_wait_seconds[0] }} to {{ RANGES.reboot_wait_seconds[1] }}. {{ NUM.reboot_wait_seconds.h }}</div></div>
            </div>
          </fieldset>

          <fieldset class="fs"><legend>Zabbix</legend>
            <div class="nums">
              <div><label for="bc-zbx" class="lbl">Zabbix maintenance</label><select id="bc-zbx" v-model="bl.cfg.zabbix" class="in" style="width:100%"><option v-for="s in ZABBIX" :key="s" :value="s">{{ ZABBIX_TEXT[s] }}</option></select></div>
              <div><label for="bc-zsev" class="lbl">{{ NUM.zabbix_min_severity.l }}</label><input id="bc-zsev" v-model.number="bl.cfg.zabbix_min_severity" type="number" class="in" style="width:100%" min="0" max="5" /><div class="hint">0 to 5. {{ NUM.zabbix_min_severity.h }}</div></div>
            </div>
          </fieldset>

          <fieldset class="fs"><legend>Drain and failure</legend>
            <div class="nums">
              <div><label for="bc-drain" class="lbl">Drain template</label><select id="bc-drain" v-model="bl.cfg.drain_template_id" class="in" style="width:100%"><option :value="null">None</option><option v-for="t in tplOptions" :key="t.id" :value="t.id">{{ t.name }}</option></select></div>
              <div><label for="bc-undrain" class="lbl">Undrain template</label><select id="bc-undrain" v-model="bl.cfg.undrain_template_id" class="in" style="width:100%"><option :value="null">None</option><option v-for="t in tplOptions" :key="t.id" :value="t.id">{{ t.name }}</option></select></div>
            </div>
            <div class="hint">Set both or neither. Templates must be enabled, must not need their own approval, and must be bash or ansible.</div>
            <label class="row" style="gap:8px;margin-top:12px;font-size:13.5px"><input v-model="bl.cfg.rollback_on_failure" type="checkbox" class="chk" /> Roll back a host's packages when it fails</label>
          </fieldset>
          <div v-if="blError" class="callout" style="--c:var(--bad)" role="alert">{{ blError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="bl = null">Cancel</button><button class="btn p" type="button" :disabled="!bl.name.trim() || blBusy" @click="submitBaseline">{{ blBusy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>

    <!-- Window editor (moved from PatchingView, plus the groups it covers) -->
    <div v-if="wn" class="modal-overlay" @click.self="wn = null">
      <div class="modal" role="dialog" :aria-label="wn.id ? 'Edit window' : 'New window'" style="width:min(560px,96vw)">
        <div class="modal-header"><span>{{ wn.id ? 'Edit window' : 'New window' }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="wn = null">×</button></div>
        <div class="modal-body stack" style="gap:12px;max-height:72vh;overflow:auto">
          <div><label for="wn-name" class="lbl">Name</label><input id="wn-name" v-model="wn.name" class="in" maxlength="200" style="width:100%" /></div>
          <div><label for="wn-tz" class="lbl">Timezone</label><input id="wn-tz" v-model="wn.timezone" class="in" maxlength="64" style="width:100%" placeholder="UTC or Europe/Berlin" /></div>
          <div><span class="lbl">Days</span><div class="row" style="flex-wrap:wrap;gap:6px 14px"><label v-for="(d, i) in DAYS" :key="d" class="row" style="gap:6px;font-size:13.5px"><input v-model="wn.days" type="checkbox" class="chk" :value="i" /> {{ d }}</label></div></div>
          <div class="row" style="gap:12px;align-items:flex-end">
            <div><label for="wn-start" class="lbl">Start (HH:MM)</label><input id="wn-start" v-model="wn.start" class="in" type="time" /></div>
            <div><label for="wn-dur" class="lbl">Duration (minutes)</label><input id="wn-dur" v-model.number="wn.duration_minutes" class="in" type="number" min="15" max="1440" /><div class="hint">15 to 1440</div></div>
          </div>
          <div><span class="lbl">Host groups this window covers <span class="muted">(child groups included)</span></span>
            <div class="card pick"><label v-for="g in groupChoices" :key="g.id" class="row" style="gap:8px;font-size:13px"><input v-model="wn.group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.label }}</label><div v-if="!groups.length" class="muted">No groups.</div></div>
            <div class="hint">A server belongs to at most one window. Saving fails if a server would be in two.</div></div>
          <div v-if="wnError" class="callout" style="--c:var(--bad)" role="alert">{{ wnError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="wn = null">Cancel</button><button class="btn p" type="button" :disabled="!wn.name.trim() || !wn.days.length || !wn.start || wnBusy" @click="submitWindow">{{ wnBusy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>

    <!-- Window hosts -->
    <div v-if="wh" class="modal-overlay" @click.self="wh = null">
      <div class="modal" role="dialog" :aria-label="`Hosts in ${wh.name}`" style="width:min(560px,96vw)">
        <div class="modal-header"><span>Hosts in {{ wh.name }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="wh = null">×</button></div>
        <div class="modal-body" style="max-height:66vh;overflow:auto;padding:0">
          <div v-if="wh.loading" class="empty-state">Loading…</div>
          <div v-else-if="wh.error" class="callout" style="--c:var(--bad);margin:16px" role="alert">{{ wh.error }}</div>
          <template v-else>
            <div class="tw"><table class="t">
              <thead><tr><th>Host</th><th>IP address</th></tr></thead>
              <tbody><tr v-for="h in wh.items" :key="h.host_id"><td><router-link class="lk" :to="`/posture/hosts/${h.host_id}`">{{ h.hostname }}</router-link></td><td class="mono">{{ h.ip || '—' }}</td></tr></tbody>
            </table></div>
            <div v-if="!wh.items.length" class="empty-state">No server you can see is in this window.</div>
          </template>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="wh = null">Close</button></div>
      </div>
    </div>

    <!-- Mirror editor (moved from PatchingView, plus the proxy) -->
    <div v-if="mr" class="modal-overlay" @click.self="mr = null">
      <div class="modal" role="dialog" :aria-label="mr.id ? 'Edit mirror' : 'New mirror'" style="width:min(640px,96vw)">
        <div class="modal-header"><span>{{ mr.id ? 'Edit mirror' : 'New mirror' }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="mr = null">×</button></div>
        <div class="modal-body stack" style="gap:12px;max-height:72vh;overflow:auto">
          <div class="row" style="gap:12px;align-items:flex-end;flex-wrap:wrap">
            <div style="flex:1 1 200px"><label for="mr-slug" class="lbl">Slug</label><input id="mr-slug" v-model="mr.slug" class="in" maxlength="40" style="width:100%" placeholder="internal-main" /><div class="hint">Lower-case letters, digits and hyphens.</div></div>
            <div><label for="mr-fam" class="lbl">Family</label><select id="mr-fam" v-model="mr.family" class="in"><option value="deb">deb (Debian, Ubuntu)</option><option value="rpm">rpm (RHEL family)</option><option value="zypp">zypp (SUSE)</option></select></div>
          </div>
          <div><label for="mr-url" class="lbl">Base URL</label><input id="mr-url" v-model="mr.base_url" class="in mono" maxlength="500" style="width:100%" placeholder="https://mirror.example/debian" /><div class="hint">Plain http(s) URL without credentials.</div></div>
          <div v-if="mr.family === 'deb'" class="row" style="gap:12px;flex-wrap:wrap">
            <div style="flex:1 1 200px"><label for="mr-suite" class="lbl">Suite</label><input id="mr-suite" v-model="mr.suite" class="in mono" maxlength="80" style="width:100%" placeholder="bookworm" /></div>
            <div style="flex:1 1 200px"><label for="mr-comp" class="lbl">Components</label><input id="mr-comp" v-model="mr.components" class="in mono" maxlength="200" style="width:100%" placeholder="main contrib" /></div>
          </div>
          <div><label for="mr-key" class="lbl">GPG public key (ASCII-armoured)</label><textarea id="mr-key" v-model="mr.gpg_key" class="in mono" rows="6" maxlength="32768" style="height:auto;padding:8px 10px;width:100%" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea><div class="hint">Required. Unsigned mirrors are not supported.</div></div>
          <div><label for="mr-proxy" class="lbl">Reached through</label>
            <select id="mr-proxy" v-model="mr.proxy_id" class="in" style="width:100%" :disabled="proxiesState !== 'ok'">
              <option :value="null">Direct (no proxy)</option>
              <option v-for="p in proxies" :key="p.id" :value="p.id">{{ p.name }}{{ p.enabled ? '' : ' (disabled)' }}</option>
              <option v-if="mr.proxy_id && !proxies.some((p) => p.id === mr.proxy_id)" :value="mr.proxy_id">The current proxy</option>
            </select>
            <div class="hint">{{ proxiesState === 'ok' ? 'Hosts fetch from this mirror through the proxy.' : 'Package proxies could not be loaded; the current setting is kept.' }}</div></div>
          <div><span class="lbl">Host groups that use this mirror</span>
            <div class="card pick"><label v-for="g in groupChoices" :key="g.id" class="row" style="gap:8px;font-size:13px"><input v-model="mr.group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.label }}</label><div v-if="!groups.length" class="muted">No groups.</div></div></div>
          <label class="row" style="gap:8px;font-size:13.5px"><input v-model="mr.enabled" type="checkbox" class="chk" /> Enabled</label>
          <div v-if="mrError" class="callout" style="--c:var(--bad)" role="alert">{{ mrError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="mr = null">Cancel</button><button class="btn p" type="button" :disabled="!mr.slug.trim() || !mr.base_url.trim() || !mr.gpg_key.trim() || mrBusy" @click="submitMirror">{{ mrBusy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>

    <!-- Proxy editor -->
    <div v-if="px" class="modal-overlay" @click.self="px = null">
      <div class="modal" role="dialog" :aria-label="px.id ? 'Edit proxy' : 'New proxy'" style="width:min(640px,96vw)">
        <div class="modal-header"><span>{{ px.id ? 'Edit proxy' : 'New proxy' }}</span><button class="btn sm ib g" type="button" aria-label="Close" @click="px = null">×</button></div>
        <div class="modal-body stack" style="gap:12px;max-height:72vh;overflow:auto">
          <div><label for="px-name" class="lbl">Name</label><input id="px-name" v-model="px.name" class="in" maxlength="40" style="width:100%" placeholder="corp-proxy" /><div class="hint">Lower-case letters, digits and hyphens, starting with a letter or digit.</div></div>
          <div><label for="px-url" class="lbl">Proxy URL</label><input id="px-url" v-model="px.url" class="in mono" maxlength="300" style="width:100%" placeholder="http://proxy.internal:3128" /><div class="hint">http(s)://host[:port], with no path, user or password. The login comes from the vault credential below.</div></div>
          <fieldset class="fs"><legend>Package managers</legend>
            <div class="row" style="flex-wrap:wrap;gap:6px 16px"><label v-for="f in FAMILIES" :key="f.v" class="row" style="gap:6px;font-size:13.5px"><input v-model="px.families" type="checkbox" class="chk" :value="f.v" /> {{ f.l }}</label></div>
          </fieldset>
          <div><label for="px-np" class="lbl">No proxy for (one host, domain or network per line)</label><textarea id="px-np" v-model="px.no_proxy" class="in mono" rows="3" style="height:auto;padding:8px 10px;width:100%" placeholder="repo.internal&#10;10.0.0.0/8"></textarea></div>
          <div><label for="px-cred" class="lbl">Login</label>
            <select id="px-cred" v-model="px.credential_id" class="in" style="width:100%">
              <option :value="null">None (the proxy needs no login)</option>
              <option v-for="c in passwordCreds" :key="c.id" :value="c.id">{{ c.name }} ({{ c.username }})</option>
              <option v-if="px.credential_id && !passwordCreds.some((c) => c.id === px.credential_id)" :value="px.credential_id">{{ px.credential_name || 'The current credential' }}</option>
            </select>
            <div class="hint">A username and password credential from the SeyalRun vault. The password is never shown and reaches the host only inside the job.{{ credsError ? ' ' + credsError : '' }}</div></div>
          <fieldset class="fs"><legend>Mode</legend>
            <label class="row" style="gap:8px;font-size:13.5px"><input v-model="px.mode" type="radio" name="px-mode" value="keep" /> Keep on the host</label>
            <label class="row" style="gap:8px;margin-top:6px;font-size:13.5px"><input v-model="px.mode" type="radio" name="px-mode" value="rollout" /> Only during rollouts (written for a rollout, removed after it)</label>
          </fieldset>
          <div><span class="lbl">Host groups that use this proxy <span class="muted">(child groups included)</span></span>
            <div class="card pick"><label v-for="g in groupChoices" :key="g.id" class="row" style="gap:8px;font-size:13px"><input v-model="px.group_ids" type="checkbox" class="chk" :value="g.id" /> {{ g.label }}</label><div v-if="!groups.length" class="muted">No groups.</div></div></div>
          <div><label for="px-tags" class="lbl">Tag selectors (one per line)</label><textarea id="px-tags" v-model="px.tags" class="in mono" rows="2" style="height:auto;padding:8px 10px;width:100%" placeholder="env=prod,app=db"></textarea><div class="hint">A host matches a line when it has every key=value on it (own or inherited tags). If two proxies match a host, the alphabetically first wins.</div></div>
          <label class="row" style="gap:8px;font-size:13.5px"><input v-model="px.enabled" type="checkbox" class="chk" /> Enabled</label>
          <div v-if="pxError" class="callout" style="--c:var(--bad)" role="alert">{{ pxError }}</div>
        </div>
        <div class="modal-footer"><button class="btn" type="button" @click="px = null">Cancel</button><button class="btn p" type="button" :disabled="!px.name.trim() || !px.url.trim() || pxBusy" @click="submitProxy">{{ pxBusy ? 'Saving…' : 'Save' }}</button></div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useConfirm } from '@/composables/useConfirm'
import { parseSelector } from '@/components/common/tags'
import { ago, dayList, DAYS, detailOf, isDown, label } from '@/composables/patchingUtil'
import { appTz } from '@/composables/timezone'

const auth = useAuthStore()
const route = useRoute()
const { confirm } = useConfirm()

const SECTIONS = computed(() => [
  { id: 'baselines', label: 'Baselines' }, { id: 'windows', label: 'Maintenance windows' }, { id: 'mirrors', label: 'Mirrors' },
  ...(auth.isAdmin ? [{ id: 'proxies', label: 'Package proxies' }] : []),
])

// Values mirror rollout_core.py (SCOPES, REBOOT_POLICIES, ZABBIX_MODES, _INT_RANGES).
const SCOPES = ['security', 'all', 'findings', 'packages']
const SCOPE_TEXT: Record<string, string> = { security: 'Security updates only', all: 'All updates', findings: 'Packages named by findings', packages: 'Named packages only' }
const SCOPE_SHORT: Record<string, string> = { security: 'Security only', all: 'All updates', findings: 'From findings', packages: 'Named packages' }
const REBOOTS = ['never', 'if_required', 'always']
const REBOOT_TEXT: Record<string, string> = { never: 'Never reboot', if_required: 'Reboot if required', always: 'Always reboot' }
const ZABBIX = ['off', 'optional', 'required']
const ZABBIX_TEXT: Record<string, string> = { off: 'Off', optional: 'Optional (continue if Zabbix is unreachable)', required: 'Required (stop if Zabbix fails)' }
const RANGES: Record<string, [number, number]> = {
  canary_size: [1, 100], second_percent: [1, 100], batch_size: [1, 500], concurrency: [1, 100], max_failures: [0, 1000],
  soak_minutes: [0, 1440], reboot_wait_seconds: [60, 3000], min_free_mb_root: [0, 1_000_000], min_free_mb_boot: [0, 1_000_000], zabbix_min_severity: [0, 5],
}
const NUM: Record<string, { l: string; h: string }> = {
  canary_size: { l: 'Canary hosts', h: 'Hosts in the first wave.' },
  second_percent: { l: 'Second wave (%)', h: 'Share of hosts in the second wave.' },
  batch_size: { l: 'Batch size', h: 'Hosts per wave after that.' },
  concurrency: { l: 'Hosts at once', h: 'Hosts patched in parallel in a wave.' },
  max_failures: { l: 'Failures allowed', h: 'The rollout halts when more hosts fail.' },
  soak_minutes: { l: 'Soak (minutes)', h: 'Wait after a wave before the next.' },
  min_free_mb_root: { l: 'Free space on / (MB)', h: 'Minimum before patching.' },
  min_free_mb_boot: { l: 'Free space on /boot (MB)', h: 'Minimum before patching.' },
  reboot_wait_seconds: { l: 'Reboot wait (seconds)', h: 'How long to wait for the host to return.' },
  zabbix_min_severity: { l: 'Minimum problem severity', h: 'Open Zabbix problems at or above this block patching.' },
}
const WAVE_KEYS = ['canary_size', 'second_percent', 'batch_size', 'concurrency', 'max_failures', 'soak_minutes']
const CHECK_KEYS = ['min_free_mb_root', 'min_free_mb_boot']
const LIST_KEYS = ['include', 'exclude', 'health_urls', 'ignore_services']
const FAMILIES = [{ v: 'apt', l: 'apt' }, { v: 'dnf', l: 'dnf / yum' }, { v: 'zypper', l: 'zypper' }]
const famLabel = (f: string) => FAMILIES.find((x) => x.v === f)?.l || f
const PROXY_NAME = /^[a-z0-9][a-z0-9-]{0,39}$/
const PROXY_URL = /^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/?$/

const loading = ref(false)
const unavailable = ref(false)
const error = ref('')
const notice = ref('')

const baselines = ref<any[]>([])
const defaults = ref<Record<string, any>>({})
const windows = ref<any[]>([])
const mirrors = ref<any[]>([])
const proxies = ref<any[]>([])
const proxiesState = ref<'loading' | 'ok' | 'missing' | 'error'>('loading')
const proxiesError = ref('')
const rollouts = ref<any[]>([])
const groups = ref<{ id: string; name: string; parent_id?: string | null }[]>([])
const templates = ref<any[]>([])
const creds = ref<any[]>([])
const credsError = ref('')
const passwordCreds = computed(() => creds.value.filter((c) => c.secret_type === 'password'))
// Only bash and ansible templates can drain or undrain a host.
const tplOptions = computed(() => templates.value.filter((t) => ['bash_script', 'ansible_playbook'].includes(t.action_type) && t.enabled !== false))

// ---- groups ------------------------------------------------------------------
const groupById = computed(() => new Map(groups.value.map((g) => [g.id, g])))
function groupPath(id: string): string {
  const parts: string[] = []
  const seen = new Set<string>()
  let cur = groupById.value.get(id)
  while (cur && !seen.has(cur.id)) { seen.add(cur.id); parts.unshift(cur.name || cur.id); cur = cur.parent_id ? groupById.value.get(cur.parent_id) : undefined }
  return parts.join(' › ') || id
}
const groupName = (id: string) => groupById.value.get(id)?.name || id
const groupChoices = computed(() => groups.value.map((g) => ({ id: g.id, label: groupPath(g.id) })).sort((a, b) => a.label.localeCompare(b.label)))

// ---- loading -----------------------------------------------------------------
async function guard(fn: () => Promise<void>, what: string) {
  error.value = ''
  try { await fn() } catch (e: any) { if (isDown(e)) unavailable.value = true; else error.value = detailOf(e, `Could not load ${what}.`) }
}
const loadBaselines = () => guard(async () => { const d = (await api.get('/posture/patch-baselines')).data; baselines.value = d?.items || []; defaults.value = d?.defaults || {} }, 'baselines')
const loadWindows = () => guard(async () => { windows.value = (await api.get('/posture/patch-windows')).data || [] }, 'windows')
const loadMirrors = () => guard(async () => { mirrors.value = (await api.get('/posture/patch-repos')).data || [] }, 'mirrors')
async function loadProxies() {
  if (!auth.isAdmin) return
  proxiesState.value = 'loading'; proxiesError.value = ''
  try { proxies.value = (await api.get('/posture/patch-proxies')).data || []; proxiesState.value = 'ok' }
  catch (e: any) {
    proxies.value = []
    if (e?.response?.status === 404 || e?.response?.status === 405) proxiesState.value = 'missing'
    else { proxiesState.value = 'error'; proxiesError.value = detailOf(e, 'Try again.') }
  }
}
async function loadRefs() {
  const jobs: Promise<unknown>[] = [
    api.get('/host-groups').then((r) => { groups.value = (r.data || []).map((g: any) => ({ id: g.id, name: g.name || g.id, parent_id: g.parent_id || null })) }).catch(() => { groups.value = [] }),
    api.get('/posture/patches').then((r) => { rollouts.value = r.data?.items || [] }).catch(() => { rollouts.value = [] }),
  ]
  if (auth.isAdmin) {
    jobs.push(api.get('/job-templates').then((r) => { templates.value = r.data || [] }).catch(() => { templates.value = [] }))
    jobs.push(api.get('/credentials').then((r) => { creds.value = r.data || []; credsError.value = '' }).catch(() => { creds.value = []; credsError.value = 'The credential list could not be loaded.' }))
  }
  await Promise.all(jobs)
}
async function loadAll() {
  loading.value = true; unavailable.value = false
  await Promise.all([loadBaselines(), loadWindows(), loadMirrors(), loadProxies(), loadRefs()])
  loading.value = false
  scrollToHash()
}
function scrollToHash() {
  const id = (route.hash || '').replace(/^#/, '')
  if (!id) return
  nextTick(() => document.getElementById(id)?.scrollIntoView({ block: 'start' }))
}
onMounted(loadAll)
watch(() => route.hash, scrollToHash)

async function removeItem(path: string, id: string, name: string, what: string, reload: () => void) {
  if (!(await confirm(`Delete ${what} "${name}"?`, { title: `Delete ${what}`, confirmLabel: 'Delete', danger: true }))) return
  error.value = ''; notice.value = ''
  try { await api.delete(`/posture/${path}/${id}`); notice.value = `Deleted ${what} "${name}".`; await reload() }
  catch (e: any) { error.value = detailOf(e, `Could not delete the ${what}.`) }
}
const lines = (s: string) => [...new Set((s || '').split('\n').map((x) => x.trim()).filter(Boolean))]

// ---- baseline cards ----------------------------------------------------------
function wavesText(c: any) {
  if (c.canary_size == null) return '—'
  return `canary ${c.canary_size} → ${c.second_percent}% → batches of ${c.batch_size}`
}
// Frozen plans and old baselines without the switches read as on (the old behaviour).
const on = (v: any) => v !== false
function checksText(c: any) {
  const pre: string[] = []
  const post: string[] = []
  if (on(c.pre_checks)) {
    if (c.zabbix && c.zabbix !== 'off') pre.push('Zabbix problems')
    if (on(c.pre_cluster) && (c.cluster_group_ids || []).length) pre.push('cluster peers')
    if (c.block_on_sessions) pre.push('nobody logged in')
    if (on(c.pre_repo_reachable)) pre.push('repositories reachable')
    if (on(c.pre_health) && (c.health_urls || []).length) pre.push('health URLs')
    if (c.pre_playbook_id) pre.push('playbook')
  }
  if (on(c.post_checks)) {
    if (on(c.post_health) && (c.health_urls || []).length) post.push('health URLs')
    if (c.zabbix && c.zabbix !== 'off') post.push('no new Zabbix problems')
    if (c.post_playbook_id) post.push('playbook')
  }
  const parts = ['basic']
  if (pre.length) parts.push(`before: ${pre.join(', ')}`)
  if (post.length) parts.push(`after: ${post.join(', ')}`)
  return parts.join(' · ')
}
function usedBy(b: any) {
  const n = rollouts.value.filter((r) => r.baseline_id === b.id).length
  const g = (b.group_ids || []).map(groupName)
  const rs = n ? `${n} ${n === 1 ? 'rollout' : 'rollouts'}` : 'No rollouts yet'
  return g.length ? `${rs} · ${g.join(', ')}` : rs
}

// ---- baseline editor (moved from PatchingView) -------------------------------
const bl = ref<any>(null)
const blBusy = ref(false); const blError = ref('')
function openBaseline(b?: any) {
  const cfg: Record<string, any> = JSON.parse(JSON.stringify({ ...defaults.value, ...(b?.config || {}) }))
  const text: Record<string, string> = {}
  for (const k of LIST_KEYS) { text[k] = (cfg[k] || []).join('\n'); delete cfg[k] }
  bl.value = { id: b?.id || '', name: b?.name || '', description: b?.description || '', group_ids: [...(b?.group_ids || [])], cfg, text }
  blError.value = ''
}
function baselineProblem(f: any): string {
  for (const [k, [lo, hi]] of Object.entries(RANGES)) {
    const v = f.cfg[k]
    if (!Number.isInteger(v) || v < lo || v > hi) return `${NUM[k]?.l || k} must be a whole number from ${lo} to ${hi}.`
  }
  if (!!f.cfg.drain_template_id !== !!f.cfg.undrain_template_id) return 'Set both the drain and the undrain template, or neither.'
  if (f.cfg.scope === 'packages' && !lines(f.text.include).length) return 'The scope "Named packages only" needs at least one include pattern.'
  return ''
}
async function submitBaseline() {
  const f = bl.value
  if (!f) return
  const problem = baselineProblem(f)
  if (problem) { blError.value = problem; return }
  const config: Record<string, any> = { ...f.cfg, drain_template_id: f.cfg.drain_template_id || null, undrain_template_id: f.cfg.undrain_template_id || null }
  for (const k of LIST_KEYS) config[k] = lines(f.text[k])
  blBusy.value = true; blError.value = ''
  try {
    const body = { name: f.name.trim(), description: f.description, group_ids: f.group_ids, config }
    if (f.id) await api.put(`/posture/patch-baselines/${f.id}`, body); else await api.post('/posture/patch-baselines', body)
    bl.value = null; notice.value = 'Baseline saved.'; await loadBaselines()
  } catch (e: any) { blError.value = detailOf(e, 'Could not save the baseline.') } finally { blBusy.value = false }
}

// ---- window cards ------------------------------------------------------------
const WIN_COLORS = ['var(--primary)', 'var(--pend)', 'var(--ok)', 'var(--warn)', 'var(--bad)', 'var(--muted)']
const winColor = (i: number) => WIN_COLORS[i % WIN_COLORS.length]
function endTime(start: string, minutes: number) {
  const [h, m] = (start || '00:00').split(':').map(Number)
  const t = h * 60 + m + (minutes || 0)
  const days = Math.floor(t / 1440)
  const e = t % 1440
  return `${String(Math.floor(e / 60)).padStart(2, '0')}:${String(e % 60).padStart(2, '0')}${days ? ` (+${days} day)` : ''}`
}
function dayRange(d: number[]) {
  const s = [...(d || [])].sort((a, b) => a - b)
  if (s.length === 7) return 'Every day'
  // Collapse a run of three or more consecutive days into "Mon–Thu".
  if (s.length >= 3 && s.every((x, i) => i === 0 || x === s[i - 1] + 1)) return `${DAYS[s[0]].slice(0, 3)}–${DAYS[s[s.length - 1]].slice(0, 3)}`
  return dayList(s)
}
const whenText = (w: any) => `${dayRange(w.days)} · ${w.start}–${endTime(w.start, w.duration_minutes)} ${w.timezone}`
function atText(iso: string | null | undefined, tz: string) {
  if (!iso) return '—'
  const d = new Date(iso)
  let txt: string
  try { txt = d.toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: tz || 'UTC' }) }
  catch { txt = d.toLocaleString() }
  const s = Math.round((d.getTime() - Date.now()) / 1000)
  const rel = s <= 0 ? ago(iso) : s < 3600 ? `in ${Math.max(1, Math.round(s / 60))} min` : s < 86400 ? `in ${Math.round(s / 3600)} h` : `in ${Math.round(s / 86400)} d`
  return `${txt} · ${rel}`
}

// ---- month calendar (occurrences computed here from days/start/timezone) -----
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
const CAL_RANGE = 12
const calOff = ref(0)
function setOff(o: number) { calOff.value = Math.max(-CAL_RANGE, Math.min(CAL_RANGE, o)) }
const now0 = new Date()
const monthName = (y: number, m: number) => new Date(y, m, 1).toLocaleString(undefined, { month: 'long', year: 'numeric' })
const monthOpts = computed(() => {
  const out: { v: number; label: string }[] = []
  for (let k = -CAL_RANGE; k <= CAL_RANGE; k++) { const d = new Date(now0.getFullYear(), now0.getMonth() + k, 1); out.push({ v: k, label: monthName(d.getFullYear(), d.getMonth()) }) }
  return out
})
const tzList = computed(() => [...new Set(windows.value.map((w) => w.timezone || 'UTC'))].join(', ') || 'UTC')
const cal = computed(() => {
  const view = new Date(now0.getFullYear(), now0.getMonth() + calOff.value, 1)
  const y = view.getFullYear(), m = view.getMonth()
  const today = new Date(); today.setHours(0, 0, 0, 0)
  const lead = (new Date(y, m, 1).getDay() + 6) % 7          // Monday = 0
  const daysIn = new Date(y, m + 1, 0).getDate()
  const nRows = Math.ceil((lead + daysIn) / 7)
  const rows: any[][] = []
  let openings = 0
  const wins = windows.value.map((w, i) => ({ w, color: winColor(i) }))
  for (let r = 0; r < nRows; r++) {
    const row: any[] = []
    for (let dow = 0; dow < 7; dow++) {
      const dn = r * 7 + dow - lead + 1
      const inMonth = dn >= 1 && dn <= daysIn
      const date = new Date(y, m, dn)
      const past = date < today
      const isToday = date.getTime() === today.getTime()
      // A window's days are weekdays in its own timezone, and a calendar date has the
      // same weekday everywhere, so the date itself decides whether it opens.
      const hits = inMonth ? wins.filter(({ w }) => (w.days || []).includes(dow)) : []
      const total = hits.reduce((t, { w }) => t + (w.servers || 0), 0)
      if (inMonth && !past) openings += hits.length
      row.push({
        n: dn, inMonth, past, today: isToday, total,
        aria: inMonth ? `${date.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })}: ${hits.length ? hits.map(({ w }) => `${w.name} at ${w.start} ${w.timezone}, ${w.servers ?? 0} servers`).join('; ') : 'no window'}` : undefined,
        chips: hits.map(({ w, color }) => ({ id: w.id, color, label: `${w.start} ${w.name} · ${w.servers ?? 0}`, title: `${w.name}: ${whenText(w)}, ${w.servers ?? 0} servers` })),
      })
    }
    rows.push(row)
  }
  const title = monthName(y, m)
  const lastDay = new Date(y, m + 1, 0)
  const summary = lastDay < today ? 'Past month' : `${openings} window ${openings === 1 ? 'opening' : 'openings'} still to come in ${title}`
  return { rows, title, summary }
})

// ---- window editor (moved from PatchingView) ---------------------------------
const wn = ref<any>(null)
const wnBusy = ref(false); const wnError = ref('')
function openWindow(w?: any) {
  wn.value = { id: w?.id || '', name: w?.name || '', timezone: w?.timezone || appTz(), days: [...(w?.days || [])], start: w?.start || '02:00', duration_minutes: w?.duration_minutes || 120, group_ids: [...(w?.group_ids || [])] }
  wnError.value = ''
}
async function submitWindow() {
  const f = wn.value
  if (!f) return
  wnBusy.value = true; wnError.value = ''
  try {
    const body = { name: f.name.trim(), timezone: f.timezone.trim() || appTz(), days: [...f.days].sort(), start: f.start, duration_minutes: f.duration_minutes, group_ids: f.group_ids }
    if (f.id) await api.put(`/posture/patch-windows/${f.id}`, body); else await api.post('/posture/patch-windows', body)
    wn.value = null; notice.value = 'Window saved.'; await loadWindows()
  } catch (e: any) {
    // 409: a server would be in two windows; the API names the host and both windows.
    wnError.value = detailOf(e, e?.response?.status === 409 ? 'A server would be in two maintenance windows.' : 'Could not save the window.')
  } finally { wnBusy.value = false }
}
const wh = ref<{ name: string; loading: boolean; error: string; items: any[] } | null>(null)
async function openWinHosts(w: any) {
  wh.value = { name: w.name, loading: true, error: '', items: [] }
  try { const items = (await api.get(`/posture/patch-windows/${w.id}/hosts`)).data || []; if (wh.value) { wh.value.items = items; wh.value.loading = false } }
  catch (e: any) { if (wh.value) { wh.value.loading = false; wh.value.error = detailOf(e, 'Could not load the hosts in this window.') } }
}

// ---- mirrors -----------------------------------------------------------------
function reachedThrough(m: any) {
  if (!m.proxy_id) return 'Direct'
  return proxies.value.find((p) => p.id === m.proxy_id)?.name || 'A package proxy'
}
const mr = ref<any>(null)
const mrBusy = ref(false); const mrError = ref('')
function openMirror(m?: any) {
  mr.value = { id: m?.id || '', slug: m?.slug || '', family: m?.family || 'deb', base_url: m?.base_url || '', suite: m?.suite || '', components: m?.components || '', gpg_key: m?.gpg_key || '', group_ids: [...(m?.group_ids || [])], enabled: m ? !!m.enabled : true, proxy_id: m?.proxy_id || null }
  mrError.value = ''
}
async function submitMirror() {
  const f = mr.value
  if (!f) return
  mrBusy.value = true; mrError.value = ''
  try {
    const body = { slug: f.slug.trim(), family: f.family, base_url: f.base_url.trim(), suite: f.family === 'deb' ? f.suite.trim() : '', components: f.family === 'deb' ? f.components.trim() : '', gpg_key: f.gpg_key.trim(), group_ids: f.group_ids, enabled: f.enabled, proxy_id: f.proxy_id || null }
    if (f.id) await api.put(`/posture/patch-repos/${f.id}`, body); else await api.post('/posture/patch-repos', body)
    mr.value = null; notice.value = 'Mirror saved.'; await loadMirrors()
  } catch (e: any) { mrError.value = detailOf(e, 'Could not save the mirror.') } finally { mrBusy.value = false }
}

// ---- package proxies ---------------------------------------------------------
const px = ref<any>(null)
const pxBusy = ref(false); const pxError = ref('')
function openProxy(p?: any) {
  px.value = {
    id: p?.id || '', name: p?.name || '', url: p?.url || '', families: [...(p?.families || ['apt', 'dnf', 'zypper'])],
    no_proxy: (p?.no_proxy || []).join('\n'), credential_id: p?.credential_id || null, credential_name: p?.credential_name || '',
    mode: p?.mode || 'keep', group_ids: [...(p?.group_ids || [])], tags: (p?.tag_selectors || []).join('\n'), enabled: p ? !!p.enabled : true,
  }
  pxError.value = ''
}
function proxyProblem(f: any): string {
  if (!PROXY_NAME.test(f.name.trim())) return 'Name: lower-case letters, digits and hyphens, starting with a letter or digit (at most 40).'
  if (!PROXY_URL.test(f.url.trim())) return 'The URL must be http(s)://host[:port] with no path, user or password.'
  if (!f.families.length) return 'Choose at least one package manager.'
  for (const line of lines(f.tags)) { const { error: err } = parseSelector(line); if (err) return `Tag selector "${line}": ${err}` }
  return ''
}
async function submitProxy() {
  const f = px.value
  if (!f) return
  const problem = proxyProblem(f)
  if (problem) { pxError.value = problem; return }
  pxBusy.value = true; pxError.value = ''
  try {
    const body = {
      name: f.name.trim(), url: f.url.trim().replace(/\/$/, ''), families: FAMILIES.map((x) => x.v).filter((v) => f.families.includes(v)),
      no_proxy: lines(f.no_proxy), credential_id: f.credential_id || null, mode: f.mode, group_ids: f.group_ids,
      tag_selectors: lines(f.tags).map((l) => parseSelector(l).canonical), enabled: f.enabled,
    }
    if (f.id) await api.put(`/posture/patch-proxies/${f.id}`, body); else await api.post('/posture/patch-proxies', body)
    px.value = null; notice.value = 'Proxy saved.'; await Promise.all([loadProxies(), loadMirrors()])
  } catch (e: any) { pxError.value = detailOf(e, 'Could not save the proxy.') } finally { pxBusy.value = false }
}
</script>

<style scoped>
.sect { display: flex; flex-direction: column; gap: 12px; scroll-margin-top: 12px; }
/* Flex and grid children default to min-width: auto, so a wide table would widen the
   page instead of scrolling inside its .tw box. */
.stack, .stack > *, .sect > * { min-width: 0; }
.sect > .sh { display: flex; justify-content: space-between; align-items: flex-end; gap: 12px; flex-wrap: wrap; }
.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 12px; }
.cardp { padding: 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.h3 { font-size: 14.5px; font-weight: 600; margin: 0; }
.desc { margin: 2px 0 0; font-size: 12.5px; }
.kv.small { grid-template-columns: 76px minmax(0, 1fr); font-size: 12.5px; gap: 6px 12px; }
.ell { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.wdot { width: 10px; height: 10px; border-radius: 3px; flex: none; }
.big { font-size: 28px; font-weight: 700; line-height: 1; }
.cal { width: 100%; min-width: 720px; border-collapse: collapse; table-layout: fixed; }
.cal th { font-size: 12px; font-weight: 500; color: var(--muted); padding: 8px; text-align: left; border-bottom: 1px solid var(--border); background: var(--surface2); }
.cal td { vertical-align: top; height: 92px; padding: 6px 8px; border-right: 1px solid var(--border); border-bottom: 1px solid var(--border); }
.cal td:last-child { border-right: 0; }
.cal tr:last-child td { border-bottom: 0; }
.cal td.wk { background: color-mix(in srgb, var(--surface2) 50%, transparent); }
.cal td.out { background: var(--surface2); }
.cal td.past { opacity: .55; }
.dh { display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; gap: 4px; }
.dn { font-size: 13px; font-weight: 600; }
.dn.today { display: inline-grid; place-items: center; width: 24px; height: 24px; border-radius: 999px; background: var(--primary); color: #fff; font-size: 12.5px; }
.dt { font-size: 11.5px; font-weight: 600; color: var(--muted); white-space: nowrap; }
.chip { display: block; font-size: 11.5px; font-weight: 600; padding: 2px 6px; margin-top: 3px; border-radius: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-variant-numeric: tabular-nums;
  background: color-mix(in srgb, var(--wc) 14%, transparent); color: var(--wc); border-left: 3px solid var(--wc); }
.pick { max-height: 160px; overflow: auto; padding: 8px 10px; display: flex; flex-direction: column; gap: 6px; }
.fs { border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px 14px; margin: 0; min-width: 0; }
.fs legend { padding: 0 6px; font-weight: 600; font-size: 13px; }
.nums { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
</style>
