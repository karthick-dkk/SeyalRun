<template>
  <AppShell>
    <div class="page">
      <p class="sub" style="margin:0 0 10px"><router-link class="lk" to="/patching">Patching</router-link> / New rollout</p>
      <div class="ph">
        <div>
          <h1 class="h1">New rollout</h1>
          <p class="sub">Choose the hosts, what to install and how to roll it out. Nothing runs until the plan is approved and a window is open.</p>
        </div>
      </div>

      <div v-if="!auth.isAdmin" class="card"><div class="empty-state">
        <b>Only an admin can create rollouts</b>
        Ask an admin to plan the rollout for you.
        <div style="margin-top:12px"><router-link class="btn" to="/patching">Back to Patching</router-link></div>
      </div></div>

      <div v-else-if="unavailable" class="card"><div class="empty-state">
        <b>Posture service is not available</b>
        The posture service is not deployed or not reachable yet.
        <div style="margin-top:12px"><button class="btn" type="button" @click="loadAll">Retry</button></div>
      </div></div>

      <div v-else class="stack">
        <ol class="steps" aria-label="Steps">
          <li v-for="(s, i) in STEPS" :key="s.t">
            <button type="button" class="card step" :class="{ on: step === i }" :aria-current="step === i ? 'step' : undefined" @click="step = i">
              <span class="num-c" :class="{ on: step === i, done: i < step }" aria-hidden="true">{{ i + 1 }}</span>
              <span class="st-t"><b>{{ s.t }}</b><span class="muted">{{ stepSummary(i) || s.s }}</span></span>
            </button>
          </li>
        </ol>
        <div v-if="loadError" class="callout" style="--c:var(--bad)" role="alert">{{ loadError }}</div>

        <div class="split">
          <div class="main stack" style="gap:18px">
            <!-- 1 Targets -->
            <section v-if="step === 0" class="card pad stack" style="gap:16px" aria-label="Targets">
              <div><label for="nr-name" class="lbl">Rollout name</label><input id="nr-name" v-model="name" class="in big" maxlength="200" placeholder="December security" /></div>
              <div class="modes" role="radiogroup" aria-label="Choose hosts by">
                <button v-for="m in MODES" :key="m.k" type="button" role="radio" :aria-checked="mode === m.k" class="mode" @click="mode = m.k">
                  <b>{{ m.l }}</b><span class="muted">{{ m.s }}</span><span v-if="modeCount(m.k)" class="cnt" style="align-self:flex-start">{{ modeCount(m.k) }} chosen</span>
                </button>
              </div>

              <!-- Host tree -->
              <div v-if="mode === 'groups'" class="box">
                <div class="box-h">
                  <span class="st-t"><b style="font-size:13px">Host tree</b><span class="muted">Hosts you can see · counts include child groups</span></span>
                  <span class="acts">
                    <button class="btn sm" type="button" @click="expandAll">Expand all</button>
                    <button class="btn sm" type="button" @click="collapseAll">Collapse all</button>
                  </span>
                </div>
                <ul class="tree">
                  <li v-for="row in treeRows" :key="row.key" :style="{ paddingLeft: 8 + row.depth * 24 + 'px' }">
                    <template v-if="row.kind === 'group'">
                      <button v-if="row.hasKids" type="button" class="tg" :aria-expanded="openIds.has(row.g.id)" :aria-label="`${openIds.has(row.g.id) ? 'Collapse' : 'Expand'} ${row.g.name}`" @click="toggleOpen(row.g.id)">
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" :style="{ transform: `rotate(${openIds.has(row.g.id) ? 90 : 0}deg)` }"><path d="m9 6 6 6-6 6" /></svg>
                      </button>
                      <span v-else class="tg-sp"></span>
                      <input :id="`g-${row.g.id}`" type="checkbox" class="chk" :checked="groupIds.includes(row.g.id) || implied(row.g.id)" :disabled="implied(row.g.id)" @change="toggleGroup(row.g.id)" />
                      <label :for="`g-${row.g.id}`" class="tl" :title="implied(row.g.id) ? 'Included by a parent group' : undefined"><span style="font-weight:500">{{ row.g.name }}</span><span class="muted">{{ tagLine(row.g.tags) }}</span></label>
                      <span class="muted num">{{ countOf(row.g.id) }} host{{ countOf(row.g.id) === 1 ? '' : 's' }}</span>
                    </template>
                    <template v-else-if="row.kind === 'host'">
                      <span class="tg-sp"></span>
                      <input :id="`h-${row.key}`" type="checkbox" class="chk" :checked="hostIncluded(row.h)" :disabled="hostByGroup(row.h)" @change="toggleHost(row.h.host_id)" />
                      <label :for="`h-${row.key}`" class="tl"><span class="mono" style="font-size:13px">{{ row.h.hostname }}</span><span class="muted mono">{{ row.h.ip }}</span></label>
                    </template>
                    <template v-else>
                      <span class="tg-sp"></span><span class="muted" style="font-size:13px">+ {{ row.more }} more host{{ row.more === 1 ? '' : 's' }}</span>
                    </template>
                  </li>
                </ul>
                <div v-if="!groups.length" class="empty-state" style="padding:24px"><b>No host groups</b>Use tags or pick hosts one by one.</div>
              </div>

              <!-- Tags -->
              <div v-else-if="mode === 'tags'" class="box pad stack" style="gap:10px">
                <form class="row" style="flex-wrap:wrap;gap:8px" @submit.prevent="addTag">
                  <label for="nr-tag" class="vh">Tag selector</label>
                  <input id="nr-tag" v-model="tagInput" class="in mono" list="nr-tag-list" placeholder="env=prod,app=db" style="flex:1 1 240px;min-width:0" autocomplete="off" />
                  <datalist id="nr-tag-list"><option v-for="t in knownTags" :key="t" :value="t" /></datalist>
                  <button class="btn" type="submit" :disabled="!tagInput.trim()">Add selector</button>
                </form>
                <div v-if="tagError" class="hint" style="color:var(--bad)" role="alert">{{ tagError }}</div>
                <div class="hint" style="margin:0">A host matches a selector when it has every key=value in it (own or inherited tags). Several selectors add up.</div>
                <ul class="chips">
                  <li v-for="s in tagSelectors" :key="s" class="chip"><span class="mono">{{ s }}</span><span class="muted">{{ tagMatches(s) }} host{{ tagMatches(s) === 1 ? '' : 's' }}</span><button type="button" class="x" :aria-label="`Remove selector ${s}`" @click="tagSelectors = tagSelectors.filter((x) => x !== s)">×</button></li>
                </ul>
              </div>

              <!-- Hosts -->
              <div v-else-if="mode === 'hosts'" class="box">
                <div class="box-h">
                  <label for="nr-hf" class="vh">Filter hosts</label>
                  <input id="nr-hf" v-model="hostFilter" type="search" class="in" placeholder="Filter by name or IP" style="flex:1 1 220px;min-width:0" />
                  <span class="muted" style="font-size:12.5px">{{ hostIds.length }} selected</span>
                </div>
                <ul class="tree" style="max-height:420px;overflow:auto">
                  <li v-for="h in pickHosts" :key="h.host_id" style="padding-left:14px">
                    <input :id="`hp-${h.host_id}`" v-model="hostIds" type="checkbox" class="chk" :value="h.host_id" />
                    <label :for="`hp-${h.host_id}`" class="tl"><span class="mono" style="font-size:13px">{{ h.hostname }}</span><span class="muted mono">{{ h.ip }}</span><span v-if="h.os_family && h.os_family !== 'linux'" class="tag">{{ h.os_family }}</span></label>
                  </li>
                </ul>
                <div v-if="!pickHosts.length" class="empty-state" style="padding:24px">No hosts match.</div>
                <div v-else-if="pickHostsTotal > pickHosts.length" class="hint" style="padding:0 14px 10px">Showing {{ pickHosts.length }} of {{ pickHostsTotal }}. Filter to narrow.</div>
              </div>

              <!-- Findings -->
              <div v-else class="box">
                <div class="box-h">
                  <label for="nr-ff" class="vh">Search open findings</label>
                  <input id="nr-ff" v-model="findingQ" type="search" class="in" placeholder="Search CVE, package or host" style="flex:1 1 220px;min-width:0" />
                  <span class="muted" style="font-size:12.5px">{{ findingIds.length }} selected</span>
                </div>
                <ul class="tree" style="max-height:420px;overflow:auto">
                  <li v-for="fd in findingRows" :key="fd.id" style="padding-left:14px">
                    <input :id="`f-${fd.id}`" v-model="findingIds" type="checkbox" class="chk" :value="fd.id" />
                    <label :for="`f-${fd.id}`" class="tl">
                      <span class="b" :class="SEV_KIND[fd.severity] || 'off'">{{ fd.severity }}</span>
                      <span class="mono" style="font-size:13px">{{ fd.cve_id }}</span>
                      <span class="mono muted">{{ fd.package }}</span>
                      <span class="muted">on {{ fd.hostname || fd.host_id }}</span>
                      <span v-if="fd.kev" class="b bad nd">KEV</span>
                    </label>
                  </li>
                </ul>
                <div v-if="findingsLoading" class="empty-state" style="padding:24px">Loading…</div>
                <div v-else-if="!findingRows.length" class="empty-state" style="padding:24px">No open findings match.</div>
                <div class="hint" style="padding:0 14px 10px">Only the packages behind the chosen findings are updated, on the hosts they were found on.</div>
              </div>

              <div v-if="targetChips.length" class="row" style="flex-wrap:wrap;gap:6px">
                <span class="muted" style="font-size:12.5px">Chosen:</span>
                <span v-for="c in targetChips" :key="c.k" class="chip">{{ c.l }}<button type="button" class="x" :aria-label="`Clear ${c.l}`" @click="c.clear()">×</button></span>
              </div>
              <div v-if="targetChips.length > 1" class="hint" style="margin:0">The rollout covers every host from the chosen groups, tags and hosts{{ findingIds.length ? ', narrowed to the hosts and packages of the chosen findings' : '' }}.</div>
            </section>

            <!-- 2 What to install -->
            <section v-else-if="step === 1" class="card pad stack" style="gap:16px" aria-label="What to install">
              <div>
                <label for="nr-base" class="lbl">Baseline</label>
                <select id="nr-base" v-model="baselineId" class="in" style="width:100%">
                  <option value="">None (built-in defaults)</option>
                  <option v-for="b in baselines" :key="b.id" :value="b.id">{{ b.name }}</option>
                </select>
                <div v-if="baseline?.description" class="hint">{{ baseline.description }}</div>
                <div v-if="baseline && !hasTargets && baseline.group_ids?.length" class="hint">No targets chosen: the baseline's default groups are used ({{ baseline.group_ids.map(groupName).join(', ') }}).</div>
                <div class="hint">Choosing a baseline resets the settings below to its values. <router-link class="lk" :to="{ path: '/patching/settings', hash: '#baselines' }">Manage baselines</router-link></div>
              </div>
              <div>
                <label for="nr-scope" class="lbl">Scope</label>
                <select id="nr-scope" v-model="cfg.scope" class="in" style="width:100%" :disabled="findingIds.length > 0">
                  <option v-for="s in SCOPES" :key="s" :value="s">{{ SCOPE_TEXT[s] }}</option>
                </select>
                <div v-if="findingIds.length" class="hint">Set by the chosen findings: only the packages they name are updated.</div>
              </div>
              <div class="nums">
                <div><label for="nr-inc" class="lbl">Include (one pattern per line)</label><textarea id="nr-inc" v-model="text.include" class="in mono ta" rows="3"></textarea></div>
                <div><label for="nr-exc" class="lbl">Exclude (one pattern per line)</label><textarea id="nr-exc" v-model="text.exclude" class="in mono ta" rows="3"></textarea></div>
              </div>
              <div class="hint" style="margin:0">Patterns may use * and ?. "Named packages only" needs at least one include pattern.</div>
            </section>

            <!-- 3 Waves and checks -->
            <section v-else-if="step === 2" class="card pad stack" style="gap:18px" aria-label="Waves and checks">
              <p class="muted" style="margin:0;font-size:13.5px">Each host runs: <b style="color:var(--text)">pre-checks</b> → snapshot → drain → upgrade → reboot → <b style="color:var(--text)">post-checks</b> → undrain. A host only counts as done when its post-checks pass.</p>

              <fieldset class="fs">
                <legend>Waves</legend>
                <div class="nums">
                  <div><label for="nr-can" class="lbl">Canary hosts</label><input id="nr-can" v-model.number="cfg.canary_size" type="number" class="in w" min="1" max="100" /><div class="hint">1 to 100. Hosts in the first wave.</div></div>
                  <div><label for="nr-sec" class="lbl">Second wave (%)</label><input id="nr-sec" v-model.number="cfg.second_percent" type="number" class="in w" min="1" max="100" /><div class="hint">1 to 100. Share of hosts in the Pilot wave.</div></div>
                  <div><label for="nr-bat" class="lbl">Batch size</label><input id="nr-bat" v-model.number="cfg.batch_size" type="number" class="in w" min="1" max="500" /><div class="hint">1 to 500. Hosts per wave after that.</div></div>
                  <div><label for="nr-rb" class="lbl">Reboot policy</label><select id="nr-rb" v-model="cfg.reboot" class="in w"><option v-for="s in REBOOTS" :key="s" :value="s">{{ REBOOT_TEXT[s] }}</option></select></div>
                  <div><label for="nr-ver" class="lbl">Versions</label><select id="nr-ver" v-model="cfg.versions" class="in w"><option value="exact">Exactly the approved versions</option><option value="at_least">The approved versions or newer</option></select></div>
                  <div><label for="nr-zbx" class="lbl">Zabbix</label><select id="nr-zbx" v-model="cfg.zabbix" class="in w"><option v-for="s in ZABBIX" :key="s" :value="s">{{ ZABBIX_TEXT[s] }}</option></select><div class="hint">Maintenance while patching, and the problem checks.</div></div>
                </div>
              </fieldset>

              <fieldset class="fs">
                <legend>Package proxy for this rollout</legend>
                <div class="row" style="flex-wrap:wrap;gap:12px">
                  <label for="nr-px" class="vh">Package proxy</label>
                  <select id="nr-px" v-model="cfg.proxy" class="in" style="flex:1 1 280px;min-width:0">
                    <option value="host">Use each host's setting (from Settings › Package proxy)</option>
                    <option v-for="p in proxies" :key="p.id" :value="p.id" :disabled="p.enabled === false">{{ p.name }} · {{ p.url }}{{ p.enabled === false ? ' (disabled)' : '' }}</option>
                    <option value="none">No proxy, connect directly</option>
                  </select>
                  <label v-for="fam in FAMILIES" :key="fam.k" class="row ck"><input v-model="cfg.proxy_families" type="checkbox" class="chk" :value="fam.k" :disabled="cfg.proxy === 'host'" />{{ fam.l }}</label>
                  <label class="row ck"><input v-model="cfg.proxy_remove_after" type="checkbox" class="chk" :disabled="cfg.proxy === 'host'" />Remove after the rollout</label>
                </div>
                <div class="hint">{{ proxyHint }}</div>
              </fieldset>

              <div class="sw-grid">
                <!-- Pre-checks -->
                <div class="stack" style="gap:10px">
                  <button type="button" role="switch" class="sw" :aria-checked="!!cfg.pre_checks" @click="cfg.pre_checks = !cfg.pre_checks">
                    <span class="trk" aria-hidden="true"><span class="knob"></span></span>
                    <span class="st-t"><b>Pre-checks</b><span class="muted">{{ cfg.pre_checks ? 'Before a host is touched · choose the checks below' : 'Off · only the basic safety checks run (disk space, package database)' }}</span></span>
                  </button>
                  <fieldset class="fs">
                    <legend>Pre-checks <span class="muted" style="font-weight:400">· before a host is touched</span></legend>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Free disk space on <span class="mono">/</span> and <span class="mono">/var</span></span><input v-model.number="cfg.min_free_mb_root" type="number" class="in n" min="0" aria-label="Minimum free MB on / and /var" /><span class="muted">MB</span></label>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Free disk space on <span class="mono">/boot</span></span><input v-model.number="cfg.min_free_mb_boot" type="number" class="in n" min="0" aria-label="Minimum free MB on /boot" /><span class="muted">MB</span></label>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Package database is consistent (no broken or half-installed packages, no held lock)</span></label>
                    <template v-if="cfg.pre_checks">
                      <label class="ckr"><input type="checkbox" class="chk" :checked="cfg.zabbix !== 'off'" disabled /><span class="grow">No open Zabbix problems at or above</span><select v-model.number="cfg.zabbix_min_severity" class="in" aria-label="Minimum Zabbix severity" :disabled="cfg.zabbix === 'off'"><option v-for="(s, i) in SEVERITIES" :key="s" :value="i">{{ s }}</option></select></label>
                      <div v-if="cfg.zabbix === 'off'" class="hint" style="margin:-6px 0 0 26px">Zabbix is off for this rollout (Waves › Zabbix).</div>
                      <label class="ckr"><input v-model="cfg.pre_cluster" type="checkbox" class="chk" /><span class="grow">Cluster peers are healthy (none failed or drained)</span></label>
                      <label class="ckr"><input v-model="cfg.block_on_sessions" type="checkbox" class="chk" /><span class="grow">Nobody is logged in to the host</span></label>
                      <label class="ckr"><input v-model="cfg.pre_repo_reachable" type="checkbox" class="chk" /><span class="grow">Repositories reachable through the chosen package proxy</span></label>
                      <label class="ckr"><input v-model="cfg.pre_health" type="checkbox" class="chk" /><span class="grow">Health URLs answer</span></label>
                      <div class="pb">
                        <label for="nr-prepb" class="lbl" style="margin:0;font-weight:600;color:var(--text)">Health-check playbook</label>
                        <div class="row" style="flex-wrap:wrap;gap:8px">
                          <select id="nr-prepb" v-model="cfg.pre_playbook_id" class="in" style="flex:1 1 200px;min-width:0"><option :value="null">None</option><option v-for="t in playbooks" :key="t.id" :value="t.id">{{ t.label }}</option></select>
                          <label class="row ck muted">Timeout<input v-model.number="cfg.pre_playbook_timeout" type="number" class="in n" min="1" max="120" aria-label="Pre-check playbook timeout in minutes" />min</label>
                        </div>
                        <span class="hint" style="margin:0">Picked from the Automation library and run against each host before it is touched. Any failed or unreachable task fails the check and the host is skipped.</span>
                      </div>
                    </template>
                  </fieldset>
                </div>

                <!-- Post-checks -->
                <div class="stack" style="gap:10px">
                  <button type="button" role="switch" class="sw" :aria-checked="!!cfg.post_checks" @click="cfg.post_checks = !cfg.post_checks">
                    <span class="trk" aria-hidden="true"><span class="knob"></span></span>
                    <span class="st-t"><b>Post-checks</b><span class="muted">{{ cfg.post_checks ? 'After the upgrade and reboot · choose the checks below' : 'Off · only the basic checks run (host back on SSH, services running)' }}</span></span>
                  </button>
                  <fieldset class="fs">
                    <legend>Post-checks <span class="muted" style="font-weight:400">· compared with the pre-patch snapshot</span></legend>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Host is back on SSH after reboot, within</span><input v-model.number="rebootWaitMin" type="number" class="in n" min="1" max="50" aria-label="Reboot wait in minutes" /><span class="muted">min</span></label>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Every service that ran before is running again</span></label>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">No service newly failed</span></label>
                    <label class="ckr"><input type="checkbox" class="chk" checked disabled /><span class="grow">Every port that listened before still listens</span></label>
                    <template v-if="cfg.post_checks">
                      <label class="ckr"><input v-model="cfg.post_health" type="checkbox" class="chk" /><span class="grow">Health URLs answer again <span class="muted">(the same URLs)</span></span></label>
                      <label class="ckr"><input type="checkbox" class="chk" :checked="cfg.soak_minutes > 0" @change="toggleSoak" /><span class="grow">No new Zabbix problems during a soak of</span><input v-model.number="cfg.soak_minutes" type="number" class="in n" min="0" max="1440" aria-label="Soak minutes" :disabled="!cfg.soak_minutes" /><span class="muted">min</span></label>
                      <div><label for="nr-ign" class="lbl">Services to ignore (expected to change), one per line</label><textarea id="nr-ign" v-model="text.ignore_services" class="in mono ta" rows="2" placeholder="packagekit"></textarea></div>
                      <div class="pb">
                        <label for="nr-postpb" class="lbl" style="margin:0;font-weight:600;color:var(--text)">Health-check playbook</label>
                        <div class="row" style="flex-wrap:wrap;gap:8px">
                          <select id="nr-postpb" v-model="cfg.post_playbook_id" class="in" style="flex:1 1 200px;min-width:0"><option :value="null">None</option><option value="same" :disabled="!cfg.pre_playbook_id">Same as pre-check</option><option v-for="t in playbooks" :key="t.id" :value="t.id">{{ t.label }}</option></select>
                          <label class="row ck muted">Timeout<input v-model.number="cfg.post_playbook_timeout" type="number" class="in n" min="1" max="120" aria-label="Post-check playbook timeout in minutes" />min</label>
                        </div>
                        <span class="hint" style="margin:0">Runs after the built-in checks pass, before the host is undrained. It gets <span class="mono">seyalrun_phase=post</span>, the rollout id and the package changes as extra vars. Output is kept in the evidence.</span>
                      </div>
                    </template>
                    <div v-else class="hint" style="margin:0">With post-checks off there is no soak wait between waves.</div>
                  </fieldset>
                </div>
              </div>

              <fieldset v-if="healthOn" class="fs">
                <legend>Health URLs</legend>
                <label for="nr-hu" class="lbl">URLs, one per line (checked from the host)</label>
                <textarea id="nr-hu" v-model="text.health_urls" class="in mono ta" rows="2" placeholder="http://127.0.0.1:8080/healthz"></textarea>
                <div class="row" style="flex-wrap:wrap;gap:12px;margin-top:10px">
                  <label class="row ck">Expected status<input v-model.number="cfg.health_status" type="number" class="in n" min="100" max="599" aria-label="Expected HTTP status" /></label>
                  <label class="row ck">Retries<input v-model.number="cfg.health_retries" type="number" class="in n" min="0" max="10" aria-label="Retries before a health URL fails" /></label>
                </div>
              </fieldset>

              <fieldset class="fs">
                <legend>If a check fails</legend>
                <label class="ckr"><input v-model="failMode" type="radio" class="chk" name="onfail" value="halt" /><span class="grow">Halt the rollout and leave the host drained for a person to look at</span></label>
                <label class="ckr"><input v-model="failMode" type="radio" class="chk" name="onfail" value="skip" /><span>Skip the host and carry on, halting after</span><input v-model.number="failLimit" type="number" class="in n" min="1" max="1000" aria-label="Maximum failed hosts" :disabled="failMode !== 'skip'" /><span>failed hosts</span></label>
                <label class="ckr"><input v-model="cfg.rollback_on_failure" type="checkbox" class="chk" /><span class="grow">Also roll the failed host back to its pre-patch package versions</span></label>
                <span class="hint" style="margin:0">A failed pre-check never touches the host: it is skipped with the reason and counts toward the limit.</span>
              </fieldset>
            </section>

            <!-- 4 Window and review -->
            <section v-else class="card pad stack" style="gap:16px" aria-label="Window and review">
              <fieldset class="fs">
                <legend>When may it run?</legend>
                <label v-for="w in windows" :key="w.id" class="ckr">
                  <input v-model="windowChoice" type="radio" class="chk" name="win" :value="w.id" />
                  <span class="grow"><b>{{ w.name }}</b> <span class="muted">{{ dayList(w.days) }} {{ w.start }} {{ w.timezone }}, {{ w.duration_minutes }} min</span></span>
                  <span class="muted" style="font-size:12.5px">{{ w.open_now ? 'open now' : w.next_open ? `opens ${inText(w.next_open)}` : '' }}</span>
                </label>
                <div v-if="!windows.length" class="hint" style="margin:0 0 8px">No maintenance windows yet. <router-link class="lk" :to="{ path: '/patching/settings', hash: '#windows' }">Create one in Settings</router-link>.</div>
                <label class="ckr"><input v-model="windowChoice" type="radio" class="chk" name="win" value="__now" /><span class="grow">Run as soon as approved (no maintenance window)</span></label>
              </fieldset>

              <div>
                <h2 class="ct" style="margin-bottom:8px">Review</h2>
                <dl class="kv">
                  <dt>Name</dt><dd>{{ name || '—' }}</dd>
                  <dt>Targets</dt><dd>{{ stepSummary(0) || (baseline?.group_ids?.length ? 'The baseline\'s groups' : 'None chosen') }}</dd>
                  <dt>What to install</dt><dd>{{ stepSummary(1) }}</dd>
                  <dt>Waves and checks</dt><dd>{{ stepSummary(2) }}</dd>
                  <dt>Checks</dt><dd>{{ checksSummary }}</dd>
                  <dt>If a check fails</dt><dd>{{ failMode === 'halt' ? 'halt and leave the host drained' : `skip the host, halt after ${failLimit} failed hosts` }}{{ cfg.rollback_on_failure ? ', roll it back' : '' }}</dd>
                  <dt>Window</dt><dd>{{ stepSummary(3) || 'Not chosen' }}</dd>
                </dl>
              </div>
              <div v-if="problems.length" class="callout" style="--c:var(--warn)" role="status">
                <div><b>Before you can create it</b><ul style="margin:6px 0 0;padding-left:18px"><li v-for="p in problems" :key="p">{{ p }}</li></ul></div>
              </div>
              <div v-if="createError" class="callout" style="--c:var(--bad)" role="alert">{{ createError }}</div>
            </section>

            <div class="row" style="justify-content:space-between;flex-wrap:wrap;gap:10px">
              <router-link class="btn" to="/patching">Cancel</router-link>
              <div class="acts">
                <button class="btn" type="button" :disabled="step === 0" @click="step--">Back</button>
                <button v-if="step < 3" class="btn p" type="button" @click="step++">Next: {{ STEPS[step + 1].t.toLowerCase() }}</button>
                <button v-else class="btn p" type="button" :disabled="!!problems.length || creating" @click="create">{{ creating ? 'Creating…' : 'Create rollout' }}</button>
              </div>
            </div>
          </div>

          <!-- Plan preview -->
          <aside class="card pad side" aria-label="Plan preview" aria-live="polite" :aria-busy="previewBusy">
            <div class="row" style="justify-content:space-between"><h2 class="ct">Plan preview</h2><span class="muted" style="font-size:12.5px">{{ previewBusy ? 'updating…' : 'updates as you choose' }}</span></div>
            <div v-if="!canPreview" class="muted" style="font-size:13px">Choose targets to see the plan.</div>
            <div v-else-if="previewUnavailable" class="muted" style="font-size:13px">The plan preview is not available on this server yet. The plan is still checked when you create the rollout.</div>
            <div v-else-if="previewError" class="callout" style="--c:var(--warn)" role="status">{{ previewError }}</div>
            <template v-if="canPreview && preview && !previewUnavailable">
              <div class="pv-grid">
                <div class="pv"><span class="muted">Hosts planned</span><b>{{ preview.hosts ?? 0 }}</b></div>
                <div class="pv"><span class="muted">Packages</span><b>{{ preview.packages ?? 0 }}</b></div>
                <div class="pv"><span class="muted">Security updates</span><b :style="{ color: preview.security_updates ? 'var(--bad)' : undefined }">{{ preview.security_updates ?? 0 }}</b></div>
                <div class="pv"><span class="muted">Known exploited (KEV)</span><b :style="{ color: preview.kev ? 'var(--bad)' : undefined }">{{ preview.kev ?? 0 }}</b></div>
              </div>
              <div v-if="(preview.waves || []).length" class="stack" style="gap:8px">
                <span class="ct" style="font-size:13px">Waves</span>
                <div class="wv">
                  <div v-for="w in preview.waves" :key="w.index" class="wv-c" :style="{ flex: Math.max(w.hosts, 1) }"><b>{{ waveName(w.index, preview.waves.length) }}</b><span>{{ w.hosts }}</span></div>
                </div>
                <span class="muted" style="font-size:12.5px">Cluster peers are never in the same wave.</span>
              </div>
              <div v-if="(preview.skipped || []).length" class="stack" style="gap:8px">
                <span class="ct" style="font-size:13px">Left out ({{ preview.skipped.length }})</span>
                <ul class="lo">
                  <li v-for="s in preview.skipped.slice(0, showAllSkipped ? undefined : 8)" :key="s.host_id || s.hostname"><span class="mono">{{ s.hostname || s.host_id }}</span><span class="b nd" :class="/rescan|unknown|could not/i.test(s.reason) ? 'warn' : 'off'" style="white-space:normal;height:auto;min-height:22px;text-align:right">{{ s.reason }}</span></li>
                </ul>
                <button v-if="preview.skipped.length > 8" class="btn sm g" type="button" @click="showAllSkipped = !showAllSkipped">{{ showAllSkipped ? 'Show fewer' : `Show all ${preview.skipped.length}` }}</button>
              </div>
              <div v-if="proxySplit.length" class="stack" style="gap:6px">
                <span class="ct" style="font-size:13px">Package proxy</span>
                <span v-for="p in proxySplit" :key="p.k" class="row" style="justify-content:space-between;font-size:13px"><span>{{ p.k }}</span><span class="num muted">{{ p.n }} host{{ p.n === 1 ? '' : 's' }}</span></span>
              </div>
              <div v-if="preview.window" class="stack" style="gap:4px;font-size:13px">
                <span class="ct" style="font-size:13px">Window</span>
                <span>{{ preview.window.name }} · {{ preview.window.open_now ? 'open now' : preview.window.next_open ? `opens ${windowTime(preview.window.next_open, windowTz(preview.window.id))} (${inText(preview.window.next_open)})` : 'no upcoming opening' }}</span>
              </div>
            </template>
            <div class="appr">
              <span class="ct" style="font-size:13px">Change request</span>
              <span v-if="crRequired" class="b warn" style="align-self:flex-start">Required by policy {{ preview?.change?.policy }}</span>
              <label class="vh" for="cr-pick">Change request for this rollout</label>
              <select id="cr-pick" v-model="changeId" class="in" style="width:100%">
                <option value="">{{ crRequired ? 'Choose a CR…' : 'No CR' }}</option>
                <option v-for="c in crOptions" :key="c.id" :value="String(c.id)">#{{ c.id }} {{ c.title }} · {{ c.status_name }}</option>
              </select>
              <span class="row" style="gap:8px;flex-wrap:wrap">
                <a class="btn sm" :href="raiseHref" target="_blank" rel="noopener">Raise a patching CR</a>
                <button class="btn sm g" type="button" @click="loadCrs">Refresh list</button>
              </span>
              <span class="muted" style="font-size:13px">{{ approvalText }}</span>
            </div>
          </aside>
        </div>
      </div>
    </div>
  </AppShell>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppShell from '@/components/layout/AppShell.vue'
import api from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { dayList, detailOf, isDown } from '@/composables/patchingUtil'
import { inText, waveName, windowTime } from '@/composables/rolloutUtil'
import { matchesSelector, parseSelector } from '@/components/common/tags'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()

const STEPS = [
  { t: 'Targets', s: 'Which hosts' },
  { t: 'What to install', s: 'Baseline and scope' },
  { t: 'Waves and checks', s: 'Order, reboot, checks' },
  { t: 'Window and review', s: 'When, and who approves' },
]
type Mode = 'groups' | 'tags' | 'hosts' | 'findings'
const MODES: { k: Mode; l: string; s: string }[] = [
  { k: 'groups', l: 'Host groups', s: 'Includes child groups' },
  { k: 'tags', l: 'Tags', s: 'e.g. env=prod' },
  { k: 'hosts', l: 'Hosts', s: 'Pick one by one' },
  { k: 'findings', l: 'Findings', s: 'Fix chosen CVEs' },
]
// Values mirror rollout_core.py.
const SCOPES = ['security', 'all', 'packages', 'findings']
const SCOPE_TEXT: Record<string, string> = { security: 'Security updates only', all: 'All updates', findings: 'Packages named by findings', packages: 'Named packages only' }
const REBOOTS = ['never', 'if_required', 'always']
const REBOOT_TEXT: Record<string, string> = { never: 'Never reboot', if_required: 'Reboot if required', always: 'Always reboot' }
const ZABBIX = ['off', 'optional', 'required']
const ZABBIX_TEXT: Record<string, string> = { off: 'Off', optional: 'Optional (carry on if Zabbix is unreachable)', required: 'Required (stop if Zabbix fails)' }
const SEVERITIES = ['Not classified', 'Information', 'Warning', 'Average', 'High', 'Disaster']
const FAMILIES = [{ k: 'apt', l: 'apt' }, { k: 'dnf', l: 'dnf / yum' }, { k: 'zypper', l: 'zypper' }]
const SEV_KIND: Record<string, string> = { critical: 'bad', high: 'bad', medium: 'info', low: 'off' }
// Config keys this page edits; only the ones that differ from the baseline are sent.
const EDIT_KEYS = ['scope', 'versions', 'include', 'exclude', 'reboot', 'canary_size', 'second_percent', 'batch_size',
  'soak_minutes', 'reboot_wait_seconds', 'min_free_mb_root', 'min_free_mb_boot', 'block_on_sessions', 'health_urls',
  'ignore_services', 'zabbix', 'zabbix_min_severity', 'max_failures', 'rollback_on_failure', 'pre_checks', 'post_checks',
  'pre_health', 'post_health', 'health_status', 'health_retries', 'pre_cluster', 'pre_repo_reachable', 'pre_playbook_id',
  'pre_playbook_timeout', 'post_playbook_id', 'post_playbook_timeout', 'proxy', 'proxy_families', 'proxy_remove_after']
const LIST_KEYS = ['include', 'exclude', 'health_urls', 'ignore_services'] as const
// Used when the server sends no defaults (the same as rollout_core.DEFAULTS).
const FALLBACK: Record<string, any> = {
  scope: 'security', versions: 'exact', include: [], exclude: [], reboot: 'if_required', canary_size: 3, second_percent: 10,
  batch_size: 50, max_failures: 0, soak_minutes: 10, reboot_wait_seconds: 900, min_free_mb_root: 1024, min_free_mb_boot: 100,
  block_on_sessions: false, health_urls: [], ignore_services: [], zabbix: 'optional', zabbix_min_severity: 3,
  rollback_on_failure: false, pre_checks: false, post_checks: false, pre_health: true, post_health: true, health_status: 200,
  health_retries: 3, pre_cluster: true, pre_repo_reachable: true, pre_playbook_id: null, pre_playbook_timeout: 5,
  post_playbook_id: null, post_playbook_timeout: 10, proxy: 'host', proxy_families: ['apt', 'dnf', 'zypper'], proxy_remove_after: false,
}

const step = ref(0)
const unavailable = ref(false)
const loadError = ref('')

// ---- reference data ------------------------------------------------------------
interface Group { id: string; name: string; parent_id: string | null; tags?: Record<string, string> }
interface Host { host_id: string; hostname: string; ip: string; group_ids: string[]; tags: Record<string, string>; os_family?: string }
const groups = ref<Group[]>([])
const hosts = ref<Host[]>([])
const baselines = ref<any[]>([])
const defaults = ref<Record<string, any>>({})
const windows = ref<any[]>([])
const proxies = ref<any[]>([])
const templates = ref<any[]>([])

async function loadAll() {
  unavailable.value = false; loadError.value = ''
  try {
    const d = (await api.get('/posture/patch-baselines')).data
    baselines.value = d?.items || []; defaults.value = d?.defaults || {}
  } catch (e: any) {
    if (isDown(e)) { unavailable.value = true; return }
    loadError.value = detailOf(e, 'Could not load baselines.')
  }
  const [ph, inv, g, w, px, jt] = await Promise.all([
    api.get('/posture/hosts').then((x) => x.data || []).catch(() => null),
    api.get('/hosts').then((x) => x.data || []).catch(() => []),
    api.get('/host-groups').then((x) => x.data || []).catch(() => []),
    api.get('/posture/patch-windows').then((x) => x.data || []).catch(() => []),
    api.get('/posture/patch-proxies').then((x) => x.data || []).catch(() => []),
    api.get('/job-templates').then((x) => x.data || []).catch(() => []),
  ])
  if (ph === null) loadError.value = 'Could not load the host list.'
  // Posture hosts are the patchable ones; inventory fills group ids, IP and tags until posture sends them.
  const invById = new Map<string, any>((inv as any[]).map((h) => [h.id, h]))
  hosts.value = ((ph || []) as any[]).map((h) => {
    const i = invById.get(h.host_id) || {}
    return {
      host_id: h.host_id, hostname: h.name || i.name || h.hostname || h.host_id, ip: h.ip || i.ip || '',
      group_ids: h.group_ids || i.group_ids || [], tags: h.tags || i.effective_tags || i.tags || {}, os_family: h.os_family,
    }
  }).sort((a, b) => a.hostname.localeCompare(b.hostname))
  groups.value = (g as any[]).map((x) => ({ id: x.id, name: x.name || x.id, parent_id: x.parent_id || null, tags: x.tags || {} }))
  windows.value = w as any[]
  proxies.value = px as any[]
  templates.value = jt as any[]
  for (const root of roots.value) openIds.add(root.id)
  resetConfig()
}

// ---- form state ----------------------------------------------------------------
const name = ref('')
const mode = ref<Mode>('groups')
const groupIds = ref<string[]>([])
const tagSelectors = ref<string[]>([])
const hostIds = ref<string[]>([])
const findingIds = ref<string[]>([])
const baselineId = ref('')
const windowChoice = ref('')   // a window id, or "__now" for ignore_window
const cfg = reactive<Record<string, any>>({ ...FALLBACK })
const text = reactive<Record<string, string>>({ include: '', exclude: '', health_urls: '', ignore_services: '' })
const failMode = ref<'halt' | 'skip'>('halt')
const failLimit = ref(2)

const baseline = computed(() => baselines.value.find((b) => b.id === baselineId.value) || null)
const baseCfg = computed<Record<string, any>>(() => ({ ...FALLBACK, ...defaults.value, ...(baseline.value?.config || {}) }))
function resetConfig() {
  const b = JSON.parse(JSON.stringify(baseCfg.value))
  for (const k of Object.keys(cfg)) delete cfg[k]
  Object.assign(cfg, b)
  for (const k of LIST_KEYS) text[k] = (b[k] || []).join('\n')
  failMode.value = b.max_failures > 0 ? 'skip' : 'halt'
  failLimit.value = b.max_failures > 0 ? b.max_failures : 2
}
watch(baselineId, resetConfig)

const lines = (s: string) => [...new Set((s || '').split('\n').map((x) => x.trim()).filter(Boolean))]
const rebootWaitMin = computed({
  get: () => Math.round((cfg.reboot_wait_seconds || 900) / 60),
  set: (m: number) => { cfg.reboot_wait_seconds = Math.round(Number(m) * 60) },
})
let lastSoak = 10
function toggleSoak() {
  if (cfg.soak_minutes > 0) { lastSoak = cfg.soak_minutes; cfg.soak_minutes = 0 } else cfg.soak_minutes = lastSoak || 10
}
const healthOn = computed(() => (cfg.pre_checks && cfg.pre_health) || (cfg.post_checks && cfg.post_health))

function effectiveConfig(): Record<string, any> {
  const out: Record<string, any> = { ...cfg }
  for (const k of LIST_KEYS) out[k] = lines(text[k])
  out.max_failures = failMode.value === 'halt' ? 0 : Number(failLimit.value)
  return out
}
const same = (a: any, b: any) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
function overrides(): Record<string, any> {
  const eff = effectiveConfig(), base = baseCfg.value, out: Record<string, any> = {}
  for (const k of EDIT_KEYS) if (!same(eff[k], base[k])) out[k] = eff[k]
  if (findingIds.value.length) delete out.scope   // findings set the scope themselves
  if (out.post_playbook_id === 'same' && !eff.pre_playbook_id) out.post_playbook_id = null
  return out
}

const hasTargets = computed(() => !!(groupIds.value.length || tagSelectors.value.length || hostIds.value.length || findingIds.value.length))
function body(forPreview = false): Record<string, any> {
  const b: Record<string, any> = {
    name: name.value.trim() || (forPreview ? 'Preview' : ''),
    host_ids: hostIds.value, group_ids: groupIds.value, tag_selectors: tagSelectors.value,
    config: overrides(), ignore_window: windowChoice.value === '__now',
  }
  if (findingIds.value.length) b.finding_ids = findingIds.value
  if (changeId.value && !forPreview) b.change_id = Number(changeId.value)
  if (baselineId.value) b.baseline_id = baselineId.value
  if (windowChoice.value && windowChoice.value !== '__now') b.window_id = windowChoice.value
  // The preview stores nothing; without a window yet, ask for the plan as if it ran when approved.
  else if (forPreview) b.ignore_window = true
  return b
}

// ---- host tree -----------------------------------------------------------------
const byId = computed(() => new Map(groups.value.map((g) => [g.id, g])))
const kids = computed(() => {
  const m = new Map<string, Group[]>()
  for (const g of groups.value) {
    const p = g.parent_id && byId.value.has(g.parent_id) ? g.parent_id : ''
    if (!m.has(p)) m.set(p, [])
    m.get(p)!.push(g)
  }
  for (const list of m.values()) list.sort((a, b) => a.name.localeCompare(b.name))
  return m
})
const roots = computed(() => kids.value.get('') || [])
const subtree = computed(() => {
  const memo = new Map<string, Set<string>>()
  const walk = (id: string, seen: Set<string>): Set<string> => {
    if (memo.has(id)) return memo.get(id)!
    const s = new Set<string>([id])
    for (const c of kids.value.get(id) || []) if (!seen.has(c.id)) { seen.add(c.id); for (const x of walk(c.id, seen)) s.add(x) }
    memo.set(id, s)
    return s
  }
  for (const g of groups.value) walk(g.id, new Set([g.id]))
  return memo
})
const direct = computed(() => {
  const m = new Map<string, Host[]>()
  for (const h of hosts.value) for (const gid of h.group_ids) { if (!m.has(gid)) m.set(gid, []); m.get(gid)!.push(h) }
  return m
})
const countMemo = computed(() => {
  const m = new Map<string, number>()
  for (const g of groups.value) {
    const ids = subtree.value.get(g.id) || new Set([g.id])
    m.set(g.id, hosts.value.filter((h) => h.group_ids.some((x) => ids.has(x))).length)
  }
  return m
})
const countOf = (gid: string) => countMemo.value.get(gid) || 0
const groupName = (gid: string) => byId.value.get(gid)?.name || gid
function ancestors(gid: string): string[] {
  const out: string[] = []
  let cur = byId.value.get(gid)
  const seen = new Set<string>()
  while (cur?.parent_id && byId.value.has(cur.parent_id) && !seen.has(cur.parent_id)) { seen.add(cur.parent_id); out.push(cur.parent_id); cur = byId.value.get(cur.parent_id) }
  return out
}
const implied = (gid: string) => ancestors(gid).some((a) => groupIds.value.includes(a))
function toggleGroup(gid: string) {
  if (groupIds.value.includes(gid)) { groupIds.value = groupIds.value.filter((x) => x !== gid); return }
  const below = subtree.value.get(gid) || new Set<string>()
  // Child groups are covered by the parent, so they need not be listed.
  groupIds.value = [...groupIds.value.filter((x) => !below.has(x)), gid]
}
const chosenGroupSpan = computed(() => {
  const s = new Set<string>()
  for (const gid of groupIds.value) for (const x of subtree.value.get(gid) || [gid]) s.add(x)
  return s
})
const hostByGroup = (h: Host) => h.group_ids.some((g) => chosenGroupSpan.value.has(g))
const hostIncluded = (h: Host) => hostByGroup(h) || hostIds.value.includes(h.host_id)
function toggleHost(hid: string) {
  hostIds.value = hostIds.value.includes(hid) ? hostIds.value.filter((x) => x !== hid) : [...hostIds.value, hid]
}
const openIds = reactive(new Set<string>())
function toggleOpen(gid: string) { if (openIds.has(gid)) openIds.delete(gid); else openIds.add(gid) }
function expandAll() { for (const g of groups.value) openIds.add(g.id) }
function collapseAll() { openIds.clear() }
const HOSTS_SHOWN = 8
type Row = { key: string; depth: number; kind: 'group'; g: Group; hasKids: boolean } | { key: string; depth: number; kind: 'host'; h: Host } | { key: string; depth: number; kind: 'more'; more: number }
const treeRows = computed<Row[]>(() => {
  const out: Row[] = []
  const walk = (list: Group[], depth: number, seen: Set<string>) => {
    for (const g of list) {
      if (seen.has(g.id)) continue
      const sub = kids.value.get(g.id) || []
      const hs = direct.value.get(g.id) || []
      out.push({ key: g.id, depth, kind: 'group', g, hasKids: !!(sub.length || hs.length) })
      if (!openIds.has(g.id)) continue
      walk(sub, depth + 1, new Set([...seen, g.id]))
      for (const h of hs.slice(0, HOSTS_SHOWN)) out.push({ key: `${g.id}-${h.host_id}`, depth: depth + 1, kind: 'host', h })
      if (hs.length > HOSTS_SHOWN) out.push({ key: `${g.id}-more`, depth: depth + 1, kind: 'more', more: hs.length - HOSTS_SHOWN })
    }
  }
  walk(roots.value, 0, new Set())
  return out
})
const tagLine = (t?: Record<string, string>) => Object.entries(t || {}).map(([k, v]) => `${k}=${v}`).join(', ')

// ---- tags ----------------------------------------------------------------------
const tagInput = ref('')
const tagError = ref('')
function addTag() {
  const { canonical, error } = parseSelector(tagInput.value)
  if (error) { tagError.value = error; return }
  tagError.value = ''
  if (!tagSelectors.value.includes(canonical)) tagSelectors.value = [...tagSelectors.value, canonical]
  tagInput.value = ''
}
const tagMatches = (s: string) => hosts.value.filter((h) => matchesSelector(s, h.tags)).length
const knownTags = computed(() => [...new Set(hosts.value.flatMap((h) => Object.entries(h.tags).map(([k, v]) => `${k}=${v}`)))].sort().slice(0, 300))

// ---- single hosts --------------------------------------------------------------
const hostFilter = ref('')
const filteredHosts = computed(() => {
  const s = hostFilter.value.trim().toLowerCase()
  return s ? hosts.value.filter((h) => h.hostname.toLowerCase().includes(s) || h.ip.includes(s)) : hosts.value
})
const pickHostsTotal = computed(() => filteredHosts.value.length)
// Chosen hosts stay visible at the top.
const pickHosts = computed(() => {
  const chosen = hosts.value.filter((h) => hostIds.value.includes(h.host_id) && !filteredHosts.value.includes(h))
  return [...chosen, ...filteredHosts.value].slice(0, 300)
})

// ---- findings ------------------------------------------------------------------
const findingQ = ref('')
const findingsLoading = ref(false)
const findingList = ref<any[]>([])
const findingCache = reactive<Record<string, any>>({})
let fTimer: ReturnType<typeof setTimeout> | null = null
let fSeq = 0
async function searchFindings() {
  const seq = ++fSeq
  findingsLoading.value = true
  try {
    const d = (await api.get('/posture/findings', { params: { status: 'open', q: findingQ.value.trim() || undefined, limit: 100 } })).data
    if (seq !== fSeq) return
    findingList.value = d?.items || []
    for (const f of findingList.value) findingCache[f.id] = f
  } catch { if (seq === fSeq) findingList.value = [] } finally { if (seq === fSeq) findingsLoading.value = false }
}
watch(findingQ, () => { if (fTimer) clearTimeout(fTimer); fTimer = setTimeout(searchFindings, 350) })
watch(mode, (m) => { if (m === 'findings' && !findingList.value.length) searchFindings() })
const findingRows = computed(() => {
  const listed = new Set(findingList.value.map((f) => f.id))
  const chosen = findingIds.value.filter((fid) => !listed.has(fid)).map((fid) => findingCache[fid] || { id: fid, cve_id: fid, package: '', severity: 'unknown', host_id: '' })
  return [...chosen, ...findingList.value]
})
async function loadChosenFindings() {
  await Promise.all(findingIds.value.slice(0, 100).filter((fid) => !findingCache[fid]).map(async (fid) => {
    try { findingCache[fid] = (await api.get(`/posture/findings/${fid}`)).data } catch { /* shown by id */ }
  }))
}

// ---- summaries -----------------------------------------------------------------
function modeCount(m: Mode) {
  return m === 'groups' ? groupIds.value.length : m === 'tags' ? tagSelectors.value.length : m === 'hosts' ? hostIds.value.length : findingIds.value.length
}
const targetChips = computed(() => {
  const out: { k: string; l: string; clear: () => void }[] = []
  if (groupIds.value.length) out.push({ k: 'g', l: `Groups: ${groupIds.value.map(groupName).join(', ')}`, clear: () => { groupIds.value = [] } })
  if (tagSelectors.value.length) out.push({ k: 't', l: `Tags: ${tagSelectors.value.join(' or ')}`, clear: () => { tagSelectors.value = [] } })
  if (hostIds.value.length) out.push({ k: 'h', l: `${hostIds.value.length} host${hostIds.value.length === 1 ? '' : 's'}`, clear: () => { hostIds.value = [] } })
  if (findingIds.value.length) out.push({ k: 'f', l: `${findingIds.value.length} finding${findingIds.value.length === 1 ? '' : 's'}`, clear: () => { findingIds.value = [] } })
  return out
})
const windowOf = (wid: string) => windows.value.find((w) => w.id === wid)
const windowTz = (wid: string) => windowOf(wid)?.timezone
function stepSummary(i: number): string {
  if (i === 0) return targetChips.value.map((c) => c.l).join(' · ')
  if (i === 1) return [baseline.value ? `Baseline "${baseline.value.name}"` : 'Built-in defaults', findingIds.value.length ? 'packages named by findings' : SCOPE_TEXT[cfg.scope]?.toLowerCase()].filter(Boolean).join(': ')
  if (i === 2) {
    const soak = cfg.post_checks && cfg.soak_minutes ? ` · ${cfg.soak_minutes} min soak` : ''
    return `canary ${cfg.canary_size}, then ${cfg.second_percent}%, then batches of ${cfg.batch_size} · ${REBOOT_TEXT[cfg.reboot]?.toLowerCase() || cfg.reboot}${soak}`
  }
  if (windowChoice.value === '__now') return 'As soon as approved'
  const w = windowOf(windowChoice.value)
  return w ? `${w.name} (${dayList(w.days)} ${w.start} ${w.timezone}, ${w.duration_minutes} min)` : ''
}
const checksSummary = computed(() => [
  cfg.pre_checks ? 'pre-checks on' : 'basic pre-checks',
  cfg.post_checks ? 'post-checks on' : 'basic post-checks',
  cfg.pre_checks && cfg.pre_playbook_id ? 'pre-check playbook' : '',
  cfg.post_checks && cfg.post_playbook_id ? 'post-check playbook' : '',
].filter(Boolean).join(' · '))
const playbooks = computed(() => templates.value
  .filter((t) => t.enabled !== false && (['ansible_playbook', 'bash_script'].includes(t.action_type) || /salt/i.test(t.action_type || '')))
  .map((t) => ({ id: t.id, label: `${({ ansible_playbook: 'Ansible', bash_script: 'Script' } as Record<string, string>)[t.action_type] || (/salt/i.test(t.action_type) ? 'Salt' : t.action_type)} · ${t.name}` }))
  .sort((a, b) => a.label.localeCompare(b.label)))
const proxySplit = computed(() => Object.entries(preview.value?.proxy?.host_setting || {}).map(([k, n]) => ({ k: k === 'direct' ? 'Direct (no proxy)' : k, n: Number(n) })).sort((a, b) => b.n - a.n))
const proxyHint = computed(() => {
  const base = cfg.proxy === 'host' ? 'Each host uses its own proxy setting.' : 'Overrides the host setting for this rollout only.'
  const split = proxySplit.value
  if (!split.length) return base
  const total = split.reduce((a, b) => a + b.n, 0)
  return `${base} Today: ${split.map((p) => `${p.n} of ${total} via ${p.k}`).join(', ')}.`
})

// ---- validation and create -----------------------------------------------------
const RANGES: [string, number, number, string][] = [
  ['canary_size', 1, 100, 'Canary hosts'], ['second_percent', 1, 100, 'Second wave (%)'], ['batch_size', 1, 500, 'Batch size'],
  ['soak_minutes', 0, 1440, 'Soak'], ['reboot_wait_seconds', 60, 3000, 'Reboot wait'], ['min_free_mb_root', 0, 1_000_000, 'Free space on /'],
  ['min_free_mb_boot', 0, 1_000_000, 'Free space on /boot'], ['health_status', 100, 599, 'Expected status'], ['health_retries', 0, 10, 'Retries'],
  ['pre_playbook_timeout', 1, 120, 'Pre-check playbook timeout'], ['post_playbook_timeout', 1, 120, 'Post-check playbook timeout'],
]
const problems = computed(() => {
  const out: string[] = []
  if (!name.value.trim()) out.push('Give the rollout a name (step 1).')
  if (!hasTargets.value && !baseline.value?.group_ids?.length) out.push('Choose at least one target (step 1).')
  if (!windowChoice.value) out.push('Choose a maintenance window, or run as soon as approved.')
  if (cfg.scope === 'packages' && !findingIds.value.length && !lines(text.include).length) out.push('"Named packages only" needs at least one include pattern (step 2).')
  for (const [k, lo, hi, l] of RANGES) {
    const v = cfg[k]
    if (!Number.isInteger(v) || v < lo || v > hi) out.push(k === 'reboot_wait_seconds' ? 'Reboot wait must be 1 to 50 minutes.' : `${l} must be a whole number from ${lo} to ${hi}.`)
  }
  if (failMode.value === 'skip' && (!Number.isInteger(failLimit.value) || failLimit.value < 1 || failLimit.value > 1000)) out.push('The failed-host limit must be 1 to 1000.')
  if (cfg.proxy !== 'host' && !cfg.proxy_families.length) out.push('Choose at least one package manager for the proxy override.')
  if (crRequired.value && !changeId.value) out.push(`Policy ${preview.value?.change?.policy} needs a change request: choose or raise one (side panel).`)
  return out
})
const creating = ref(false)
const createError = ref('')
async function create() {
  if (problems.value.length) return
  creating.value = true; createError.value = ''
  try {
    const d = (await api.post('/posture/patches', body())).data
    router.push(`/patching/${d.id}`)
  } catch (e: any) { createError.value = detailOf(e, 'Could not create the rollout.') } finally { creating.value = false }
}

// ---- change request --------------------------------------------------------------
const changeId = ref('')
const crs = ref<any[]>([])
async function loadCrs() {
  try {
    const d = (await api.get('/changes', { params: { scope: 'all', status: 'draft,review,approval,scheduled' } })).data
    crs.value = (d?.changes || []).filter((c: any) => c.activity === 'patching' && !c.linked_rollout_id)
  } catch { crs.value = [] }
}
const crOptions = computed(() => crs.value)
const crRequired = computed(() => !!preview.value?.change?.required)
const chosenCr = computed(() => crs.value.find((c) => String(c.id) === changeId.value))
const raiseHref = computed(() => {
  const q = new URLSearchParams({ activity: 'patching', title: name.value.trim() || 'Patching rollout' })
  const ids = preview.value?.change?.host_ids || hostIds.value
  if (ids?.length) q.set('host_ids', ids.slice(0, 200).join(','))
  if (windowChoice.value && windowChoice.value !== '__now') q.set('window_id', windowChoice.value)
  return router.resolve({ path: '/changes/new' }).href + '?' + q.toString()
})
const approvalText = computed(() => {
  const c = chosenCr.value
  if (c) return c.status === 'scheduled'
    ? `CR #${c.id} is already approved: the rollout is approved with it and ${windowChoice.value === '__now' ? 'starts right away' : 'waits for the window'}.`
    : `The rollout waits for CR #${c.id} to be approved by mail; that approval approves the rollout. The CR then follows the rollout to the end.`
  return `No CR: approval not required (requested by an admin). The rollout is approved when you create it. ${windowChoice.value === '__now' ? 'It starts right away.' : 'It still waits for the window.'}`
})

// ---- live preview --------------------------------------------------------------
const canPreview = computed(() => hasTargets.value || !!baseline.value?.group_ids?.length)
const preview = ref<any>(null)
const previewBusy = ref(false)
const previewError = ref('')
const previewUnavailable = ref(false)
const showAllSkipped = ref(false)
let pTimer: ReturnType<typeof setTimeout> | null = null
let pSeq = 0
async function runPreview() {
  if (!canPreview.value || previewUnavailable.value) return
  const seq = ++pSeq
  previewBusy.value = true
  try {
    const d = (await api.post('/posture/patches/preview', body(true))).data
    if (seq !== pSeq) return
    preview.value = d; previewError.value = ''
  } catch (e: any) {
    if (seq !== pSeq) return
    const st = e?.response?.status, det = e?.response?.data?.detail
    // A server without the endpoint answers 404/405 with no reason of ours.
    if ((st === 404 && (typeof det !== 'string' || det === 'Not Found')) || st === 405 || st === 501) previewUnavailable.value = true
    else if (isDown(e) && typeof det !== 'string') previewError.value = 'The plan preview could not be reached. Try again in a moment.'
    else { previewError.value = detailOf(e, 'The plan could not be built.'); preview.value = null }
  } finally { if (seq === pSeq) previewBusy.value = false }
}
const previewKey = computed(() => (canPreview.value ? JSON.stringify(body(true)) : ''))
watch(previewKey, (k) => {
  if (pTimer) clearTimeout(pTimer)
  if (!k) { preview.value = null; previewError.value = ''; return }
  pTimer = setTimeout(runPreview, 600)
})
onBeforeUnmount(() => { if (pTimer) clearTimeout(pTimer); if (fTimer) clearTimeout(fTimer) })

// ---- prefill from the query (Patch selected / Fix selected) ----------------------
function csv(v: unknown): string[] {
  const s = Array.isArray(v) ? v.join(',') : typeof v === 'string' ? v : ''
  return [...new Set(s.split(',').map((x) => x.trim()).filter((x) => /^[A-Za-z0-9-]{1,64}$/.test(x)))]
}
onMounted(async () => {
  if (!auth.isAdmin) return
  const q = route.query
  loadCrs()
  if (typeof q.change_id === 'string' && /^\d{1,9}$/.test(q.change_id)) changeId.value = q.change_id
  hostIds.value = csv(q.host_ids)
  groupIds.value = csv(q.group_ids)
  findingIds.value = csv(q.finding_ids)
  if (typeof q.name === 'string') name.value = q.name.slice(0, 200)
  if (findingIds.value.length) mode.value = 'findings'
  else if (hostIds.value.length) mode.value = 'hosts'
  await loadAll()
  if (findingIds.value.length) loadChosenFindings()
})
</script>

<style scoped>
.steps { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
.step { width: 100%; display: flex; align-items: center; gap: 10px; padding: 12px 14px; text-align: left; font: inherit; color: inherit; cursor: pointer; }
.step.on { border: 2px solid var(--primary); padding: 11px 13px; }
.num-c { width: 28px; height: 28px; flex: none; border-radius: 50%; display: grid; place-items: center; font-weight: 700; font-size: 13px; background: var(--surface2); color: var(--muted); border: 1px solid var(--border); }
.num-c.on { background: var(--primary); color: #fff; border-color: var(--primary); }
.num-c.done { color: var(--ok); border-color: color-mix(in srgb, var(--ok) 45%, transparent); }
.st-t { display: flex; flex-direction: column; gap: 2px; min-width: 0; text-align: left; }
.st-t > span { font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; }
.split { display: flex; gap: 22px; flex-wrap: wrap; align-items: flex-start; }
.main { flex: 999 1 620px; min-width: 0; }
.side { flex: 1 1 320px; min-width: min(300px, 100%); display: flex; flex-direction: column; gap: 16px; position: sticky; top: 0; }
.pad { padding: 18px 20px; }
.in.big { width: 100%; height: 40px; font-size: 15px; }
.in.w { width: 100%; }
.in.n { width: 76px; height: 32px; }
.ta { width: 100%; height: auto; padding: 8px 10px; }
.modes { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
.mode { min-height: 64px; text-align: left; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border2); background: var(--surface); color: var(--text); font: 13px var(--font); display: flex; flex-direction: column; gap: 2px; cursor: pointer; }
.mode b { font-size: 14px; }
.mode[aria-checked="true"] { border: 2px solid var(--primary); padding: 9px 11px; background: color-mix(in srgb, var(--primary) 6%, var(--surface)); }
.mode:focus-visible, .step:focus-visible, .sw:focus-visible, .tg:focus-visible, .x:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.box { border: 1px solid var(--border); border-radius: 8px; overflow: hidden; min-width: 0; }
.box-h { padding: 8px 10px 8px 14px; background: var(--surface2); border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.tree { list-style: none; margin: 0; padding: 4px 0; }
.tree li { display: flex; align-items: center; gap: 10px; min-height: 42px; padding-right: 14px; border-bottom: 1px solid var(--border); }
.tree li:last-child { border-bottom: 0; }
.tg { width: 28px; height: 28px; flex: none; border: 0; border-radius: 6px; background: transparent; color: var(--muted); cursor: pointer; display: grid; place-items: center; padding: 0; }
.tg:hover { background: var(--hover); }
.tg svg { transition: transform .15s; }
.tg-sp { width: 28px; flex: none; }
.tl { flex: 1; min-width: 0; font-size: 14px; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; cursor: pointer; }
.tl .muted { font-size: 12.5px; }
.chips { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 6px; }
.chip { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; padding: 3px 4px 3px 10px; border-radius: 999px; background: color-mix(in srgb, var(--primary) 12%, transparent); color: var(--text); }
.x { width: 22px; height: 22px; border: 0; border-radius: 50%; background: transparent; color: var(--muted); cursor: pointer; font-size: 15px; line-height: 1; padding: 0; }
.x:hover { background: var(--hover); color: var(--text); }
.nums { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.fs { border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px 14px; margin: 0; min-width: 0; display: flex; flex-direction: column; gap: 8px; }
.fs legend { padding: 0 6px; font-weight: 600; font-size: 13.5px; }
.ck { gap: 6px; font-size: 13.5px; }
.ckr { display: flex; gap: 10px; align-items: center; font-size: 13.5px; min-height: 34px; flex-wrap: wrap; }
.ckr .grow { flex: 1 1 200px; min-width: 0; }
.sw-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; align-items: start; }
.sw { display: flex; align-items: center; gap: 12px; min-height: 64px; padding: 12px 14px; border-radius: 8px; cursor: pointer; font: inherit; color: var(--text); background: var(--surface); border: 1px solid var(--border2); text-align: left; }
.sw[aria-checked="true"] { background: color-mix(in srgb, var(--primary) 6%, var(--surface)); border: 2px solid var(--primary); padding: 11px 13px; }
.trk { flex: none; position: relative; width: 40px; height: 22px; border-radius: 11px; background: var(--border2); transition: background .15s; }
.knob { position: absolute; top: 3px; left: 3px; width: 16px; height: 16px; border-radius: 50%; background: #fff; transition: left .15s; }
.sw[aria-checked="true"] .trk { background: var(--primary); }
.sw[aria-checked="true"] .knob { left: 21px; }
.pb { display: flex; flex-direction: column; gap: 8px; padding-top: 10px; border-top: 1px dashed var(--border); }
.pv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.pv { background: var(--surface2); border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 2px; }
.pv span { font-size: 12.5px; }
.pv b { font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; }
.wv { display: flex; gap: 4px; align-items: stretch; overflow-x: auto; }
.wv-c { min-width: 64px; background: color-mix(in srgb, var(--primary) 12%, transparent); color: var(--primary); border-radius: 6px; padding: 8px; font-size: 12.5px; text-align: center; display: flex; flex-direction: column; }
.lo { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.lo li { display: flex; justify-content: space-between; gap: 8px; font-size: 13px; align-items: flex-start; }
.appr { border-top: 1px solid var(--border); padding-top: 14px; display: flex; flex-direction: column; gap: 6px; }
@media (max-width: 720px) { .side { position: static; } }
</style>
