import { createRouter, createWebHashHistory } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { setToken } from '@/api/client'
import { SECTIONS, MOVED_TO_SETTINGS } from '@/config/adminSections'

// Derived from the shared section registry, so a section can never be valid
// here but missing from the nav (or the reverse). Both lists used to be typed
// out by hand and VALID_ADMIN_SECTIONS still listed every Settings section,
// which is how /admin/<s> and /settings/<s> both stayed reachable.
export const VALID_ADMIN_SECTIONS = SECTIONS.filter(s => s.shell === 'admin').map(s => s.slug)

// Integration/platform/health/security/housekeeping/log-backend/audit moved out of the
// standalone Admin nav into their own Settings page (reached via the topbar gear icon) —
// same RBAC areas (admin.integration, admin.platform, ...) and view components, just a
// second route prefix onto them. /admin/<section> for these still works unchanged (Zabbix's
// embedded "Administration > SeyalRun" flyout links straight to those PHP-rendered routes),
// this is purely an additional, better-organized path for the standalone app.
export const VALID_SETTINGS_SECTIONS = SECTIONS.filter(s => s.shell === 'settings').map(s => s.slug)

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginView.vue'),
      meta: { public: true },
    },
    {
      path: '/',
      name: 'dashboard',
      component: () => import('@/views/DashboardView.vue'),
    },
    {
      path: '/assets',
      name: 'assets',
      component: () => import('@/views/AssetsView.vue'),
    },
    {
      // Zone/gateway topology is admin-only — libs/rbaccore grants the `zones`
      // segment to admin and superadmin and to nobody else, and the gateway maps
      // both the `zones` and `admin.zones` nav areas onto the same GET zones
      // check. So this top-level entry was a second door to an admin page, not a
      // lower-privilege view of it. One destination, behind requiresAdmin.
      path: '/zones',
      redirect: '/admin/zones',
    },
    {
      // Self-service MFA enrollment — deliberately NOT under /admin or /settings
      // (those are admin-gated at the router level); reachable by any authenticated
      // user, same as the credential-reveal MFA check it feeds into.
      path: '/security',
      name: 'security-mfa',
      component: () => import('@/views/SecurityView.vue'),
    },
    {
      path: '/admin/:section',
      name: 'admin',
      component: () => import('@/views/AdminView.vue'),
      meta: { requiresAdmin: true },
      beforeEnter: (to) => {
        const section = to.params.section as string
        // These moved to Settings. Redirect rather than 404 so existing
        // bookmarks, docs and deep links from Zabbix keep working — same
        // pattern as /recordings -> /sessions.
        // Trigger bindings are the Remediation tab of Playbooks now.
        if (section === 'trigger-bindings') return { path: '/automation', query: { tab: 'remediation' } }
        if (MOVED_TO_SETTINGS.includes(section)) {
          return { path: `/settings/${section}` }
        }
        if (!VALID_ADMIN_SECTIONS.includes(section)) {
          return { path: '/admin/users' }
        }
        return true
      },
    },
    {
      path: '/admin',
      redirect: '/admin/users',
    },
    {
      path: '/settings/:section',
      name: 'settings',
      component: () => import('@/views/SettingsView.vue'),
      meta: { requiresAdmin: true },
      beforeEnter: (to) => {
        const section = to.params.section as string
        if (!VALID_SETTINGS_SECTIONS.includes(section)) {
          return { path: '/settings/integration' }
        }
        return true
      },
    },
    {
      path: '/settings',
      redirect: '/settings/integration',
    },
    {
      path: '/hosts',
      name: 'hosts',
      component: () => import('@/views/HostsView.vue'),
    },
    {
      path: '/terminal',
      name: 'terminal',
      component: () => import('@/views/TerminalView.vue'),
    },
    {
      path: '/sessions',
      name: 'sessions',
      component: () => import('@/views/SessionsView.vue'),
    },
    {
      // Live supervision. Declared BEFORE /sessions/:id so "watch" is not
      // swallowed by the playback route's parameter.
      path: '/sessions/:id/watch',
      name: 'session-watch',
      component: () => import('@/views/SessionWatchView.vue'),
    },
    {
      path: '/sessions/:id',
      name: 'session-playback',
      component: () => import('@/views/SessionPlaybackView.vue'),
    },
    {
      path: '/dashboard',
      redirect: '/',
    },
    {
      path: '/recordings',
      redirect: '/sessions',
    },
    {
      path: '/recordings/:id',
      redirect: to => ({ path: `/sessions/${to.params.id}` }),
    },
    {
      // The standalone Jobs list moved into Automation's "Recent Runs" tab — this
      // redirect just keeps old bookmarks/links working, same pattern as /recordings.
      path: '/jobs',
      redirect: '/automation?tab=runs',
    },
    {
      path: '/jobs/:id',
      name: 'job-run',
      component: () => import('@/views/JobRunView.vue'),
    },
    {
      path: '/automation',
      name: 'automation',
      component: () => import('@/views/AutomationView.vue'),
    },
    // Old top-level entries for what are now tabs of Playbooks.
    { path: '/runs', redirect: '/automation?tab=runs' },
    { path: '/schedules', redirect: '/automation?tab=schedules' },
    { path: '/trigger-bindings', redirect: '/automation?tab=remediation' },
    { path: '/remediation', redirect: '/automation?tab=remediation' },
    {
      path: '/approvals',
      name: 'approvals',
      component: () => import('@/views/ApprovalsView.vue'),
    },
    {
      path: '/mcp',
      name: 'mcp',
      component: () => import('@/views/McpView.vue'),
      meta: { requiresAdmin: true },
    },
    {
      path: '/posture',
      name: 'posture',
      component: () => import('@/views/PostureView.vue'),
    },
    {
      path: '/posture/hosts',
      name: 'posture-hosts',
      component: () => import('@/views/PostureHostsView.vue'),
    },
    {
      path: '/posture/hosts/:id',
      name: 'posture-host',
      component: () => import('@/views/PostureHostView.vue'),
    },
    {
      path: '/patching',
      name: 'patching',
      component: () => import('@/views/PatchingView.vue'),
    },
    {
      path: '/patching/new',
      name: 'patch-new',
      component: () => import('@/views/PatchNewRolloutView.vue'),
    },
    {
      path: '/patching/settings',
      name: 'patch-settings',
      component: () => import('@/views/PatchSettingsView.vue'),
    },
    {
      path: '/patching/:id',
      name: 'patch-rollout',
      component: () => import('@/views/PatchRolloutView.vue'),
    },
    {
      path: '/compliance',
      name: 'compliance',
      component: () => import('@/views/ComplianceView.vue'),
    },
    {
      path: '/compliance/:key',
      name: 'compliance-framework',
      component: () => import('@/views/ComplianceFrameworkView.vue'),
    },
    {
      path: '/server-policy',
      name: 'server-policy',
      component: () => import('@/views/ServerPolicyView.vue'),
    },
    {
      path: '/server-policy/:id',
      name: 'server-policy-detail',
      component: () => import('@/views/ServerPolicyDetailView.vue'),
    },
    {
      path: '/changes',
      name: 'changes',
      component: () => import('@/views/ChangesView.vue'),
    },
    {
      path: '/changes/new',
      name: 'change-new',
      component: () => import('@/views/ChangeEditView.vue'),
    },
    {
      path: '/changes/settings',
      name: 'change-settings',
      component: () => import('@/views/ChangeSettingsView.vue'),
      meta: { requiresAdmin: true },
    },
    {
      path: '/changes/:id/edit',
      name: 'change-edit',
      component: () => import('@/views/ChangeEditView.vue'),
    },
    {
      path: '/changes/:id',
      name: 'change',
      component: () => import('@/views/ChangeDetailView.vue'),
    },
    {
      path: '/module-off/:key',
      name: 'module-off',
      component: () => import('@/views/ModuleOffView.vue'),
    },
    {
      path: '/zbx/run',
      name: 'zbx-run',
      component: () => import('@/views/ZbxRunView.vue'),
    },
  ],
})

// The module (Admin › Modules) a page belongs to, if any. A page of a module that is
// switched off is replaced by the "switched off" page; the gateway refuses its API anyway.
function moduleFor(p: string): string | null {
  if (p.startsWith('/patching')) return 'patching'
  if (p.startsWith('/server-policy')) return 'server_policy'
  if (p.startsWith('/compliance')) return 'compliance'
  if (p.startsWith('/changes')) return 'changes'
  if (p.startsWith('/mcp')) return 'mcp'
  if (p.startsWith('/posture/hosts')) return null   // host facts: shared by three modules
  if (p.startsWith('/posture')) return 'posture'
  return null
}

// Map a target route to its RBAC nav area (matches the gateway's nav_permissions keys).
function areaFor(to: any): string | null {
  const p = to.path as string
  if (p === '/') return 'dashboard'
  if (p.startsWith('/hosts')) return 'hosts'
  if (p.startsWith('/assets')) return 'assets'
  if (p.startsWith('/sessions')) return 'sessions'
  if (p.startsWith('/terminal')) return 'terminal'
  if (p.startsWith('/recordings')) return 'recordings'
  if (p.startsWith('/jobs')) return 'jobs'
  if (p.startsWith('/automation')) return 'automation'
  if (p.startsWith('/approvals')) return 'jobs'
  if (p.startsWith('/mcp')) return 'mcp'
  if (p.startsWith('/posture')) return 'posture'
  if (p.startsWith('/patching')) return 'posture'   // same visibility as Posture
  if (p.startsWith('/server-policy')) return 'posture'
  if (p.startsWith('/compliance')) return 'posture'
  if (p.startsWith('/changes')) return p === '/changes/new' || p.endsWith('/edit') ? 'changes.raise' : 'changes'
  if (p.startsWith('/zbx')) return 'jobs'   // 'Run from Zabbix' console page is gated with jobs
  if (p.startsWith('/admin/')) {
    const section = (to.params?.section as string) || p.split('/')[2] || ''
    // Trigger Bindings is its own route/page again. 'admin.zabbix-integration'
    // is the pre-existing gateway nav area for it (rbac.py _NAV_SEGMENTS ->
    // GET trigger-bindings) — orphaned since the old ZabbixIntegrationAdmin.vue
    // page was merged into IntegrationAdmin.vue, now reused for its original
    // purpose. Without this override, areaFor() derives 'admin.trigger-bindings',
    // which nothing grants, so the guard bounces everyone to Dashboard.
    if (section === 'trigger-bindings') return 'admin.zabbix-integration'
    // Host Tree manages viewers on the identity 'authorizations' segment — same gate.
    if (section === 'host-tree') return 'admin.authorizations'
    return section ? `admin.${section}` : null
  }
  if (p.startsWith('/settings/')) {
    // Same admin.* RBAC areas as /admin/<section> — this is just an alternate route
    // prefix onto the same permission-gated sections, not a new set of areas.
    const section = (to.params?.section as string) || p.split('/')[2] || ''
    return section ? `admin.${section}` : null
  }
  return null
}

// First top-level page the caller is allowed to open (used to redirect away from forbidden ones).
function firstAllowedPath(auth: ReturnType<typeof useAuthStore>): string | null {
  const order: [string, string][] = [
    ['dashboard', '/'], ['hosts', '/hosts'], ['assets', '/assets'],
    ['sessions', '/sessions'], ['recordings', '/recordings'], ['jobs', '/jobs'],
    ['terminal', '/terminal'], ['automation', '/automation'],
  ]
  for (const [area, path] of order) if (auth.can(area)) return path
  return null
}

router.beforeEach(async (to) => {
  const auth = useAuthStore()

  // Session handoff: a terminal tab opened from the app (or the Zabbix iframe) carries the
  // session token in the URL fragment so it works despite browser storage partitioning.
  // Adopt it, then redirect to the same route without the token so it doesn't linger.
  const handoff = to.query._session as string | undefined
  if (handoff) {
    setToken(handoff)
    auth.ready = false
    await auth.init()
    const q = { ...to.query }
    delete q._session
    return { path: to.path, query: q, hash: to.hash }
  }

  if (!auth.ready) {
    await auth.init()
  }

  // An unconsumed sso_code in the URL is a fresh, explicit identity assertion from
  // Zabbix (e.g. a "Terminal" link opened as a new top-level tab) and must always get
  // a chance to be exchanged — even if auth.init() just authenticated this browser via
  // an unrelated sr_session cookie left over from an earlier standalone login. Without
  // this, a tab that inherits that ambient cookie session never even mounts LoginView
  // (the only place sso_code is read), so it silently proceeds as the cookie's identity
  // instead of the one Zabbix actually asserted for this click.
  const hasUnconsumedSsoCode = !!new URLSearchParams(window.location.search).get('sso_code')
  if (hasUnconsumedSsoCode) {
    return to.path === '/login' ? true : { path: '/login', query: { redirect: to.fullPath } }
  }

  if (!to.meta.public && !auth.isAuthenticated) {
    return { path: '/login', query: { redirect: to.fullPath } }
  }

  if (to.meta.public && auth.isAuthenticated) {
    return { path: firstAllowedPath(auth) || '/' }
  }

  // Per-area RBAC: never render a page the caller's role can't open — redirect to the
  // first page they can (the gateway is still the authoritative enforcer).
  if (!to.meta.public && auth.isAuthenticated) {
    const mod = moduleFor(to.path)
    if (mod && !auth.moduleOn(mod)) return { path: `/module-off/${mod}` }
    const area = areaFor(to)
    if (area && !auth.can(area)) {
      const dest = firstAllowedPath(auth)
      return dest && dest !== to.path ? { path: dest } : true
    }
  }

  return true
})

export default router
