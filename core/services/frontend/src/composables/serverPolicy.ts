// Shared bits for the Server policy pages. The server validates every policy (libs/serverpolicy);
// these are only labels, starting points and help text.

export const SECTIONS = ['users', 'groups', 'sudoers', 'sshd', 'password', 'files'] as const
export type Section = (typeof SECTIONS)[number]

export const SECTION_LABEL: Record<string, string> = {
  users: 'Users', groups: 'Groups', sudoers: 'sudoers', sshd: 'sshd', password: 'Password & lockout', files: 'File permissions',
}

// A section left out of a policy is not managed. An empty managed section means "none":
// sudoers with no rules removes the SeyalRun drop-in, users: [] manages no account.
export const SECTION_EXAMPLE: Record<Section, unknown> = {
  users: [{ name: 'deploy', shell: '/bin/bash', groups: ['ops'], locked: false, ssh_authorized_keys: [] }],
  groups: [{ name: 'ops', members: ['deploy'] }],
  sudoers: { rules: [{ who: '%ops', runas: 'ALL', nopasswd: false, commands: ['/usr/bin/systemctl restart nginx'] }] },
  sshd: { settings: { PermitRootLogin: 'prohibit-password', MaxAuthTries: 4, X11Forwarding: 'no' } },
  password: { login_defs: { PASS_MAX_DAYS: 90, PASS_MIN_DAYS: 1, PASS_WARN_AGE: 14 }, pwquality: { minlen: 14 }, faillock: { deny: 5, unlock_time: 900 } },
  files: [{ path: '/etc/myapp/app.conf', owner: 'root', group: 'root', mode: '0640' }],
}

export const SECTION_HELP: Record<Section, string> = {
  users: 'Only the accounts listed here are created, changed or locked. Other accounts are shown as not managed and never touched; system accounts (UID below 1000) are refused. New accounts are password-locked: give them SSH keys. No passwords are stored. Leave out "groups" to leave an account\'s groups alone; a list makes it exact.',
  groups: 'Groups to create or keep. "members" lists policy users that must be in the group; other members are left alone.',
  sudoers: 'Written to /etc/sudoers.d/90-seyalrun after visudo accepts it. Commands are ALL or an absolute path with plain arguments; no wildcards, aliases or Defaults.',
  sshd: 'Written to a drop-in (or a managed block at the top of sshd_config where drop-ins are not included), checked with sshd -t, then sshd is reloaded, never restarted. A policy that would lock SeyalRun\'s own login out is refused.',
  password: 'login.defs ageing values, pwquality and faillock settings. pwquality and faillock only take effect where the PAM module is enabled; a check warns otherwise.',
  files: 'Owner, group and mode of single files or directories under /etc, /opt, /srv or /var/lib/<app>. Never recursive; setuid, setgid and sticky bits are refused, as are sudoers, sshd, PAM and account files.',
}

export const STARTERS: Record<'sudoers' | 'sshd' | 'password' | 'accounts', Record<string, unknown>> = {
  sudoers: { sudoers: SECTION_EXAMPLE.sudoers },
  sshd: { sshd: SECTION_EXAMPLE.sshd },
  password: { password: SECTION_EXAMPLE.password },
  accounts: { groups: [{ name: 'ops', members: [] }], users: [{ name: 'deploy', shell: '/bin/bash', groups: ['ops'], locked: false }] },
}

export const policyStatusKind = (s: string) =>
  ({ compliant: 'ok', drift: 'warn', error: 'bad', unknown: 'off' } as Record<string, string>)[s] || 'off'
export const policyStatusLabel = (s: string) =>
  ({ compliant: 'Compliant', drift: 'Drift', error: 'Error', unknown: 'Not checked' } as Record<string, string>)[s] || s
export const itemKind = (s: string) =>
  ({ ok: 'ok', drift: 'warn', error: 'bad', warn: 'pend' } as Record<string, string>)[s] || 'off'
export const requestKind = (s: string) =>
  ({ pending_approval: 'pend', approved: 'info', done: 'ok', rejected: 'off', cancelled: 'off' } as Record<string, string>)[s] || 'off'
export const KIND_LABEL: Record<string, string> = { apply: 'Apply', fix: 'Fix', auto_fix: 'Auto-fix' }
