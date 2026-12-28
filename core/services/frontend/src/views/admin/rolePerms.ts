// Role permission documents reach the Roles page in two shapes:
//   custom roles (written by this page):  { all, read: [seg], write: [seg], reveal, all_hosts, mfa }
//   built-in roles (libs/rbaccore seed):  { all, flags: ['reveal', 'mfa'], perms: { seg: [HTTP methods] } }
// rolePerms() turns either into the first, so the list and the role dialog read one shape.
// No type annotations on purpose: core/tests/test_roles_summary.py runs this file under node as it is.

export function rolePerms(p) {
  if (!p || !p.perms) return p
  const read = [], write = []
  for (const seg of Object.keys(p.perms)) {
    const methods = p.perms[seg] || []
    // Write = any method besides GET ('*' included); Read = GET only.
    if (methods.some(m => m !== 'GET')) write.push(seg)
    else if (methods.length) read.push(seg)
  }
  const flags = p.flags || []
  return { all: !!p.all, read, write, reveal: flags.includes('reveal'), all_hosts: !!p.all_hosts, mfa: flags.includes('mfa') }
}

export function roleSummary(doc) {
  const p = rolePerms(doc)
  if (!p) return '—'
  if (p.all) return 'Full access'
  const w = (p.write || []).length, r = (p.read || []).includes('*') ? 'all' : (p.read || []).length
  return `write: ${w} · read: ${r}${p.reveal ? ' · reveal' : ''}${p.all_hosts ? ' · all-hosts' : ''}`
}
