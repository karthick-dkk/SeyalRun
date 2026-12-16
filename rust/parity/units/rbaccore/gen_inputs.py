"""Real inputs for record --inputs: the built-in role docs, custom docs, role lists in the shapes the auth paths build."""
import json, random, sys
sys.path.insert(0, ".")
from libs.rbaccore import BUILTIN_ROLE_PERMS, PRECEDENCE

rnd = random.Random(5)
out = []
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

ROLES = PRECEDENCE + ["auditor", "dba", "custom-1", "", "Admin", "ADMIN", "admin ", "superadmin"]
for _ in range(150):
    d = [rnd.choice(ROLES) for _ in range(rnd.randint(0, 4))]
    g = [rnd.choice(ROLES) for _ in range(rnd.randint(0, 4))]
    add("merge_roles", d, g)
    add("primary_role", d + g)
    add("bypasses_authz", d + g)
add("merge_roles", [], []); 
add("merge_roles", ["x", "y", "x"], ["z", "y"]); add("merge_roles", ["user", "support", "admin", "superadmin"], [])
add("merge_roles", ["z", "user"], ["a", "support", "z"])
add("primary_role", []); add("primary_role", ["zz"]); add("primary_role", ["zz", "yy"]); add("primary_role", ["", "user"]); add("primary_role", [""])
add("bypasses_authz", []); add("bypasses_authz", ["Admin"]); add("bypasses_authz", ["admin"]); add("bypasses_authz", ["superadmin"])
add("authz_bypass_role_names")

SEGS = ["hosts", "host-groups", "credentials", "credential-templates", "zones", "projects", "job-templates", "schedules", "job-runs",
        "secret-management-jobs", "trigger-bindings", "triggers", "log-backend", "settings", "integrations", "command-filters",
        "command-groups", "login-acls", "housekeeping", "ssh", "sftp", "recordings", "metrics", "api-tokens", "notifications", "posture",
        "changes", "authorizations", "access-reviews", "audit", "users", "roles", "playbook-run", "auth", "nope", "", "*"]
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "get", "OPTIONS", "*", ""]
for name, doc in BUILTIN_ROLE_PERMS.items():
    for seg in SEGS:
        for m in METHODS:
            add("role_allows", doc, m, seg)
    add("doc_can_reveal", doc); add("doc_can_mfa", doc)
CUSTOM = [None, {}, {"all": True}, {"all": False}, {"all": 0, "perms": {"a": ["GET"]}}, {"perms": {}}, {"perms": None}, {"perms": {"*": ["*"]}},
          {"perms": {"*": ["GET"]}}, {"perms": {"a": ["POST"], "*": ["GET"]}}, {"perms": {"a": [], "*": ["GET"]}}, {"perms": {"a": ["*"]}},
          {"perms": {"a": "GET"}}, {"perms": {"a": "GET,POST"}}, {"perms": {"a": {"GET": 1}}}, {"perms": {"a": ["get"]}},
          {"perms": {"a": ["GET"]}, "flags": ["reveal"]}, {"flags": ["reveal"]}, {"flags": ["mfa"]}, {"flags": ["reveal", "mfa"]},
          {"flags": []}, {"flags": None}, {"flags": "reveal"}, {"flags": "mfa,reveal"}, {"flags": ["REVEAL"]}, {"flags": {"reveal": 0}},
          {"all": True, "flags": []}, {"all": 1}, {"all": "yes"}, {"all": ""}, {"all": None, "flags": ["mfa"]}, {"extra": 1}]
for doc in CUSTOM:
    for m in ["GET", "POST", "*", "DELETE"]:
        for seg in ["a", "b", "*", "hosts"]:
            add("role_allows", doc, m, seg)
    add("doc_can_reveal", doc); add("doc_can_mfa", doc)
# the user-management hierarchy (4.2 security review H-1)
for name in ROLES + ["root2", "helpdesk"]:
    for doc in CUSTOM:
        add("role_rank", name, doc)
for _ in range(60):
    add("highest_rank", [rnd.randint(0, 3) for _ in range(rnd.randint(0, 4))])
add("highest_rank", [])
for a in range(4):
    for o in range(4):
        for sup in (False, True):
            add("outranks", a, sup, o)
# ranks follow what a custom role grants (4.2 review, second round), and nobody defines a role beyond their own
GRANTS = [{"perms": {seg: meths}} for seg in ["hosts", "users", "roles", "settings", "ssh", "sftp", "playbook-run", "audit", "changes", "posture", "*", "nope"]
          for meths in (["GET"], ["POST"], ["GET", "PUT"], ["DELETE"], ["*"], [], "GET,POST", "*", {"PUT": 1}, None, 5, ["OPTIONS"])]
GRANTS += [{"perms": {"hosts": ["GET"], "users": ["POST"]}}, {"perms": {"ssh": ["POST"], "hosts": ["PUT"]}}, {"perms": [1]}, {"perms": "x"},
           {"perms": {"hosts": ["POST"]}, "flags": ["mfa"]}, {"flags": ["future"]}, {"flags": 5}, {"all": 0, "perms": {"*": []}}]
for doc in GRANTS + list(BUILTIN_ROLE_PERMS.values()):
    for name in ["custom-1", "admin", "user"]:
        add("role_rank", name, doc)
HOLDERS = [[], [None], [BUILTIN_ROLE_PERMS["user"]], [BUILTIN_ROLE_PERMS["support"]], [BUILTIN_ROLE_PERMS["admin"]], [BUILTIN_ROLE_PERMS["superadmin"]],
           [BUILTIN_ROLE_PERMS["user"], {"perms": {"users": ["*"]}, "flags": ["mfa"]}], [{"perms": {"*": ["GET"]}}], [{"perms": {"*": ["*"]}}],
           [{"all": 1}], [{"perms": [1]}, {"flags": "reveal,mfa"}], [{"perms": {"hosts": "GET,POST"}}], [5, "x", {"perms": {"hosts": 5}}]]
for doc in GRANTS + CUSTOM + list(BUILTIN_ROLE_PERMS.values()):
    for holders in HOLDERS:
        add("doc_within", doc, holders)
for l in out: print(json.dumps(l))
