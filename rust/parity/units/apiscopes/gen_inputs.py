"""Real inputs for record --inputs: every routed segment x method x realistic paths, plus scope sets."""
import json, random, sys
sys.path.insert(0, ".")
from libs import apiscopes as a

rnd = random.Random(5)
out = []
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

segs = list(a._SEGMENT_SCOPES) + ["", "unknown", "HOSTS", "posture/x", "users "]
methods = ["GET", "get", "HEAD", "head", "POST", "post", "PUT", "PATCH", "DELETE", "OPTIONS", ""]
paths = ["", "/", "x", "hosts/1", "job-templates/abc/run", "job-templates/abc/run/", "job-templates/abc/run//", "job-templates/abc/RUN",
         "job-templates/run", "x/run", "job-templates/abc/rerun", "posture/patches/p-1/approve", "/posture/patches/p-1/approve/",
         "posture/patches/p.1/approve", "posture/patches//approve", "posture/patches/a/b/approve", "posture/patches/p-1/approve/x",
         "posture/policies", "posture/policies/", "posture/policies/abc", "posture/policies/abc/def/", "posture/policies/../feeds/import",
         "posture/policies//x", "posture/policiesx", "posture/policies/a b", "posture/policies/é", "posture/policies/٣",
         "posture/feeds/import", "posture/collect", "posture/hosts/1/policies", "posture/patches/p-1/approve\n", "posture/policies/a\n"]
for s in segs:
    for m in methods:
        for p in rnd.sample(paths, 6): add("required_scope", s, m, p)
for m in methods:
    for p in paths:
        add("required_scope", "posture", m, p); add("required_scope", "job-templates", m, p)
all_scopes = [c["scope"] for c in a.SCOPE_CATALOG] + ["read", "write", "credentials:read", "credentials:write", "admin:read", "admin:write", "automation:write", "bogus", ""]
sets = [[], ["read"], ["write"], ["read", "write"], ["posture:read"], ["patch:approve"], ["policy:write"], ["automation:run"],
        ["sessions:open"], ["admin:write"], ["credentials:read"], ["inventory:read", "inventory:write"]]
for _ in range(60): sets.append(rnd.sample(all_scopes, rnd.randint(1, 6)))
for sc in sets:
    for _ in range(12):
        add("scope_allows", sc, rnd.choice(segs), rnd.choice(methods), rnd.choice(paths))
    add("validate_agent_scopes", sc); add("has_legacy_scopes", sc)
add("scope_allows", [], "hosts", "GET", "hosts")
add("has_legacy_scopes", None); add("has_legacy_scopes", [])
add("validate_agent_scopes", [])
add("validate_agent_scopes", all_scopes + all_scopes)
for l in out: print(json.dumps(l))
