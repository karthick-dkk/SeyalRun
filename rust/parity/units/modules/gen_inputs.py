"""Real inputs for record --inputs: API paths, and switch states built by the real set_enabled."""
import json, random, sys
sys.path.insert(0, ".")
from libs import modules as m

rnd = random.Random(3)
out = []
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

keys = list(m.BY_KEY)
paths = ["", "/", "hosts", "hosts/sync-from-zabbix", "/hosts/sync-from-zabbix/", "users/sync-from-zabbix", "users/sync-from-zabbix/x",
         "auth/sso-exchange", "auth/zbx-sso-init", "auth/login", "changes", "changes/1/approve", "triggers", "trigger-bindings/3", "trigger", "posture",
         "posture/", "posture/summary", "posture/collect", "posture/hosts", "posture/hosts/h1", "posture/hosts/h1/", "posture/hosts/h1/reboot",
         "posture/hosts/h1/patch-history", "posture/hosts/h1/packages", "posture/hosts/h1/policies", "posture/hosts/h1/other",
         "posture/hosts/h1/reboot/x", "posture/hosts/h1/reboot?x=1", "//posture//hosts//h1//reboot//", "posture/feeds", "posture/feeds/import",
         "posture/findings/3?x=y/z", "posture/scanners", "posture/scans", "posture/unmatched", "posture/policies", "posture/policy-requests",
         "posture/patches", "posture/patches/1/approve", "posture/patch-baselines", "posture/patch-repos", "posture/patch-windows",
         "posture/patch-proxies", "posture/package-ops", "?x=1", "/?", "posture?x=1", "posture/Patches", "job-templates/abc/run", "mcp", "ssh"]
for p in paths: add("module_for", p)

def build(n):
    st = None
    for _ in range(n):
        st = m.set_enabled(st, rnd.choice(keys), rnd.random() < .5, by=rnd.choice(["admin", "ops", ""]), at="2026-12-0%dT10:00:00Z" % rnd.randint(1, 9),
                           reason=rnd.choice(["", "maintenance", "r é"]))
    return st
states = [None, {}, {"disabled": {}}, {"disabled": []}, {"disabled": ["patching", "nope", 5]}, {"disabled": ["mcp"]}, {"disabled": ["zabbix", "zabbix"]},
          {"disabled": {"patching": {"by": "x", "at": "t", "reason": "r"}, "bogus": {}}}, {"disabled": {"posture": None}},
          {"disabled": {"posture": {}}, "last_change": {"posture": {"by": "u", "at": "t2", "enabled": False}}},
          {"disabled": 5}, {"disabled": None}, {"last_change": {"mcp": {"by": "u", "at": "t", "reason": "q", "enabled": True}}},
          {"disabled": {k: {"by": "a", "at": "t", "reason": "r"} for k in keys}}]
for n in (1, 2, 3, 5, 8, 13, 20): 
    for _ in range(8): states.append(build(n))
for st in states:
    add("disabled_keys", st); add("nav_flags", st); add("describe", st)
    for k in keys + ["nope", ""]: add("is_enabled", st, k)
    for p in rnd.sample(paths, 14): add("refusal", st, p)
for st in states[:8] + states[-12:]:
    for k in keys:
        for en in (True, False):
            out.append({"fn": "set_enabled", "args": [st, k, en], "kwargs": {"by": "root", "at": "2026-12-09T00:00:00Z", "reason": rnd.choice(["", "why"])}})
    out.append({"fn": "set_enabled", "args": [st, "nope", True], "kwargs": {"by": "a", "at": "t", "reason": "r"}})
out.append({"fn": "set_enabled", "args": [None, "it's", True], "kwargs": {"by": "a", "at": "t", "reason": "r"}})
out.append({"fn": "set_enabled", "args": [None, "", True], "kwargs": {"by": "a", "at": "t", "reason": "r"}})
for l in out: print(json.dumps(l))
