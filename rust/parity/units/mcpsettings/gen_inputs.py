"""Real inputs for record --inputs: settings documents as the gateway stores them, plus malformed ones."""
import json, random, sys
sys.path.insert(0, ".")
from libs.mcpsettings import defaults, normalize

rnd = random.Random(11)
out = []
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

ids = ["tpl-1", "job_2", "A" * 64, "A" * 65, "", " ", " tpl-1 ", "tpl 1", "tpl.1", "tpl/1", "é", "٣٤",
       " x ", "\x1cx\x1f", "x\n", "\tx", "a" * 64, "-", "_", 7, None, True, 1.5, ["x"], {"a": 1}]
cpms = [30, 60, 120, 45, 0, -1, 60.0, True, False, None, "60", 2**63]
bools = [True, False, None, 0, 1, "yes"]
add("defaults")
for raw in [None, [], "x", 5, {}, {"unknown": 1}, {"agent_template_ids": []}, {"agent_template_ids": None},
            {"agent_template_ids": "a"}, {"agent_template_ids": {"a": 1}}, {"agent_template_ids": ["a"] * 3},
            {"agent_template_ids": [f"t{i}" for i in range(600)]},
            {"agent_template_ids": [f"t{i}" for i in range(499)] + [" t1 ", 5, "new", "new2"]},
            {"agent_template_ids": [f"t{i}" for i in range(500)] + ["zz"]}]:
    add("normalize", raw)
    add("public_policy", raw)
for _ in range(120):
    raw = {}
    for k in ("enabled", "allow_write_tools"):
        if rnd.random() < .7: raw[k] = rnd.choice(bools)
    if rnd.random() < .8: raw["calls_per_minute"] = rnd.choice(cpms)
    if rnd.random() < .8: raw["agent_template_ids"] = [rnd.choice(ids) if not isinstance(i, int) else i for i in range(rnd.randint(0, 8))]
    if rnd.random() < .3: raw["extra"] = rnd.choice([1, "x", None])
    add("normalize", raw); add("public_policy", raw)
    t = rnd.choice(ids)
    if isinstance(t, str): add("template_allowed", raw, t); add("template_allowed", raw, t.strip())
for lst in [[], ids[:12], ids, ["b", "a", "b", " a"]]:
    add("clean_template_ids", lst)
for i in ids:
    if isinstance(i, str): add("template_allowed", {"agent_template_ids": [i.strip()]}, i)
methods = ["POST", "post", "Post", "GET", "PUT", "DELETE", "", "poſt"]
paths = ["job-templates/abc/run", "/job-templates/abc/run/", "job-templates/abc/run//", "//job-templates/abc/run", "job-templates/abc/run/x",
         "job-templates/a b/run", "job-templates//run", "job-templates/run", "job-templates/run/run", "job-templates/" + "a" * 64 + "/run",
         "job-templates/" + "a" * 65 + "/run", "x/job-templates/abc/run", "job-templates/abc/RUN", "job-templates/a-b_c/run", "job-templates/a/b/run",
         "job-templates/é/run", "job-templates/abc/run?x=1", " job-templates/abc/run", "job-templates/abc/run ", "", "/", "job-templates/../run",
         "job-templates/٣/run"]
for m in methods:
    for p in paths: add("run_template_id", m, p)
for l in out: print(json.dumps(l))
