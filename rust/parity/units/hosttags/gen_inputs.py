"""Real inputs for record --inputs: valid and edge tags/selectors, hierarchies built like inventory-service's."""
import json, random, sys
sys.path.insert(0, ".")
from libs import hosttags as ht

rnd = random.Random(11)
out = []
def add(fn, *args): out.append({"fn": fn, "args": list(args)})

KEYS = ["env", "app", "team", "k8s.io-zone_1", "a", "x" * 63, "x" * 64, "9lives", "Env", "ENV", "", "env\n", "-env", "_env", ".env",
        "e nv", "env=", "e,nv", "é", "it's", 'q"k', "a\\b", "tab\tk", "a​b", "\x7f", "日本"]
VALUES = ["prod", "payments", "eu-West-1", "team/dba", "10.0.0.1:22", "0", "y" * 128, "y" * 129, "", "-prod", "/prod", "pr od",
          "a,b", "a=b", "prod\n", "ü", "a;b", "a_b.c:d/e-f", "a'b", " x", "日本"]
for k in KEYS:
    for v in VALUES[:6] + VALUES[7:9]:
        add("check_pair", k, v)
for v in VALUES:
    add("check_pair", "env", v)

TAGSETS = [{}, {"env": "prod", "app": "x"}, {"b": "1", "a": "2", "c": "3"}, {"env": "prod", "Bad": "x"}, {"Bad": "x", "env": "!"},
           {"env": ""}, {"env": "prod", "app": "-"}, {f"k{i}": "v" for i in range(50)}, {f"k{i}": "v" for i in range(51)},
           {f"k{i}": "v" for i in range(60)}, {"z": "9", "y": "8", "x": "7", "w": "6"}, {"a": "b"}, {"é": "x"}, {"env": "é"}]
for t in TAGSETS: add("validate_tags", t)
add("validate_tags", None)

SELS = ["env=prod,app=payments", " env = prod , app=payments ", "team=dba", "", " ", ",", "env", "env=", "=prod", "env=prod,", ",env=prod",
        "env=prod,,app=x", "Env=prod", "env=prod,env=dev", "env=prod;app=x", "a=b=c", "env=pr od", "\tenv=prod\n", "env=prod,app=x,team=y",
        "z=1,y=2,x=3", "k=v , a=b", "it's", "env=prod,'q", " env= prod ", "a=1,a=2", "a=1,A=2",
        ",".join(f"k{i}=v" for i in range(10)), ",".join(f"k{i}=v" for i in range(11)), ",".join(f"k{i}=v" for i in range(12)),
        "a=b,c", "a=b,\n", "\x1ca=b\x1f", "env=\x85prod", "日本=x", "=", ",,", "a==b", "a=b=", "k=" + "v" * 128, "k=" + "v" * 129]
for s in SELS:
    add("parse_selector", s); add("canonical_selector", s)
for sel in [{"env": "prod", "app": "x"}, {"b": "2", "a": "1"}, {}, {"z": "1", "a": "2", "m": "3"}]:
    add("format_selector", sel)

add("canonical_selectors", None); add("canonical_selectors", [])
add("canonical_selectors", ["env=prod,app=x", "app=x,env=prod", "team=dba"])
add("canonical_selectors", ["env=prod", "nope"])
add("canonical_selectors", ["nope", "env=prod"])
add("canonical_selectors", ["a=1", "a=1", "a=1"])
add("canonical_selectors", [f"k{i}=v" for i in range(50)])
add("canonical_selectors", [f"k{i}=v" for i in range(51)])
add("canonical_selectors", [f"k{i}=v" for i in range(51)] + ["k0=v", "bad"])
add("canonical_selectors", [f"k{i}=v" for i in range(50)] + ["k0=v", "k1=v"])
add("canonical_selectors", ["b=1,a=2", " a=2 , b=1", "a=2,b=1"])

# matches
for _ in range(120):
    tags = {k: rnd.choice(["prod", "dev", "Prod", "x"]) for k in rnd.sample(["env", "app", "team", "tier", "region"], rnd.randint(0, 5))}
    sel = {k: rnd.choice(["prod", "dev", "x"]) for k in rnd.sample(["env", "app", "team", "tier"], rnd.randint(0, 3))}
    add("matches", sel, tags)
    if tags:
        k = rnd.choice(list(tags))
        add("matches", {k: tags[k]}, tags)
add("matches", {}, {}); add("matches", {"env": "prod"}, {})

# hierarchies
PARENTS = {"prod": None, "web": "prod", "webeu": "web", "dev": None, "zz": None, "aa": None}
NAMES = {"prod": "Prod", "web": "Web", "webeu": "WebEU", "dev": "Dev", "zz": "Alpha", "aa": "Zulu"}
GTAGS = {"prod": {"env": "prod", "team": "ops"}, "web": {"app": "web", "team": "web"}, "webeu": {"region": "eu"},
         "dev": {"env": "dev"}, "zz": {"tier": "gold"}, "aa": {"tier": "silver"}}
for groups in [[], ["prod"], ["web"], ["webeu"], ["webeu", "prod"], ["prod", "webeu"], ["zz", "aa"], ["aa", "zz"], ["prod", "dev"],
               ["dev", "prod"], ["webeu", "dev", "zz"], ["", "web"], ["nope"], ["web", "web"], ["webeu", "web", "prod"]]:
    add("group_distances", PARENTS, groups)
    for own in [{}, {"env": "staging"}, {"team": "mine", "x": "y"}]:
        add("effective_tags", own, groups, PARENTS, GTAGS, NAMES)
        add("effective_tags", own, groups, PARENTS, GTAGS)
        add("effective_tags", own, groups, PARENTS, GTAGS, None)
add("group_distances", {"a": "b", "b": "a"}, ["a"])
add("group_distances", {"a": "b", "b": "c", "c": "a"}, ["a", "c"])
add("group_distances", {"a": "a"}, ["a"])
add("group_distances", {"a": "b", "b": ""}, ["a"])
add("group_distances", {"a": "c", "b": "c", "c": "d", "d": None}, ["a", "b", "c"])
add("group_distances", {"a": "b", "b": "c", "c": "d"}, ["d", "a"])
add("effective_tags", {}, ["a"], {"a": "b", "b": "a"}, {"a": {"x": "1"}, "b": {"x": "2", "y": "3"}})
add("effective_tags", {}, ["a"], {"a": "b", "b": "a"}, {"a": {"x": "1"}, "b": {"x": "2", "y": "3"}}, {"a": "n", "b": "m"})
add("effective_tags", {}, ["webeu"], PARENTS, {**GTAGS, "prod": {"team": "ops"}}, NAMES)
add("effective_tags", {}, ["g1", "g2"], {}, {"g1": {"k": "1"}, "g2": {"k": "2"}}, {})
add("effective_tags", {}, ["g1", "g2"], {}, {"g1": {"k": "1"}, "g2": {"k": "2"}}, {"g1": "same", "g2": "same"})
add("effective_tags", {}, ["g2", "g1"], {}, {"g1": {"k": "1"}, "g2": {"k": "2"}}, {"g1": "same", "g2": "same"})
add("effective_tags", {}, ["g1", "g2"], {}, {"g1": {"k": "1"}, "g2": {"k": "2"}}, {"g2": "a"})
add("effective_tags", {}, ["g1", "g2"], {}, {"g1": {}, "g2": None})
add("effective_tags", {}, ["g1"], {}, {})
add("effective_tags", {"b": "1", "a": "2"}, [], {}, {})
for l in out: print(json.dumps(l))
