"""Compare the Python and Rust recordings of the b2 executor diff.

  python automation_exec_b2_compare.py scenarios.json py.jsonl rs.jsonl
Normalises what legitimately differs per run (tempdir path and basename, the random vault
password, /dev/fd/N numbers, pids, pipe inode numbers, asynchronous SIGTERM records) and
reports every remaining difference; differences named in a scenario's `expect_diff` are
listed separately as known, deliberate ones.
"""

import json
import os
import re
import sys


# What the b2 harness exports for the service itself (automation_exec_b2_inner.sh): none of it may reach a child.
SERVICE_ONLY = {"AUTOMATION_SIGNING_KEY", "SERVICE_JWT_SECRET", "DB_PASSWORD", "REDIS_URL", "INVENTORY_SERVICE_URL",
                "IDENTITY_SERVICE_URL", "B2_INV", "B2_SCENARIOS", "B2_OUT", "B2_BIN", "AUTOMATION_EXEC_ENV_PASSTHROUGH"}
CHILDREN = {"py": 0, "rs": 0}


def load(p):
    return {r["name"]: r for r in (json.loads(x) for x in open(p) if x.strip())}


def tmpdirs(recs):
    out = set()
    for r in recs:
        if r.get("stub") in ("ansible-playbook", "salt-ssh") and r.get("cwd"):
            out.add(r["cwd"])
        if r.get("stub") == "ansible-vault" and (r.get("env") or {}).get("HOME"):
            out.add(r["env"]["HOME"])
        if r.get("stub") == "ssh-agent" and r.get("argv"):
            out.add(os.path.dirname(r["argv"][-1]))
    return sorted(out, key=len, reverse=True)


def normalise(rec):
    rec = json.loads(json.dumps(rec))
    stubs = rec.get("stubs", [])
    tmps = tmpdirs(stubs)
    pws = sorted({s["password"] for s in stubs if s.get("password")}, key=len, reverse=True)
    events = sorted(s["stub"] + ":" + s["event"] for s in stubs if "event" in s and s["event"] != "running")
    rec["stubs"] = [s for s in stubs if "event" not in s]
    rec["events"] = events

    def fix(v):
        if isinstance(v, str):
            for t in tmps:
                v = v.replace(t, "<TMP>").replace(os.path.basename(t), "<TMPBASE>")
            for p in pws:
                v = v.replace(p, "<PW%d>" % len(p))
            v = re.sub(r"/dev/fd/\d+", "/dev/fd/<N>", v)
            v = re.sub(r"(pipe|socket|anon_inode):\[\d+\]", r"\1", v)
            return v
        if isinstance(v, list):
            return [fix(x) for x in v]
        if isinstance(v, dict):
            return {k: fix(x) for k, x in v.items() if k not in ("pid", "grandchild")}
        return v
    return fix(rec)


def diff(a, b, path=""):
    if type(a) is not type(b):
        return [(path, a, b)]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            out += diff(a.get(k, "<missing>"), b.get(k, "<missing>"), f"{path}.{k}" if path else k)
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            return [(path + "[len]", len(a), len(b))] + [
                d for i, (x, y) in enumerate(zip(a, b)) for d in diff(x, y, f"{path}[{i}]")]
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in diff(x, y, f"{path}[{i}]")]
    return [] if a == b else [(path, a, b)]


def main():
    scen = {s["name"]: s for s in json.load(open(sys.argv[1]))}
    py, rs = load(sys.argv[2]), load(sys.argv[3])
    same = 0
    bad = 0
    for name, sc in scen.items():
        if name not in py or name not in rs:
            print(f"MISSING {name}: py={name in py} rs={name in rs}")
            bad += 1
            continue
        d = diff(normalise(py[name]), normalise(rs[name]))
        exp = sc.get("expect_diff", [])
        known = [x for x in d if any(x[0].startswith(e) or e.split(".")[-1] in str(x) for e in exp)]
        real = [x for x in d if x not in known]
        for p, a, b in known:
            print(f"KNOWN   {name}: {p}: py={json.dumps(a)[:300]} rs={json.dumps(b)[:300]}")
        must = sc.get("must")
        for side, rec in (("py", py[name]), ("rs", rs[name])) if must else ():
            # Absolute: each side must have done the right thing, not merely the same thing.
            blob = json.dumps(rec)
            ok = (rec.get("result") or {}).get("ok") if isinstance(rec.get("result"), dict) else None
            why = ([f"ok is {ok!r}"] if ok is not must["ok"] else []) + [f"missing {t!r}" for t in must.get("has", []) if t not in blob] \
                + [f"has {t!r}" for t in must.get("hasnt", []) if t in blob]
            shown = json.dumps([rec.get("lines"), (rec.get("result") or {}).get("output") if isinstance(rec.get("result"), dict) else None])
            why += [f"output shows {t!r}" for t in must.get("lines_hasnt", []) if t in shown]
            if why:
                real.append((f"MUST[{side}]", "; ".join(why), blob[:300]))
        # H-3 (a), absolute and for every scenario: no child was started with the service's environment.
        for side, rec in (("py", py[name]), ("rs", rs[name])):
            for st in rec.get("stubs", []):
                keys = st.get("env_keys")
                if keys is None:
                    continue
                CHILDREN[side] += 1
                leaked = [k for k in keys if k in SERVICE_ONLY or k.startswith(("DB_", "REDIS_"))]
                if leaked:
                    real.append((f"ENV[{side}] {st.get('stub')}", "child saw " + ", ".join(leaked), ""))
        if real:
            bad += 1
            for p, a, b in real[:25]:
                print(f"DIFF    {name}: {p}: py={json.dumps(a)[:400]} rs={json.dumps(b)[:400]}")
        else:
            same += 1
            print(f"SAME    {name}" + (" (with known differences)" if known else ""))
    print(f"children whose environment was checked: py={CHILDREN['py']} rs={CHILDREN['rs']}")
    if not (CHILDREN["py"] and CHILDREN["rs"]):
        print("DIFF    no child environment was recorded: the H-3 check did not run")
        bad += 1
    print(f"\n{same} scenarios identical, {bad} differing, of {len(scen)}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
