"""Compare the b1 executor diff outputs: argv[1] = Python JSONL, argv[2] = Rust JSONL,
argv[3] = scenarios file. Exit 1 on an unexpected difference.

Normalised before comparing: each side's op token -> @TOKEN@; exception class names (the
Rust side has none: str(exc) is what reaches the run); generated secrets in a rotation's
PUT body -> their shape. "loose" scenarios (host output that changes between two runs:
timestamps, snapshot payloads) compare line count and every line's first word only.
"""
import json, re, sys

py = {r["name"]: r for r in map(json.loads, open(sys.argv[1]))}
rs = {r["name"]: r for r in map(json.loads, open(sys.argv[2]))}
meta = {s["name"]: s for s in json.load(open(sys.argv[3]))["scenarios"]}
B64 = re.compile(r"^[A-Za-z0-9+/=]{20,}$")


TRAIL = re.compile(r"^\[host:[^\]]*\] $")


def norm(rec, sc):
    tok = rec.pop("token")
    rec = json.loads(json.dumps(rec).replace(tok, "@TOKEN@"))
    if "exc" in rec:
        rec["exc"] = rec["exc"][1]
    for q in rec["inv"]:
        if q["m"] == "PUT" and isinstance(q.get("body"), dict):
            sec = q["body"].get("secret") or {}
            for k, v in list(sec.items()):
                if k == "password":
                    sec[k] = f"<{len(v)} chars>"
                elif k == "private_key":
                    sec[k] = "<pem " + v.splitlines()[0] + ">"
    # A host session's last, empty line ("[host:x] ") is there or not depending on how the final
    # chunk and the exit status arrive (Python itself varies between runs; see ssh_live's TIMING).
    while rec.get("lines") and TRAIL.match(rec["lines"][-1]):
        rec["lines"].pop()
    if sc.get("loose"):
        rec["lines"] = [("<b64>" if B64.match(l.split("] ", 1)[-1]) else l.split(" ")[:2]) for l in rec["lines"]]
    return rec


same, bad, known = 0, [], []
for name, sc in meta.items():
    if name not in py or name not in rs:
        bad.append(f"{name}: missing on {'python' if name not in py else 'rust'} side")
        continue
    a, b = norm(dict(py[name]), sc), norm(dict(rs[name]), sc)
    if a == b:
        same += 1
        continue
    diff = []
    for k in sorted(set(a) | set(b)):
        if a.get(k) != b.get(k):
            av, bv = a.get(k), b.get(k)
            if isinstance(av, list) and isinstance(bv, list):
                for i in range(max(len(av), len(bv))):
                    x = av[i] if i < len(av) else "<none>"
                    y = bv[i] if i < len(bv) else "<none>"
                    if x != y:
                        diff.append(f"  {k}[{i}]: py={json.dumps(x)[:300]}\n  {' ' * len(k)}    rs={json.dumps(y)[:300]}")
                        break
                if len(av) != len(bv):
                    diff.append(f"  {k}: py has {len(av)}, rs has {len(bv)}")
            else:
                diff.append(f"  {k}: py={json.dumps(av)[:400]}\n  {' ' * len(k)}  rs={json.dumps(bv)[:400]}")
    (known if sc.get("known_diff") else bad).append(f"{name}{' (KNOWN-DIFF: ' + sc['known_diff'] + ')' if sc.get('known_diff') else ''}:\n" + "\n".join(diff))

# Absolute outcomes ("must"): both sides agreeing is not enough for a security case; each side
# must also have done the right thing.
for name, sc in meta.items():
    must = sc.get("must")
    if not must:
        continue
    for side, recs in (("python", py), ("rust", rs)):
        rec = recs.get(name)
        if rec is None:
            continue
        res = rec.get("result") or {}
        text = json.dumps(rec.get("lines")) + json.dumps(res)
        why = []
        if "ok" in must and res.get("ok") is not must["ok"]:
            why.append(f"ok is {res.get('ok')!r} (exc: {rec.get('exc')})")
        if must.get("line") and must["line"] not in text:
            why.append(f"no line with {must['line']!r}")
        if must.get("no_line") and must["no_line"] in text:
            why.append(f"a line has {must['no_line']!r}")
        if must.get("no_put") and any(q["m"] == "PUT" for q in rec["inv"]):
            why.append("the vault was updated although the host was not")
        if why:
            bad.append(f"{name} [{side}] MUST: " + "; ".join(why) + f"\n  lines: {json.dumps(rec.get('lines'))[:600]}")

print(f"executor diff: {same}/{len(meta)} scenarios identical, {len(known)} known differences, {len(bad)} unexpected")
for x in known + bad:
    print(x)
sys.exit(1 if bad else 0)
