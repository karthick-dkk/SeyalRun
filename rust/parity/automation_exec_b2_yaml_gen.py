"""Record yaml.safe_dump(default_flow_style=False[, allow_unicode=True]) fixtures from the real
PyYAML of the automation-service image, for the Rust port in exec/pyyaml.rs.

Run inside stack-automation-service:
  python automation_exec_b2_yaml_gen.py > automation_exec_b2_yaml.jsonl
"""

import json
import random
import sys

import yaml

R = random.Random(20261210)

ODD = [
    "", " ", "  x", "x ", "yes", "Yes", "NO", "on", "off", "y", "n", "true", "False", "null", "~",
    "Null", "NULL", "0", "012", "0o17", "0x1F", "0b101", "1_000", "12:30", "1:20:30", "190:20:30.15",
    "1e3", "1.5", ".5", "-.inf", ".NaN", "+1", "-0", "2024-01-01", "2001-12-14t21:59:43.10-05:00",
    "2001-12-14 21:59:43.10 -5", "=", "<<", "!", "&a", "*a", "- x", "-x", "? x", "?x", ": x", ":x",
    "a: b", "a:b", "a #b", "a#b", "#x", "---", "...", "--- x", "...x", "a,b", "[x]", "{x}", "x]", "'",
    "\"", "'x'", "\"x\"", "a'b", "a\"b", "\\", "a\\b", "%x", "@x", "`x", "|", ">", "x\n", "\nx",
    "a\nb", "a \nb", "a\n b", "a\n\nb", "a\r\nb", "\t", "a\tb", "\x00", "\x07\x08\x1b\x7f", "\x85",
    "\xa0", "a b", " ", "﻿", "", "�", "￿", "é", "naïve", "中文",
    "😀", "a😀b", "\U0010fffe", "\U0010ffff", "x" * 130, "k" * 122, "k" * 123,
    "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityAgent=/tmp/tmpab12cd34/agent.sock",
    "/tmp/tmpab12cd34", "10.0.0.1", "::1", "fe80::1%eth0", "host.example.com", "root", "p@ss:w0rd#1",
    "ProxyJump=jump@10.0.0.9:2222,root@bastion:22", "agent-forwarding",
]

ALPHA = list("abcxyzABC019 _-.:#,?[]{}&*!|>'\"%@`\\/=~+<") + [
    "\n", "\t", "\r", "\x00", "\x1b", "\x7f", "\x85", "\xa0", " ", " ", "﻿", "é",
    "中", "😀", "", "\x9f",
]


def rstr():
    k = R.random()
    if k < 0.35:
        return R.choice(ODD)
    if k < 0.55:
        # long, space-separated: exercises the 80-column folding of every quoting style
        words = []
        for _ in range(R.randint(5, 40)):
            w = "".join(R.choice("abcdefghij0123456789") for _ in range(R.randint(1, 14)))
            if R.random() < 0.1:
                w = R.choice(["'", "\"", "\\", "é", "\n", "\x07", "中", "😀", "  ", ":", "#"]) + w
            words.append(w)
        sep = R.choice([" ", " ", " ", "  "])
        s = sep.join(words)
        if R.random() < 0.2:
            s = R.choice([" ", "'", "\"", "-", "\n"]) + s
        if R.random() < 0.2:
            s = s + R.choice([" ", "\n", "'"])
        return s
    return "".join(R.choice(ALPHA) for _ in range(R.randint(0, 12)))


def rnum():
    return R.choice([
        0, 1, -1, 22, 2222, 65535, 10**20, -(10**25), 1.5, -0.0, 0.1, 1e16, 1e17, 1.5e-7, 123456789.125,
        R.randint(-10**6, 10**6), R.random() * 10 ** R.randint(-10, 25),
    ])


def rval(depth):
    k = R.random()
    if depth > 3 or k < 0.55:
        return rstr()
    if k < 0.65:
        return rnum()
    if k < 0.7:
        return R.choice([True, False, None])
    if k < 0.85:
        return [rval(depth + 1) for _ in range(R.randint(0, 4))]
    return {rstr(): rval(depth + 1) for _ in range(R.randint(0, 5))}


def realistic():
    hosts = {}
    for i in range(R.randint(0, 3)):
        hv = {"ansible_host": R.choice([rstr(), "10.0.0.%d" % i]), "ansible_port": R.choice([22, 2222])}
        if R.random() < 0.7:
            hv["ansible_user"] = R.choice(["root", rstr()])
        if R.random() < 0.5:
            hv["ansible_ssh_common_args"] = (
                "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                "-o IdentityAgent=/tmp/tmp%s/agent.sock" % "".join(R.choice("abc019_") for _ in range(8)))
        if R.random() < 0.3:
            hv["ansible_become"] = True
            hv["ansible_become_method"] = "sudo"
        hosts["host_%s" % R.choice([i, rstr(), "6b1f6f5e-3d0a-4c0e-9a51-%012d" % i])] = hv
    return {"all": {"children": {"targets": {"hosts": hosts}}}}


def main():
    n = 0
    out = sys.stdout
    cases = []
    for s in ODD:
        cases.append({"k": s})
        cases.append({s or "e": [s]} if s else {"e": s})
        cases.append(s)
    for _ in range(420):
        cases.append({rstr(): rval(0) for _ in range(R.randint(1, 6))})
    for _ in range(120):
        cases.append(realistic())
    for _ in range(60):
        cases.append(rval(0))
    for c in cases:
        for uni in (True, False):
            text = yaml.safe_dump(c, default_flow_style=False, allow_unicode=uni)
            out.write(json.dumps({"input": c, "allow_unicode": uni, "output": text}) + "\n")
            n += 1
    print(n, file=sys.stderr)


if __name__ == "__main__":
    main()
