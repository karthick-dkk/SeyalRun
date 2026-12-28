"""Record the pure builders/parsers of the ansible_playbook and salt_ssh executors from the
REAL Python code (build_inventory + yaml, _DiffCollector, summarize, build_roster,
proxy_jump_spec, master_config, salt_ssh_argv, shlex.quote) for the Rust port's tests.

  docker run --rm -v $REPO/core/services/automation-service:/svc:ro -v $REPO/core/libs:/libs:ro \
     -e PYTHONPATH=/svc:/ -v $REPO/rust/parity:/p:ro stack-automation-service \
     python /p/automation_exec_b2_builders.py > tests/automation_exec_b2_builders.jsonl
"""

import json
import random
import shlex
import sys

import yaml

from app.plugins.executors import ansible_playbook as ap
from app.plugins.executors import salt_ssh as ss

R = random.Random(424242)

STRS = ["", " ", "x", "10.0.0.5", " 10.0.0.6 ", "host.example", "yes", "012", "a: b", "-x", "é", "中文",
        "p@ss'w\"d", "line\nbreak", "#c", "root", "deploy", "  ", "x" * 90, "1:20", "null", "~"]
SECRETS = ["", "pw", "s3cretpass", "x" * 100, "pa ss: word", "-----BEGIN KEY-----\nabc\n-----END KEY-----\n",
           "-----BEGIN KEY-----\nabc", "yes", "123456", "ünïcode-pw"]


def pick(xs):
    return R.choice(xs)


def rport():
    return pick([None, 22, 2222, "2222", " 22 ", "2_2", "abc", "", 0, 22.7, True, [], {}, "-5", "٣"])


def rhost(i):
    h = {}
    k = R.random()
    if k < 0.6:
        h["id"] = pick(["6b1f6f5e-3d0a-4c0e-9a51-%012d" % i, i, None, "a b", "x/y"])
    for f in ["ip", "ip_address", "hostname"]:
        if R.random() < 0.5:
            h[f] = pick(STRS + [None, 5, 0])
    for f in ["port", "ssh_port"]:
        if R.random() < 0.4:
            h[f] = rport()
    if R.random() < 0.2:
        h["zone_id"] = pick(["z1", None, ""])
    if R.random() < 0.02:
        return pick([[1], "str", 5])
    return h


def rcred():
    k = R.random()
    if k < 0.1:
        return None
    if k < 0.13:
        return {}
    if k < 0.15:
        return pick([["x"], "s"])
    c = {}
    if R.random() < 0.8:
        c["username"] = pick(STRS + [None])
    st = pick(["password", "ssh_key", "password", "ssh_key", "vault_path", None])
    if st is not None:
        c["secret_type"] = st
    if R.random() < 0.95:
        if st == "ssh_key":
            sec = {"private_key": pick(SECRETS)} if R.random() < 0.9 else {}
        else:
            sec = {"password": pick(SECRETS + [None])} if R.random() < 0.9 else {}
        c["secret"] = sec if R.random() < 0.97 else None
    return c


def rsudo():
    return pick([None, None, "", "sudopw123", "short", 1234567, "x" * 70])


def out(rec):
    sys.stdout.write(json.dumps(rec) + "\n")


KNOWN_HOSTS = ["/etc/ssh/ssh_known_hosts", "/data/known hosts", "/k'h", "/é/known_hosts", "relative/kh"]


def gen_inventory(n, known_hosts=False):
    """``known_hosts``: the same shape with SSH_KNOWN_HOSTS_PATH configured (records carry the path)."""
    for _ in range(n):
        hosts = [[rhost(i), rcred(), rsudo()] for i in range(R.randint(1, 4))]
        rec = {"kind": "inventory", "hosts": hosts, "error": None}
        kh = ()
        if known_hosts:
            rec["known_hosts"] = pick(KNOWN_HOSTS)
            kh = (rec["known_hosts"],)
        try:
            inv, vault, keys = ap.build_inventory([tuple(h) for h in hosts], "/tmp/tmpabcdefgh/agent.sock", *kh)
            rec["inventory_yaml"] = yaml.safe_dump(inv, default_flow_style=False, allow_unicode=True)
            rec["vault_yaml"] = {k: yaml.safe_dump(v, default_flow_style=False) for k, v in vault.items()}
            rec["agent_keys"] = [list(k) for k in keys]
        except Exception as e:  # noqa: BLE001
            rec["error"] = str(e)
        out(rec)


def gen_diff(n):
    hosts = ["host_1", "host_2", "host_a b", "web-01"]
    for _ in range(n):
        lines = []
        for _ in range(R.randint(1, 25)):
            k = R.random()
            if k < 0.15:
                lines.append("TASK [%s] %s" % (pick(["copy file", "a] [b", "", "x"]), "*" * R.randint(0, 5)))
            elif k < 0.3:
                lines.append(pick(["--- before", "--- before: /etc/x", "---", "--- after", "+++ after"]))
            elif k < 0.5:
                lines.append("%s: [%s]%s" % (pick(["changed", "ok", "failed", "fatal", "skipping", "unreachable"]),
                                             pick(hosts), pick(["", " => {}", "\x1c"])))
            else:
                lines.append(pick(["@@ -1 +1 @@", "-old", "+new", "", "   ", "PLAY [x]", "some text"]))
        d = ap._DiffCollector()
        for line in lines:
            d.feed(line)
        out({"kind": "diff", "lines": lines, "by_host": d.by_host})


def rresult():
    k = R.random()
    if k < 0.1:
        return pick(["error string", "", None, 5, ["a", 1], 1.5, True])
    if k < 0.45:
        r = {}
        for f in ["stdout", "stderr"]:
            if R.random() < 0.7:
                r[f] = pick(["out\n", "", "  text  \n\n", None, "multi\nline\n", 3])
        if R.random() < 0.8:
            r["retcode"] = pick([0, 1, 2, None, "", "1"])
        return r
    if k < 0.85:
        r = {}
        for j in range(R.randint(0, 13)):
            st = {}
            if R.random() < 0.9:
                st["result"] = pick([True, False, None, False, 0])
            if R.random() < 0.7:
                st["comment"] = pick(["done", "", "fail: x", ["a", "b"], None, 1])
            if R.random() < 0.6:
                st["changes"] = pick([{}, {"diff": "x"}, [], ["c"], None])
            r["state_%02d|-id_%d" % (j, j)] = st
        if R.random() < 0.3:
            r["retcode"] = pick([0, 1])
        if R.random() < 0.2:
            r["other"] = pick(["s", 1])
        return r
    return {"retcode": pick([0, 1, None]), "something": pick(["x", 1, {"a": [1, 2.5]}])}


def gen_summarize(n):
    for _ in range(n):
        if R.random() < 0.05:
            payload = pick([{}, [], "x", None, 0])
        else:
            payload = {pick(["host_1", "host_2", "host_10", "b", "a", "é"]) + str(R.randint(0, 3)): rresult()
                       for _ in range(R.randint(1, 4))}
        for raw in (True, False):
            try:
                want = {"ok": list(ss.summarize(payload, raw))}
            except Exception as e:  # noqa: BLE001
                want = {"error": str(e)}
            out({"kind": "summarize", "payload": payload, "raw": raw, "want": want})


def gen_proxy(n):
    for _ in range(n):
        chain = []
        for _ in range(R.randint(0, 4)):
            hop = {}
            if R.random() < 0.9:
                hop["host"] = pick(["bastion", " jump.example ", "", None, "10.0.0.9", 5])
            if R.random() < 0.6:
                hop["username"] = pick(["root", " ops ", "", None])
            if R.random() < 0.6:
                hop["port"] = pick([22, "2222", "abc", None, 0, 22.9, [], " 7 "])
            chain.append(hop)
        try:
            want = {"ok": ss.proxy_jump_spec(chain)}
        except Exception as e:  # noqa: BLE001
            want = {"error": str(e)}
        out({"kind": "proxy_jump", "chain": chain, "want": want})


def gen_shlex(n):
    alpha = list("abcXYZ019_@%+=:,./- '\"$`\\!*?;&|<>()[]{}~#\n\té中")
    for s in ["", "a", "a b", "it's", "ls -la", "echo $HOME", "café", "x\ny"]:
        out({"kind": "shlex", "s": s, "want": {"ok": shlex.quote(s)}})
    for _ in range(n):
        s = "".join(R.choice(alpha) for _ in range(R.randint(0, 12)))
        out({"kind": "shlex", "s": s, "want": {"ok": shlex.quote(s)}})


def gen_roster(n):
    for _ in range(n):
        targets = [[rhost(i), rcred(), rsudo(), pick(["", "jump@bastion:22", "a:22,b:2222"])]
                   for i in range(R.randint(1, 4))]
        try:
            roster, pws = ss.build_roster([tuple(t) for t in targets], "/tmp/tmpabcdefgh/agent.sock",
                                          "/tmp/.seyalrun-salt-tmpabcdefgh")
            want = {"ok": [yaml.safe_dump(roster, default_flow_style=False), pws]}
        except Exception as e:  # noqa: BLE001
            want = {"error": str(e)}
        out({"kind": "roster", "targets": targets, "want": want})


def main():
    gen_inventory(400)
    gen_diff(150)
    gen_summarize(400)
    gen_proxy(200)
    gen_shlex(300)
    gen_roster(300)
    gen_inventory(60, known_hosts=True)     # appended: the records above keep their random draws
    for kh in [""] + KNOWN_HOSTS:
        out({"kind": "host_key_args", "known_hosts": kh, "want": ap.host_key_ssh_args(kh)})
    out({"kind": "master", "want": {"ok": yaml.safe_dump(ss.master_config("/tmp/tmpabcdefgh", "/tmp/tmpabcdefgh/states"),
                                                         default_flow_style=False)}})
    for keys, raw, state in [(["host_1"], "uptime", ""), (["host_1", "host_2"], "", "seyalrun_job"),
                             ([], "", ""), (["a", "b"], "echo 'x y'", "")]:
        out({"kind": "argv", "keys": keys, "raw": raw, "state": state,
             "want": {"ok": ss.salt_ssh_argv("/c", "/r", keys, raw_command=raw, state_name=state)}})


if __name__ == "__main__":
    main()
