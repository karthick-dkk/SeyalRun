"""Record Python's shlex.quote / shlex.split and the bash_script/_account_ops string builders
(tag b1). Run in the stack-automation-service image with the service mounted at /svc:
  python automation_exec_b1_shlex.py > tests/b1_shlex.jsonl
Rows: {"fn": "quote"|"split"|"quoted_args"|"chpasswd"|"op_snippet"|"validate"|"sudo_exec"
       |"conn_command"|"is_privileged"|"keys_script", "in": ..., "out": ... | "err": "..."}
"""
import json, random, shlex, sys

sys.path[:0] = ["/svc", "/"]
from app import _account_ops as ao  # noqa: E402
from app.plugins.executors.bash_script import _quoted_args  # noqa: E402

random.seed(1234)
ALPH = list("ab Z09_@%+=:,./-'\"\\\t\n\r\x0b\x0c$`!*?;&|<>(){}[]#~é€😀  \x00")


def rnd(n):
    return "".join(random.choice(ALPH) for _ in range(n))


def emit(fn, arg, f):
    try:
        out = {"out": f(arg)}
    except Exception as e:  # noqa: BLE001
        out = {"err": str(e), "type": type(e).__name__}
    print(json.dumps({"fn": fn, "in": arg, **out}))


fixed = ["", " ", "a", "a b", "'", '"', "\\", "a'b", 'a"b', "a\\ b", "'a b'", '"a b"', '"a \\" b"', "'unclosed",
         '"unclosed', "trail\\", "a  b\t\tc\n d\r\ne", "''", '""', "a''b", "x='1 2'", "--flag=\"v w\"",
         "é ü", "😀 x", " nbsp ", "a\x0bb\x0cc", '"\\\\"', '"\\x"', "'\\x'", "\\'", "a#b #c", "-", "@%+=:,./-",
         "日本語", "a\x00b", "\\\n", "x \\", '" \' "']
for s in fixed + [rnd(random.randint(0, 24)) for _ in range(600)]:
    emit("quote", s, shlex.quote)
    emit("split", s, shlex.split)
    emit("quoted_args", s, _quoted_args)
names = ["root", "alice", "a", "_x", "a-b_c9", "a$", "Alice", "9a", "a b", "", "a" * 32, "a" * 33, "x;rm", "a\n",
         "user$", "ab$c", "é"]
for u in names:
    emit("validate", u, ao.validate_username)
    for pw in ["p", "it's", 'q"uo\\te', "new\nline", "", "%s"]:
        emit("chpasswd", [u, pw], lambda a: ao.chpasswd_script(*a))
    for op in ["disable", "remove", "lock"]:
        emit("op_snippet", [op, u], lambda a: ao._op_snippet(*a))
    for pub in ["ssh-ed25519 AAAAC3Nza comment", "ssh-rsa AAAA it's \"q\" $HOME `id`\\", ""]:
        for replace in (False, True):
            emit("keys_script", [u, pub, replace], lambda a: ao.authorized_keys_script(*a))
creds = [{}, {"username": "root"}, {"username": "bob", "is_sudo": True, "secret_type": "password", "secret": {"password": "pw'x"}},
         {"username": "bob", "is_sudo": True, "secret_type": "ssh_key", "secret": {}}, {"username": "bob", "is_sudo": False},
         {"username": "bob", "is_push_account": True}, {"username": "root", "is_sudo": True, "secret_type": "password"},
         {"username": "bob", "is_sudo": 1, "secret_type": "password", "secret": None},
         {"username": "bob", "is_sudo": True, "secret_type": "password", "secret": {"password": None}},
         {"username": "bob", "is_sudo": "", "is_push_account": 0}, {"is_sudo": True}]
for c in creds:
    emit("sudo_exec", c, lambda c: list(ao.sudo_exec(c, "SCRIPT\n", "SENTINEL")))
    emit("conn_command", c, ao.conn_command)
    emit("is_privileged", c, ao.is_privileged)
