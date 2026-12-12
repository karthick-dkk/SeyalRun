"""Roles page: the access summary and the role dialog must read BOTH permission shapes.

Built-in roles are seeded from libs/rbaccore as {all, flags, perms: {segment: [methods]}};
custom roles are written by the page as {read, write, reveal, all_hosts, mfa}. The page
only knew the second, so admin / support / user all showed "write: 0 · read: 0" and an
empty module grid. The shipped module (views/admin/rolePerms.ts) is EXECUTED under node
against the real built-in documents; the expected counts are worked out here, in Python,
from the same documents.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from libs.rbaccore import BUILTIN_ROLE_PERMS

FE = Path(__file__).resolve().parent.parent / "services/frontend/src/views/admin"
MODULE = FE / "rolePerms.ts"
VIEW = FE / "RolesAdmin.vue"

CUSTOM = {
    "deployer": {"read": ["hosts", "audit"], "write": ["projects"], "reveal": False, "all_hosts": True, "mfa": True},
    "reader": {"read": ["*"], "write": [], "reveal": True},
    "everything": {"all": True, "reveal": True, "all_hosts": True, "mfa": True},
    "empty": {},
}


def _run(docs: dict) -> dict:
    js = MODULE.read_text().replace("export function", "function")
    harness = js + (
        "\nconst docs = JSON.parse(process.argv[1]); const out = {};\n"
        "for (const k of Object.keys(docs)) out[k] = [roleSummary(docs[k]), rolePerms(docs[k])];\n"
        "out['null'] = [roleSummary(null), rolePerms(null)];\n"
        "console.log(JSON.stringify(out));\n"
    )
    res = subprocess.run(["node", "-e", harness, json.dumps(docs)], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


def _expected(doc: dict) -> str:
    if doc.get("all"):
        return "Full access"
    write = [s for s, m in doc["perms"].items() if any(x != "GET" for x in m)]
    read = [s for s, m in doc["perms"].items() if m and all(x == "GET" for x in m)]
    return f"write: {len(write)} · read: {len(read)}" + (" · reveal" if "reveal" in doc["flags"] else "")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_builtin_roles_are_summarised_from_flags_and_perms():
    out = _run(BUILTIN_ROLE_PERMS)
    for name, doc in BUILTIN_ROLE_PERMS.items():
        assert out[name][0] == _expected(doc), name
    assert out["superadmin"][0] == "Full access"
    for name in ("admin", "support", "user"):   # the reported defect, in so many words
        assert not out[name][0].startswith("write: 0 · read: 0"), (name, out[name][0])
    admin = out["admin"][1]
    assert "hosts" in admin["write"] and "audit" in admin["read"] and "roles" in admin["read"]
    assert admin["reveal"] is True and admin["mfa"] is True
    user = out["user"][1]
    assert "hosts" in user["read"] and "ssh" in user["write"] and user["reveal"] is False


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_custom_roles_are_unchanged():
    out = _run(CUSTOM)
    assert out["deployer"][0] == "write: 1 · read: 2 · all-hosts"
    assert out["reader"][0] == "write: 0 · read: all · reveal"
    assert out["everything"][0] == "Full access"
    assert out["empty"][0] == "write: 0 · read: 0"
    assert out["null"] == ["—", None]
    for name, doc in CUSTOM.items():
        assert out[name][1] == doc, "a custom document passes through as it is"


def test_roles_page_uses_the_module():
    src = VIEW.read_text()
    assert "roleSummary" in src and "rolePerms(r.permissions)" in src


def test_no_view_prints_svg_markup_as_text():
    """An <svg> inside {{ }} is escaped and shown as text: the Roles "View" button
    displayed its own markup. Icons belong in the template or behind v-html."""
    bad = []
    for vue in sorted((FE.parent.parent).rglob("*.vue")):
        src = vue.read_text()
        end = src.find("<script")
        for expr in re.findall(r"\{\{(.*?)\}\}", src[: end if end >= 0 else len(src)], flags=re.S):
            if "<svg" in expr:
                bad.append(f"{vue.name}: {expr.strip()[:60]}")
    assert not bad, bad
