"""Package proxies (patching redesign), posture side: validation, which proxy a host
uses by default (conflicts), the proxy a rollout uses, and the preview summary.
Pure logic: no database, no FastAPI."""

from __future__ import annotations

import asyncio
import importlib
import sys
import types
from pathlib import Path

import pytest

SVC = Path(__file__).resolve().parent.parent / "services/posture-service/app"


def _load():
    if "posture_proxy_pkg" not in sys.modules:
        pkg = types.ModuleType("posture_proxy_pkg")
        pkg.__path__ = [str(SVC)]
        sys.modules["posture_proxy_pkg"] = pkg
    return importlib.import_module("posture_proxy_pkg.proxy_core")


pc = _load()
GOOD = {"name": "corp-proxy", "url": "http://proxy.internal:3128", "families": ["apt", "dnf", "zypper"],
        "no_proxy": ["repo.internal", "10.0.0.0/8"], "credential_id": None, "mode": "keep", "group_ids": [],
        "tag_selectors": [], "enabled": True}


def test_valid_proxy_is_normalised():
    d = pc.validate({**GOOD, "url": "https://[fd00::1]:8443/", "families": ["zypper", "apt"],
                     "no_proxy": [".Corp.Example", "10.1.2.3", "10.0.0.0/8", "fd00::/8", "10.1.2.3"],
                     "tag_selectors": ["app=db, env=prod"], "mode": "rollout", "credential_id": "c-1"})
    assert d["url"] == "https://[fd00::1]:8443" and d["families"] == ["apt", "zypper"]
    assert d["no_proxy"] == [".corp.example", "10.1.2.3", "10.0.0.0/8", "fd00::/8"]
    assert d["tag_selectors"] == ["app=db,env=prod"] and d["mode"] == "rollout" and d["credential_id"] == "c-1"
    assert pc.validate({"name": "p", "url": "http://10.0.0.1"})["families"] == ["apt", "dnf", "zypper"]


@pytest.mark.parametrize("change", [
    {"name": "Corp"}, {"name": "-x"}, {"name": "a" * 41}, {"name": "a_b"}, {"name": ""},
    {"url": "http://user:pw@proxy:3128"}, {"url": "http://user@proxy"}, {"url": "http://proxy:3128/path"},
    {"url": "http://proxy?x=1"}, {"url": "socks5://proxy:1080"}, {"url": "proxy:3128"}, {"url": "http://proxy:0"},
    {"url": "http://proxy:70000"}, {"url": "http://999.1.1.1"}, {"url": "http://[zz::1]"}, {"url": "http://pro_xy"},
    {"url": "http://proxy\n"}, {"url": None},
    {"families": []}, {"families": ["apk"]}, {"families": "apt"},
    {"no_proxy": ["*.corp"]}, {"no_proxy": ["a b"]}, {"no_proxy": ["10.0.0.0/33"]}, {"no_proxy": ["$(id)"]},
    {"no_proxy": ["a,b"]}, {"no_proxy": ["x"] * 51}, {"no_proxy": "repo"},
    {"mode": "forever"}, {"credential_id": "../x"}, {"credential_id": 5}, {"tag_selectors": ["env"]},
    {"group_ids": ["a b"]}, {"enabled": "yes"}])
def test_bad_proxy_is_refused(change):
    with pytest.raises(pc.ProxyError):
        pc.validate({**GOOD, **change})


def P(name, pid=None, **kw):
    return {**GOOD, "id": pid or f"id-{name}", "name": name, **kw}


def test_default_proxy_and_conflicts():
    proxies = [P("zeta"), P("alpha"), P("off", enabled=False)]
    members = {"id-zeta": {"h1", "h2"}, "id-alpha": {"h2", "h3"}, "id-off": {"h4", "h1"}}
    chosen, conflicts = pc.resolve_defaults(proxies, members)
    assert {h: p["name"] for h, p in chosen.items()} == {"h1": "zeta", "h2": "alpha", "h3": "alpha"}
    assert conflicts == {"h2": ["alpha", "zeta"]}, "two matches: the alphabetically first wins and it is a conflict"
    assert "h4" not in chosen, "a disabled proxy is nobody's default"


def test_members_include_child_groups_and_tags(monkeypatch):
    """Groups go to inventory's host-group-members (which expands child groups), tag
    selectors to host-tag-members; the CI venv cannot import the real client."""
    seen = {}

    async def groups(ids):
        seen["groups"] = ids
        return {"h1"} if ids else set()

    async def tags(sels):
        seen["tags"] = sels
        return {"h9"} if sels else set()

    fake = types.SimpleNamespace(hosts_in_groups=groups)
    monkeypatch.setitem(sys.modules, "posture_proxy_pkg.clients", fake)
    monkeypatch.setattr(sys.modules["posture_proxy_pkg"], "clients", fake, raising=False)
    monkeypatch.setattr(pc, "tag_members", tags)
    out = asyncio.run(pc.members_of([P("a", group_ids=["g-parent"], tag_selectors=["env=prod"]), P("b", enabled=False)]))
    assert out == {"id-a": {"h1", "h9"}} and seen == {"groups": {"g-parent"}, "tags": ["env=prod"]}


def test_rollout_proxy_host_none_and_one():
    proxies = [P("corp", families=["apt", "dnf"], mode="rollout", credential_id="c1"), P("lab", pid="id-lab")]
    defaults = {"h1": proxies[0]}
    cfg = {"proxy": "host", "proxy_families": ["apt", "dnf", "zypper"], "proxy_remove_after": False}
    got = pc.choose(cfg, proxies, defaults, ["h1", "h2"])
    assert got["h2"] is None
    assert got["h1"] == {"id": "id-corp", "name": "corp", "url": "http://proxy.internal:3128", "families": ["apt", "dnf"],
                         "no_proxy": ["repo.internal", "10.0.0.0/8"], "credential_id": "c1", "mode": "rollout", "scope": "rollout"}
    assert "password" not in str(got)
    assert pc.choose({**cfg, "proxy": "none"}, proxies, defaults, ["h1"]) == {"h1": None}
    one = pc.choose({**cfg, "proxy": "id-lab", "proxy_remove_after": True}, proxies, defaults, ["h1", "h2"])
    assert one["h1"]["name"] == one["h2"]["name"] == "lab" and one["h1"]["scope"] == "rollout"
    assert pc.choose({**cfg, "proxy": "id-lab"}, proxies, defaults, ["h1"])["h1"]["scope"] == "keep"
    # proxy_families narrows the proxy's own families; nothing left = no proxy
    assert pc.choose({**cfg, "proxy_families": ["dnf"]}, proxies, defaults, ["h1"])["h1"]["families"] == ["dnf"]
    assert pc.choose({**cfg, "proxy_families": ["zypper"]}, proxies, defaults, ["h1"])["h1"] is None
    with pytest.raises(pc.ProxyError):
        pc.choose({**cfg, "proxy": "id-nope"}, proxies, defaults, ["h1"])
    with pytest.raises(pc.ProxyError):
        pc.choose({**cfg, "proxy": "id-off"}, [P("off", enabled=False)], {}, ["h1"])


def test_removes_at_release():
    assert pc.removes_at_release({"mode": "rollout"}, {"proxy_remove_after": False})
    assert pc.removes_at_release({"mode": "keep"}, {"proxy_remove_after": True})
    assert not pc.removes_at_release({"mode": "keep"}, {"proxy_remove_after": False})
    assert not pc.removes_at_release(None, {"proxy_remove_after": True})


def test_preview_summary():
    corp, lab = {"name": "corp"}, {"name": "lab"}
    choices = {"h1": corp, "h2": corp, "h3": None, "h4": lab}
    out = pc.proxy_summary(choices, {"h2": ["corp", "lab"], "h9": ["corp", "lab"]}, {"h2": "web-2"})
    assert out == {"host_setting": {"corp": 2, "direct": 1, "lab": 1},
                   "conflicts": [{"host_id": "h2", "hostname": "web-2", "proxies": ["corp", "lab"], "chosen": "corp"}]}
    # A rollout-wide proxy overrides the defaults: their conflicts do not apply.
    assert pc.proxy_summary({"h2": lab}, {"h2": ["corp", "lab"]})["conflicts"] == []


def test_repo_proxy():
    assert pc.repo_proxy(P("corp", credential_id="c1")) == {"url": "http://proxy.internal:3128", "credential_id": "c1"}
    assert pc.repo_proxy(P("corp", enabled=False)) is None and pc.repo_proxy(None) is None


def test_rollout_config_accepts_the_proxy_keys():
    core = importlib.import_module("posture_proxy_pkg.rollout_core")
    assert set(core.PROXY_FAMILIES) == set(pc.FAMILIES)
    assert core.normalise_config({"proxy": "none"})["proxy"] == "none"
