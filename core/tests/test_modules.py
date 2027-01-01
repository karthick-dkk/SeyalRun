"""Module switches: what each one covers, and that core paths have no switch."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from libs import modules
from libs.modules import BY_KEY, MODULES, describe, disabled_keys, is_enabled, module_for, nav_flags, refusal, set_enabled

CORE = Path(__file__).resolve().parent.parent


def test_the_nine_switches_and_their_kinds():
    assert [m.key for m in MODULES] == ["patching", "posture", "compliance", "changes", "server_policy", "zabbix",
                                         "mcp", "log_shipping", "jumpserver"]
    assert [m.key for m in MODULES if m.kind == "integration"] == ["mcp", "log_shipping", "jumpserver"]
    assert len(BY_KEY) == 9


@pytest.mark.parametrize("path,owner", [
    ("changes", "changes"), ("changes/12", "changes"), ("changes/email-action", "changes"), ("changes/policies", "changes"),
    ("posture/patches", "patching"), ("posture/patches/abc/approve", "patching"), ("posture/patch-windows/3", "patching"),
    ("posture/patch-baselines", "patching"), ("posture/patch-repos", "patching"), ("posture/patch-proxies/1", "patching"),
    ("posture/package-ops", "patching"), ("posture/hosts/h1/patch-history", "patching"),
    ("posture/hosts/h1/packages", "patching"), ("posture/hosts/h1/reboot", "patching"),
    ("posture/compliance/frameworks/pci_dss", "compliance"), ("posture/policies", "server_policy"), ("posture/policy-requests/9", "server_policy"),
    ("posture/hosts/h1/policies", "server_policy"),
    ("posture/findings", "posture"), ("posture/feeds", "posture"), ("posture/scanners", "posture"),
    ("posture/scans/1", "posture"), ("posture/unmatched", "posture"),
    ("trigger-bindings", "zabbix"), ("triggers/5", "zabbix"),
    ("hosts/sync-from-zabbix", "zabbix"), ("users/sync-from-zabbix", "zabbix"),
    ("auth/sso-exchange", "zabbix"), ("auth/zbx-sso-init", "zabbix"),
    ("/posture/findings?severity=high", "posture"),
])
def test_paths_belong_to_their_module(path, owner):
    assert module_for(path) == owner


@pytest.mark.parametrize("path", [
    "", "auth/login", "auth/nav", "users", "roles", "authorizations", "audit", "settings/modules", "integrations",
    "hosts", "hosts/h1", "host-groups", "credentials/c1/reveal", "credential-templates", "zones", "log-backend",
    "ssh/sessions", "sftp/x", "recordings/1", "job-runs", "job-templates", "schedules", "notifications", "metrics",
    "api-tokens", "command-filters", "login-acls", "access-reviews",
    # shared host facts: patching, posture and server policy all read them
    "posture/hosts", "posture/hosts/h1", "posture/hosts/h1/collect", "posture/collect", "posture/summary", "posture",
])
def test_core_and_shared_paths_have_no_switch(path):
    assert module_for(path) is None
    everything_off = {"disabled": {m.key: {} for m in MODULES}}
    assert refusal(everything_off, path) is None


def test_every_posture_route_is_classified():
    """A route added to posture-service without a decision here would silently
    stay reachable while its module is off (or be cut off with the wrong one)."""
    shared = {"hosts", "collect", "summary"}
    api = CORE / "services/posture-service/app/api"
    seen = set()
    for f in api.glob("*.py"):
        text = f.read_text()
        prefix = re.search(r'APIRouter\(prefix="/(\w+)"', text)
        if not prefix:
            continue
        for sub in re.findall(r'@(?:router|public)\.(?:get|post|put|patch|delete)\("/([a-z-]+)', text):
            seen.add((prefix.group(1), sub))
        for action in re.findall(r'"/hosts/\{host_id\}/([a-z-]+)"', text):
            assert action == "collect" or module_for(f"posture/hosts/x/{action}"), action
    assert len(seen) > 15
    for prefix, sub in seen:
        if prefix == "changes":
            assert module_for(f"changes/{sub}") == "changes"
        else:
            assert sub in shared or module_for(f"posture/{sub}"), f"posture/{sub} belongs to no module and is not listed as shared"


def test_refusal_body_and_fail_open_on_bad_state():
    state = {"disabled": {"server_policy": {"by": "Admin", "at": "2026-11-28T08:40:00Z", "reason": "not yet"}}}
    assert refusal(state, "posture/policies/3") == {
        "detail": "Server policy is switched off.", "code": "module_disabled", "module": "server_policy"}
    assert refusal(state, "posture/patches") is None
    for broken in (None, {}, {"disabled": None}, {"disabled": "all"}, {"disabled": {"nonsense": {}}}, {"disabled": ["nope"]}):
        assert disabled_keys(broken) == frozenset()
        assert all(is_enabled(broken, m.key) for m in MODULES)
    assert disabled_keys({"disabled": ["patching", 7, "zabbix"]}) == {"patching", "zabbix"}


def test_switching_is_idempotent_and_touches_one_key_only():
    s0 = set_enabled(None, "changes", False, by="Admin", at="t1", reason="moving to ITSM")
    assert disabled_keys(s0) == {"changes"}
    s1 = set_enabled(s0, "changes", False, by="Admin", at="t2", reason="again")
    assert disabled_keys(s1) == {"changes"} and s1["disabled"]["changes"]["reason"] == "again"
    s2 = set_enabled(s1, "zabbix", False, by="Root", at="t3", reason="r")
    s3 = set_enabled(s2, "changes", True, by="Root", at="t4", reason="back")
    assert disabled_keys(s3) == {"zabbix"} and s3["disabled"]["zabbix"]["by"] == "Root"
    assert s0["disabled"] == {"changes": {"by": "Admin", "at": "t1", "reason": "moving to ITSM"}}  # input not mutated
    with pytest.raises(KeyError):
        set_enabled(s3, "vault", False, by="x", at="t", reason="r")  # core has no switch
    rows = {r["key"]: r for r in describe(s3)}
    assert rows["zabbix"]["enabled"] is False and rows["zabbix"]["reason"] == "r" and rows["zabbix"]["changed_by"] == "Root"
    assert rows["changes"]["enabled"] is True and rows["changes"]["changed_by"] == "Root" and rows["changes"]["reason"] == ""
    assert rows["patching"] == {"key": "patching", "label": "Patching", "description": BY_KEY["patching"].description,
                                "kind": "module", "enabled": True, "changed_by": "", "changed_at": "", "reason": ""}


def test_nav_flags_cover_every_module():
    flags = nav_flags({"disabled": {"patching": {}, "mcp": {}}})
    assert flags["module.patching"] is False and flags["module.mcp"] is False and flags["module.changes"] is True
    assert set(flags) == {f"module.{m.key}" for m in MODULES}
    assert modules.nav_flags(None) == {f"module.{m.key}": True for m in MODULES}


# ── the services honour the shared definition ────────────────────────────────
def _src(rel):
    return (CORE / "services" / rel).read_text()


def test_gateway_refuses_before_authentication_and_refreshes_after_a_switch():
    main = _src("api-gateway/app/main.py")
    gate = main.index("off = await platform_settings.module_refusal(path)")
    assert gate < main.index("identity = await resolve_identity(request.headers.get(\"authorization\"))", gate - 1)
    assert 'path.startswith("integrations/modules/") and request.method == "PUT"' in main
    assert "platform_settings.invalidate_modules()" in main
    assert "_modules.nav_flags(await platform_settings.modules_state())" in main
    ps = _src("api-gateway/app/platform_settings.py")
    assert 'if not _modules.is_enabled(await modules_state(), "mcp"):' in ps  # MCP module off = MCP off


def test_engines_webhooks_and_shipper_check_their_own_switch():
    for f, key in (("rollout_engine", "patching"), ("policy_engine", "server_policy"), ("changes_engine", "changes")):
        text = _src(f"posture-service/app/{f}.py")
        tick = text[text.index("async def tick() -> None:"):][:400]
        assert f'module_enabled("{key}")' in tick and "return" in tick, f
    hook = _src("zabbix-integration-service/app/api/webhook.py")
    assert hook.count("await _require_module()") == 2 and '_modules.enabled("zabbix")' in hook
    assert '_modules.enabled("log_shipping")' in _src("inventory-service/app/log_shipper.py")
    assert 'module_enabled(session, "jumpserver")' in _src("identity-service/app/api/auth.py")


def test_a_rollout_never_starts_unapproved_when_change_management_is_off():
    """Switching Change management off must not hand anyone an approval: a
    rollout waiting on its change request falls back to a second admin."""
    text = _src("posture-service/app/api/patching.py")
    approve = text[text.index("async def approve_rollout("):][:2200]
    assert "if via_cr and cr_module_on:" in approve
    # the independent-approver and plan checks still run for the fallback
    fallback = approve[approve.index("if via_cr and cr_module_on:"):]
    assert "a different admin must approve this" in fallback and "payload.plan_hash != r.plan_hash" in fallback
    link = text[text.index("async def _change_for_rollout("):][:900]
    assert 'module_enabled("changes")' in link and "create the rollout without a change request" in link


def test_mcp_image_ships_the_module_library_and_hides_tools(load_module):
    assert "COPY libs/modules ./libs/modules" in _src("mcp-server/Dockerfile")
    rpc = _src("mcp-server/app/rpc.py")
    assert 'policy.get("disabled_modules")' in rpc and "_module_of(t) not in off" in rpc
    # every posture/changes tool path maps to a module or to shared host facts
    for path in re.findall(r'"(/api/v1/(?:posture|changes)[^"]*)"', rpc):
        clean = re.sub(r"\{[^}]+\}", "x", path).removeprefix("/api/v1/")
        assert module_for(clean) or clean in ("posture/summary", "posture/hosts", "posture/hosts/x"), path


def test_identity_refuses_unknown_modules_and_missing_reasons(load_module):
    api = _src("identity-service/app/api/modules.py")
    assert "require_superadmin" in api and "verify_password(payload.password, actor.password_hash)" in api
    assert api.index("await save_state(session, new_state)") < api.index('action="module.enable" if payload.enabled else "module.disable"')
    assert '"modules_disabled"' in _src("identity-service/app/api/integrations.py")


@pytest.mark.parametrize("ttl_passes,expect_calls", [(False, 1), (True, 2)])
def test_module_state_client_caches_and_keeps_the_last_answer(ttl_passes, expect_calls):
    import asyncio

    from libs.modules.client import ModuleState

    now = [100.0]
    calls = []
    st = ModuleState("svc", lambda: "http://identity", lambda: "s" * 40, ttl=20, clock=lambda: now[0])

    async def fetch():
        calls.append(1)
        return frozenset({"zabbix"}) if len(calls) == 1 else None  # second lookup fails
    st._fetch = fetch

    async def go():
        assert await st.enabled("zabbix") is False and await st.enabled("patching") is True
        if ttl_passes:
            now[0] += 21
        assert await st.enabled("zabbix") is False  # a failed refresh keeps the last answer
    asyncio.run(go())
    assert len(calls) == expect_calls

    fresh = ModuleState("svc", lambda: "http://identity", lambda: "s" * 40, clock=lambda: now[0])

    async def down():
        return None
    fresh._fetch = down
    assert asyncio.run(fresh.enabled("zabbix")) is True  # never read at all: on


def test_console_command_parses_and_refuses_what_the_page_refuses(load_module):
    ctl = load_module("services/identity-service/app/modulesctl.py", "za_modulesctl")
    assert ctl.parse([]) == ("list", "", "") and ctl.parse(["list"]) == ("list", "", "")
    assert ctl.parse(["off", "server_policy", "--reason", "not rolled out"]) == ("off", "server_policy", "not rolled out")
    assert ctl.parse(["on", "mcp", "--reason=agents approved"]) == ("on", "mcp", "agents approved")
    for bad in (["off"], ["off", "vault", "--reason", "x y z"], ["off", "mcp"], ["off", "mcp", "--reason", " "],
                ["delete", "mcp", "--reason", "abc"]):
        with pytest.raises(ValueError):
            ctl.parse(bad)
    state = set_enabled(None, "zabbix", False, by="host-console", at="2026-12-03T10:00:00+00:00", reason="r")
    out = ctl.table(state)
    assert "zabbix" in out and "OFF" in out and out.count("on ") >= 7 and "host-console" in out
    root = CORE.parent
    # the published identity image is distroless: the tool is a subcommand of the binary
    assert 'identity-service /identity-service modulesctl "\\$@"' in (root / "install.sh").read_text()
    assert '"app.modulesctl"' in (root / "packaging/seyalrunctl").read_text()
