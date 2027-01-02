#!/usr/bin/env python3
"""Builds core/services/frontend/src/data/controls.json: the CIS rules of each supported distribution, the PCI DSS,
ISO 27001 and SOC 2 controls each rule supports, and the server policy setting that meets it, if there is one.

  python3 -I ops/gen-control-list.py <folder with ssg-*-ds.xml>

Source: SCAP Security Guide 0.1.83 (BSD-3-Clause), the release automation-service ships content from. Run it again
when that release changes. Rule titles are the guide's own; no text of the standards is used.
"""
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
from libs import compliance, serverpolicy  # noqa: E402

X = "{http://checklists.nist.gov/xccdf/1.2}"
DISTROS = {"ubuntu2404": "Ubuntu 24.04", "ubuntu2204": "Ubuntu 22.04", "debian13": "Debian 13", "debian12": "Debian 12",
           "rhel10": "RHEL, Rocky, Alma 10", "rhel9": "RHEL, Rocky, Alma 9", "rhel8": "RHEL, Rocky, Alma 8"}
# rule -> where the policy puts it, and its value: fixed, or the name of the profile variable that holds it.
# Left out on purpose: Ciphers, MACs and KexAlgorithms (a wrong list locks clients out; set them by hand).
SETTINGS = {
    "sshd_disable_root_login": ("sshd.settings.PermitRootLogin", "no"),
    "sshd_disable_empty_passwords": ("sshd.settings.PermitEmptyPasswords", "no"),
    "sshd_disable_gssapi_auth": ("sshd.settings.GSSAPIAuthentication", "no"),
    "sshd_disable_rhosts": ("sshd.settings.IgnoreRhosts", "yes"),
    "sshd_do_not_permit_user_env": ("sshd.settings.PermitUserEnvironment", "no"),
    "sshd_set_loglevel_verbose": ("sshd.settings.LogLevel", "VERBOSE"),
    "sshd_set_loglevel_info": ("sshd.settings.LogLevel", "INFO"),
    "sshd_set_idle_timeout": ("sshd.settings.ClientAliveInterval", "$sshd_idle_timeout_value"),
    "sshd_set_keepalive": ("sshd.settings.ClientAliveCountMax", "$var_sshd_set_keepalive"),
    "sshd_set_login_grace_time": ("sshd.settings.LoginGraceTime", "$var_sshd_set_login_grace_time"),
    "sshd_set_max_auth_tries": ("sshd.settings.MaxAuthTries", "$sshd_max_auth_tries_value"),
    "sshd_set_max_sessions": ("sshd.settings.MaxSessions", "$var_sshd_max_sessions"),
    "accounts_maximum_age_login_defs": ("password.login_defs.PASS_MAX_DAYS", "$var_accounts_maximum_age_login_defs"),
    "accounts_minimum_age_login_defs": ("password.login_defs.PASS_MIN_DAYS", "$var_accounts_minimum_age_login_defs"),
    "accounts_password_warn_age_login_defs": ("password.login_defs.PASS_WARN_AGE", "$var_accounts_password_warn_age_login_defs"),
    "accounts_passwords_pam_faillock_deny": ("password.faillock.deny", "$var_accounts_passwords_pam_faillock_deny"),
    "accounts_passwords_pam_faillock_unlock_time": ("password.faillock.unlock_time", "$var_accounts_passwords_pam_faillock_unlock_time"),
    **{f"accounts_password_pam_{k}": (f"password.pwquality.{k}", f"$var_password_pam_{k}")
       for k in ("minlen", "minclass", "maxrepeat", "difok", "dcredit", "ucredit", "lcredit", "ocredit")},
}
for _name, _path in (("etc_issue", "/etc/issue"), ("etc_issue_net", "/etc/issue.net"), ("etc_shells", "/etc/shells")):
    SETTINGS[f"file_owner_{_name}"] = (f"files.{_path}.owner", "root")
    SETTINGS[f"file_groupowner_{_name}"] = (f"files.{_path}.group", "root")
    SETTINGS[f"file_permissions_{_name}"] = (f"files.{_path}.mode", "0644")


def put(content: dict, where: str, value) -> None:
    """The same as addSetting() in composables/controls.ts."""
    section, rest = where.split(".", 1)
    if section == "files":
        path, field = rest.rsplit(".", 1)
        files = content.setdefault("files", [])
        entry = next((f for f in files if f["path"] == path), None)
        if entry is None:
            files.append(entry := {"path": path})
        entry[field] = value
    else:
        part, key = rest.split(".", 1)
        content.setdefault(section, {}).setdefault(part, {})[key] = value


def main(folder: Path) -> None:
    rules, distros = {}, []
    for key, label in DISTROS.items():
        bench = next(e for _, e in ET.iterparse(folder / f"ssg-{key}-ds.xml") if e.tag == X + "Benchmark")
        found = {r.get("id"): r for r in bench.iter(X + "Rule")}
        values = {}
        for v in bench.iter(X + "Value"):
            for x in v.findall(X + "value"):
                values[v.get("id").split("content_value_")[-1], x.get("selector")] = x.text
        levels, profiles, chosen = {}, {}, {}
        for p in bench.iter(X + "Profile"):
            title = p.find(X + "title").text
            level = compliance.level_of(title)
            if "CIS" not in title or not title.rstrip().endswith("Server") or not level:
                continue
            profiles[level] = p.get("id").split("content_profile_")[-1]
            for s in p.findall(X + "select"):
                if s.get("selected") == "true" and s.get("idref") in found:
                    levels[s.get("idref")] = min(level, levels.get(s.get("idref"), 9))
            for s in p.findall(X + "refine-value"):
                name = s.get("idref").split("content_value_")[-1]
                value = values[name, s.get("selector")]
                assert chosen.setdefault(name, value) == value, (key, name, "differs between levels")
        assert sorted(profiles) == [1, 2], (key, profiles)
        rows, content = [], {}
        for rid, level in levels.items():
            r, name = found[rid], compliance.short_rule(rid)
            links = compliance.map_rule(rid, compliance.keep_refs([(x.get("href") or "", x.text or "") for x in r.findall(X + "reference")]))
            sections = sorted({i for f, i, _ in links if f == "cis"}, key=lambda s: [int(n) for n in s.split(".")])
            entry = rules.setdefault(name, {"t": " ".join("".join(r.find(X + "title").itertext()).split()), "c": {}})
            for f, i, _ in links:
                if f != "cis" and i not in entry["c"].setdefault(f, []):
                    entry["c"][f].append(i)
            value = None
            if name in SETTINGS:
                where, value = SETTINGS[name]
                if value.startswith("$"):
                    value = int(chosen.get(value[1:]) or values[value[1:], None])
                put(content, where, value)
                entry["s"] = where
            rows.append([name, sections, level] + ([value] if value is not None else []))
        serverpolicy.normalize(content)     # a baseline that the server would refuse must not be offered
        rows.sort(key=lambda x: ([int(n) for n in (x[1] or ["999"])[0].split(".")], x[0]))
        distros.append({"key": key, "label": label, "benchmark": bench.get("id").split("content_benchmark_")[-1], "profiles": profiles, "rules": rows})
        print(label, len(rows), "rules,", sum(len(x) > 3 for x in rows), "with a setting", json.dumps(content))
    for e in rules.values():
        e["c"] = {f: sorted(v) for f, v in sorted(e["c"].items())}
    standards = [{"key": f["key"], "label": f["label"], "controls": [[c["id"], c["title"], c["group"], c["coverage"]] for c in f["controls"]]}
                 for f in compliance.catalog()["frameworks"]]
    out = {"_source": "Rule titles and references: SCAP Security Guide 0.1.83, BSD-3-Clause. Built by ops/gen-control-list.py.",
           "distros": distros, "rules": dict(sorted(rules.items())), "standards": standards}
    path = ROOT / "core/services/frontend/src/data/controls.json"
    path.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(path.stat().st_size, "bytes")


main(Path(sys.argv[1]))
