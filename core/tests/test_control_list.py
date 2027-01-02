"""The control list shown under Server policy -> Controls (built by ops/gen-control-list.py)."""
import json
import sys
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CORE))
from libs import compliance, serverpolicy  # noqa: E402

DATA = json.loads((CORE / "services/frontend/src/data/controls.json").read_text(encoding="utf-8"))


def _content(rows) -> dict:
    out: dict = {}
    for name, _, _, value in rows:
        section, rest = DATA["rules"][name]["s"].split(".", 1)
        if section == "files":
            path, field = rest.rsplit(".", 1)
            files = out.setdefault("files", [])
            entry = next((f for f in files if f["path"] == path), None) or files.append({"path": path}) or files[-1]
            entry[field] = value
        else:
            part, key = rest.split(".")
            out.setdefault(section, {}).setdefault(part, {})[key] = value
    return out


@pytest.mark.parametrize("distro", DATA["distros"], ids=lambda d: d["key"])
def test_the_server_accepts_every_offered_setting(distro):
    rows = [r for r in distro["rules"] if len(r) > 3]
    assert len(distro["rules"]) > 350 and len(rows) > 20
    for level in (1, 2):
        serverpolicy.normalize(_content([r for r in rows if r[2] <= level]))
    for r in rows:      # each one can also be picked alone
        serverpolicy.normalize(_content([r]))


def test_the_standards_are_the_catalog():
    want = {f["key"]: [[c["id"], c["title"], c["group"], c["coverage"]] for c in f["controls"]] for f in compliance.catalog()["frameworks"]}
    assert {s["key"]: s["controls"] for s in DATA["standards"]} == want
    for name, rule in DATA["rules"].items():
        for key, ids in rule["c"].items():
            assert set(ids) <= set(compliance.frameworks()[key]["controls"]), name
