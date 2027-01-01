"""Compliance: the control catalog and how a control's status is worked out. Pure, stdlib only.

Three catalog frameworks (PCI DSS, ISO 27001, SOC 2) come from catalog.json. Every CIS
benchmark is a framework of its own ("cis:<benchmark id>") whose controls are its rules:
section numbers mean different things in different benchmarks.

Nothing here turns missing evidence into a pass. See docs/COMPLIANCE.md.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

MAX_AGE_DAYS = 90
RESULTS = ("pass", "fail", "error", "unknown", "notapplicable", "notchecked", "informational")
# worst first
STATUSES = ("failing", "incomplete", "not_assessed", "needs_review", "passing", "not_applicable")
_CIS = re.compile(r"(^|[/.])cisecurity\.org/(benchmark/|tools2/)", re.I)
_PCI4 = re.compile(r"pcisecuritystandards\.org/.*PCI-DSS-v4", re.I)
_ISO13 = re.compile(r"iso\.org/.*54534", re.I)
_SECTION = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,7}\Z")
_ISO_ID = re.compile(r"A\.\d{1,2}(?:\.\d{1,2}){1,2}\Z")
_LEVEL = re.compile(r"\blevel\s*([12])\b", re.I)


@lru_cache(maxsize=1)
def catalog() -> dict:
    return json.loads((Path(__file__).with_name("catalog.json")).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def frameworks() -> dict[str, dict]:
    return {f["key"]: {**f, "controls": {c["id"]: c for c in f["controls"]}} for f in catalog()["frameworks"]}


@lru_cache(maxsize=1)
def _soc2_rules() -> tuple:
    return tuple((re.compile(r["rule"]), r["control"]) for r in catalog()["soc2_rules"])


def level_of(profile_title: str) -> int | None:
    """From the title: the id of RHEL 9's Level 2 Server profile is just "cis"."""
    m = _LEVEL.search(profile_title or "")
    return int(m.group(1)) if m else None


def short_rule(rule_id: str) -> str:
    return rule_id.split("content_rule_", 1)[-1]


def map_rule(rule_id: str, refs: list[tuple[str, str]]) -> list[tuple[str, str, str]]:
    """[(framework, control id, the reference as written)], sorted, without duplicates.

    "cis" rows hold the benchmark section. PCI requirements roll up to x.y. A
    reference that is not in the catalog is dropped, never guessed."""
    fw = frameworks()
    iso = catalog()["iso27001_2013_to_2022"]
    out: set[tuple[str, str, str]] = set()
    for href, text in refs:
        text = (text or "").strip()
        if _CIS.search(href or ""):
            if _SECTION.match(text):
                out.add(("cis", text, text))
        elif _PCI4.search(href or ""):
            if _SECTION.match(text):
                top = ".".join(text.split(".")[:2])
                if top in fw["pci_dss"]["controls"]:
                    out.add(("pci_dss", top, text))
        elif _ISO13.search(href or "") and _ISO_ID.match(text) and text in iso:
            out.add(("iso27001", iso[text], text))
    name = short_rule(rule_id)
    for rx, control in _soc2_rules():
        if rx.search(name):
            out.add(("soc2", control, ""))
    return sorted(out)


def host_status(results: list[str], fresh: bool) -> str:
    """One control on one host, from the results of the rules mapped to it."""
    scored = [r for r in results if r not in ("notapplicable", "informational")]
    if not results:
        return "not_assessed"
    if not fresh:
        return "incomplete"
    if "fail" in scored:
        return "failing"
    if any(r != "pass" for r in scored):
        return "incomplete"
    return "passing" if scored else "not_applicable"


def control_status(coverage: str, hosts: dict[str, str], in_scope: int) -> str:
    """One control over the hosts in scope. hosts: host id -> host_status().

    passing needs every host in scope. A control a scan only supports ("partial",
    "manual") is never passing from scans alone: it waits for a person's review."""
    states = list(hosts.values())
    if "failing" in states:
        return "failing"
    seen = [s for s in states if s != "not_assessed"]
    if not seen or not in_scope:
        return "not_assessed"
    if len(seen) < in_scope or "incomplete" in seen:
        return "incomplete"
    if all(s == "not_applicable" for s in seen):
        return "not_applicable"
    return "passing" if coverage == "full" else "needs_review"


def score(statuses: list[str]) -> int | None:
    """Passing out of applicable, in whole percent, rounded down. None without a control to score."""
    n = [s for s in statuses if s != "not_applicable"]
    return 100 * n.count("passing") // len(n) if n else None
