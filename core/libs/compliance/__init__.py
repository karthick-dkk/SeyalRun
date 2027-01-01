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
STATUSES = ("failing", "incomplete", "not_assessed", "needs_review", "accepted", "passing", "not_applicable")
# What a person may record on a control. A scan proves a CIS rule, so nobody can attest one or declare it not applicable.
RECORD_KINDS = {"standard": ("owner", "not_applicable", "attestation", "exception"), "benchmark": ("owner", "exception")}
NEEDS_APPROVAL = ("not_applicable", "exception")     # both can take a failing control off the list
MAX_RECORD_DAYS = 366
_SECTION = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,7}\Z")
_ISO_ID = re.compile(r"A\.[0-9]{1,2}(?:\.[0-9]{1,2}){1,2}\Z")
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


def ref_kind(href: str) -> str | None:
    """Which numbering a reference URL belongs to. Plain string tests: the URL comes from an uploaded file."""
    host, _, path = (href or "")[:2048].lower().split("//", 1)[-1].partition("/")

    def on(domain: str) -> bool:
        return host == domain or host.endswith("." + domain)
    if on("cisecurity.org") and path.startswith(("benchmark/", "tools2/")):     # not /controls/: another standard
        return "cis"
    if on("pcisecuritystandards.org") and "pci-dss-v4" in path:
        return "pci4"
    if on("iso.org") and "54534" in path:
        return "iso13"
    return None


def keep_refs(refs: list[tuple[str, str]]) -> list[list[str]]:
    """(URL, text) pairs -> sorted [kind, number], what is stored with a rule. Nothing is mapped yet,
    so a corrected catalog applies to scans that are already stored."""
    out = set()
    for href, text in refs:
        kind, text = ref_kind(href), (text or "").strip()
        if kind and (_ISO_ID if kind == "iso13" else _SECTION).match(text):
            out.add((kind, text))
    return [list(x) for x in sorted(out)]


def map_rule(rule_id: str, refs: list) -> list[tuple[str, str, str]]:
    """keep_refs() output -> [(framework, control id, the reference as written)], sorted, without duplicates.

    "cis" rows hold the benchmark section. PCI requirements roll up to x.y. A
    reference that is not in the catalog is dropped, never guessed."""
    fw = frameworks()
    iso = catalog()["iso27001_2013_to_2022"]
    out: set[tuple[str, str, str]] = set()
    for kind, text in refs:
        if kind == "cis":
            out.add(("cis", text, text))
        elif kind == "pci4":
            top = ".".join(text.split(".")[:2])
            if top in fw["pci_dss"]["controls"]:
                out.add(("pci_dss", top, text))
        elif kind == "iso13" and text in iso:
            out.add(("iso27001", iso[text], text))
    name = short_rule(rule_id)
    for rx, control in _soc2_rules():
        if rx.search(name):
            out.add(("soc2", control, ""))
    return sorted(out)


def host_status(results: list[str], fresh: bool) -> str:
    """One control on one host, from the results of the rules mapped to it. fresh: are all of them?
    The caller asks with the fresh ones alone first: a failure among them counts, whatever else is out of date."""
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
        # no mapped rule applies; whether the requirement itself applies is a person's call
        return "not_applicable" if coverage == "full" else "needs_review"
    return "passing" if coverage == "full" else "needs_review"


def with_records(status: str, kinds: set[str], lost_scope: bool = False) -> str:
    """The scan status after what people recorded. kinds: the records in force on the control.

    lost_scope: the framework is limited to host groups that hold no host (any more), and the control
    needs scans. An attestation then proves nothing: the hosts it was about are out of sight.
    An attestation never hides a failing or an incomplete scan; an exception shows as accepted, not as a pass."""
    if "not_applicable" in kinds:
        return "not_applicable"
    if "exception" in kinds and status in ("failing", "incomplete"):
        return "accepted"
    if "attestation" in kinds and not lost_scope and status in ("not_assessed", "needs_review"):
        return "passing"
    return status


def score(statuses: list[str]) -> int | None:
    """Passing out of applicable, in whole percent, rounded down. None without a control to score."""
    n = [s for s in statuses if s != "not_applicable"]
    return 100 * n.count("passing") // len(n) if n else None
