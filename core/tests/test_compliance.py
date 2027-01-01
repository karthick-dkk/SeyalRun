"""libs/compliance (catalog, mapping, status rules) and posture-service's XCCDF reader."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

CORE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CORE))
from libs import compliance as c  # noqa: E402

_s = importlib.util.spec_from_file_location("posture_benchmarks", CORE / "services/posture-service/app/benchmarks.py")
bm = importlib.util.module_from_spec(_s)
sys.modules["posture_benchmarks"] = bm
_s.loader.exec_module(bm)

FIX = CORE / "tests/fixtures/compliance"
R = "xccdf_org.ssgproject.content_rule_"
NOW = datetime(2027, 1, 2, tzinfo=UTC)
CIS = "https://www.cisecurity.org/benchmark/ubuntu_linux/"
PCI = "https://docs-prv.pcisecuritystandards.org/PCI%20DSS/Standard/PCI-DSS-v4_0.pdf"
ISO = "https://www.iso.org/contents/data/standard/05/45/54534.html"


def test_catalog_is_consistent():
    fw = c.frameworks()
    assert {k: len(v["controls"]) for k, v in fw.items()} == {"pci_dss": 63, "iso27001": 93, "soc2": 38}
    cat = c.catalog()
    assert all(f["controls"][i]["coverage"] in ("partial", "manual") for f in fw.values() for i in f["controls"])
    assert set(cat["iso27001_2013_to_2022"].values()) <= set(fw["iso27001"]["controls"])
    assert {r["control"] for r in cat["soc2_rules"]} <= set(fw["soc2"]["controls"])


@pytest.mark.parametrize("rule,refs,want", [
    ("x", [(CIS, "5.4.3.3")], [("cis", "5.4.3.3", "5.4.3.3")]),
    ("x", [("https://www.cisecurity.org/controls/", "11")], []),                 # CIS Controls: another standard
    ("x", [(PCI, "2.2.6"), (PCI, "2.2")], [("pci_dss", "2.2", "2.2"), ("pci_dss", "2.2", "2.2.6")]),
    ("x", [("https://www.pcisecuritystandards.org/documents/PCI_DSS_v3-2-1.pdf", "Req-8.1.8")], []),  # retired version
    ("x", [(PCI, "99.1")], []),                                                     # unknown: dropped, not guessed
    ("x", [(ISO, "A.12.4.1"), (ISO, "A.6.1.1")], [("iso27001", "8.15", "A.12.4.1")]),
    (R + "sshd_disable_root_login", [], [("soc2", "CC6.1", ""), ("soc2", "CC6.3", "")]),
    (R + "x", [(ISO, "A.12.4.1")], [("iso27001", "8.15", "A.12.4.1")]),             # ISO never leads to SOC 2
])
def test_rule_mapping(rule, refs, want):
    assert c.map_rule(rule, c.keep_refs(refs)) == want


def test_hostile_reference_urls_are_cheap_and_not_matched():
    t = time.monotonic()
    assert c.ref_kind("iso.org/" * 500_000) is None
    assert time.monotonic() - t < 0.5
    assert c.ref_kind("https://evil.example/iso.org/54534") is None and c.ref_kind("https://notiso.org/54534") is None
    assert c.ref_kind("https://www.iso.org/standard/54534.html") == "iso13"


@pytest.mark.parametrize("results,fresh,want", [
    ([], True, "not_assessed"), (["pass", "pass"], True, "passing"), (["pass", "fail"], True, "failing"),
    (["pass", "error"], True, "incomplete"), (["pass", "notchecked"], True, "incomplete"), (["unknown"], True, "incomplete"),
    (["notapplicable"], True, "not_applicable"), (["pass", "notapplicable", "informational"], True, "passing"),
    (["pass"], False, "incomplete"), (["fail"], False, "incomplete"),
])
def test_host_status(results, fresh, want):
    assert c.host_status(results, fresh) == want


@pytest.mark.parametrize("coverage,hosts,in_scope,want", [
    ("full", {"a": "passing"}, 1, "passing"),
    ("full", {"a": "passing"}, 50, "incomplete"),                # one host of 50 is not a pass
    ("full", {"a": "passing", "b": "incomplete"}, 2, "incomplete"),
    ("full", {"a": "passing", "b": "failing"}, 50, "failing"),
    ("partial", {"a": "passing"}, 1, "needs_review"),            # scans support it, a person confirms it
    ("manual", {"a": "passing"}, 1, "needs_review"),
    ("full", {}, 3, "not_assessed"), ("full", {}, 0, "not_assessed"),
    ("full", {"a": "not_applicable"}, 1, "not_applicable"),
    ("partial", {"a": "not_applicable"}, 1, "needs_review"),     # the rules do not apply; the requirement may
    ("full", {"a": "not_applicable", "b": "passing"}, 2, "passing"),
])
def test_control_status(coverage, hosts, in_scope, want):
    assert c.control_status(coverage, hosts, in_scope) == want


@pytest.mark.parametrize("status, kinds, want", [
    ("failing", {"attestation", "owner"}, "failing"),              # nobody can attest a failing scan away
    ("incomplete", {"attestation"}, "incomplete"),
    ("needs_review", {"attestation"}, "passing"),
    ("not_assessed", {"attestation"}, "passing"),
    ("failing", {"exception", "attestation"}, "accepted"),         # accepted is not a pass
    ("incomplete", {"exception"}, "accepted"),
    ("needs_review", {"exception"}, "needs_review"),
    ("passing", {"exception"}, "passing"),
    ("failing", {"not_applicable"}, "not_applicable"),
    ("failing", set(), "failing"),
])
def test_what_people_record(status, kinds, want):
    assert c.with_records(status, kinds) == want
    if want == "passing" and "attestation" in kinds:
        assert c.with_records(status, kinds, lost_scope=True) == status
    assert set(c.NEEDS_APPROVAL) == {"not_applicable", "exception"}        # what can hide a failing control needs a second admin


def test_score_counts_everything_that_is_not_passing_against_it():
    assert c.score(["passing", "not_assessed", "needs_review", "not_applicable"]) == 33
    assert c.score(["passing", "accepted"]) == 50
    assert c.score(["not_applicable"]) is None and c.score([]) is None


def parse(text: str):
    return bm.parse(io.BytesIO(text.encode()), NOW)


def fixture(name="ubuntu2404-cis-l2.xml") -> str:
    return (FIX / name).read_text(encoding="utf-8")


def test_real_cis_level_2_scan():
    rep = parse(fixture())
    assert (rep.level, rep.profile_title) == (2, "CIS Ubuntu Linux 24.04 LTS Benchmark for Level 2 - Server")
    assert (rep.target, rep.benchmark_version) == ("fixture-host", "0.1.83")
    by = {c.short_rule(r.rule_id): r for r in rep.rules}
    assert by["use_pam_wheel_group_for_su"].result == "fail"
    assert ("cis", "5.2.7", "5.2.7") in c.map_rule("x", by["use_pam_wheel_group_for_su"].refs)
    assert by["file_permissions_etc_shadow"].result == "pass"
    assert rep.counts["pass"] and rep.counts["fail"] == 4 and rep.counts["notapplicable"]
    assert sum(rep.counts.values()) == len(rep.rules)            # notselected rules are gone


def test_level_comes_from_the_title():
    assert c.level_of("CIS Red Hat Enterprise Linux 9 Benchmark for Level 2 - Server") == 2
    assert c.level_of("PCI-DSS v4.0.1 Control Baseline") is None


def test_odd_results():
    x = fixture().replace("<result>fail</result>", "<result>fixed</result>", 1).replace("<result>fail</result>", "<result>weird</result>", 1)
    n = parse(x).counts
    assert (n["fail"], n["unknown"]) == (2, 1)


@pytest.mark.parametrize("change,msg", [
    (lambda x: "<a/>", "no rule results"),
    (lambda x: x[:-40], "malformed XML"),
    (lambda x: x.replace("<Benchmark", "<!DOCTYPE x [<!ENTITY a 'b'>]><Benchmark", 1), "DOCTYPE"),
    (lambda x: x.replace('end-time="2027', 'end-time="2031'), "in the future"),
    (lambda x: x.replace('end-time="2027', 'end-time="x').replace('start-time="2027', 'start-time="x'), "no usable end time"),
    (lambda x: x.replace("</TestResult>", "</TestResult>" + x[x.index("<TestResult"):x.index("</TestResult>")] + "</TestResult>"), "2 scans"),
])
def test_refused_files(change, msg):
    with pytest.raises(bm.BenchmarkError, match=msg):
        parse(change(fixture()))


def test_catalog_file_is_plain_json():
    json.loads((CORE / "libs/compliance/catalog.json").read_text(encoding="utf-8"))


def test_rust_copies_are_identical():
    rust = CORE.parent / "rust/crates"
    assert (rust / "sr-compliance/src/catalog.json").read_bytes() == (CORE / "libs/compliance/catalog.json").read_bytes()
    assert (rust / "posture-service/testdata/compliance/ubuntu2404-cis-l2.xml").read_bytes() == (FIX / "ubuntu2404-cis-l2.xml").read_bytes()
