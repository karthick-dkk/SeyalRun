"""Benchmark results: every rule result of an OpenSCAP XCCDF scan of one host.

Reads what ``oscap xccdf eval --results`` or ``--results-arf`` writes. The findings
scanner (plugins/scanners/openscap.py) keeps failed CVE checks only; this keeps
pass, fail, error, not checked and not applicable, with the references the file
carries for each rule. Rules the profile does not select are dropped.

Streaming expat, DOCTYPE and entity declarations refused, as for the scanners.
Free of package-relative imports: the unit tests load this file as it is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from xml.parsers import expat

from libs import compliance

_CHUNK = 1024 * 1024
MAX_RULES = 20_000
MAX_REFS = 400          # per rule; SCAP Security Guide has about 40
MAX_TEXT = 4000         # one captured text value
_FUTURE = timedelta(hours=24)
_XCCDF = ("//checklists.nist.gov/xccdf/1.2", "//checklists.nist.gov/xccdf/1.1")       # namespaces, never fetched
_SEVERITIES = ("low", "medium", "high")


class BenchmarkError(ValueError):
    """The file is not a usable XCCDF result."""


@dataclass
class Rule:
    rule_id: str
    title: str = ""
    severity: str = "unknown"
    result: str = ""
    refs: list[list[str]] = field(default_factory=list)


@dataclass
class Report:
    benchmark_id: str
    benchmark_version: str
    profile_id: str
    profile_title: str
    level: int | None
    tool: str
    target: str
    evaluated_at: datetime
    rules: list[Rule]

    @property
    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(compliance.RESULTS, 0)
        for r in self.rules:
            out[r.result] += 1
        return out


def _time(text: str | None, now: datetime) -> datetime:
    try:
        t = datetime.fromisoformat((text or "").strip())
    except ValueError:
        raise BenchmarkError("the scan has no usable end time") from None
    t = (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC)
    if t > now + _FUTURE:
        raise BenchmarkError("the scan's end time is in the future: check the clock of the scanned host")
    return t


class _Reader:
    def __init__(self):
        self.stack: list[str] = []      # local names of the open XCCDF elements
        self.text: list[str] | None = None
        self.text_len = 0
        self.href = ""
        self.benchmark = {"id": "", "version": ""}
        self.profiles: dict[str, str] = {}
        self.profile_id = ""
        self.rules: dict[str, dict] = {}
        self.rule: dict | None = None
        self.test: dict | None = None
        self.tests: list[dict] = []
        self.rr: dict | None = None

    def start(self, name: str, attrs: dict) -> None:
        ns, _, tag = name.rpartition(" ")
        if not ns.endswith(_XCCDF):
            return
        attrs = {k: v[:MAX_TEXT] for k, v in attrs.items()}
        parent = self.stack[-1] if self.stack else ""
        self.stack.append(tag)
        if tag == "Benchmark":
            self.benchmark["id"] = attrs.get("id", "")
        elif tag == "Profile":
            self.profile_id = attrs.get("id", "")
        elif tag == "Rule":
            self.rule = self.rules.setdefault(attrs.get("id", ""), {"title": "", "refs": [], "severity": attrs.get("severity", "")})
            if len(self.rules) > MAX_RULES:
                raise BenchmarkError(f"more than {MAX_RULES} rules in one file")
        elif tag == "TestResult":
            self.test = {"start": attrs.get("start-time"), "end": attrs.get("end-time"), "tool": attrs.get("test-system", ""),
                         "version": attrs.get("version", ""), "benchmark": "", "profile": "", "target": "", "results": {}}
        elif tag == "rule-result" and self.test is not None:
            self.rr = {"id": attrs.get("idref", ""), "severity": attrs.get("severity", ""), "result": ""}
        elif self.test is not None and parent == "TestResult" and tag == "benchmark":
            self.test["benchmark"] = attrs.get("id", "")
        elif self.test is not None and parent == "TestResult" and tag == "profile":
            self.test["profile"] = attrs.get("idref", "")
        wanted = (parent, tag) in {("Benchmark", "version"), ("Profile", "title"), ("Rule", "title"), ("Rule", "reference"),
                                   ("TestResult", "target"), ("rule-result", "result")}
        if wanted:
            self.text, self.text_len, self.href = [], 0, attrs.get("href", "")

    def chars(self, data: str) -> None:
        if self.text is not None and self.text_len < MAX_TEXT:
            self.text.append(data[:MAX_TEXT - self.text_len])
            self.text_len += len(data)

    def end(self, name: str) -> None:
        ns, _, tag = name.rpartition(" ")
        if not ns.endswith(_XCCDF):
            return
        self.stack.pop()
        parent = self.stack[-1] if self.stack else ""
        if self.text is not None:
            val = " ".join("".join(self.text).split())
            if (parent, tag) == ("Benchmark", "version"):
                self.benchmark["version"] = val
            elif (parent, tag) == ("Profile", "title"):
                self.profiles[self.profile_id] = val
            elif (parent, tag) == ("Rule", "title") and self.rule is not None and not self.rule["title"]:
                self.rule["title"] = val
            elif (parent, tag) == ("Rule", "reference") and self.rule is not None and len(self.rule["refs"]) < MAX_REFS:
                self.rule["refs"].append((self.href, val))
            elif (parent, tag) == ("TestResult", "target") and self.test is not None and not self.test["target"]:
                self.test["target"] = val
            elif (parent, tag) == ("rule-result", "result") and self.rr is not None:
                self.rr["result"] = val.lower()
            if tag in ("version", "title", "reference", "target", "result"):
                self.text = None
        if tag == "Rule":
            self.rule = None
        elif tag == "rule-result" and self.rr is not None and self.test is not None:
            if self.rr["id"] and self.rr["result"] != "notselected":
                if self.rr["id"] in self.test["results"]:
                    # a multi-check rule reports once per check: the worst one counts
                    self.rr["result"] = _worst(self.test["results"][self.rr["id"]]["result"], self.rr["result"])
                self.test["results"][self.rr["id"]] = self.rr
            self.rr = None
            if len(self.test["results"]) > MAX_RULES:
                raise BenchmarkError(f"more than {MAX_RULES} rules in one file")
        elif tag == "TestResult" and self.test is not None:
            self.tests.append(self.test)
            self.test = None


def _norm(result: str) -> str:
    if result == "fixed":       # failed, then remediated by the scan: it holds now
        return "pass"
    return result if result in compliance.RESULTS else "unknown"


_ORDER = ("fail", "error", "unknown", "notchecked", "pass", "informational", "notapplicable")


def _worst(a: str, b: str) -> str:
    return min(_norm(a), _norm(b), key=_ORDER.index)


def parse(stream, now: datetime | None = None) -> Report:
    now = now or datetime.now(UTC)
    rd = _Reader()

    def deny(*_a):
        raise BenchmarkError("DOCTYPE/entity declarations are not allowed in result files")

    p = expat.ParserCreate(namespace_separator=" ")
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = rd.start, rd.end, rd.chars
    p.StartDoctypeDeclHandler = p.EntityDeclHandler = deny
    try:
        while True:
            chunk = stream.read(_CHUNK)
            p.Parse(chunk, not chunk)
            if not chunk:
                break
    except expat.ExpatError as exc:
        raise BenchmarkError(f"malformed XML ({exc})") from exc

    tests = [t for t in rd.tests if t["results"]]
    if not tests:
        raise BenchmarkError("no rule results in this file: upload what `oscap xccdf eval --results` "
                             "or `--results-arf` wrote, for a profile that selects rules")
    if len(tests) > 1:
        raise BenchmarkError(f"the file holds {len(tests)} scans; upload one result file per scan")
    if not rd.rules:
        raise BenchmarkError("the file holds results but not the benchmark's rules, so nothing can be mapped to a control")
    t = tests[0]
    title = rd.profiles.get(t["profile"], "")
    rules = []
    for rid, rr in sorted(t["results"].items()):
        meta = rd.rules.get(rid) or {"title": "", "refs": [], "severity": ""}
        sev = (rr["severity"] or meta["severity"]).lower()
        rules.append(Rule(rule_id=rid[:255], title=(meta["title"] or compliance.short_rule(rid))[:500],
                          severity=sev if sev in _SEVERITIES else "unknown", result=_norm(rr["result"]),
                          refs=compliance.keep_refs(meta["refs"])))
    return Report(benchmark_id=(rd.benchmark["id"] or t["benchmark"])[:255],
                  benchmark_version=(t["version"] or rd.benchmark["version"])[:64], profile_id=t["profile"][:255],
                  profile_title=title[:300], level=compliance.level_of(title), tool=t["tool"][:128], target=t["target"][:255],
                  evaluated_at=_time(t["end"] or t["start"], now), rules=rules)


def check_applies(rep: Report) -> None:
    """Content for a related distribution answers "not applicable" to every rule, with exit code 0. It is no clean scan."""
    if all(r.result == "notapplicable" for r in rep.rules):
        raise BenchmarkError("every rule was reported as not applicable: the scan content is not made for this host")
