#!/usr/bin/env python3
"""Rewrite the per-service secret blanks in the compose files from
core/libs/secrets/scope.py. Idempotent; run after changing that map.
core/tests/test_secret_scope.py fails until this has been run."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
from libs.secrets.scope import SERVICES, withheld_from  # noqa: E402

MARK = "# secrets this service may not hold (core/libs/secrets/scope.py)"


def rewrite(text: str) -> str:
    lines = text.split("\n")
    # Drop the generated blocks (marker line + its KEY: "" lines), and an
    # `environment:` left empty by that.
    out: list[str] = []
    skipping = False
    for line in lines:
        if line.strip() == MARK:
            skipping = True
            continue
        if skipping and re.match(r'^      [A-Z][A-Z0-9_]*: ""$', line):
            continue
        skipping = False
        out.append(line)
    cleaned = []
    for i, line in enumerate(out):
        nxt = out[i + 1] if i + 1 < len(out) else ""
        if line == "    environment:" and not nxt.startswith("      "):
            continue
        cleaned.append(line)
    # Insert fresh blocks right after `env_file: .env`.
    final: list[str] = []
    svc = None
    i = 0
    while i < len(cleaned):
        line = cleaned[i]
        m = re.match(r"^  ([a-z-]+):\s*$", line)
        if m:
            svc = m.group(1)
        final.append(line)
        if line.strip() == "env_file: .env" and svc in SERVICES:
            block = ["      " + MARK] + [f'      {k}: ""' for k in withheld_from(svc)]
            if i + 1 < len(cleaned) and cleaned[i + 1].strip() == "environment:":
                final.append(cleaned[i + 1])
                i += 1
            else:
                final.append("    environment:")
            final.extend(block)
        i += 1
    return "\n".join(final)


for name in ("docker-compose.yml", "docker-compose.prod.yml"):
    path = ROOT / name
    old = path.read_text()
    new = rewrite(old)
    if new != old:
        path.write_text(new)
        print(f"updated {name}")
