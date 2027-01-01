"""Print one requirements list for all Python services, for the test job only.

Services pin their own versions and may differ; the highest pin of each package wins."""
import re
from pathlib import Path

best: dict[str, tuple[list[int], str]] = {}
for f in sorted(Path("core/services").glob("*/requirements.txt")):
    for line in f.read_text().splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"([A-Za-z0-9_.-]+)", line)
        if not m:
            continue
        name = m[1].lower().replace("_", "-")
        version = [int(x) for x in re.findall(r"\d+", line[m.end():])]
        if name not in best or version > best[name][0]:
            best[name] = (version, line)
print("\n".join(line for _, line in best.values()))
