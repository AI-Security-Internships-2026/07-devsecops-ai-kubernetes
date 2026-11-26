#!/usr/bin/env python3
"""
Assemble experiments/evidence/falco_alerts.json from the committed decision files (#25).

    python scripts/assemble_falco_capture.py

Why this replaces the previous capture
--------------------------------------
The previous `falco_alerts.json` was a raw capture from the shared evaluation host. Falco's
eBPF probe sees every process on the kernel, so it recorded other users' activity --
another project's database health check and a shell talking to a vector store -- none of
which was ours or evidence about any image this project triages.

Every alert in a decision file was captured scoped to the scenario's own pods, within the
scenario's own time window, and is the evidence the engine actually used. Assembling the
capture from those files therefore produces exactly the runtime evidence behind the
reported results and nothing else. Each alert carries the experiment, scenario and Falco
ruleset it came from.
"""

import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "dataset-b": ("default", ROOT / "experiments" / "dataset-b" / "decisions"),
    "runtime-escalation": ("incubating",
                           ROOT / "experiments" / "runtime-escalation" / "decisions"),
}
OUT = ROOT / "experiments" / "evidence" / "falco_alerts.json"


def assemble() -> dict:
    alerts = []
    for experiment, (ruleset, directory) in SOURCES.items():
        for path in sorted(directory.glob("*.json")):
            report = json.loads(path.read_text(encoding="utf-8"))
            for alert in report.get("runtime_alerts") or []:
                alerts.append({**alert, "experiment": experiment,
                               "scenario": path.stem, "falco_ruleset": ruleset})
    return {
        "assembled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "generated_by": "python scripts/assemble_falco_capture.py",
        "scope": "alerts from this project's own scenario pods only, each within its "
                 "scenario's time window; assembled from committed decision files",
        "summary": {
            "total": len(alerts),
            "by_priority": dict(Counter(a.get("priority") for a in alerts)),
            "by_rule": dict(Counter(a.get("rule") for a in alerts)),
            "by_ruleset": dict(Counter(a["falco_ruleset"] for a in alerts)),
            "namespaces": sorted({a.get("namespace") or "" for a in alerts}),
        },
        "alerts": alerts,
    }


def main() -> int:
    data = assemble()
    OUT.write_text(json.dumps(data, indent=2), encoding="utf-8")
    s = data["summary"]
    print(f"[+] {s['total']} alerts from namespaces {s['namespaces']} -> {OUT}")
    print(f"    by priority: {s['by_priority']}")
    print(f"    by ruleset:  {s['by_ruleset']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
