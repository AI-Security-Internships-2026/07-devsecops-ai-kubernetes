#!/usr/bin/env python3
"""
The method's specification, derived by executing it — issues #19 and #20.

    python scripts/export_spec.py                 # print the tables
    python scripts/export_spec.py --write         # refresh the committed snapshot
    python scripts/export_spec.py --check         # fail if the code has drifted from it
    python scripts/export_spec.py --format md     # markdown, for the manuscript

Why derive rather than document
-------------------------------
Issue #19 asks for "a reproducible specification artifact" and for confirmation that the
manuscript's equations, pseudocode, decision table and flowchart match
`src/triage/ssvc.py`. A document that restates the rules is a second copy of them, and
the failure mode of a second copy is that it stays plausible while the first changes.

So nothing here is written down twice. Every table below is produced by running the
decision engine over a grid of inputs chosen to sit exactly on and either side of each
threshold, and recording what it returned. The table *is* the implementation's behaviour.
If the paper disagrees with this output, the paper is wrong.

`--check` compares the derived tables against `experiments/decision-table.json` and exits
non-zero on any difference, so a change to the rules fails loudly instead of quietly
invalidating a published table. Regenerating the snapshot is a deliberate act with a diff
a reviewer can read.

Grid design
-----------
Values are chosen at the boundaries, because that is where a rule's statement and its
implementation part company. For a threshold t the grid carries a value just below t, t
itself, and a value above: an off-by-one in a comparison operator shows up as a changed
row rather than not at all.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.baselines import BASELINE_CLASSES, ACTIONABLE                   # noqa: E402
from src.triage import ssvc                                              # noqa: E402
from src.triage.thresholds import (DEFAULTS, FALCO_CRITICAL_TIER, LADDER,  # noqa: E402
                                   PROVENANCE, provenance_rows)

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "experiments" / "decision-table.json"

# Boundary grid. Each value is on, just below, or just above a threshold, so a comparison
# written `>` where the specification says `>=` changes a row here.
EPSS_GRID = (0.0, 0.009, 0.01, 0.049, 0.05, 0.0999, 0.10, 0.199, 0.20, 0.99)
CVSS_GRID = (0.0, 6.9, 7.0, 9.8)
SEVERITY_FOR = {0.0: "LOW", 6.9: "MEDIUM", 7.0: "HIGH", 9.8: "CRITICAL"}

CONTEXTS = {
    "unavailable": None,
    "lookup-failed": {"available": False},
    "not-deployed": {"available": True, "deployed": False},
    "internal": {"available": True, "deployed": True, "exposed": False,
                 "privileged": False},
    "exposed": {"available": True, "deployed": True, "exposed": True,
                "exposure_type": "NodePort", "privileged": False},
    "privileged": {"available": True, "deployed": True, "exposed": False,
                   "privileged": True},
}

RUNTIMES = {
    "none": None,
    "unavailable": {"available": False},
    "below-tier-attributed": {
        "available": True, "count": 1, "max_priority": "Warning", "rules": ["r"],
        "alerts": [{"priority": "Warning", "rule": "r", "packages": ["openssl"],
                    "process": "cat"}]},
    "critical-attributed": {
        "available": True, "count": 1, "max_priority": "Critical", "rules": ["r"],
        "alerts": [{"priority": "Critical", "rule": "r", "packages": ["openssl"],
                    "process": "mount"}]},
    "critical-unattributed": {
        "available": True, "count": 1, "max_priority": "Critical", "rules": ["r"],
        "alerts": [{"priority": "Critical", "rule": "r", "packages": ["unrelated"],
                    "process": "mount"}]},
}


def cve(epss, cvss, kev=False, packages=("openssl",)):
    return {"cve_id": "CVE-SPEC-0001", "epss_score": epss, "cvss_score": cvss,
            "severity": SEVERITY_FOR[cvss], "in_kev": kev,
            "affected_packages": list(packages)}


# --------------------------------------------------------------------- tables

def base_table() -> list[dict]:
    """Base classification: EPSS, CVSS and KEV to a priority, with nothing else on."""
    rows = []
    for epss in EPSS_GRID:
        for cvss in CVSS_GRID:
            for kev in (False, True):
                priority, decision = ssvc.classify_priority(cve(epss, cvss, kev), kev)
                rows.append({"epss": epss, "cvss": cvss,
                             "severity": SEVERITY_FOR[cvss], "in_kev": kev,
                             "priority": priority, "decision": decision})
    return rows


def exploit_table() -> list[dict]:
    """The public-exploit refinement, per starting priority."""
    rows = []
    for priority in LADDER:
        for exploit in (False, True):
            after, note = ssvc.apply_exploit(priority, cve(0.02, 7.0), exploit)
            rows.append({"priority_in": priority, "public_exploit": exploit,
                         "priority_out": after, "moved": after != priority,
                         "note": note or ""})
    return rows


def context_table() -> list[dict]:
    """
    The deployment-context refinement.

    Includes `runtime_observed`, because it is the one signal that can contradict a
    cluster lookup reporting the image absent, and a table omitting it would describe a
    rule the implementation does not have.
    """
    rows = []
    for name, context in CONTEXTS.items():
        for priority in LADDER:
            for kev in (False, True):
                for epss in (0.0, 0.049, 0.05, 0.199, 0.20):
                    for runtime_observed in (False, True):
                        for mode in (ssvc.MODE_CLUSTER, ssvc.MODE_PRE_DEPLOYMENT):
                            after, note = ssvc.apply_context(
                                priority, cve(epss, 7.0, kev), context,
                                mode=mode, runtime_observed=runtime_observed)
                            if after == priority and not note:
                                continue        # unchanged and silent: not a rule
                            rows.append({
                                "context": name, "mode": mode,
                                "priority_in": priority, "in_kev": kev, "epss": epss,
                                "runtime_observed": runtime_observed,
                                "priority_out": after, "moved": after != priority,
                                "note": note or ""})
    return rows


def runtime_table() -> list[dict]:
    """The runtime refinement, per alert tier and whether it attributes."""
    rows = []
    for name, runtime in RUNTIMES.items():
        for priority in LADDER:
            for mode in (ssvc.MODE_CLUSTER, ssvc.MODE_PRE_DEPLOYMENT):
                after, note = ssvc.apply_runtime(priority, cve(0.02, 7.0), runtime,
                                                 mode=mode)
                if after == priority and not note:
                    continue
                rows.append({"runtime": name, "mode": mode, "priority_in": priority,
                             "priority_out": after, "moved": after != priority,
                             "note": note or ""})
    return rows


def bound_table() -> list[dict]:
    """The aggregate escalation cap, for every (base, refined) pair."""
    rows = []
    for base in LADDER:
        for refined in LADDER:
            after, note = ssvc._cap_total_escalation(base, refined)
            rows.append({"base": base, "after_refinements": refined,
                         "final": after, "capped": after != refined,
                         "note": note or ""})
    return rows


def baseline_table() -> list[dict]:
    """
    Table B1 — what each baseline does with the same inputs.

    Derived by running each baseline over the boundary grid, so the table states observed
    behaviour rather than a reading of the code. The `actionable_when` column is the set
    of grid points the method flags, summarised as a count: two methods with identical
    counts across the grid are behaving identically on it, which is how `kev_epss` being
    indistinguishable from `epss_only` shows up.
    """
    rows = []
    for cls in BASELINE_CLASSES:
        method = cls()
        flagged = total = 0
        for epss in EPSS_GRID:
            for cvss in CVSS_GRID:
                for kev in (False, True):
                    for exploit in (False, True):
                        record = {"cve_id": "CVE-SPEC-0001", "epss_score": epss,
                                  "cvss_score": cvss,
                                  "cvss_severity": SEVERITY_FOR[cvss],
                                  "kev_at_snapshot": kev,
                                  "public_exploit_at_snapshot": exploit}
                        total += 1
                        flagged += int(method.decide(record).decision == ACTIONABLE)
        rows.append({
            "method": cls.name,
            "description": cls.description,
            "signals": ", ".join(cls.uses_signals),
            "grid_points": total,
            "flagged_on_grid": flagged,
            "tie_break": "CVE identifier, ascending (stable, not meaningful)",
        })
    return rows


def thresholds_table() -> list[dict]:
    """Every threshold with its value and basis, from the single source of truth."""
    return provenance_rows()


def build() -> dict:
    return {
        "generated_from": "src/triage/ssvc.py and src/baselines/, by execution",
        "ladder": list(LADDER),
        "falco_critical_tier": sorted(FALCO_CRITICAL_TIER),
        "defaults": DEFAULTS.as_dict(),
        "threshold_count": len(PROVENANCE),
        "published_thresholds": sorted(n for n, m in PROVENANCE.items()
                                       if m["basis"] == "published"),
        "internal_thresholds": sorted(n for n, m in PROVENANCE.items()
                                      if m["basis"] == "internal"),
        "refinement_order": ["exploit", "context", "runtime", "aggregate bound"],
        "tables": {
            "base": base_table(),
            "exploit": exploit_table(),
            "context": context_table(),
            "runtime": runtime_table(),
            "bound": bound_table(),
            "baselines": baseline_table(),
            "thresholds": thresholds_table(),
        },
    }


# -------------------------------------------------------------------- output

def as_markdown(spec: dict) -> str:
    lines = ["# Decision specification, derived from the implementation", "",
             "> Generated by `python scripts/export_spec.py --format md`. Every row is",
             "> the engine's observed output on a boundary input, not a restatement of",
             "> the rules. If the manuscript disagrees with this file, the manuscript is",
             "> wrong.", "",
             f"Refinement order: {' -> '.join(spec['refinement_order'])}.", "",
             f"Priority ladder: {' < '.join(spec['ladder'])}.", "",
             f"Falco priorities eligible to escalate: "
             f"{', '.join(spec['falco_critical_tier'])}.", ""]

    lines += ["## Thresholds", "",
              "| Threshold | Value | Basis | Source |", "|---|---:|---|---|"]
    for row in spec["tables"]["thresholds"]:
        lines.append(f"| `{row['threshold']}` | {row['value']} | {row['basis']} | "
                     f"{row['source']} |")
    lines += ["",
              f"{len(spec['published_thresholds'])} of {spec['threshold_count']} are "
              f"published ({', '.join(spec['published_thresholds'])}); the remaining "
              f"{len(spec['internal_thresholds'])} are this work's and are justified by "
              f"the sweep in experiment 6D, not by citation.", ""]

    lines += ["## Table B1 — baseline definitions", "",
              "| Method | Signals consumed | Flags (of grid points) | Description |",
              "|---|---|---:|---|"]
    for row in spec["tables"]["baselines"]:
        lines.append(f"| `{row['method']}` | {row['signals']} | "
                     f"{row['flagged_on_grid']}/{row['grid_points']} | "
                     f"{row['description']} |")
    lines += ["", "Ranking ties are broken by CVE identifier, ascending. That is stable "
              "and reproducible; it is not evidence of ranking quality.", ""]

    lines += ["## Base classification", "",
              "| EPSS | CVSS | Severity | In KEV | Priority | Decision |",
              "|---:|---:|---|---|---|---|"]
    for row in spec["tables"]["base"]:
        lines.append(f"| {row['epss']} | {row['cvss']} | {row['severity']} | "
                     f"{row['in_kev']} | {row['priority']} | {row['decision']} |")

    for key, title in (("exploit", "Public-exploit refinement"),
                       ("context", "Deployment-context refinement"),
                       ("runtime", "Runtime refinement"),
                       ("bound", "Aggregate escalation bound")):
        table = spec["tables"][key]
        if not table:
            continue
        lines += ["", f"## {title}", "",
                  "| " + " | ".join(table[0]) + " |",
                  "|" + "---|" * len(table[0])]
        for row in table:
            lines.append("| " + " | ".join(str(v) for v in row.values()) + " |")
    lines.append("")
    return "\n".join(lines)


def differences(current: dict, snapshot: dict) -> list[str]:
    problems = []
    for key in ("defaults", "refinement_order", "ladder", "falco_critical_tier"):
        if current.get(key) != snapshot.get(key):
            problems.append(f"{key}: {snapshot.get(key)!r} -> {current.get(key)!r}")
    for name in current["tables"]:
        a, b = current["tables"][name], snapshot.get("tables", {}).get(name)
        if b is None:
            problems.append(f"table {name!r} is new since the snapshot")
        elif a != b:
            changed = sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))
            problems.append(f"table {name!r}: {changed} row(s) differ "
                            f"({len(b)} -> {len(a)} rows)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--format", choices=("json", "md"), default="json")
    ap.add_argument("--write", action="store_true",
                    help="refresh the committed snapshot")
    ap.add_argument("--check", action="store_true",
                    help="compare against the snapshot and exit non-zero on drift")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    spec = build()

    if args.check:
        if not SNAPSHOT.exists():
            print(f"[!] no snapshot at {SNAPSHOT}; run --write first")
            return 1
        problems = differences(spec, json.loads(SNAPSHOT.read_text(encoding="utf-8")))
        for problem in problems:
            print(f"[!] {problem}")
        if problems:
            print(f"\n[!] the implementation has drifted from the committed "
                  f"specification.\n    Review the change, then regenerate with "
                  f"--write and commit the diff.")
            return 1
        print(f"[+] implementation matches {SNAPSHOT.relative_to(ROOT)}")
        return 0

    if args.write:
        SNAPSHOT.write_text(json.dumps(spec, indent=2), encoding="utf-8")
        print(f"[+] {SNAPSHOT}")
        return 0

    text = (as_markdown(spec) if args.format == "md"
            else json.dumps(spec, indent=2))
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"[+] {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
