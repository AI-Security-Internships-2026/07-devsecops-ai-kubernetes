#!/usr/bin/env python3
"""
Write the runtime escalation experiment's prediction BEFORE it runs — issue #25.

    python scripts/predict_runtime_escalations.py \\
        --reference experiments/dataset-b/decisions/baseline.json \\
        --package curl --package perl-base --package openssl \\
        --out experiments/runtime-escalation/predicted_escalations.json

What it predicts
----------------
The runtime rule lifts a finding from HIGH to CRITICAL when a critical-tier alert
implicates a package that finding affects. So the predicted escalated set is: every
finding sitting at HIGH in the reference scan whose affected packages include one of the
packages the provoked actions implicate. Every other finding is predicted not to move.

Why it is computed independently of the attributor
--------------------------------------------------
Package membership here is **exact name equality** against the reference scan, not the
attributor's own matching. Using `match_packages` would predict whatever the attributor
does and the experiment could not disagree with it. With exact equality, an escalation
outside the predicted set means the live attribution reached a package the rule did not
name -- a false escalation, reported as such -- and a predicted finding that fails to move
is a missed one.

The output records the reference file's SHA-256 and the time it was written, so the
prediction is demonstrably prior to the result it is compared with.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def package_name(entry) -> str:
    """Trivy writes `name@version -> fixed`; the identity is the name."""
    name = entry.get("name") if isinstance(entry, dict) else entry
    return str(name or "").split("@")[0].strip()


def predict(reference: dict, packages: set[str]) -> dict:
    by_cve = {}
    for finding in reference.get("findings") or []:
        cve = finding.get("cve_id")
        if not cve:
            continue
        names = {package_name(p) for p in finding.get("affected_packages") or []}
        record = by_cve.setdefault(cve, {"priority": finding.get("priority"),
                                         "packages": set()})
        record["packages"] |= names
        # One CVE can appear once per package; the scenario comparison keeps the
        # highest priority, so the prediction must too.
        order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        if order.index(finding.get("priority", "LOW")) > order.index(record["priority"]):
            record["priority"] = finding["priority"]

    predicted = sorted(c for c, r in by_cve.items()
                       if r["priority"] == "HIGH" and r["packages"] & packages)
    # Named separately because they are the pre-registered limitation: findings in the
    # shared libraries these binaries load, which the attributor does not follow.
    libraries = {"curl": "libcurl4", "openssl": "libssl1.1"}
    not_followed = sorted(
        c for c, r in by_cve.items()
        if r["priority"] == "HIGH" and c not in predicted
        and r["packages"] & {libraries[p] for p in packages if p in libraries})
    return {
        "implicated_packages": sorted(packages),
        "findings_in_reference": len(by_cve),
        "at_high_in_reference": sum(1 for r in by_cve.values()
                                    if r["priority"] == "HIGH"),
        "predicted_escalations": predicted,
        "predicted_count": len(predicted),
        "shared_library_findings_predicted_not_to_move": not_followed,
        "per_package": {p: sorted(c for c in predicted if p in by_cve[c]["packages"])
                        for p in sorted(packages)},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", required=True)
    ap.add_argument("--package", action="append", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    raw = Path(args.reference).read_bytes()
    result = {
        "written_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reference": args.reference,
        "reference_sha256": hashlib.sha256(raw).hexdigest(),
        "rule": "HIGH -> CRITICAL when a critical-tier alert implicates a package the "
                "finding affects; package membership by exact name",
        **predict(json.loads(raw), set(args.package)),
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"[+] {result['predicted_count']} predicted escalation(s) of "
          f"{result['at_high_in_reference']} findings at HIGH")
    for pkg, cves in result["per_package"].items():
        print(f"    {pkg:<12} {len(cves)}")
    print(f"    shared-library findings predicted NOT to move: "
          f"{len(result['shared_library_findings_predicted_not_to_move'])}")
    print(f"[+] {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
