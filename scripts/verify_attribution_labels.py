#!/usr/bin/env python3
"""
Verify the runtime attribution labels inside the images — issue #25.

    python scripts/verify_attribution_labels.py
    python scripts/verify_attribution_labels.py --evidence experiments/dataset-b/decisions \\
        --evidence experiments/runtime-escalation/decisions

What it checks
--------------
`runtime_attribution_labels.yaml` states, for each kind of alert in the committed
evidence, which package should own the binary that executed. This script checks that
statement against the image itself: for every labelled alert actually present in the
evidence, it runs `dpkg -S <exepath>` inside that image, using the exepath **Falco
recorded**, not a path written by hand.

That choice is deliberate. A label's own `exepath` is the author's expectation, and an
image can put a binary somewhere else (`/bin/cp` rather than `/usr/bin/cp`). Verifying
the path that actually executed means the check cannot be satisfied by editing a label to
match what was observed: the expected package is fixed in the label, and only the
distribution's answer for the real binary can confirm it.

Output: `experiments/evidence/runtime_attribution_labels.verification.json`, one entry
per label with the command run, its output, the owning package(s) found and whether the
expectation was confirmed. Labels whose alert never appears in the evidence are reported
as not observed rather than silently counted.
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.context.k8s_context import normalize_image                    # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LABELS = ROOT / "experiments" / "evidence" / "runtime_attribution_labels.yaml"
OUT = ROOT / "experiments" / "evidence" / "runtime_attribution_labels.verification.json"
DEFAULT_EVIDENCE = [ROOT / "experiments" / "dataset-b" / "decisions",
                    ROOT / "experiments" / "runtime-escalation" / "decisions"]


def label_key(rule, process, image) -> tuple:
    """How a label identifies its alerts: rule, process and normalised image."""
    return (rule or "", process or "", normalize_image(image or ""))


def observed_alerts(directories) -> list[dict]:
    """Every runtime alert recorded in the decision files under `directories`."""
    alerts = []
    for directory in directories:
        directory = Path(directory)
        if not directory.exists():
            continue
        for path in sorted(directory.glob("*.json")):
            report = json.loads(path.read_text(encoding="utf-8"))
            for alert in report.get("runtime_alerts") or []:
                alerts.append({**alert, "source": f"{directory.name}/{path.name}"})
    return alerts


def owners(image: str, path: str) -> tuple[list[str], str, int]:
    """Packages dpkg says own `path` inside `image`, plus raw output and exit code."""
    cmd = ["docker", "run", "--rm", "--entrypoint", "dpkg", image, "-S", path]
    run = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    output = (run.stdout + run.stderr).strip()
    found = []
    if run.returncode == 0:
        for line in run.stdout.splitlines():
            if ":" in line:
                # "coreutils: /bin/cat" or "pkg1, pkg2: /path"
                found.extend(p.strip() for p in line.split(":", 1)[0].split(","))
    return sorted(set(found)), output, run.returncode


def verify(labels: list[dict], alerts: list[dict]) -> list[dict]:
    results = []
    for label in labels:
        sig = label.get("signature") or {}
        key = label_key(sig.get("rule"), sig.get("process"), sig.get("image"))
        matching = [a for a in alerts
                    if label_key(a.get("rule"), a.get("process"), a.get("image")) == key]
        expected = label.get("expected_package")
        entry = {"signature": sig, "expected_package": expected,
                 "case": label.get("case"), "alerts_in_evidence": len(matching)}
        if not matching:
            entry |= {"status": "not observed", "confirmed": None}
            results.append(entry)
            continue

        checks = []
        # Each distinct (image, exepath) actually recorded is checked once.
        for image, path in sorted({(normalize_image(a.get("image") or ""),
                                    a.get("exepath") or "") for a in matching}):
            found, output, rc = owners(image, path)
            checks.append({"image": image, "observed_exepath": path,
                           "command": f"docker run --rm --entrypoint dpkg {image} "
                                      f"-S {path}",
                           "exit_code": rc, "output": output, "owners": found})
        if expected is None:
            confirmed = all(not c["owners"] for c in checks)
        else:
            confirmed = all(expected in c["owners"] for c in checks)
        entry |= {"status": "confirmed" if confirmed else "CONTRADICTED",
                  "confirmed": confirmed, "checks": checks,
                  "sources": sorted({a["source"] for a in matching})}
        results.append(entry)
    return results


def main() -> int:
    import yaml

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--evidence", action="append", default=None,
                    help="decision-file directory to read alerts from (repeatable)")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args()

    labels = (yaml.safe_load(LABELS.read_text(encoding="utf-8")) or {}).get("labels", [])
    alerts = observed_alerts(args.evidence or DEFAULT_EVIDENCE)
    results = verify(labels, alerts)

    print(f"{len(labels)} labels, {len(alerts)} recorded alerts\n")
    for r in results:
        sig = r["signature"]
        detail = ""
        if r.get("checks"):
            detail = "  ".join(f"{c['observed_exepath']} -> {c['owners'] or 'no package'}"
                               for c in r["checks"])
        print(f"  {r['status']:<14}{sig.get('rule', '')[:34]:<36}{sig.get('process', ''):<15}"
              f"expect={r['expected_package']}  {detail}")

    confirmed = sum(1 for r in results if r["confirmed"])
    contradicted = sum(1 for r in results if r["confirmed"] is False)
    unseen = sum(1 for r in results if r["confirmed"] is None)
    Path(args.out).write_text(json.dumps({
        "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": "dpkg -S on the exepath Falco recorded, inside the recorded image",
        "labels": len(labels), "confirmed": confirmed,
        "contradicted": contradicted, "not_observed": unseen,
        "results": results}, indent=2), encoding="utf-8")
    print(f"\n[+] {confirmed} confirmed, {contradicted} contradicted, {unseen} not "
          f"observed -> {args.out}")
    return 1 if contradicted else 0


if __name__ == "__main__":
    sys.exit(main())
