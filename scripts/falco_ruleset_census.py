#!/usr/bin/env python3
"""
Census of the Falco rules actually loaded, by priority — issues #25 and #26.

    python scripts/falco_ruleset_census.py                      # read from the Falco pod
    python scripts/falco_ruleset_census.py --rules-file f.yaml  # or from a file
    python scripts/falco_ruleset_census.py --out experiments/evidence/falco_ruleset_census.json

Why this exists
---------------
The manuscript stated that Falco's default ruleset "contains eleven Warning rules, seven
Notice, one Info and three Critical", with nothing committed behind it. Read off the
installed Falco 0.45.2, the default ruleset has fourteen Warning rules, not eleven. A
number like that matters here because the runtime argument rests on it: whether any
default rule can produce an alert that is both critical-tier and attributable to an
installed package decides whether runtime escalation is possible at all under default
configuration.

So the census is produced from the loaded rules, with the file's SHA-256 and the Falco
version recorded, and it names every critical-tier rule so a reader can check the
attributability argument against the rules themselves rather than against a summary.
"""

import argparse
import collections
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

CRITICAL_TIER = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR")
PRIORITY_ORDER = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE",
                  "INFORMATIONAL", "INFO", "DEBUG")


def kubectl(*args, timeout=60) -> str:
    out = subprocess.run(["kubectl", *args], capture_output=True, text=True,
                         timeout=timeout)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or f"kubectl {' '.join(args)} failed")
    return out.stdout


def falco_pod(namespace: str) -> str:
    return kubectl("get", "pods", "-n", namespace, "-l", "app.kubernetes.io/name=falco",
                   "-o", "jsonpath={.items[0].metadata.name}").strip()


def read_from_pod(namespace: str, files: list[str]) -> tuple[dict, dict]:
    """The loaded rules files and the Falco version, read from the running pod."""
    pod = falco_pod(namespace)
    contents = {}
    for path in files:
        try:
            contents[path] = kubectl("exec", "-n", namespace, pod, "-c", "falco", "--",
                                     "cat", path)
        except RuntimeError:
            continue
    version = json.loads(kubectl("exec", "-n", namespace, pod, "-c", "falco", "--",
                                 "falco", "--version"))
    return contents, version


def loaded_rules_files(namespace: str) -> list[str]:
    """`rules_files` from the live falco.yaml, which is what Falco actually loads."""
    import yaml
    pod = falco_pod(namespace)
    cfg = yaml.safe_load(kubectl("exec", "-n", namespace, pod, "-c", "falco", "--",
                                 "cat", "/etc/falco/falco.yaml"))
    files = cfg.get("rules_files") or cfg.get("rules_file") or []
    return [f for f in files if f.endswith((".yaml", ".yml"))]


def census(contents: dict) -> dict:
    """Rules by priority across every loaded file, with critical-tier rules named."""
    import yaml
    rules, per_file = [], {}
    for path, text in contents.items():
        docs = yaml.safe_load(text) or []
        file_rules = [d for d in docs if isinstance(d, dict) and "rule" in d
                      and "priority" in d]
        # A later `rule:` entry with the same name and no priority is an override of an
        # earlier one, not a new rule; only entries that define a priority are counted.
        per_file[path] = {
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "rules": len(file_rules),
        }
        for r in file_rules:
            rules.append({"rule": r["rule"], "priority": str(r["priority"]).upper(),
                          "file": path, "enabled": r.get("enabled", True)})

    enabled = [r for r in rules if r["enabled"]]
    by_priority = collections.Counter(r["priority"] for r in enabled)
    ordered = {p: by_priority[p] for p in PRIORITY_ORDER if by_priority.get(p)}
    critical = sorted((r for r in enabled if r["priority"] in CRITICAL_TIER),
                      key=lambda r: (PRIORITY_ORDER.index(r["priority"]), r["rule"]))
    return {
        "rules_enabled": len(enabled),
        "rules_defined": len(rules),
        "by_priority": ordered,
        "critical_tier": [{"rule": r["rule"], "priority": r["priority"],
                           "file": r["file"]} for r in critical],
        "files": per_file,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--namespace", default="falco")
    ap.add_argument("--rules-file", action="append", default=None,
                    help="read rules from this file instead of the pod (repeatable)")
    ap.add_argument("--label", default="default",
                    help="what configuration this census describes, e.g. 'default'")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    if args.rules_file:
        contents = {p: Path(p).read_text(encoding="utf-8") for p in args.rules_file}
        version = {}
    else:
        contents, version = read_from_pod(args.namespace,
                                          loaded_rules_files(args.namespace))
    if not contents:
        print("[!] no rules files could be read")
        return 1

    result = {
        "configuration": args.label,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "falco_version": version.get("falco_version"),
        "engine_version": version.get("engine_version_semver"),
        **census(contents),
    }

    print(f"Falco {result['falco_version'] or '?'} - configuration '{args.label}'")
    print(f"  {result['rules_enabled']} enabled rules: "
          + ", ".join(f"{n} {p.title()}" for p, n in result["by_priority"].items()))
    print(f"  critical-tier ({len(result['critical_tier'])}):")
    for r in result["critical_tier"]:
        print(f"    {r['priority']:<9} {r['rule']}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"[+] {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
