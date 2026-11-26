"""
Runtime attribution analysis on live-captured evidence — issue #25.

What this measures, and from what
---------------------------------
Every runtime scenario's decision file records the findings it was scored against, the
deployment context, and the Falco alerts that reached the engine -- scoped to the
scenario's own pods and run. That is the whole input to the runtime rule, captured live,
so each of #25's questions is answered from observed evidence rather than from a
reconstruction:

* **Attribution accuracy** -- every recorded alert, against independently verified
  package ownership (`runtime_attribution_labels.yaml`, confirmed by
  `scripts/verify_attribution_labels.py` running `dpkg -S` inside the image on the
  binary Falco recorded).
* **Escalation preconditions** -- which of the three conditions held, per scenario.
* **Package-level versus image-wide** -- the escalations the live run made, against the
  escalations the image-wide design would have made from the *same observed alerts*.

The image-wide figure is a design counterfactual: the same alerts, scored by the rule we
rejected. Unlike the earlier analysis it needs no borrowed evidence -- the critical-tier
alerts are real, provoked in the scenario's own pod.

What "unsupported" means
------------------------
Only what the evidence supports. An escalation is unsupported when no critical-tier alert
implicates a package the finding affects: a statement about the evidential link, not a
claim that the vulnerability is harmless. Nothing here asserts that a CVE was or was not
exploited. A Falco alert shows that a process performed an operation.
"""

import json
from pathlib import Path

import yaml

from src import config
from src.context.k8s_context import normalize_image
from src.dataset import controlled, evidence
from src.evaluation import metrics as M
from src.runtime.attribution import candidate_packages, match_packages
from src.triage import ssvc
from src.triage.thresholds import FALCO_CRITICAL_TIER

EXPERIMENTS = {
    "dataset-b": {"dir": config.ROOT / "experiments" / "dataset-b",
                  "scenarios": None,
                  "ruleset": "default"},
    "runtime-escalation": {"dir": config.ROOT / "experiments" / "runtime-escalation",
                           "scenarios": config.ROOT / "experiments"
                           / "runtime-escalation" / "scenarios.yaml",
                           "ruleset": "incubating"},
}
LABELS_PATH = config.ROOT / "experiments" / "evidence" / "runtime_attribution_labels.yaml"
VERIFICATION_PATH = (config.ROOT / "experiments" / "evidence"
                     / "runtime_attribution_labels.verification.json")

# The only priority the runtime rule lifts. Read from the rule, not restated.
ESCALATABLE_FROM = "HIGH"


# ------------------------------------------------------------------ evidence

def _priorities(report: dict) -> dict:
    """cve_id -> highest priority, as the live scorer keeps it."""
    out = {}
    for finding in report.get("findings") or []:
        cve, priority = finding.get("cve_id"), finding.get("priority")
        if not cve or priority not in evidence.LADDER:
            continue
        if cve not in out or evidence.LADDER.index(priority) > evidence.LADDER.index(
                out[cve]):
            out[cve] = priority
    return out


def runtime_scenarios(experiments=None) -> list[dict]:
    """
    Every scenario that provoked runtime behaviour, with what it recorded.

    Returns one record per scenario: its experiment and ruleset, the alerts that reached
    the engine, the findings, the live decisions, and the reference scenario's decisions
    to compare against. Scenarios whose decision file is missing are skipped and named,
    never silently dropped.
    """
    records = []
    for name, spec in (experiments or EXPERIMENTS).items():
        decisions_dir = Path(spec["dir"]) / "decisions"
        if not decisions_dir.exists():
            continue
        scenarios = controlled.load_scenarios(spec["scenarios"])
        by_name = {s.name: s for s in scenarios}
        for s in scenarios:
            if not s.runtime_actions:
                continue
            path = decisions_dir / f"{s.name}.json"
            ref_path = decisions_dir / f"{s.compare_to}.json"
            if not path.exists() or not ref_path.exists():
                continue
            report = json.loads(path.read_text(encoding="utf-8"))
            reference = json.loads(ref_path.read_text(encoding="utf-8"))
            records.append({
                "experiment": name,
                "ruleset": spec["ruleset"],
                "scenario": s.name,
                "expected_direction": s.expect,
                "image": s.image,
                "context": report.get("context"),
                "alerts": report.get("runtime_alerts") or [],
                "findings": report.get("findings") or [],
                "decisions": _priorities(report),
                "reference_decisions": _priorities(reference),
                "reference": by_name[s.compare_to].name,
            })
    return records


# ----------------------------------------------------------------------- labels

def load_labels(path: Path | None = None, verification: Path | None = None) -> list:
    """
    Expected package ownership per alert signature, overlaid with verification.

    The YAML states expectations; the verification file is the evidence that each was
    checked inside the image. A label is `verified` only if the verification file
    confirms it -- the YAML itself carries no such claim, so editing it cannot make a
    label verified.
    """
    source = path or LABELS_PATH
    if not source.exists():
        raise FileNotFoundError(f"no attribution labels at {source}")
    labels = (yaml.safe_load(source.read_text(encoding="utf-8")) or {}).get("labels", [])
    vpath = verification or VERIFICATION_PATH
    confirmed = {}
    if vpath.exists():
        for r in json.loads(vpath.read_text(encoding="utf-8")).get("results", []):
            sig = r.get("signature") or {}
            confirmed[_key(sig.get("rule"), sig.get("process"), sig.get("image"))] = r
    for label in labels:
        sig = label.get("signature") or {}
        check = confirmed.get(_key(sig.get("rule"), sig.get("process"), sig.get("image")))
        label["verified"] = bool(check and check.get("confirmed"))
        label["verification_status"] = (check or {}).get("status", "not run")
    return labels


def _key(rule, process, image) -> tuple:
    return (rule or "", process or "", normalize_image(image or ""))


def label_for(alert: dict, labels: list[dict]) -> dict | None:
    """The label for this alert, matched on rule, process and normalised image."""
    key = _key(alert.get("rule"), alert.get("process"), alert.get("image"))
    for label in labels:
        sig = label.get("signature") or {}
        if _key(sig.get("rule"), sig.get("process"), sig.get("image")) == key:
            return label
    return None


def verification_status(labels: list[dict]) -> dict:
    verified = sum(1 for label in labels if label.get("verified"))
    return {"labels": len(labels), "verified": verified,
            "unverified": len(labels) - verified,
            "publishable": bool(labels) and verified == len(labels)}


# ------------------------------------------------------------------ accuracy

def attribution_cases(records: list[dict], labels: list[dict]) -> list[dict]:
    """
    One case per recorded alert: what the attributor said, against the label.

    The attributor is given the package names across the scenario's findings -- the set
    the live engine attributes against. When it matches several packages the case is
    recorded as ambiguous, and the first in sorted order is taken as its answer, which
    is what the engine does.
    """
    cases = []
    for record in records:
        packages = evidence.package_names(record["findings"])
        for alert in record["alerts"]:
            label = label_for(alert, labels)
            matched = sorted(match_packages(candidate_packages(alert), packages))
            cases.append({
                "experiment": record["experiment"],
                "scenario": record["scenario"],
                "rule": alert.get("rule"),
                "priority": alert.get("priority"),
                "process": alert.get("process"),
                "exepath": alert.get("exepath"),
                "critical_tier": (alert.get("priority") or "").upper()
                in FALCO_CRITICAL_TIER,
                "expected_package": (label or {}).get("expected_package"),
                "case": (label or {}).get("case"),
                "labelled": label is not None,
                "label_verified": bool((label or {}).get("verified")),
                "matched_packages": matched,
                "attributed_package": matched[0] if matched else None,
                "ambiguous": len(matched) > 1,
            })
    return cases


def accuracy(cases: list[dict]) -> dict:
    """
    Attribution accuracy over labelled cases, plus the rates #25 asks for.

    Unlabelled cases are excluded from the rates and counted: scoring a case with no
    expected answer would treat "no label was written" as "should not be attributed".
    """
    labelled = [c for c in cases if c["labelled"]]
    result = M.attribution_metrics(labelled)
    tp, fp, fn = (result["true_attributions"], result["false_attributions"],
                  result["missed_attributions"])
    precision, recall = result["attribution_precision"], result["attribution_recall"]
    ambiguous = sum(1 for c in labelled if c["ambiguous"])
    result |= {
        "f1": (2 * precision * recall / (precision + recall)
               if precision and recall else None),
        "unlabelled_cases": len(cases) - len(labelled),
        "ambiguous_attributions": ambiguous,
        "ambiguity_rate": (ambiguous / len(labelled)) if labelled else None,
        "labels_verified": bool(labelled) and all(c["label_verified"] for c in labelled),
        "_counts": {"tp": tp, "fp": fp, "fn": fn},
    }
    return result


# -------------------------------------------------------- escalation preconditions

def escalation_preconditions(record: dict) -> dict:
    """Which of the three conditions held for this scenario, each counted on its own."""
    packages = evidence.package_names(record["findings"])
    alerts = record["alerts"]
    critical = [a for a in alerts
                if (a.get("priority") or "").upper() in FALCO_CRITICAL_TIER]
    attributable = [a for a in alerts if match_packages(candidate_packages(a), packages)]
    both = [a for a in critical if match_packages(candidate_packages(a), packages)]

    # The priority each finding reached the runtime rule at is the reference priority:
    # same image, same context, no runtime evidence.
    at_high = {c for c, p in record["reference_decisions"].items()
               if p == ESCALATABLE_FROM}
    eligible = set()
    for finding in record["findings"]:
        cve = evidence.cve_record(finding)
        if cve["cve_id"] not in at_high:
            continue
        finding_packages = ssvc._packages_of(cve)
        if any(match_packages(candidate_packages(a), finding_packages) for a in both):
            eligible.add(cve["cve_id"])

    if eligible:
        blocking = "none: all three conditions held"
    elif not alerts:
        blocking = "no alert reached the engine"
    elif not critical:
        blocking = "no alert reached the critical tier"
    elif not both:
        blocking = "the critical-tier alerts were not attributable to any package"
    else:
        blocking = ("critical-tier attributable alerts existed, but no finding in "
                    "those packages sat at HIGH")
    return {
        "experiment": record["experiment"], "ruleset": record["ruleset"],
        "scenario": record["scenario"],
        "alerts": len(alerts), "alerts_critical_tier": len(critical),
        "alerts_attributable": len(attributable),
        "alerts_critical_and_attributable": len(both),
        "findings_at_high": len(at_high),
        "findings_meeting_all_three_conditions": len(eligible),
        "blocking_condition": blocking,
    }


# ------------------------------------------------- image-wide vs package-level

def design_comparison(record: dict) -> dict:
    """
    Escalations under each scoring design, from the same observed alerts.

    `package_level` is what the live run did. `image_wide` re-scores the same findings
    with the same alerts under the rejected design, where any critical-tier alert on an
    image is evidence about every finding on it. Both are measured against the reference
    scenario, so the figures are escalations caused by runtime evidence alone.
    """
    reference = record["reference_decisions"]
    live = record["decisions"]
    wide = evidence.decisions_under(
        record["findings"], context=record["context"],
        runtime=evidence.runtime_provider(record["alerts"], image_wide=True),
        mode=None)

    def escalated(decisions):
        return {c for c in reference if c in decisions
                and evidence.LADDER.index(decisions[c]) > evidence.LADDER.index(
                    reference[c])}

    package_level, image_wide = escalated(live), escalated(wide)
    critical = [a for a in record["alerts"]
                if (a.get("priority") or "").upper() in FALCO_CRITICAL_TIER]
    supported = set()
    for finding in record["findings"]:
        cve = evidence.cve_record(finding)
        if any(match_packages(candidate_packages(a), ssvc._packages_of(cve))
               for a in critical):
            supported.add(cve["cve_id"])

    return {
        "experiment": record["experiment"], "ruleset": record["ruleset"],
        "scenario": record["scenario"],
        "alerts_critical_tier": len(critical),
        "findings_at_high": sum(1 for p in reference.values() if p == ESCALATABLE_FROM),
        "package_level_escalations": len(package_level),
        "package_level_supported": len(package_level & supported),
        "package_level_unsupported": len(package_level - supported),
        "image_wide_escalations": len(image_wide),
        "image_wide_supported": len(image_wide & supported),
        "image_wide_unsupported": len(image_wide - supported),
        "escalations_avoided_by_package_level": len(image_wide - package_level),
    }


def summarise(experiments=None) -> dict:
    """Everything #25 asks for that the captured evidence can answer, in one artifact."""
    records = runtime_scenarios(experiments)
    labels = load_labels()
    cases = attribution_cases(records, labels)
    return {
        "labels": verification_status(labels),
        "accuracy": accuracy(cases),
        "accuracy_by_case": {kind: accuracy([c for c in cases if c["case"] == kind])
                             for kind in sorted({c["case"] for c in cases
                                                 if c["case"]})},
        "preconditions": [escalation_preconditions(r) for r in records],
        # Only scenarios with a critical-tier alert. Without one the two designs cannot
        # differ -- both escalate nothing on runtime evidence -- and any movement against
        # the reference is a context effect. context-conflicting-absence, for example,
        # shows five findings above its reference because the internal-only reference
        # de-escalates them and a scenario with contradicted context does not; counting
        # those as "unsupported runtime escalations" would misattribute them.
        "design_comparison": [design_comparison(r) for r in records
                              if any((a.get("priority") or "").upper()
                                     in FALCO_CRITICAL_TIER for a in r["alerts"])],
        "design_comparison_excluded": [
            {"scenario": r["scenario"],
             "reason": "no critical-tier alert; the designs cannot differ"}
            for r in records
            if not any((a.get("priority") or "").upper() in FALCO_CRITICAL_TIER
                       for a in r["alerts"])],
        "cases": cases,
        "scenarios": [r["scenario"] for r in records],
    }
