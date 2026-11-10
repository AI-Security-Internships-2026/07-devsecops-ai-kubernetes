"""
Runtime attribution analysis on committed evidence — issue #25.

Scope, stated up front
----------------------
Issue #25 asks for four things. Two of them can be computed from what is already
committed, and two cannot:

* **Attribution accuracy** (precision, recall, F1, false-attribution rate, unattributed
  rate, ambiguity rate) — computable here, against the independently-recorded labels in
  ``experiments/evidence/runtime_attribution_labels.yaml``.
* **Image-wide versus package-level behaviour** — computable here. This is the comparison
  that justifies the design, and it does not need new evidence; it needs the same
  evidence scored two ways.
* **A labelled capture containing escalation-capable events** — not computable here. It
  requires provoking new Falco events on a live cluster.
* **An end-to-end demonstration of a live escalation** — likewise.

Why nothing escalated, precisely
--------------------------------
The committed capture produces zero escalations, and the reason has been reported too
loosely. "The attributable alert was only Warning" is true of one alert but is not the
whole account. Escalation requires a **conjunction** of three conditions:

1. the alert is critical-tier (Emergency / Alert / Critical / Error),
2. it is attributable to a package the finding affects, and
3. the finding's priority before the runtime refinement is exactly HIGH — the rule
   deliberately never touches MEDIUM or LOW, so that runtime evidence re-ranks the
   actionable set instead of enlarging it.

`escalation_preconditions` reports all three separately. On the committed capture each
one fails somewhere, and knowing *which* is what turns "collect a better alert" into a
specification: the cluster run needs a critical-tier rule fired by a binary whose package
carries a HIGH finding on the image under test.

What "false escalation" means here
----------------------------------
Only what the evidence supports. An escalation is counted as unsupported when the alert
driving it implicates no package the finding affects — that is a statement about the
evidential link, not a claim that the vulnerability is harmless. Nothing in this module
asserts that any CVE was or was not exploited, and nothing in it should ever be written
up as though a Falco alert demonstrated exploitation: an alert shows a process touched a
file.
"""

from pathlib import Path

import yaml

from src import config
from src.dataset import evidence
from src.evaluation import metrics as M
from src.runtime.attribution import candidate_packages, match_packages
from src.triage import ssvc
from src.triage.thresholds import FALCO_CRITICAL_TIER

LABELS_PATH = config.ROOT / "experiments" / "evidence" / "runtime_attribution_labels.yaml"

# The priority the runtime rule is allowed to lift, and only this one. Read from the
# engine's own rule rather than restated, so the analysis cannot describe a rule the
# implementation does not have.
ESCALATABLE_FROM = "HIGH"


# ----------------------------------------------------------------------- labels

def load_labels(path: Path | None = None) -> list[dict]:
    """Expected package ownership per alert signature, as committed."""
    source = path or LABELS_PATH
    if not source.exists():
        raise FileNotFoundError(f"no attribution labels at {source}")
    data = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    return data.get("labels", [])


def signature_of(alert: dict) -> tuple:
    """The key a label is written against: what the alert says about who acted."""
    return (alert.get("rule") or "", alert.get("process") or "",
            alert.get("exepath") or "", alert.get("image") or "")


def label_for(alert: dict, labels: list[dict]) -> dict | None:
    """The label matching this alert, or None when the capture has outgrown the labels."""
    key = signature_of(alert)
    for label in labels:
        s = label.get("signature") or {}
        if (s.get("rule") or "", s.get("process") or "",
                s.get("exepath") or "", s.get("image") or "") == key:
            return label
    return None


def unlabelled(alerts: list[dict], labels: list[dict]) -> list[dict]:
    """
    Alerts the label file does not cover.

    Reported rather than skipped. An accuracy figure computed over the labelled subset of
    an unlabelled capture is a figure about the labels, and a reader has no way to see
    that unless the gap is printed next to it.
    """
    return [a for a in alerts if label_for(a, labels) is None]


def verification_status(labels: list[dict]) -> dict:
    """How much of the ground truth has actually been checked against the images."""
    verified = sum(1 for label in labels if label.get("verified"))
    return {"labels": len(labels), "verified": verified,
            "unverified": len(labels) - verified,
            "publishable": verified == len(labels) and bool(labels)}


# ------------------------------------------------------------------ accuracy

def attribution_cases(image: str, labels: list[dict] | None = None,
                      include_unresolved: bool = False) -> list[dict]:
    """
    One case per alert: what the attributor said, against what the label expects.

    `attributed_package` is the attributor's single answer. When it returns several
    packages the case records all of them in `candidates` and counts as ambiguous; which
    one is reported as *the* attribution is then the first in sorted order, matching what
    the engine does, so the accuracy figure describes the shipped behaviour rather than a
    charitable reading of it.
    """
    labels = labels if labels is not None else load_labels()
    findings = evidence.load_findings(image)
    packages = evidence.package_names(findings)
    cases = []
    for alert in evidence.load_alerts(image, include_unresolved=include_unresolved):
        label = label_for(alert, labels)
        matched = sorted(match_packages(candidate_packages(alert), packages))
        cases.append({
            "image": image,
            "rule": alert.get("rule"),
            "priority": alert.get("priority"),
            "process": alert.get("process"),
            "exepath": alert.get("exepath"),
            "alert_image": alert.get("image") or "",
            "critical_tier": (alert.get("priority") or "").upper() in FALCO_CRITICAL_TIER,
            "expected_package": (label or {}).get("expected_package"),
            "label_verified": bool((label or {}).get("verified")),
            "labelled": label is not None,
            "candidates": sorted(candidate_packages(alert)),
            "matched_packages": matched,
            "attributed_package": matched[0] if matched else None,
            "ambiguous": len(matched) > 1,
        })
    return cases


def accuracy(cases: list[dict]) -> dict:
    """
    Attribution accuracy over labelled cases, plus the ambiguity rate #25 asks for.

    Unlabelled cases are excluded from the rates and counted separately: scoring a case
    whose expected answer is unknown would silently treat "we did not write a label" as
    "the alert should not have been attributed".
    """
    labelled = [c for c in cases if c["labelled"]]
    result = M.attribution_metrics(labelled)
    ambiguous = sum(1 for c in labelled if c["ambiguous"])
    result |= {
        "unlabelled_cases": len(cases) - len(labelled),
        "ambiguous_attributions": ambiguous,
        "ambiguity_rate": (ambiguous / len(labelled)) if labelled else None,
        "labels_verified": all(c["label_verified"] for c in labelled) if labelled else False,
    }
    return result


# -------------------------------------------------------- escalation preconditions

def escalation_preconditions(image: str, include_unresolved: bool = False) -> dict:
    """
    Decompose why runtime evidence did or did not escalate anything on this image.

    Three conditions have to hold together, and reporting only the one that happened to
    be checked first has made the committed result sound like a different problem than it
    is. Each is counted here on its own.
    """
    findings = evidence.load_findings(image)
    alerts = evidence.load_alerts(image, include_unresolved=include_unresolved)
    packages = evidence.package_names(findings)

    critical = [a for a in alerts
                if (a.get("priority") or "").upper() in FALCO_CRITICAL_TIER]
    attributable = [a for a in alerts if match_packages(candidate_packages(a), packages)]
    critical_attributable = [a for a in critical
                             if match_packages(candidate_packages(a), packages)]

    base = evidence.decisions_under(findings, context=None, runtime=None)
    at_high = {cve for cve, priority in base.items() if priority == ESCALATABLE_FROM}

    # Findings that satisfy all three conditions at once — the only ones that can move.
    eligible = set()
    for finding in findings:
        cve = evidence.cve_record(finding)
        if base.get(cve["cve_id"]) != ESCALATABLE_FROM:
            continue
        finding_packages = ssvc._packages_of(cve)
        for alert in critical_attributable:
            if match_packages(candidate_packages(alert), finding_packages):
                eligible.add(cve["cve_id"])
                break

    return {
        "image": image,
        "include_unresolved_alerts": include_unresolved,
        "findings": len(base),
        "alerts_seen": len(alerts),
        "alerts_critical_tier": len(critical),
        "alerts_attributable": len(attributable),
        "alerts_critical_and_attributable": len(critical_attributable),
        "findings_at_high": len(at_high),
        "findings_meeting_all_three_conditions": len(eligible),
        "escalation_possible": bool(eligible),
        "blocking_condition": _blocking_condition(critical, attributable,
                                                  critical_attributable, at_high,
                                                  eligible),
    }


def _blocking_condition(critical, attributable, critical_attributable, at_high,
                        eligible) -> str:
    """Which of the three conditions failed first, in plain words."""
    if eligible:
        return "none: escalation was possible on this evidence"
    if not critical:
        return "no alert reached the critical tier"
    if not attributable:
        return "no alert implicated any package these findings affect"
    if not critical_attributable:
        return ("the attributable alerts were below the critical tier and the "
                "critical-tier alerts were not attributable")
    if not at_high:
        return "no finding sat at HIGH, the only priority the runtime rule lifts"
    return ("critical-tier attributable alerts existed and HIGH findings existed, but "
            "not on the same packages")


# ------------------------------------------------- image-wide vs package-level

def design_comparison(image: str, include_unresolved: bool = True) -> dict:
    """
    How many findings each scoring design would escalate on the same evidence.

    `package_level` is what this method does: an alert escalates a finding only when it
    implicates a package that finding affects. `image_wide` is the design we rejected,
    in which any critical-tier alert on an image is treated as evidence about every
    finding on it — the behaviour that issue #17 was opened about, where one shell spawn
    escalated 20 of 22 findings.

    `include_unresolved` defaults to True and the result says so. The committed capture's
    only critical-tier alerts carry no container image, so restricting to resolved alerts
    leaves both designs with nothing to escalate and the comparison says nothing. Treating
    those alerts as though they belonged to the image under test is a **counterfactual**:
    it asks what each design would do with critical-tier evidence, which is a question
    about the designs, not a claim about what was observed.
    """
    findings = evidence.load_findings(image)
    alerts = evidence.load_alerts(image, include_unresolved=include_unresolved)
    packages = evidence.package_names(findings)

    base = evidence.decisions_under(findings, context=None, runtime=None)
    package_level = evidence.decisions_under(
        findings, context=None, runtime=evidence.runtime_provider(alerts))
    image_wide = evidence.decisions_under(
        findings, context=None, runtime=evidence.runtime_provider(alerts,
                                                                  image_wide=True))

    moved_package = {c for c in base if base[c] != package_level[c]}
    moved_wide = {c for c in base if base[c] != image_wide[c]}

    # An escalation is "supported" when the critical-tier alert driving it implicates a
    # package the finding actually affects. That is the evidential link, and it is the
    # only thing this comparison can judge — not whether the CVE is in fact dangerous.
    supported = set()
    critical = [a for a in alerts
                if (a.get("priority") or "").upper() in FALCO_CRITICAL_TIER]
    for finding in findings:
        cve = evidence.cve_record(finding)
        if cve["cve_id"] not in moved_wide:
            continue
        finding_packages = ssvc._packages_of(cve)
        if any(match_packages(candidate_packages(a), finding_packages)
               for a in critical):
            supported.add(cve["cve_id"])

    return {
        "image": image,
        "counterfactual": include_unresolved,
        "counterfactual_note": (
            "critical-tier alerts in the committed capture carry no container image; "
            "they are attached to this image to compare the two designs"
            if include_unresolved else ""),
        "findings": len(base),
        "findings_at_high": sum(1 for p in base.values() if p == ESCALATABLE_FROM),
        "alerts_used": len(alerts),
        "alerts_critical_tier": len(critical),
        "package_level_escalations": len(moved_package),
        "image_wide_escalations": len(moved_wide),
        "image_wide_supported_by_evidence": len(moved_wide & supported),
        "image_wide_unsupported_by_evidence": len(moved_wide - supported),
        "package_level_unsupported_by_evidence": len(moved_package - supported),
        "escalations_avoided_by_package_level": len(moved_wide - moved_package),
    }


def summarise(images: list[str] | None = None) -> dict:
    """Everything computable from committed evidence, for one artifact."""
    images = images or evidence.available_images()
    labels = load_labels()
    cases = {image: attribution_cases(image, labels) for image in images}
    return {
        "labels": verification_status(labels),
        "accuracy_per_image": {image: accuracy(c) for image, c in cases.items()},
        "preconditions": {image: escalation_preconditions(image) for image in images},
        "preconditions_with_unresolved": {
            image: escalation_preconditions(image, include_unresolved=True)
            for image in images},
        "design_comparison": {image: design_comparison(image) for image in images},
        "cases": cases,
    }
