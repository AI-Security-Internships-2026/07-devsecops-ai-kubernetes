"""
Committed scan evidence as an offline corpus (issues #23, #24, #25, #26).

What this is for
----------------
Several experiments need to re-score real findings under conditions that differ from the
run that produced them — a different threshold, a component switched off, a different
deployment context. Re-running the cluster for each is not an option: the cluster is
transient, and an experiment that can only be reproduced on one machine on one day is not
reproducible at all.

`experiments/evidence/triage_run_<image>.json` is committed pipeline output: real Trivy
findings, real EPSS scores, real KEV membership, with the decision and its rationale. That
is a complete input record for the decision engine, so the engine can be re-run over it
offline and deterministically, by anyone who clones the repository.

What is measured and what is constructed
----------------------------------------
This distinction has to stay visible in every experiment built on this module, so it is
stated once here:

* **Measured** — the findings. Package, CVE, CVSS, EPSS, KEV membership and the public
  exploit flag all come from a real scan of a real image and are committed verbatim.
* **Constructed** — the deployment context and, where applicable, which components are
  enabled. A scenario's context is built from the pre-registered scenario matrix, exactly
  as the live run builds it by deploying the image that way.

Where a scenario has a committed Dataset B decision file, that file is preferred: it holds
the findings the live run scored and the context and alerts it observed, so re-scoring it
is a replay of the run rather than a reconstruction (see `decision_report`). The per-image
scan evidence is the fallback, and re-scoring it under a constructed context is a
reconstruction of the *context arm* only; it is a different day's scan and its counts
differ from the live run's.

What this module will not do
----------------------------
It raises on an image with no committed evidence rather than returning an empty finding
list. An image whose scan was never committed is a scenario that cannot be reconstructed,
and scoring zero findings would present that absence as a measurement of zero effect.
"""

import json

from src import config
from src.triage import ssvc
from src.triage.thresholds import Thresholds

EVIDENCE_DIR = config.ROOT / "experiments" / "evidence"

# Ordinal priority ladder, for picking the highest priority when one CVE appears against
# several packages. Imported from the engine so there is one definition of the ordering.
LADDER = ssvc._LADDER


def evidence_path(image: str):
    """Where the committed scan for `image` lives, whether or not it exists."""
    slug = image.replace(":", "_").replace("/", "_")
    return EVIDENCE_DIR / f"triage_run_{slug}.json"


def available_images() -> list[str]:
    """Every image with committed scan evidence, deduplicated and sorted.

    Deduplicated because the evidence directory holds one historical copy under a generic
    name (`triage_run.json`) alongside the per-image files, so a naive file count reports
    more images than were actually scanned.
    """
    images = set()
    for path in sorted(EVIDENCE_DIR.glob("triage_run*.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        image = report.get("container_image")
        if image:
            images.add(image)
    return sorted(images)


def load_report(image: str) -> dict:
    """The whole committed report for one image."""
    path = evidence_path(image)
    if not path.exists():
        raise FileNotFoundError(
            f"no committed scan evidence for {image} at {path}. Work on this image "
            f"cannot be reconstructed offline; it requires a cluster run.")
    return json.loads(path.read_text(encoding="utf-8"))


def load_findings(image: str) -> list[dict]:
    """Per-finding records from the committed scan of one image."""
    return load_report(image).get("findings") or []


def cve_record(finding: dict) -> dict:
    """A committed finding mapped onto the field names the decision engine reads."""
    return {
        "cve_id": finding.get("cve_id") or finding.get("id"),
        "epss_score": as_float(finding.get("epss_score")),
        "cvss_score": as_float(finding.get("cvss_score")),
        "severity": finding.get("cvss_severity") or finding.get("severity") or "UNKNOWN",
        "in_kev": bool(finding.get("kev_status")),
        "affected_packages": finding.get("affected_packages") or [],
    }


def had_public_exploit(finding: dict) -> bool:
    """
    Whether the committed run found public exploit code for this finding.

    Read back out of the recorded rationale because the report does not carry the boolean
    separately. That is reconstruction from a committed artifact rather than an
    assumption: the string is emitted by `ssvc.apply_exploit` and by nothing else, so its
    presence is exactly the condition that was true at decision time.
    """
    return "public exploit code exists" in (finding.get("decision_rationale") or "")


def package_names(findings: list[dict]) -> list[str]:
    """
    Every package name appearing across an image's findings.

    This is the set runtime evidence is attributed against: Falco names a process or a
    path, and attribution asks which of *these* packages that implicates. Bare names are
    returned — Trivy writes `name@version -> fixed`, and the version is not part of the
    identity being matched.
    """
    names = set()
    for finding in findings:
        for package in finding.get("affected_packages") or []:
            name = package.get("name") if isinstance(package, dict) else package
            if not name:
                continue
            names.add(str(name).split("@")[0].strip())
    return sorted(names)


FALCO_PRIORITY_ORDER = {"EMERGENCY": 0, "ALERT": 1, "CRITICAL": 2, "ERROR": 3,
                        "WARNING": 4, "NOTICE": 5, "INFORMATIONAL": 6, "DEBUG": 7}

ALERTS_PATH = EVIDENCE_DIR / "falco_alerts.json"


def load_alerts(image: str | None = None, include_unresolved: bool = False,
                path=None) -> list[dict]:
    """
    Committed Falco alerts, optionally narrowed to one container image.

    Narrowing matches `src.runtime.falco_client.alerts_for_image` exactly: an alert is
    evidence about an image only when Falco resolved its container metadata *and* that
    image matches. An offline analysis that used a looser rule would measure a pipeline
    we do not ship.

    `include_unresolved=True` additionally returns alerts whose image never resolved.
    That is a **counterfactual**, never the shipped behaviour, and exists for one
    question issue #25 asks: what a scoring design does with critical-tier evidence. The
    committed capture's only two critical-tier alerts have no container image, so a
    design comparison restricted to resolved alerts would have nothing to compare. Any
    result computed this way has to say so in the artifact.
    """
    source = path or ALERTS_PATH
    if not source.exists():
        raise FileNotFoundError(f"no committed Falco capture at {source}")
    data = json.loads(source.read_text(encoding="utf-8"))
    alerts = data.get("alerts", data) if isinstance(data, dict) else data
    if image is None:
        return alerts
    from src.context.k8s_context import images_match
    return [a for a in alerts
            if (a.get("image") and images_match(image, a["image"]))
            or (include_unresolved and not a.get("image"))]


def runtime_provider(alerts: list[dict], image_wide: bool = False):
    """
    A per-finding runtime signal built from committed alerts, as the pipeline builds it.

    Returns a callable `cve -> runtime dict`, mirroring `src.pipeline._falco_provider`
    rather than reimplementing it differently: an offline reconstruction that attributed
    evidence by its own rules would measure the reconstruction, not the method.

    `image_wide=True` is the counterfactual issue #25 asks us to quantify — the design
    this method rejects, in which any alert on the image is treated as evidence about
    every finding on it. It is produced here by attributing each alert to *all* of a
    finding's packages instead of to the intersection, which is precisely what image-wide
    scoring does.
    """
    from src.runtime.attribution import candidate_packages, match_packages

    if not alerts:
        def empty(_cve: dict) -> dict:
            return {"available": True, "count": 0}
        return empty

    ranked = sorted(alerts, key=lambda a: FALCO_PRIORITY_ORDER.get(
        (a.get("priority") or "").upper(), 9))
    base = {
        "available": True,
        "count": len(ranked),
        "max_priority": ranked[0].get("priority", ""),
        "rules": [a.get("rule", "") for a in ranked[:5] if a.get("rule")],
    }
    candidates = [(a, candidate_packages(a)) for a in ranked]

    def provider(cve: dict) -> dict:
        packages = ssvc._packages_of(cve)
        attributed = [
            {**alert, "packages": sorted(packages if image_wide
                                         else match_packages(cands, packages))}
            for alert, cands in candidates
        ]
        return {**base, "alerts": attributed}

    return provider


def decisions_under(findings: list[dict], context: dict | None = None,
                    thresholds: Thresholds | None = None,
                    runtime=None,
                    mode: str = ssvc.MODE_CLUSTER,
                    enable_exploit: bool = True) -> dict:
    """
    cve_id -> priority, re-scoring committed findings under the given conditions.

    `runtime` is either a fixed signal dict or a callable `cve -> dict` as
    `runtime_provider` returns, because attribution is per finding: the same alert is
    evidence about one finding and not about the next.

    `enable_exploit` exists for the ablation: switching the exploit refinement off is not
    the same as pretending no exploit was found, and that distinction has to be made by
    the caller rather than by editing the committed evidence.
    """
    out: dict[str, str] = {}
    for finding in findings:
        cve = cve_record(finding)
        if not cve["cve_id"]:
            continue
        result = ssvc.analyze(
            cve, cve["in_kev"], context=context,
            exploit_exists=enable_exploit and had_public_exploit(finding),
            runtime=runtime(cve) if callable(runtime) else runtime,
            thresholds=thresholds, mode=mode)
        priority = result["priority"]
        previous = out.get(cve["cve_id"])
        # A CVE can appear once per affected package; scenario comparison is per CVE, so
        # keep the highest priority seen — exactly what the live scorer does.
        if previous is None or LADDER.index(priority) > LADDER.index(previous):
            out[cve["cve_id"]] = priority
    return out


DATASET_B_DECISIONS = config.ROOT / "experiments" / "dataset-b" / "decisions"


def decision_report(scenario) -> dict | None:
    """
    The committed Dataset B decision file for this scenario, if there is one.

    Preferred over the per-image scan evidence because it is the scan the live run
    actually scored, with the context and the scenario's own Falco alerts recorded beside
    it. Re-scoring it at the shipped thresholds reproduces the live decisions exactly for
    every scenario (`build_dataset_b.py bound-sweep` checks this before writing), which is
    what licenses an offline experiment to vary a threshold or remove a component and
    attribute the difference to that change alone.
    """
    path = DATASET_B_DECISIONS / f"{scenario.name}.json"
    if not path.exists():
        return None
    report = json.loads(path.read_text(encoding="utf-8"))
    return report if "context" in report else None


def scenario_decisions(scenario, thresholds: Thresholds | None = None,
                       with_runtime: bool = True) -> dict:
    """
    cve_id -> priority for one scenario, re-scored offline from committed evidence.

    From the scenario's committed decision file when there is one: its findings, the
    context it recorded and its own Falco alerts. Otherwise from the per-image scan
    evidence under `scenario.injected_context()` -- not `expected_context()`, because for a
    noisy-context scenario the difference *is* the experiment.

    Runtime evidence is supplied only to scenarios that provoke it. A reference scenario
    provokes none, so comparing against it isolates whichever signal the scenario adds.
    """
    report = decision_report(scenario)
    if report is not None:
        runtime = None
        if with_runtime and "runtime_alerts" in report:
            alerts = report.get("runtime_alerts") or []
            runtime = (runtime_provider(alerts) if alerts
                       else (report.get("runtime") or {"available": True, "count": 0}))
        return decisions_under(report.get("findings") or [],
                               context=report.get("context"),
                               thresholds=thresholds, runtime=runtime, mode=None)

    findings = load_findings(scenario.image)
    runtime = None
    if with_runtime and scenario.runtime_actions:
        runtime = runtime_provider(load_alerts(scenario.image))
    return decisions_under(findings, context=scenario.injected_context(),
                           thresholds=thresholds, runtime=runtime)


def scenario_findings(scenario) -> list[dict]:
    """The findings a scenario is re-scored from, from the same source as above."""
    report = decision_report(scenario)
    return (report.get("findings") or []) if report is not None \
        else load_findings(scenario.image)


def reconstructable(scenarios: list) -> list:
    """
    The scenarios that can be re-scored offline: a committed decision file, or committed
    scan evidence for the image.

    The complement is left to the caller to report rather than dropped here: an experiment
    that quietly discarded two of its scenarios would overstate its own coverage.
    """
    return [s for s in scenarios
            if decision_report(s) is not None or evidence_path(s.image).exists()]


def as_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
