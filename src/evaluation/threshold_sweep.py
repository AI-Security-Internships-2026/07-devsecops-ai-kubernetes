"""
K-CAVP threshold sensitivity — issue #24, experiment 6D.

Why this module exists
----------------------
The sweep previously registered as experiment 6D varied the **EPSS-only baseline's**
threshold. That is a legitimate result about the baseline, and it is kept (it shows the
operating point the baseline was given is not a lucky one), but it cannot do the job 6D
asks of it: none of K-CAVP's own parameters move in it, so it cannot justify K-CAVP's
chosen thresholds. A reader shown that table as "threshold sensitivity" would have been
shown a sensitivity analysis of a different method.

This module sweeps the method's own parameters: ``epss_act``, ``epss_attend``,
``epss_context_escalate``, ``epss_context_deescalate`` and the escalation bound.

Two arms, because no single corpus can move all of them
-------------------------------------------------------
``epss_act`` and ``epss_attend`` are base-classification thresholds: they act on CVE-level
signals and are therefore measurable on Dataset A, against confirmed-exploitation
outcomes.

``epss_context_escalate`` and ``epss_context_deescalate`` guard the *deployment-context*
rules. Dataset A has no cluster attached, so those rules never fire there and the two
thresholds are **inert by construction** on that corpus. We do not assert that — we sweep
them on Dataset A anyway and report the flat result, because "this parameter cannot be
justified by this dataset" is itself a finding a reviewer needs stated rather than
inferred. They are then swept on the controlled corpus, where context exists.

What the context arm is, exactly
--------------------------------
The context arm re-scores **committed scan evidence** (``experiments/evidence/
triage_run_<image>.json``, real Trivy output enriched with real EPSS and KEV) under the
deployment contexts the Dataset B scenario matrix pre-registers. The findings are
measured; the context is constructed — exactly as the scenario matrix constructs it on a
live cluster by deploying one image three different ways.

It is therefore a faithful *offline reconstruction of the context arm*, not a replay of
the Dataset B run itself: that run scanned a different day's vulnerability database and
saw 560 findings on ``nginx:1.21`` where the committed evidence has 493. Both numbers are
reported rather than reconciled, because reconciling them would mean choosing which scan
to call authoritative. What a sweep needs is a finding population that is fixed across
threshold values and auditable by a reader; this one is both.

Reading a sweep row
-------------------
Each row is one (parameter, value) pair with everything else held at the default. A
one-at-a-time sweep answers the question actually asked — "is this value defensible?" —
rather than a full factorial, whose interactions 92 positives cannot resolve.
"""

from src.baselines import ACTIONABLE, unit_id_for
from src.baselines.kcavp import KCAVP
from src.dataset import controlled, evidence
from src.evaluation import metrics as M
from src.triage.thresholds import DEFAULTS

# One-at-a-time grids. Each includes the shipped default, so the chosen operating point
# appears inside its own sweep rather than being quoted beside it.
#
# Ranges are deliberately wider than anything we would ship: a sweep covering only values
# near the default cannot show whether the default sits on a plateau or on a cliff, which
# is the entire question.
GRIDS = {
    "epss_act": (0.01, 0.025, 0.05, 0.075, 0.10, 0.15, 0.20, 0.30, 0.50),
    "epss_attend": (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.10),
    "epss_context_escalate": (0.0, 0.01, 0.025, 0.05, 0.10, 0.20, 0.50),
    "epss_context_deescalate": (0.0, 0.05, 0.10, 0.20, 0.30, 0.50, 1.0),
    "max_escalation_levels": (0, 1, 2, -1),
}

# Where each parameter is EXPECTED to be measurable. This is documentation of the design,
# never a substitute for the measurement: whether a parameter actually moved is decided by
# `mark_inert` from the results, and the two are reported side by side. An expectation the
# data contradicts is a finding, not an error to paper over.
#
# `max_escalation_levels` is "both" because it binds on either corpus: on the controlled
# corpus it clamps context escalations, and on the historical corpus it clamps the exploit
# refinement, which is the only refinement that can fire there.
ARM = {
    "epss_act": "historical",
    "epss_attend": "historical",
    "epss_context_escalate": "context",
    "epss_context_deescalate": "context",
    "max_escalation_levels": "both",
}

BASE_PARAMETERS = tuple(n for n, arm in ARM.items() if arm in ("historical", "both"))
CONTEXT_PARAMETERS = tuple(n for n, arm in ARM.items() if arm in ("context", "both"))


def default_of(name):
    """The shipped value of one parameter, read from the single source of truth."""
    return DEFAULTS.as_dict()[name]


# ------------------------------------------------------------------ historical arm

def sweep_historical(records: list[dict], label_field: str,
                     parameters=None, ks=(10, 20, 50, 100)) -> list[dict]:
    """
    One-at-a-time sweep of K-CAVP's thresholds against confirmed-exploitation outcomes.

    `parameters` defaults to **every** parameter, including the two context thresholds.
    Sweeping those here is not a mistake: it produces the flat curve that demonstrates
    Dataset A cannot justify them, and that is a result we are obliged to show rather
    than assert.
    """
    parameters = tuple(parameters or GRIDS)
    units = [unit_of(r) for r in records]
    population = set(units)
    positives = {u for u, r in zip(units, records) if truthy(r.get(label_field))}

    rows = []
    for name in parameters:
        for value in GRIDS[name]:
            thresholds = DEFAULTS.replace(**{name: value})
            method = KCAVP(thresholds=thresholds, variant=f"{name}={value}")
            decisions = method.run(records)
            flagged = {d.unit_id for d in decisions if d.decision == ACTIONABLE}
            ranked = [d.unit_id for d in decisions]
            rows.append({
                "arm": "historical",
                "parameter": name,
                "value": value,
                "is_default": value == default_of(name),
                "expected_to_move_on_this_arm": ARM[name] in ("historical", "both"),
                **M.classification_metrics(flagged, positives, population),
                **M.ranking_metrics(ranked, positives, ks),
            })
    return mark_inert(rows)


# --------------------------------------------------------------------- context arm

def load_evidence_findings(image: str) -> list[dict]:
    """Committed scan findings for one image. See `src.dataset.evidence`."""
    return evidence.load_findings(image)


def reconstructable(scenarios: list) -> list:
    """Scenarios whose image has committed scan evidence. See `src.dataset.evidence`."""
    return evidence.reconstructable(scenarios)


def sweep_context(parameters=None, scenarios=None) -> tuple[list[dict], list[dict]]:
    """
    Sweep the context thresholds and the escalation bound over reconstructable scenarios.

    Returns ``(rows, skipped)``. Each row is one (parameter, value, scenario) triple,
    scored by the same `controlled.score` and the same movable denominator the live
    Dataset B run uses, so a sweep row and a Dataset B row mean the same thing.

    ``skipped`` records every scenario left out and why, so the coverage of this arm is
    readable from the artifact without consulting the code.
    """
    parameters = tuple(parameters or CONTEXT_PARAMETERS)
    all_scenarios = scenarios if scenarios is not None else controlled.load_scenarios()
    usable = reconstructable(all_scenarios)
    usable_names = {s.name for s in usable}

    skipped = []
    for scenario in all_scenarios:
        if scenario.name not in usable_names:
            skipped.append({"scenario": scenario.name, "image": scenario.image,
                            "reason": "no committed scan evidence for this image"})
        elif scenario.is_reference:
            skipped.append({"scenario": scenario.name, "image": scenario.image,
                            "reason": "reference scenario; it is the comparison point"})
        elif scenario.runtime_actions and not scenario.is_noisy_context:
            skipped.append({"scenario": scenario.name, "image": scenario.image,
                            "reason": "runtime scenario; its independent variable is a "
                                      "Falco alert, not deployment context"})
        elif scenario.compare_to not in usable_names:
            skipped.append({"scenario": scenario.name, "image": scenario.image,
                            "reason": f"reference {scenario.compare_to!r} is not "
                                      f"reconstructable offline"})

    scored_names = {s["scenario"] for s in skipped}
    by_name = {s.name: s for s in usable}

    rows = []
    for name in parameters:
        for value in GRIDS[name]:
            thresholds = DEFAULTS.replace(**{name: value})
            cache: dict[str, dict] = {}
            for scenario in usable:
                if scenario.name in scored_names:
                    continue
                findings = load_evidence_findings(scenario.image)
                reference = by_name[scenario.compare_to]
                _ = findings
                for side in (reference, scenario):
                    if side.name not in cache:
                        cache[side.name] = evidence.scenario_decisions(
                            side, thresholds=thresholds)
                kev = {f.get("cve_id") for f in findings if f.get("kev_status")}
                result = controlled.score(cache[reference.name], cache[scenario.name],
                                          scenario, kev_cves=kev)
                # Direction counts, not just agreement. A scenario expecting
                # "unchanged" scores an escalation and a de-escalation identically as
                # `wrong_direction`, and they are not remotely equivalent: withholding
                # a de-escalation is conservative, applying one that is not warranted is
                # the failure this method claims to prevent.
                escalated = sum(1 for e in result["per_cve"]
                                if e["direction"] == controlled.UP)
                de_escalated = sum(1 for e in result["per_cve"]
                                   if e["direction"] == controlled.DOWN)
                rows.append({
                    "arm": "context",
                    "parameter": name,
                    "value": value,
                    "is_default": value == default_of(name),
                    "expected_to_move_on_this_arm": True,
                    "scenario": scenario.name,
                    "image": scenario.image,
                    "noisy_context": scenario.is_noisy_context,
                    "expected_direction": result["expected_direction"],
                    "findings_compared": result["findings_compared"],
                    "movable": result["movable"],
                    "moved_as_expected": result["moved_as_expected"],
                    "escalated": escalated,
                    "de_escalated": de_escalated,
                    "wrong_direction": result["wrong_direction"],
                    "unchanged": result["unchanged"],
                    "movable_agreement_rate": result["movable_agreement_rate"],
                })
    return mark_inert(rows), skipped


# ------------------------------------------------------------------------ analysis

# The fields that decide whether two sweep rows are the same result. Deliberately the
# reported outcomes, not the inputs: a parameter is inert when changing it changes
# nothing a reader would see.
SIGNATURE_FIELDS = ("actionable", "recall", "moved_as_expected", "wrong_direction",
                    "unchanged", "movable")


def mark_inert(rows: list[dict]) -> list[dict]:
    """
    Flag every row of a parameter whose whole sweep produced identical results.

    An inert parameter is the one outcome a sensitivity analysis must never report as
    support: a flat curve means the corpus cannot discriminate between the values, not
    that the chosen value is a good one.
    """
    by_parameter: dict[str, set] = {}
    for row in rows:
        signature = tuple(row.get(f) for f in SIGNATURE_FIELDS) + (row.get("scenario"),)
        by_parameter.setdefault(row["parameter"], set()).add(signature)
    for row in rows:
        row["parameter_inert_on_this_arm"] = len(by_parameter[row["parameter"]]) <= 1
    return rows


def inert_parameters(rows: list[dict]) -> list[str]:
    """Parameters the sweep could not discriminate at all, in sweep order."""
    seen, out = set(), []
    for row in rows:
        name = row["parameter"]
        if name not in seen and row.get("parameter_inert_on_this_arm"):
            seen.add(name)
            out.append(name)
    return out


def chosen_rows(rows: list[dict]) -> list[dict]:
    """Rows at the shipped default — the operating point under justification."""
    return [r for r in rows if r["is_default"]]


# ----------------------------------------------------------------------- helpers

def unit_of(record: dict) -> str:
    """
    The evaluation unit: one CVE at one snapshot date.

    Delegates to the baselines' own `unit_id_for` so a sweep row and a main-comparison
    row are keyed identically; two definitions of "unit" would silently misalign the
    positives set against the flagged set.
    """
    return unit_id_for(record, record["cve_id"])


def truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")
