"""
Component ablation on the controlled corpus — issue #23.

Why the historical ablation could not answer this
-------------------------------------------------
`component_ablation.csv` is computed on Dataset A, which is CVE-level records with no
cluster and no runtime evidence attached. Removing the context, runtime or bound
components there changes nothing **by construction**: the rules they govern never fire,
so every variant produces the same 177,731 actionable findings. Three of the six rows in
that table are therefore not measurements of those components at all, and reading them as
"context contributes nothing" inverts their meaning.

That is not a defect in the ablation, it is the wrong corpus for three of the components.
This module runs the same leave-one-out on a corpus where they can move.

Two views, because they answer different questions
--------------------------------------------------
**Observed** reads the committed Dataset B artifacts — the live cluster run and its bound
sweep. It reports what each component did when the experiment was actually executed.
It is authoritative about what happened and silent about anything not run.

**Reconstructed** re-scores each scenario's committed decision file -- the findings, the
context and the Falco alerts the live run recorded -- with each component switched off. It
is a true leave-one-out: identical findings, identical context, one component removed. It
answers counterfactuals the observed run cannot ("what would these findings have looked
like with no context at all?"). Because a re-score at the shipped thresholds reproduces
the live decisions exactly (checked by `build_dataset_b.py bound-sweep` before it writes),
a delta here is attributable to the removed component and to nothing else.

The runtime row on Dataset B is empty, and says why
---------------------------------------------------
Under Falco's default ruleset no Dataset B scenario produces an alert that is at once
critical-tier and attributable to a package carrying a HIGH finding, so removing the
runtime component changes nothing there. That is a statement about the evidence the
default ruleset produces, not about the component: the runtime component's effect is
measured in `experiments/runtime-escalation/`, where it is exercised deliberately. See
`src.evaluation.runtime_attribution` for the decomposition.
"""

import json

from src import config
from src.dataset import controlled, evidence

DATASET_B_DIR = config.ROOT / "experiments" / "dataset-b"
RESULTS_PATH = DATASET_B_DIR / "results.json"
BOUND_SWEEP_DIR = DATASET_B_DIR / "bound-sweep"

# Bound values the committed sweep covers, in the order they should be read: the
# restrictive end first, so a reader meets the value that changes something before the
# three that do not.
BOUND_FILES = {0: "results-levels-0.json", 1: "results-levels-1.json",
               2: "results-levels-2.json", -1: "results-levels--1.json"}

# Leave-one-out variants. `full` is first so every delta is read against it.
VARIANTS = {
    "full": {},
    "minus-exploit": {"enable_exploit": False},
    "minus-context": {"drop_context": True},
    "minus-runtime": {"drop_runtime": True},
    "minus-bound": {"bound": -1},
}


# ------------------------------------------------------------------- observed

def load_results(path=None) -> list[dict]:
    """The committed Dataset B scored results."""
    source = path or RESULTS_PATH
    if not source.exists():
        raise FileNotFoundError(f"no committed Dataset B results at {source}")
    return json.loads(source.read_text(encoding="utf-8")).get("results", [])


def load_bound_sweep() -> dict:
    """Committed bound-sweep results keyed by the bound they were scored under."""
    out = {}
    for level, filename in BOUND_FILES.items():
        path = BOUND_SWEEP_DIR / filename
        if path.exists():
            out[level] = json.loads(path.read_text(encoding="utf-8")).get("results", [])
    return out


def count_movements(result: dict) -> dict:
    """
    Findings whose priority actually changed in one scored scenario.

    Counted from `per_cve` rather than read off `moved_as_expected`, and this matters.
    `moved_as_expected` counts agreement with the pre-registered direction, so in a
    scenario whose expectation is *unchanged* it counts findings that did **not** move.
    Summing that column across scenarios with opposite expectations produces a total that
    reads as "the component moved 560 findings" when the truth is that it moved none —
    the kind of aggregate that is worse than no number at all.
    """
    escalated = de_escalated = unchanged = 0
    for entry in result.get("per_cve", []):
        direction = entry.get("direction")
        if direction == controlled.UP:
            escalated += 1
        elif direction == controlled.DOWN:
            de_escalated += 1
        else:
            unchanged += 1
    return {"escalated": escalated, "de_escalated": de_escalated,
            "unchanged": unchanged, "moved": escalated + de_escalated}


def observed_components(results=None, sweep=None) -> list[dict]:
    """
    What each component did in the committed cluster run, scenario by scenario.

    Reported per scenario, not per component: a scenario's independent variable is either
    deployment shape or a Falco alert, and the expectations differ in direction, so there
    is no aggregate over them that means anything. The component each scenario exercises
    is named in its own column instead.
    """
    results = results if results is not None else load_results()
    sweep = sweep if sweep is not None else load_bound_sweep()

    runtime_names = {"runtime-attributable", "runtime-unattributable",
                     "runtime-unattributable-critical"}
    rows = []
    for result in results:
        moved = count_movements(result)
        rows.append({
            "view": "observed",
            "component": ("runtime" if result["scenario"] in runtime_names
                          else "context"),
            "scenario": result["scenario"],
            "expected_direction": result["expected_direction"],
            "findings_compared": result["findings_compared"],
            "movable": result["movable"],
            "escalated": moved["escalated"],
            "de_escalated": moved["de_escalated"],
            "moved": moved["moved"],
            "wrong_direction": result["wrong_direction"],
            "agrees_with_expectation": result["moved_as_expected"],
        })

    # The bound is the one component the committed artifacts ablate directly.
    reference = None
    for level in (1, 0, 2, -1):
        if level not in sweep:
            continue
        totals = {"escalated": 0, "de_escalated": 0, "moved": 0, "wrong_direction": 0}
        for result in sweep[level]:
            moved = count_movements(result)
            totals["escalated"] += moved["escalated"]
            totals["de_escalated"] += moved["de_escalated"]
            totals["moved"] += moved["moved"]
            totals["wrong_direction"] += result["wrong_direction"]
        if level == 1:
            reference = totals["escalated"]
        rows.append({
            "view": "observed",
            "component": "bound",
            "scenario": f"all scenarios, max_escalation_levels={level}",
            "expected_direction": "n/a",
            "escalated": totals["escalated"],
            "de_escalated": totals["de_escalated"],
            "moved": totals["moved"],
            "wrong_direction": totals["wrong_direction"],
            "escalations_vs_default": (None if reference is None
                                       else totals["escalated"] - reference),
            "note": ("the shipped value" if level == 1 else
                     "unbounded" if level == -1 else ""),
        })
    # Put the bound rows back in reading order: restrictive first.
    bound_order = {"0": 0, "1": 1, "2": 2, "-1": 3}
    rows.sort(key=lambda r: (r["component"] != "bound",
                             bound_order.get(r["scenario"].rsplit("=", 1)[-1], 0)
                             if r["component"] == "bound" else 0))
    return [r for r in rows if r["component"] != "bound"] + \
           [r for r in rows if r["component"] == "bound"]


def bound_conclusion(sweep=None) -> dict:
    """
    What the bound sweep does and does not establish.

    Written as a computed result rather than a sentence in the paper, because the claim
    it refutes — that one level is the experimentally optimal bound — is easy to restate
    by accident. If +1, +2 and unbounded are identical on this corpus, no experiment here
    can prefer one over the others, and this function says so from the data.
    """
    sweep = sweep if sweep is not None else load_bound_sweep()
    # Escalations, not agreements: the bound clamps upward movement only, so that is the
    # quantity it can change. De-escalation is unbounded by design and including it would
    # dilute the comparison with 130 movements no bound ever touches.
    movements = {level: sum(count_movements(r)["escalated"] for r in rs)
                 for level, rs in sweep.items()}
    distinct = {}
    for level, total in movements.items():
        distinct.setdefault(total, []).append(level)
    indistinguishable = sorted(
        (sorted(levels) for levels in distinct.values() if len(levels) > 1),
        key=len, reverse=True)
    return {
        "movements_by_bound": movements,
        "distinct_outcomes": len(distinct),
        "indistinguishable_groups": indistinguishable,
        "smallest_bound_permitting_every_movement": (
            min((lvl for lvl, total in movements.items()
                 if lvl >= 0 and total == max(movements.values())), default=None)),
        "establishes_an_optimum": len(distinct) == len(movements),
        "statement": (
            "The sweep separates {n} distinct outcomes across {m} bounds. Bounds "
            "{groups} are indistinguishable on this corpus, so the experiment "
            "establishes that the shipped bound is costless, NOT that it is optimal."
        ).format(n=len(distinct), m=len(movements),
                 groups=" and ".join(str(g) for g in indistinguishable) or "none"),
    }


# -------------------------------------------------------------- reconstructed

def reconstructed_components(scenarios=None) -> tuple[list[dict], list[dict]]:
    """
    True leave-one-out on committed scan evidence, in the pre-registered contexts.

    Each variant is scored against `full` on the same findings in the same context, so a
    delta is attributable to the removed component and to nothing else. The comparison is
    priority-by-priority rather than through the agreement rate, because the question
    here is "what did this component change?", not "did it change things the expected
    way" — the second is what the scenario scoring already answers.
    """
    all_scenarios = (scenarios if scenarios is not None
                     else controlled.load_scenarios())
    usable = evidence.reconstructable(all_scenarios)
    skipped = [{"scenario": s.name, "image": s.image,
                "reason": "no committed scan evidence for this image"}
               for s in all_scenarios if s not in usable]

    rows = []
    for scenario in usable:
        # The scenario's committed decision file where there is one: its own findings,
        # the context it recorded and its own Falco alerts, which the live run used.
        report = evidence.decision_report(scenario)
        if report is not None:
            findings = report.get("findings") or []
            context = report.get("context")
            alerts = report.get("runtime_alerts") or []
        else:
            findings = evidence.load_findings(scenario.image)
            context = scenario.injected_context()
            alerts = evidence.load_alerts(scenario.image) if scenario.runtime_actions \
                else []
        baseline = None
        for variant, options in VARIANTS.items():
            decisions = evidence.decisions_under(
                findings,
                context=None if options.get("drop_context") else context,
                thresholds=(None if "bound" not in options else
                            _bounded(options["bound"])),
                runtime=(None if options.get("drop_runtime") or not alerts
                         else evidence.runtime_provider(alerts)),
                enable_exploit=options.get("enable_exploit", True), mode=None)
            if variant == "full":
                baseline = decisions
                changed = 0
            else:
                changed = sum(1 for cve in baseline if baseline[cve] != decisions[cve])
            tiers = {t: sum(1 for p in decisions.values() if p == t)
                     for t in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
            rows.append({
                "view": "reconstructed",
                "scenario": scenario.name,
                "image": scenario.image,
                "variant": variant,
                "findings": len(decisions),
                "findings_changed_vs_full": changed,
                # Act + Attend. Reported beside the per-tier counts because the two move
                # independently: context promotes HIGH to CRITICAL without changing the
                # size of the actionable set, which is the "re-ranks rather than
                # enlarges" property stated in the paper and is only visible if both
                # numbers are present.
                "actionable": tiers["CRITICAL"] + tiers["HIGH"],
                **{f"tier_{t.lower()}": n for t, n in tiers.items()},
            })
    return rows, skipped


def _bounded(levels: int):
    from src.triage.thresholds import DEFAULTS
    return DEFAULTS.replace(max_escalation_levels=levels)


def summarise() -> dict:
    """Both views plus the bound conclusion, for one artifact."""
    reconstructed, skipped = reconstructed_components()
    return {
        "observed": observed_components(),
        "bound_conclusion": bound_conclusion(),
        "reconstructed": reconstructed,
        "reconstructed_skipped": skipped,
    }
