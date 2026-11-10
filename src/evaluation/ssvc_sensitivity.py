"""
How much of official SSVC's result is our assumptions — issue #20.

The problem being answered
--------------------------
Official SSVC scores 0% actionable and 0% recall on the historical corpus. Reported
without qualification that reads as a finding about SSVC. It is not. The Deployer tree
needs four decision points and our data supplies one of them faithfully:

* **Exploitation** — derived honestly from KEV and public-exploit evidence.
* **System Exposure** — derivable only when a cluster is attached. Dataset A has none, so
  it is *assumed* for every record.
* **Automatable** — *approximated* by public-exploit availability, which correlates with
  SSVC's question (can an attacker reliably automate the first four kill-chain steps?)
  but is not the same claim.
* **Human Impact** — depends on what the affected system does for the organisation. No
  CVE feed contains it. *Assumed*.

Three of four inputs are therefore ours rather than the data's, and the 0% may be
entirely an artefact of how we set them. This module varies them and reports the range,
so the paper can state what the comparison does and does not show.

What a result here means
------------------------
If the actionable rate stays at zero across every reasonable setting, the zero is robust
and can be reported as a property of applying SSVC to CVE-level data. If it moves, the
zero was our assumption and the comparison has to be reported as such. Either way the
sweep is the evidence; neither conclusion should be asserted ahead of it.

**This sweep cannot make the comparison fair.** It bounds the effect of the assumptions,
which is a different and more modest claim. A like-for-like comparison with SSVC needs
asset criticality, which is an organisational input no public dataset carries.
"""

from src.baselines import ACTIONABLE, unit_id_for
from src.baselines.official_ssvc import EXPOSURE, HUMAN_IMPACT, OfficialSSVC
from src.evaluation import metrics as M

# The shipped setting, which the sweep must contain so the reported figure sits inside
# its own sensitivity analysis rather than beside it.
REPORTED = {"human_impact": "medium", "default_exposure": "controlled"}

# Automatable is deliberately NOT swept. It is an approximation rather than an
# assumption, and the distinction matters: Human Impact and System Exposure are inputs we
# do not have and must pick, while Automatable is an input we substitute a correlate for.
# Varying it would measure how sensitive the tree is to our proxy, which is a different
# question from the one issue #20 asks and would mix two sources of error in one table.
# It is reported as an approximation by `OfficialSSVC.provenance()` and in the paper.


def sweep(records: list[dict], label_field: str,
          human_impacts=HUMAN_IMPACT, exposures=EXPOSURE) -> list[dict]:
    """
    Official SSVC under every combination of the two assumed inputs.

    Returns one row per combination with the actionable count, workload reduction and
    recall, and a flag marking the setting the paper reports.
    """
    units = [unit_id_for(r, r["cve_id"]) for r in records]
    population = set(units)
    positives = {u for u, r in zip(units, records)
                 if str(r.get(label_field)).strip().lower() in ("true", "1", "yes")}

    rows = []
    for impact in human_impacts:
        for exposure in exposures:
            method = OfficialSSVC(human_impact=impact, default_exposure=exposure)
            decisions = method.run(records)
            flagged = {d.unit_id for d in decisions if d.decision == ACTIONABLE}
            rows.append({
                "human_impact": impact,
                "default_exposure": exposure,
                "is_reported_setting": (impact == REPORTED["human_impact"]
                                        and exposure == REPORTED["default_exposure"]),
                **M.classification_metrics(flagged, positives, population),
                # Prefixed: provenance() reports under the same names as the sweep's own
                # columns, and merging it unprefixed replaced the swept value with a
                # sentence about it -- every row's human_impact read "ASSUMED 'low' ...".
                **{f"provenance_{k}": v for k, v in method.provenance().items()},
            })
    return rows


def interpretation(rows: list[dict]) -> dict:
    """
    What the sweep licenses the paper to say, computed rather than written.

    The claim at stake is "0% actionable is not evidence that SSVC is ineffective". That
    is supportable in two different ways and the data decides which: either some setting
    does produce actionable findings, in which case the zero is plainly an artefact of
    our inputs; or none does, in which case the zero is robust but is still a statement
    about applying the tree to data that cannot supply its inputs.
    """
    actionable = [r["actionable"] for r in rows]
    recalls = [r["recall"] for r in rows if r["recall"] is not None]
    reported = next((r for r in rows if r["is_reported_setting"]), None)
    movers = [r for r in rows if r["actionable"] > 0]

    if movers:
        statement = (
            f"{len(movers)} of {len(rows)} assumption settings produce actionable "
            f"findings, up to {max(actionable):,}. The 0% reported at the shipped "
            f"setting is therefore a consequence of the assumed inputs and must not be "
            f"presented as a measurement of official SSVC.")
    else:
        statement = (
            f"No assumption setting out of {len(rows)} produces a single actionable "
            f"finding. The 0% is robust to every reasonable alternative we can supply, "
            f"but it remains a statement about applying the Deployer tree to CVE-level "
            f"data that cannot supply three of its four inputs — not evidence that the "
            f"framework is ineffective.")

    return {
        "settings": len(rows),
        "settings_with_any_actionable": len(movers),
        "actionable_min": min(actionable),
        "actionable_max": max(actionable),
        "recall_min": min(recalls) if recalls else None,
        "recall_max": max(recalls) if recalls else None,
        "reported_setting_actionable": reported["actionable"] if reported else None,
        "zero_is_robust_to_assumptions": not movers,
        "statement": statement,
    }
