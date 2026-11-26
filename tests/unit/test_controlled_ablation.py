"""
The controlled ablation must not repeat the aggregation mistake it was written to fix.

Why this is tested rather than trusted
--------------------------------------
Two failure modes, both of which produce a confident-looking table:

**Aggregating across opposite expectations.** `moved_as_expected` counts agreement with a
scenario's pre-registered direction. In a scenario whose expectation is *unchanged*, it
counts findings that did **not** move. Summing that column across the matrix therefore
produces "the runtime component moved 560 findings" when the component moved none. The
first version of this module did exactly that, and the number looked entirely plausible.

**Restating the bound as optimal.** The committed sweep separates two outcomes across four
bounds: +1, +2 and unbounded are identical. No experiment over those four values can
prefer one of the three, and the conclusion is computed from the data here so that the
claim cannot drift back into the prose.

The reconstructed arm additionally pins the property the paper states about context: it
*re-ranks* the actionable set rather than enlarging it.
"""

import pytest

from src.dataset import controlled
from src.evaluation import controlled_ablation as CA


def scored(scenario, expected, directions):
    """A scored-scenario record with the per-CVE directions spelled out."""
    return {
        "scenario": scenario,
        "expected_direction": expected,
        "findings_compared": len(directions),
        "movable": len(directions),
        "moved_as_expected": sum(1 for d in directions if d == expected),
        "wrong_direction": 0,
        "per_cve": [{"direction": d} for d in directions],
    }


class TestMovementCounting:

    def test_an_unchanged_scenario_contributes_no_movements(self):
        # The exact inversion the module exists to prevent: 3 findings agreeing with an
        # "unchanged" expectation is 3 agreements and 0 movements.
        result = scored("runtime-unattributable", controlled.SAME,
                        [controlled.SAME] * 3)
        counted = CA.count_movements(result)
        assert result["moved_as_expected"] == 3
        assert counted["moved"] == 0
        assert counted["unchanged"] == 3

    def test_escalations_and_de_escalations_are_counted_separately(self):
        result = scored("mixed", controlled.UP,
                        [controlled.UP, controlled.UP, controlled.DOWN,
                         controlled.SAME])
        counted = CA.count_movements(result)
        assert counted["escalated"] == 2
        assert counted["de_escalated"] == 1
        assert counted["moved"] == 3

    def test_the_observed_view_never_sums_across_expectations(self):
        rows = CA.observed_components()
        scenario_rows = [r for r in rows if r["component"] != "bound"]
        # Every scenario keeps its own row with its own expectation; nothing is pooled.
        assert len({r["scenario"] for r in scenario_rows}) == len(scenario_rows)
        assert all(r["expected_direction"] in controlled.DIRECTIONS
                   for r in scenario_rows)


class TestBoundConclusion:

    def test_it_refuses_to_claim_an_optimum_when_bounds_tie(self):
        conclusion = CA.bound_conclusion()
        assert conclusion["establishes_an_optimum"] is False
        assert "NOT that it is optimal" in conclusion["statement"]

    def test_the_tied_bounds_are_named(self):
        conclusion = CA.bound_conclusion()
        tied = [group for group in conclusion["indistinguishable_groups"]
                if set(group) >= {1, 2}]
        assert tied, "the committed sweep ties +1 and +2; the conclusion must say so"

    def test_it_counts_escalations_rather_than_agreements(self):
        # De-escalation is deliberately unbounded, so including it would add 130
        # movements no bound ever touches and hide the difference the bound makes.
        movements = CA.bound_conclusion()["movements_by_bound"]
        assert movements[0] < movements[1], (
            "a zero bound must suppress escalations; if it does not, the conclusion is "
            "being computed over a quantity the bound cannot affect")

    def test_it_would_claim_an_optimum_if_the_data_supported_one(self):
        sweep = {level: [scored("s", controlled.UP, [controlled.UP] * n)]
                 for level, n in ((0, 1), (1, 2), (2, 3), (-1, 4))}
        conclusion = CA.bound_conclusion(sweep=sweep)
        assert conclusion["establishes_an_optimum"] is True
        assert conclusion["indistinguishable_groups"] == []


class TestReconstructedAblation:

    def test_removing_context_changes_decisions(self):
        # The row the Dataset A ablation could not produce: on a corpus with a cluster,
        # the context component demonstrably moves findings.
        rows, _ = CA.reconstructed_components()
        exposed = [r for r in rows if r["scenario"] == "exposed-nodeport"]
        minus_context = next(r for r in exposed if r["variant"] == "minus-context")
        assert minus_context["findings_changed_vs_full"] > 0

    def test_context_re_ranks_rather_than_enlarging_the_actionable_set(self):
        # The paper's claim, as a test. Context promotes HIGH to CRITICAL and demotes
        # CRITICAL to HIGH; neither changes how much work the queue represents.
        rows, _ = CA.reconstructed_components()
        exposed = [r for r in rows if r["scenario"] == "exposed-nodeport"]
        full = next(r for r in exposed if r["variant"] == "full")
        without = next(r for r in exposed if r["variant"] == "minus-context")
        assert full["actionable"] == without["actionable"]
        assert full["tier_critical"] != without["tier_critical"]

    def test_every_scenario_is_either_scored_or_reported(self):
        # Once every Dataset B decision file was committed, all scenarios became
        # reconstructable and nothing is skipped. The property that matters is not that
        # something is skipped -- an earlier version asserted that, which was a fact about
        # the old data -- but that nothing is lost silently.
        from src.dataset import controlled
        rows, skipped = CA.reconstructed_components()
        scored = {r["scenario"] for r in rows}
        reported = {s["scenario"] for s in skipped}
        assert scored.isdisjoint(reported)
        assert scored | reported == {s.name for s in controlled.load_scenarios()}
        assert all(s["reason"] for s in skipped)

    def test_the_committed_decision_files_are_the_source(self):
        # 635 findings on nginx:1.21 is the November scan the live run scored; the
        # September per-image evidence had 493. Pinned so the offline arm and the
        # Dataset B results cannot drift onto different corpora again.
        rows, _ = CA.reconstructed_components()
        baseline = next(r for r in rows
                        if r["scenario"] == "baseline" and r["variant"] == "full")
        assert baseline["findings"] == 635
