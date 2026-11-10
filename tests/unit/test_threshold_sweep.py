"""
The threshold sweep has to sweep K-CAVP, and has to admit when it cannot.

Why this is tested rather than trusted
--------------------------------------
The sweep this module replaces was registered as experiment 6D — the sensitivity analysis
that justifies K-CAVP's chosen thresholds — while varying the EPSS-only *baseline's*
threshold. Nothing in the code said so, and nothing in the output revealed it: the table
looked exactly like a sensitivity analysis. A reviewer caught it by reading the script.

So the properties pinned here are the ones whose failure would be invisible again:

* the sweep varies the method's own parameters, and every one of them,
* the shipped default appears inside its own sweep rather than beside it,
* a parameter that produced the same result at every value is reported as **flat**, and
  flatness is decided by the results rather than asserted from a table of expectations,
* a scenario that could not be reconstructed is reported, not dropped.

The last one matters most. An arm that silently skipped four of its seven scenarios would
report a clean result over a third of the experiment.
"""

import pytest

from src.evaluation import threshold_sweep as TS
from src.triage.thresholds import DEFAULTS


class TestTheGridCoversTheMethod:

    def test_every_sweepable_threshold_has_a_grid(self):
        # Anything in Thresholds that a sweep could vary must be in GRIDS, so adding a
        # threshold without a grid fails here rather than silently going unjustified.
        sweepable = set(DEFAULTS.as_dict()) - {"cvss_high"}
        assert sweepable == set(TS.GRIDS)

    def test_cvss_high_is_excluded_because_the_specification_fixes_it(self):
        # CVSS 7.0 is the "High" boundary in the CVSS v3.1 specification, not a tuned
        # parameter. Sweeping it would present a standards definition as a choice.
        assert "cvss_high" not in TS.GRIDS

    def test_every_grid_contains_the_shipped_default(self):
        defaults = DEFAULTS.as_dict()
        for name, grid in TS.GRIDS.items():
            assert defaults[name] in grid, (
                f"{name} default {defaults[name]} is outside its own sweep, so the "
                f"operating point would have to be quoted from elsewhere")

    def test_every_parameter_declares_where_it_is_expected_to_move(self):
        assert set(TS.ARM) == set(TS.GRIDS)
        assert set(TS.ARM.values()) <= {"historical", "context", "both"}


class TestFlatnessIsMeasured:

    def rows(self, values):
        return [{"parameter": "p", "actionable": v, "recall": None,
                 "moved_as_expected": None, "wrong_direction": None,
                 "unchanged": None, "movable": None, "scenario": None}
                for v in values]

    def test_a_parameter_with_one_outcome_is_flat(self):
        marked = TS.mark_inert(self.rows([10, 10, 10]))
        assert all(r["parameter_inert_on_this_arm"] for r in marked)
        assert TS.inert_parameters(marked) == ["p"]

    def test_a_parameter_with_two_outcomes_is_not_flat(self):
        marked = TS.mark_inert(self.rows([10, 10, 11]))
        assert not any(r["parameter_inert_on_this_arm"] for r in marked)
        assert TS.inert_parameters(marked) == []

    def test_flatness_ignores_the_declared_expectation(self):
        # The whole point: ARM says where we expect movement, the data says where there
        # was movement, and the second must be able to contradict the first.
        marked = TS.mark_inert(self.rows([10, 11]))
        assert marked[0]["parameter_inert_on_this_arm"] is False


class TestContextArmCoverage:

    def test_it_reports_every_scenario_it_did_not_score(self):
        rows, skipped = TS.sweep_context(parameters=("max_escalation_levels",))
        scored = {r["scenario"] for r in rows}
        reported = {s["scenario"] for s in skipped}
        from src.dataset import controlled
        assert scored | reported == {s.name for s in controlled.load_scenarios()}

    def test_every_skip_carries_a_reason(self):
        _, skipped = TS.sweep_context(parameters=("max_escalation_levels",))
        assert skipped, "the committed corpus does not cover every scenario"
        assert all(s["reason"] for s in skipped)

    def test_runtime_scenarios_are_excluded_from_the_context_arm(self):
        rows, skipped = TS.sweep_context(parameters=("max_escalation_levels",))
        reasons = {s["scenario"]: s["reason"] for s in skipped}
        assert "Falco alert" in reasons["runtime-attributable"]
        assert "runtime-attributable" not in {r["scenario"] for r in rows}


class TestTheBoundReproducesTheLiveFinding:

    def test_one_two_and_unbounded_are_indistinguishable(self):
        # Independent corroboration of the Dataset B bound sweep, on a different scan of
        # the same image. The counts differ (493 findings here, 560 there); the pattern
        # must not.
        rows, _ = TS.sweep_context(parameters=("max_escalation_levels",))
        by_value = {}
        for row in rows:
            by_value.setdefault(row["value"], set()).add(row["moved_as_expected"])
        assert by_value[1] == by_value[2] == by_value[-1]
        assert by_value[0] != by_value[1]


class TestTheContextThresholdsActuallyMove:

    def test_escalation_threshold_is_monotone_in_the_right_direction(self):
        # A lower bar must permit at least as many escalations as a higher one. If this
        # ever inverts, the rule has stopped meaning what the paper says it means.
        rows, _ = TS.sweep_context(parameters=("epss_context_escalate",))
        by_value = {}
        for row in rows:
            if row["scenario"] == "exposed-nodeport":
                by_value[row["value"]] = row["moved_as_expected"]
        ordered = [by_value[v] for v in sorted(by_value)]
        assert ordered == sorted(ordered, reverse=True)

    def test_no_value_in_any_grid_moves_a_finding_the_wrong_way(self):
        # The bounded-refinement safety property, across the whole parameter range
        # rather than only at the shipped defaults.
        rows, _ = TS.sweep_context()
        assert sum(r["wrong_direction"] for r in rows) == 0
