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
        # The context arm and the committed Dataset B bound sweep now read the same
        # decision files, so they must agree on the pattern: +1, +2 and unbounded
        # identical, 0 different.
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

    def test_no_value_in_any_grid_de_escalates_where_that_would_be_unsafe(self):
        """
        The safety property, across the whole parameter range rather than at the default.

        Stated as "nothing is de-escalated" rather than "nothing moves the wrong way",
        and the distinction is the point. `wrong_direction` scores an escalation and a
        de-escalation identically against an "unchanged" expectation, and they are not
        equivalent: withholding a de-escalation is conservative, applying one that is not
        warranted files a live finding as deferrable.

        The noisy-context scenarios do record escalations against an "unchanged"
        expectation — five findings per scenario, because the internal-only reference is
        itself de-escalating and a scenario with no usable context simply does not
        inherit that. The pre-registered expectation was too strong, which is recorded as
        a result rather than corrected after the fact.
        """
        rows, _ = TS.sweep_context()
        unsafe = [r for r in rows
                  if r["expected_direction"] != "de-escalate" and r["de_escalated"]]
        assert unsafe == []

    def test_the_ordinary_scenarios_still_never_move_a_finding_the_wrong_way(self):
        rows, _ = TS.sweep_context()
        ordinary = [r for r in rows if not r["noisy_context"]]
        assert ordinary, "the ordinary context scenarios must still be scored"
        assert sum(r["wrong_direction"] for r in ordinary) == 0

    def test_the_combined_context_case_does_not_compound(self):
        # Issue #24's C4 cell. Exposure and privilege each escalate; together they must
        # escalate the SAME findings, not more - compounding is what the bound exists
        # to prevent, and it would show up here as a larger count.
        rows, _ = TS.sweep_context(parameters=("max_escalation_levels",))
        at_default = {r["scenario"]: r["escalated"] for r in rows if r["is_default"]}
        assert at_default["exposed-privileged"] == at_default["exposed-nodeport"]
        assert at_default["exposed-privileged"] == at_default["privileged-internal"]

    def test_stale_metadata_makes_the_method_follow_the_metadata(self):
        # Same pod as exposed-nodeport, told it is internal. It must not escalate: an
        # escalation here would mean exposure is not what drives the rule.
        rows, _ = TS.sweep_context(parameters=("max_escalation_levels",))
        at_default = {r["scenario"]: r for r in rows if r["is_default"]}
        assert at_default["context-stale-exposure"]["escalated"] == 0
        assert at_default["exposed-nodeport"]["escalated"] > 0
