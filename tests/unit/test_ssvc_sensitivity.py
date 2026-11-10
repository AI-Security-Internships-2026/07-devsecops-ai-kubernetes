"""
The SSVC comparison must not let our assumptions pass as a finding about SSVC.

Why this is tested rather than trusted
--------------------------------------
Official SSVC scores 0% actionable on the historical corpus, and that number was reported
without the qualification it needs. The Deployer tree takes four decision points and our
data supplies one of them faithfully: Exploitation. System Exposure is assumed because
Dataset A has no cluster, Human Impact is assumed because no CVE feed carries asset
criticality, and Automatable is approximated by public-exploit availability.

So the question is whether the zero is a property of the tree or of our inputs, and the
tests here pin the machinery that answers it:

* the sweep must contain the setting the paper reports, or the reported figure is being
  quoted from outside its own sensitivity analysis;
* the interpretation must be computed from the rows, not written in prose, and it must be
  capable of reaching either conclusion;
* merging the baseline's provenance into a row must not overwrite the swept value — the
  first version replaced every row's `human_impact` with a sentence about human impact,
  and the table still rendered.
"""

import pytest

from src.baselines.official_ssvc import EXPOSURE, HUMAN_IMPACT
from src.evaluation import ssvc_sensitivity as SS


def record(cve_id, epss=0.5, kev=False, exploit=False, label=False):
    return {"cve_id": cve_id, "snapshot_date": "2026-01-01", "epss_score": epss,
            "cvss_score": 9.0, "cvss_severity": "CRITICAL",
            "kev_at_snapshot": kev, "public_exploit_at_snapshot": exploit,
            "eligible": True, "later_kev_90d": label}


@pytest.fixture
def records():
    return [record("CVE-A", kev=True, exploit=True, label=True),
            record("CVE-B", exploit=True, label=True),
            record("CVE-C"),
            record("CVE-D", epss=0.001)]


class TestSweepShape:

    def test_it_covers_every_combination_of_the_assumed_inputs(self, records):
        rows = SS.sweep(records, "later_kev_90d")
        assert len(rows) == len(HUMAN_IMPACT) * len(EXPOSURE)
        combinations = {(r["human_impact"], r["default_exposure"]) for r in rows}
        assert len(combinations) == len(rows)

    def test_the_reported_setting_is_inside_the_sweep(self, records):
        rows = SS.sweep(records, "later_kev_90d")
        reported = [r for r in rows if r["is_reported_setting"]]
        assert len(reported) == 1
        assert reported[0]["human_impact"] == SS.REPORTED["human_impact"]
        assert reported[0]["default_exposure"] == SS.REPORTED["default_exposure"]

    def test_provenance_does_not_overwrite_the_swept_values(self, records):
        rows = SS.sweep(records, "later_kev_90d")
        for row in rows:
            assert row["human_impact"] in HUMAN_IMPACT
            assert row["default_exposure"] in EXPOSURE
            assert "provenance_human_impact" in row
            assert "ASSUMED" in row["provenance_human_impact"]

    def test_automatable_is_not_swept(self):
        # Deliberate, and documented in the module: Automatable is an approximation
        # rather than an assumption, and sweeping it would mix two sources of error in
        # one table. If it is ever added, this test should be deleted on purpose.
        assert not hasattr(SS, "AUTOMATABLE_PROXIES")


class TestInterpretationIsComputed:

    def test_it_reports_the_assumptions_as_the_cause_when_any_setting_acts(self):
        rows = [{"actionable": 0, "recall": 0.0, "is_reported_setting": True},
                {"actionable": 120, "recall": 0.5, "is_reported_setting": False}]
        result = SS.interpretation(rows)
        assert result["zero_is_robust_to_assumptions"] is False
        assert "consequence of the assumed inputs" in result["statement"]
        assert "must not be presented as a measurement" in result["statement"]

    def test_it_reports_a_robust_zero_without_vindicating_the_comparison(self):
        rows = [{"actionable": 0, "recall": 0.0, "is_reported_setting": True},
                {"actionable": 0, "recall": 0.0, "is_reported_setting": False}]
        result = SS.interpretation(rows)
        assert result["zero_is_robust_to_assumptions"] is True
        # Even a robust zero is a statement about the data, not about the framework.
        assert "not evidence that the framework is ineffective" in result["statement"]

    def test_it_carries_the_range_so_a_reader_can_judge_the_spread(self):
        rows = [{"actionable": 0, "recall": 0.0, "is_reported_setting": True},
                {"actionable": 500, "recall": 0.62, "is_reported_setting": False}]
        result = SS.interpretation(rows)
        assert result["actionable_min"] == 0
        assert result["actionable_max"] == 500
        assert result["recall_max"] == pytest.approx(0.62)
        assert result["reported_setting_actionable"] == 0


class TestTheAssumptionActuallyMatters:

    def test_a_higher_human_impact_can_make_findings_actionable(self, records):
        # The substantive check: if no setting ever moved anything, the sweep would be
        # machinery with nothing to measure and the reported zero would mean something
        # quite different.
        rows = SS.sweep(records, "later_kev_90d")
        assert any(r["actionable"] > 0 for r in rows), (
            "the Deployer table must act somewhere in the assumption space, or this "
            "comparison cannot be interpreted at all")

    def test_the_lowest_assumptions_never_act(self, records):
        lowest = [r for r in SS.sweep(records, "later_kev_90d")
                  if r["human_impact"] == "low" and r["default_exposure"] == "small"]
        assert lowest and all(r["actionable"] == 0 for r in lowest)
