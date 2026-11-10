"""
The specification artifact must be derived, and must notice when the code moves.

Why this is tested rather than trusted
--------------------------------------
Issue #19 asks for confirmation that the manuscript's equations, pseudocode, decision
table and flowchart match the implementation, and for a reproducible artifact that
establishes it. The hazard in any such artifact is that it becomes a second copy of the
rules: a second copy stays plausible while the first changes, and the drift is invisible
precisely because the document still reads correctly.

`scripts/export_spec.py` avoids that by running the engine over a boundary grid and
recording what came back. These tests pin the two properties that make it worth having:

* the grid sits **on** each threshold and on both sides of it, so an operator written
  `>` where the specification says `>=` changes a row rather than nothing;
* `--check` actually fails when behaviour changes. An artifact that cannot fail is
  decoration.
"""

import importlib.util
from pathlib import Path

import pytest

from src.triage.thresholds import DEFAULTS, PROVENANCE

ROOT = Path(__file__).resolve().parents[2]


def load_module():
    spec = importlib.util.spec_from_file_location(
        "export_spec", ROOT / "scripts" / "export_spec.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def export():
    return load_module()


@pytest.fixture(scope="module")
def spec(export):
    return export.build()


class TestTheGridSitsOnTheThresholds:

    @pytest.mark.parametrize("threshold", ["epss_act", "epss_attend",
                                           "epss_context_escalate",
                                           "epss_context_deescalate"])
    def test_each_epss_threshold_is_a_grid_point(self, export, threshold):
        assert getattr(DEFAULTS, threshold) in export.EPSS_GRID

    @pytest.mark.parametrize("threshold", ["epss_act", "epss_attend",
                                           "epss_context_escalate",
                                           "epss_context_deescalate"])
    def test_each_epss_threshold_has_a_point_just_below_it(self, export, threshold):
        value = getattr(DEFAULTS, threshold)
        below = [v for v in export.EPSS_GRID if v < value]
        assert below, f"nothing below {threshold}={value}"
        # Close enough that only a boundary error separates them.
        assert value - max(below) < 0.002

    def test_the_cvss_boundary_is_a_grid_point(self, export):
        assert DEFAULTS.cvss_high in export.CVSS_GRID
        assert any(v < DEFAULTS.cvss_high for v in export.CVSS_GRID)


class TestTheSpecDescribesTheImplementation:

    def test_the_threshold_count_matches_provenance(self, spec):
        assert spec["threshold_count"] == len(PROVENANCE)
        assert len(spec["published_thresholds"]) + len(spec["internal_thresholds"]) \
            == len(PROVENANCE)

    def test_two_thresholds_are_published_and_four_are_ours(self, spec):
        # Pinned because the module docstring said five, two and three for a while, and
        # the arithmetic in a docstring is not checked by anything else.
        assert len(spec["published_thresholds"]) == 2
        assert len(spec["internal_thresholds"]) == 4

    def test_the_refinement_order_is_recorded(self, spec):
        assert spec["refinement_order"] == ["exploit", "context", "runtime",
                                            "aggregate bound"]

    def test_every_baseline_appears_in_table_b1(self, spec):
        from src.baselines import BASELINE_CLASSES
        names = {r["method"] for r in spec["tables"]["baselines"]}
        assert names == {cls.name for cls in BASELINE_CLASSES}

    def test_kev_epss_differs_from_epss_only_in_general(self, spec):
        # It is identical to EPSS-only *on the historical corpus*, because eligibility
        # excludes records already in KEV so the override cannot fire. On a grid that
        # includes KEV-positive records it differs, which is what makes the corpus
        # result an explanation rather than a coincidence.
        rows = {r["method"]: r for r in spec["tables"]["baselines"]}
        assert rows["kev_epss"]["flagged_on_grid"] > rows["epss_only"]["flagged_on_grid"]

    def test_the_bound_table_covers_every_pair(self, spec):
        from src.triage.thresholds import LADDER
        assert len(spec["tables"]["bound"]) == len(LADDER) ** 2

    def test_the_context_table_includes_the_conflict_rule(self, spec):
        conflicts = [r for r in spec["tables"]["context"]
                     if "conflicting signals" in r["note"]]
        assert conflicts, "the runtime-contradicts-absence rule must appear"
        assert all(r["runtime_observed"] for r in conflicts)
        assert all(not r["moved"] for r in conflicts)


class TestCheckCanFail:

    def test_it_detects_a_changed_threshold(self, export, spec):
        drifted = {**spec, "defaults": {**spec["defaults"], "epss_act": 0.42}}
        assert export.differences(spec, drifted)

    def test_it_detects_a_changed_table(self, export, spec):
        tables = {**spec["tables"], "bound": spec["tables"]["bound"][:-1]}
        assert export.differences(spec, {**spec, "tables": tables})

    def test_it_detects_a_changed_refinement_order(self, export, spec):
        reordered = {**spec, "refinement_order": ["context", "exploit", "runtime",
                                                  "aggregate bound"]}
        assert export.differences(spec, reordered)

    def test_an_unchanged_spec_reports_no_differences(self, export, spec):
        assert export.differences(spec, spec) == []


class TestTheCommittedSnapshotIsCurrent:

    def test_the_implementation_has_not_drifted(self, export, spec):
        """
        The check #19 asks for, run as a test so CI catches drift rather than a reviewer.

        If this fails, the engine's behaviour changed. Review the change, then regenerate
        with `python scripts/export_spec.py --write` and commit the diff deliberately.
        """
        import json
        snapshot_path = ROOT / "experiments" / "decision-table.json"
        assert snapshot_path.exists(), "run export_spec.py --write and commit it"
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        assert export.differences(spec, snapshot) == []
