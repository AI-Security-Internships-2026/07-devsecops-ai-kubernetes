"""
The escalation-bound sweep must regenerate from committed files, and check itself.

Why this is tested rather than trusted
--------------------------------------
Experiment 6B -- the bound swept over 0, +1, +2 and unbounded -- was produced in October
by an unrecorded ad-hoc run. Its four result files were committed; nothing that could
rebuild them was. `build_dataset_b.py bound-sweep` now regenerates them offline from the
per-scenario decision files, which record the context and Falco alerts the engine used.

A re-score is only evidence about the bound if it is a faithful reconstruction of the run
it re-scores. So the generator first re-scores at the shipped bound and compares with the
live decisions, and refuses to write anything on any disagreement. These tests pin both
halves: it writes when the reconstruction is faithful, and it refuses when it is not.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from src.dataset import evidence

ROOT = Path(__file__).resolve().parents[2]

SCENARIOS = """
scenarios:
  - name: ref
    image: demo:1
    compare_to: ref
    description: reference
    expect: unchanged
    deployed: true
    exposed: false
    privileged: false
    rationale: neutral reference
  - name: exposed
    image: demo:1
    compare_to: ref
    description: exposed
    expect: escalate
    deployed: true
    exposed: true
    exposure_type: NodePort
    privileged: false
    rationale: exposure should escalate eligible HIGH findings
"""

# EPSS 0.06 with HIGH severity classifies as HIGH and clears epss_context_escalate (0.05),
# so exposure lifts it to CRITICAL -- the movement the bound governs.
FINDINGS = [
    {"cve_id": "CVE-ESC", "epss_score": 0.06, "cvss_score": 8.0,
     "cvss_severity": "HIGH", "kev_status": False, "affected_packages": ["openssl"],
     "decision_rationale": ""},
    {"cve_id": "CVE-LOW", "epss_score": 0.001, "cvss_score": 3.0,
     "cvss_severity": "LOW", "kev_status": False, "affected_packages": ["zlib1g"],
     "decision_rationale": ""},
]

CONTEXTS = {
    "ref": {"available": True, "deployed": True, "exposed": False, "privileged": False},
    "exposed": {"available": True, "deployed": True, "exposed": True,
                "exposure_type": "NodePort", "privileged": False},
}


def load_harness():
    spec = importlib.util.spec_from_file_location(
        "build_dataset_b", ROOT / "scripts" / "build_dataset_b.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_decisions(directory: Path, tamper: bool = False) -> None:
    """Decision files whose recorded priorities are what the live engine produced."""
    directory.mkdir(parents=True, exist_ok=True)
    for name, context in CONTEXTS.items():
        live = evidence.decisions_under(FINDINGS, context=context, mode=None)
        findings = [{**f, "priority": live[f["cve_id"]]} for f in FINDINGS]
        if tamper and name == "exposed":
            findings[0]["priority"] = "LOW"          # a decision no re-score reproduces
        (directory / f"{name}.json").write_text(json.dumps({
            "findings": findings, "context": context,
            "context_source": "discovered"}), encoding="utf-8")


@pytest.fixture
def harness(tmp_path):
    module = load_harness()
    scenarios = tmp_path / "scenarios.yaml"
    scenarios.write_text(SCENARIOS, encoding="utf-8")
    module.configure(str(scenarios), str(tmp_path / "out"))
    return module


class TestBoundSweep:

    def test_it_writes_one_result_file_per_bound(self, harness):
        write_decisions(harness.DECISIONS_DIR)
        assert harness.cmd_bound_sweep(None) == 0
        written = sorted(p.name for p in harness.BOUND_SWEEP_DIR.glob("*.json"))
        assert written == sorted(f"results-levels-{n}.json"
                                 for n in harness.BOUND_LEVELS)

    def test_a_zero_bound_suppresses_the_escalation(self, harness):
        write_decisions(harness.DECISIONS_DIR)
        harness.cmd_bound_sweep(None)

        def escalated(level):
            data = json.loads((harness.BOUND_SWEEP_DIR /
                               f"results-levels-{level}.json").read_text("utf-8"))
            return sum(1 for r in data["results"] for e in r["per_cve"]
                       if e["direction"] == "escalate")

        assert escalated(1) == 1
        assert escalated(0) == 0

    def test_each_file_says_how_it_was_produced(self, harness):
        write_decisions(harness.DECISIONS_DIR)
        harness.cmd_bound_sweep(None)
        data = json.loads((harness.BOUND_SWEEP_DIR / "results-levels-1.json")
                          .read_text("utf-8"))
        assert "bound-sweep" in data["generated_by"]
        assert data["max_escalation_levels"] == 1

    def test_it_refuses_when_the_reconstruction_is_unfaithful(self, harness, capsys):
        write_decisions(harness.DECISIONS_DIR, tamper=True)
        assert harness.cmd_bound_sweep(None) == 1
        assert "REFUSING TO WRITE" in capsys.readouterr().out
        assert not harness.BOUND_SWEEP_DIR.exists() or \
            not list(harness.BOUND_SWEEP_DIR.glob("*.json"))

    def test_a_decision_file_without_recorded_context_is_rejected(self, harness):
        harness.DECISIONS_DIR.mkdir(parents=True)
        for name in CONTEXTS:
            (harness.DECISIONS_DIR / f"{name}.json").write_text(
                json.dumps({"findings": FINDINGS}), encoding="utf-8")
        with pytest.raises(ValueError, match="predates context recording"):
            harness.cmd_bound_sweep(None)
