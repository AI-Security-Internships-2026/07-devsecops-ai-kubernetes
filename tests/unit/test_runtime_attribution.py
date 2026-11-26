"""
The runtime analysis must measure observed evidence, and say exactly what it shows.

Why this is tested rather than trusted
--------------------------------------
Issue #25's results now come from live captures: every runtime scenario's decision file
records the alerts that reached the engine and the findings they were scored against. The
analysis reads those, and four properties keep it honest:

* **Labels are verified by evidence, not by assertion.** A label counts as verified only
  if the verification file -- `dpkg -S` run inside the image on the binary Falco recorded
  -- confirms it. The YAML carries no such claim, so editing it cannot verify anything.
* **The three escalation conditions are reported separately**, and the blocking one is
  named. "The alert was only Warning" stood in for all three for too long.
* **The image-wide comparison uses only observed alerts.** No evidence is borrowed from
  another container, and scenarios without a critical-tier alert are excluded, because
  there the two designs cannot differ and any movement is a context effect.
* **The published figures are pinned**, so a change to the analysis that moves a number
  in the paper fails here first.
"""

import json

import pytest

from src.evaluation import runtime_attribution as RA


def record(alerts, findings, decisions, reference, scenario="s", experiment="x"):
    return {"experiment": experiment, "ruleset": "test", "scenario": scenario,
            "expected_direction": "escalate", "image": "nginx:1.21",
            "context": {"available": True, "deployed": True, "exposed": False,
                        "privileged": False},
            "alerts": alerts, "findings": findings, "decisions": decisions,
            "reference_decisions": reference, "reference": "ref"}


def finding(cve, package, epss=0.06, severity="HIGH", priority="HIGH"):
    return {"cve_id": cve, "epss_score": epss, "cvss_score": 8.0,
            "cvss_severity": severity, "kev_status": False,
            "affected_packages": [f"{package}@1 -> 2"], "decision_rationale": "",
            "priority": priority}


def alert(priority="Error", process="curl", exepath="/usr/bin/curl",
          rule="Create files below dev"):
    return {"priority": priority, "process": process, "exepath": exepath,
            "rule": rule, "image": "docker.io/library/nginx:1.21", "file": "",
            "cmdline": process}


class TestLabelsAreVerifiedByEvidence:

    def test_every_committed_label_is_confirmed_inside_the_image(self):
        status = RA.verification_status(RA.load_labels())
        assert status["labels"] > 0
        assert status["publishable"] is True, (
            "a label is no longer confirmed by the verification file; re-run "
            "scripts/verify_attribution_labels.py")

    def test_a_label_without_a_verification_entry_is_not_verified(self, tmp_path):
        missing = tmp_path / "none.json"
        labels = RA.load_labels(verification=missing)
        assert labels and not any(label["verified"] for label in labels)
        assert {label["verification_status"] for label in labels} == {"not run"}

    def test_the_yaml_cannot_declare_itself_verified(self, tmp_path):
        yaml_path = tmp_path / "labels.yaml"
        yaml_path.write_text(
            "labels:\n  - signature: {rule: r, process: p, image: nginx:1.21}\n"
            "    expected_package: x\n    verified: true\n", encoding="utf-8")
        labels = RA.load_labels(path=yaml_path, verification=tmp_path / "none.json")
        assert labels[0]["verified"] is False

    def test_images_match_after_normalisation(self):
        labels = [{"signature": {"rule": "R", "process": "curl", "image": "nginx:1.21"}}]
        found = RA.label_for({"rule": "R", "process": "curl",
                              "image": "docker.io/library/nginx:1.21"}, labels)
        assert found is labels[0]


class TestPreconditions:

    def test_all_three_holding_is_named(self):
        r = record([alert()], [finding("CVE-1", "curl")],
                   {"CVE-1": "CRITICAL"}, {"CVE-1": "HIGH"})
        pre = RA.escalation_preconditions(r)
        assert pre["findings_meeting_all_three_conditions"] == 1
        assert pre["blocking_condition"].startswith("none")

    def test_a_below_tier_alert_is_named_as_the_block(self):
        r = record([alert(priority="Warning")], [finding("CVE-1", "curl")],
                   {"CVE-1": "HIGH"}, {"CVE-1": "HIGH"})
        assert RA.escalation_preconditions(r)["blocking_condition"] == \
            "no alert reached the critical tier"

    def test_an_unattributable_critical_alert_is_named_as_the_block(self):
        r = record([alert(priority="Critical", process="kcavp-dropped",
                          exepath="/tmp/kcavp-dropped")],
                   [finding("CVE-1", "curl")], {"CVE-1": "HIGH"}, {"CVE-1": "HIGH"})
        assert "not attributable" in RA.escalation_preconditions(r)["blocking_condition"]

    def test_the_third_condition_is_named_when_it_alone_fails(self):
        r = record([alert(process="touch", exepath="/bin/touch")],
                   [finding("CVE-1", "coreutils", priority="LOW", epss=0.0,
                            severity="LOW")],
                   {"CVE-1": "LOW"}, {"CVE-1": "LOW"})
        assert "sat at HIGH" in RA.escalation_preconditions(r)["blocking_condition"]

    def test_no_alert_at_all_is_distinguished_from_a_quiet_alert(self):
        r = record([], [finding("CVE-1", "curl")], {"CVE-1": "HIGH"}, {"CVE-1": "HIGH"})
        assert RA.escalation_preconditions(r)["blocking_condition"] == \
            "no alert reached the engine"


class TestDesignComparison:

    def test_image_wide_escalates_findings_package_level_correctly_leaves(self):
        findings = [finding("CVE-CURL", "curl"), finding("CVE-ZLIB", "zlib1g")]
        r = record([alert()], findings,
                   {"CVE-CURL": "CRITICAL", "CVE-ZLIB": "HIGH"},
                   {"CVE-CURL": "HIGH", "CVE-ZLIB": "HIGH"})
        cmp = RA.design_comparison(r)
        assert cmp["package_level_escalations"] == 1
        assert cmp["package_level_unsupported"] == 0
        assert cmp["image_wide_escalations"] == 2
        assert cmp["image_wide_unsupported"] == 1
        assert cmp["escalations_avoided_by_package_level"] == 1


class TestAccuracy:

    def test_unlabelled_cases_are_excluded_from_the_rates(self):
        cases = [{"labelled": True, "expected_package": "curl",
                  "attributed_package": "curl", "ambiguous": False,
                  "label_verified": True, "case": "binary"},
                 {"labelled": False, "expected_package": None,
                  "attributed_package": None, "ambiguous": False,
                  "label_verified": False, "case": None}]
        result = RA.accuracy(cases)
        assert result["cases"] == 1
        assert result["unlabelled_cases"] == 1

    def test_a_wrong_package_counts_against_both_rates(self):
        cases = [{"labelled": True, "expected_package": "libcurl4",
                  "attributed_package": "curl", "ambiguous": False,
                  "label_verified": True, "case": "binary"}]
        result = RA.accuracy(cases)
        assert result["false_attributions"] == 1
        assert result["missed_attributions"] == 1

    def test_ambiguity_is_counted_rather_than_resolved_silently(self):
        cases = [{"labelled": True, "expected_package": "mount",
                  "attributed_package": "mount", "ambiguous": True,
                  "label_verified": True, "case": "binary"}]
        assert RA.accuracy(cases)["ambiguity_rate"] == 1.0


@pytest.fixture(scope="module")
def summary():
    return RA.summarise()


class TestThePublishedResults:
    """Pinned so that a change to the analysis cannot silently move a paper number."""

    def test_the_escalation_scenario_meets_all_three_conditions_for_19(self, summary):
        pre = {p["scenario"]: p for p in summary["preconditions"]}
        assert pre["runtime-error-high"]["findings_meeting_all_three_conditions"] == 19

    def test_live_escalations_match_the_pre_registered_prediction(self, summary):
        from src import config
        pred = set(json.loads((config.ROOT / "experiments" / "runtime-escalation" /
                               "predicted_escalations.json").read_text("utf-8"))
                   ["predicted_escalations"])
        results = json.loads((config.ROOT / "experiments" / "runtime-escalation" /
                              "results.json").read_text("utf-8"))["results"]
        high = next(r for r in results if r["scenario"] == "runtime-error-high")
        escalated = {e["cve_id"] for e in high["per_cve"]
                     if e["direction"] == "escalate"}
        assert escalated == pred

    def test_package_level_makes_no_unsupported_escalation(self, summary):
        assert all(c["package_level_unsupported"] == 0
                   for c in summary["design_comparison"])

    def test_scenarios_without_a_critical_alert_are_excluded_and_named(self, summary):
        excluded = {e["scenario"] for e in summary["design_comparison_excluded"]}
        compared = {c["scenario"] for c in summary["design_comparison"]}
        assert "context-conflicting-absence" in excluded
        assert excluded.isdisjoint(compared)

    def test_the_unattributable_critical_alert_is_declined(self, summary):
        cmp = {c["scenario"]: c for c in summary["design_comparison"]}
        assert cmp["runtime-unattributable-critical"]["package_level_escalations"] == 0
        assert cmp["runtime-unattributable-critical"]["image_wide_escalations"] > 0

    def test_no_attribution_was_false(self, summary):
        assert summary["accuracy"]["false_attributions"] == 0
        assert summary["accuracy"]["labels_verified"] is True
