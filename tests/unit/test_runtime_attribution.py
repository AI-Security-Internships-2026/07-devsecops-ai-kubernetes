"""
The runtime analysis must report an absence of evidence as an absence of evidence.

Why this is tested rather than trusted
--------------------------------------
The committed Falco capture escalates nothing, and that zero has been explained too
loosely more than once. Escalation requires three conditions together — a critical-tier
alert, attributable to a package the finding affects, on a finding sitting at HIGH — and
naming only the first of them makes a conjunction sound like a single fixable problem.
`escalation_preconditions` reports all three, and the tests below pin each one as the
cause in isolation, because a decomposition that collapses to one answer is no better
than the loose sentence it replaced.

Two further properties are pinned:

**Provisional labels must be visibly provisional.** The expected package ownership in
`runtime_attribution_labels.yaml` is asserted from packaging conventions and has not yet
been checked inside the images. An accuracy figure computed from unverified labels is
provisional, and the artifact has to say so rather than leave a reader to assume
otherwise.

**Unlabelled cases must not be scored.** Scoring a case whose expected answer is unknown
would treat "no label was written" as "this should not have been attributed", which
silently rewards the attributor for declining.
"""

import pytest

from src.evaluation import runtime_attribution as RA


def alert(priority="Critical", rule="Drop and execute new binary in container",
          process="mount", exepath="/usr/bin/mount", image="nginx:1.21"):
    return {"priority": priority, "rule": rule, "process": process,
            "exepath": exepath, "image": image}


class TestLabelHygiene:

    def test_every_label_records_how_it_could_be_checked(self):
        for label in RA.load_labels():
            assert label.get("basis"), "a label without a basis is an assertion"
            assert label.get("verify"), (
                "a label that cannot be independently checked is not ground truth")

    def test_verification_status_is_reported_honestly(self):
        status = RA.verification_status(RA.load_labels())
        assert status["labels"] > 0
        # Not an assertion that they are unverified forever - an assertion that the
        # flag tracks reality. Flipping a label to verified must flip this too.
        assert status["publishable"] == (status["unverified"] == 0)

    def test_an_unresolved_image_expects_no_attribution(self):
        # An alert Falco could not tie to a container is not evidence about any image's
        # findings. The conservative expectation is the only safe one.
        for label in RA.load_labels():
            if not (label.get("signature") or {}).get("image"):
                assert label["expected_package"] is None


class TestEscalationPreconditions:

    def test_all_three_conditions_are_reported_separately(self):
        pre = RA.escalation_preconditions("nginx:1.21")
        for key in ("alerts_critical_tier", "alerts_attributable",
                    "alerts_critical_and_attributable", "findings_at_high"):
            assert key in pre

    def test_the_committed_capture_is_blocked_by_the_alert_tier(self):
        # The shipped filter leaves one Warning-level alert on this image, so the
        # critical-tier condition is the one that fails. Pinned because the reported
        # cause has drifted before.
        pre = RA.escalation_preconditions("nginx:1.21")
        assert pre["findings_meeting_all_three_conditions"] == 0
        assert pre["blocking_condition"] == "no alert reached the critical tier"

    def test_high_findings_exist_so_the_block_is_not_the_absence_of_targets(self):
        # Worth asserting: "nothing escalated" would be unremarkable if there were
        # nothing escalatable. There are 79.
        assert RA.escalation_preconditions("nginx:1.21")["findings_at_high"] > 0

    def test_a_critical_alert_with_no_package_link_names_that_as_the_cause(self):
        critical = [alert()]
        attributable = []
        cause = RA._blocking_condition(critical, attributable, [], {"CVE-1"}, set())
        assert cause == "no alert implicated any package these findings affect"

    def test_no_critical_alert_names_the_tier_as_the_cause(self):
        assert RA._blocking_condition([], [alert()], [], {"CVE-1"}, set()) == \
            "no alert reached the critical tier"

    def test_an_escalatable_case_reports_no_blocker(self):
        assert RA._blocking_condition([alert()], [alert()], [alert()],
                                      {"CVE-1"}, {"CVE-1"}).startswith("none")


class TestDesignComparison:

    def test_package_level_escalates_far_fewer_findings_than_image_wide(self):
        comparison = RA.design_comparison("nginx:1.21")
        assert comparison["image_wide_escalations"] > \
            comparison["package_level_escalations"]

    def test_the_avoided_escalations_are_unsupported_by_the_evidence(self):
        # "Unsupported" is a claim about the evidential link only: the alert implicates
        # no package the finding affects. It is not a claim that the CVE is harmless.
        comparison = RA.design_comparison("nginx:1.21")
        assert comparison["image_wide_unsupported_by_evidence"] == \
            comparison["escalations_avoided_by_package_level"]

    def test_the_counterfactual_is_declared_in_the_result(self):
        comparison = RA.design_comparison("nginx:1.21", include_unresolved=True)
        assert comparison["counterfactual"] is True
        assert "no container image" in comparison["counterfactual_note"]

    def test_without_the_counterfactual_neither_design_escalates(self):
        # Restricting to resolved alerts leaves only a Warning, so the comparison has
        # nothing to say - which is exactly why the counterfactual exists.
        comparison = RA.design_comparison("nginx:1.21", include_unresolved=False)
        assert comparison["image_wide_escalations"] == 0
        assert comparison["package_level_escalations"] == 0


class TestAccuracy:

    def test_unlabelled_cases_are_excluded_from_the_rates(self):
        cases = [
            {"labelled": True, "expected_package": "coreutils",
             "attributed_package": "coreutils", "ambiguous": False,
             "label_verified": True},
            {"labelled": False, "expected_package": None,
             "attributed_package": None, "ambiguous": False,
             "label_verified": False},
        ]
        result = RA.accuracy(cases)
        assert result["cases"] == 1
        assert result["unlabelled_cases"] == 1

    def test_ambiguity_is_counted_rather_than_resolved_silently(self):
        cases = [{"labelled": True, "expected_package": "mount",
                  "attributed_package": "mount", "ambiguous": True,
                  "label_verified": False}]
        result = RA.accuracy(cases)
        assert result["ambiguous_attributions"] == 1
        assert result["ambiguity_rate"] == 1.0

    def test_unverified_labels_make_the_result_provisional(self):
        cases = [{"labelled": True, "expected_package": "coreutils",
                  "attributed_package": "coreutils", "ambiguous": False,
                  "label_verified": False}]
        assert RA.accuracy(cases)["labels_verified"] is False

    def test_attributing_to_the_wrong_package_counts_against_both_rates(self):
        cases = [{"labelled": True, "expected_package": "busybox",
                  "attributed_package": "coreutils", "ambiguous": False,
                  "label_verified": True}]
        result = RA.accuracy(cases)
        assert result["false_attributions"] == 1
        assert result["missed_attributions"] == 1
