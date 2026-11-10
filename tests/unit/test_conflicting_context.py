"""
Deployment context that is missing, contradicted, or inconsistently supplied.

Why this is tested rather than trusted
--------------------------------------
Issue #19 asks for coverage of mode-specific behaviour "especially when deployment
context is missing or contradictory", and issue #24's noisy-context experiment (6C) asks
what the method does with deliberately wrong Kubernetes metadata. Both come down to one
question: when two signals disagree, which one does the method believe, and does
believing it ever *lower* a finding that should have stayed actionable?

Three disagreements are pinned here, two of which were live defects when these tests were
written:

**The cluster says absent, the kernel says running.** `resolve_mode` already treats a
Falco alert as proof that a container is running. The de-escalation rule did not, so a
finding on a live container was filed as Track because a cluster lookup disagreed with
the kernel. An unsafe de-escalation, and the one failure mode this method claims to
prevent.

**`in_kev` supplied two ways.** `analyze` takes it as an argument; some callers also set
it on the record. The base classifier read the argument and the context rule read the
field, so a caller setting only one would get a KEV finding classified as Act and then
de-escalated by the carve-out written to stop exactly that. Every in-tree caller sets
both, which is why nothing caught it.

**Context that is absent versus context that says "nothing here".** A failed cluster
lookup must not be read as "this image runs nowhere". The first is an absence of
evidence; only the second is evidence.
"""

import pytest

from src.triage.ssvc import (MODE_CLUSTER, MODE_PRE_DEPLOYMENT, analyze,
                             apply_context)


def cve(cve_id="CVE-2026-0001", epss=0.02, cvss=8.0, severity="HIGH",
        in_kev=False, packages=("coreutils",)):
    return {"cve_id": cve_id, "epss_score": epss, "cvss_score": cvss,
            "severity": severity, "in_kev": in_kev,
            "affected_packages": list(packages)}


def runtime(priority="Critical", packages=("coreutils",), count=1):
    return {"available": True, "count": count, "max_priority": priority,
            "rules": ["Drop and execute new binary in container"],
            "alerts": [{"priority": priority, "rule": "Drop and execute new binary "
                        "in container", "packages": list(packages),
                        "process": "mount"}]}


NOT_DEPLOYED = {"available": True, "deployed": False}


class TestClusterSaysAbsentKernelSaysRunning:

    def test_runtime_evidence_blocks_the_de_escalation(self):
        priority, note = apply_context("HIGH", cve(), NOT_DEPLOYED,
                                       mode=MODE_CLUSTER, runtime_observed=True)
        assert priority == "HIGH"
        assert "conflicting signals" in note

    def test_without_runtime_evidence_the_rule_still_fires(self):
        # The fix must not disable the de-escalation it is narrowing.
        priority, note = apply_context("HIGH", cve(), NOT_DEPLOYED,
                                       mode=MODE_CLUSTER, runtime_observed=False)
        assert priority == "LOW"
        assert "not deployed" in note

    def test_an_empty_runtime_signal_is_not_evidence_of_running(self):
        # `available: True, count: 0` means Falco was reachable and saw nothing. That is
        # not proof a container ran, so the de-escalation stands.
        result = analyze(cve(), False, context=NOT_DEPLOYED,
                         runtime={"available": True, "count": 0})
        assert result["priority"] == "LOW"

    def test_end_to_end_a_live_container_is_not_filed_as_track(self):
        result = analyze(cve(), False, context=NOT_DEPLOYED, runtime=runtime())
        assert result["decision"] != "Track"
        assert any("conflicting signals" in n for n in result["notes"])

    def test_the_conflict_is_recorded_not_silently_resolved(self):
        result = analyze(cve(), False, context=NOT_DEPLOYED, runtime=runtime())
        note = " | ".join(result["notes"])
        assert "not deployed" in note and "running" in note


class TestKevSuppliedTwoWays:

    @pytest.mark.parametrize("by_argument,by_field", [(True, False), (False, True),
                                                      (True, True)])
    def test_either_route_protects_a_kev_finding(self, by_argument, by_field):
        record = cve(in_kev=by_field)
        result = analyze(record, by_argument, context=NOT_DEPLOYED,
                         mode=MODE_CLUSTER)
        assert result["priority"] == "CRITICAL"
        assert any("KEV" in n for n in result["notes"])

    def test_neither_route_leaves_the_finding_unprotected(self):
        result = analyze(cve(in_kev=False), False, context=NOT_DEPLOYED,
                         mode=MODE_CLUSTER)
        assert result["priority"] == "LOW"

    def test_the_caller_s_record_is_not_mutated(self):
        # analyze normalises onto a copy. A caller that reused the dict for a second
        # analysis must not find KEV switched on by the first.
        record = cve(in_kev=False)
        analyze(record, True, context=NOT_DEPLOYED)
        assert record["in_kev"] is False


class TestKevInPreDeploymentMode:
    """Issue #19: absence from the cluster must not suppress a KEV finding in a gate."""

    def test_a_kev_finding_stays_actionable(self):
        result = analyze(cve(in_kev=True), True, context=NOT_DEPLOYED,
                         mode=MODE_PRE_DEPLOYMENT)
        assert result["decision"] == "Act"

    @pytest.mark.parametrize("epss,cvss,severity", [(0.9, 9.8, "CRITICAL"),
                                                    (0.0, 2.0, "LOW")])
    def test_kev_dominates_whatever_the_scores_say(self, epss, cvss, severity):
        result = analyze(cve(epss=epss, cvss=cvss, severity=severity, in_kev=True),
                         True, context=NOT_DEPLOYED, mode=MODE_PRE_DEPLOYMENT)
        assert result["priority"] == "CRITICAL"

    def test_the_gate_and_the_cluster_agree_on_kev(self):
        gate = analyze(cve(in_kev=True), True, context=NOT_DEPLOYED,
                       mode=MODE_PRE_DEPLOYMENT)
        live = analyze(cve(in_kev=True), True, context=NOT_DEPLOYED,
                       mode=MODE_CLUSTER)
        assert gate["priority"] == live["priority"] == "CRITICAL"


class TestMissingContextIsNotEvidence:

    @pytest.mark.parametrize("context", [None, {}, {"available": False},
                                         {"available": False, "deployed": False}])
    def test_an_unreachable_cluster_changes_nothing(self, context):
        priority, note = apply_context("HIGH", cve(), context, mode=MODE_CLUSTER)
        assert priority == "HIGH"
        assert note is None

    def test_a_reachable_cluster_reporting_absence_does_change_things(self):
        # The distinction the previous test exists to protect: "we could not look" and
        # "we looked and it is not there" must not behave the same way.
        priority, _ = apply_context("HIGH", cve(), NOT_DEPLOYED, mode=MODE_CLUSTER)
        assert priority == "LOW"

    def test_a_context_without_a_deployed_key_does_not_de_escalate(self):
        # `deployed` absent is unknown, not False. `is False` is load-bearing here.
        priority, note = apply_context("HIGH", cve(),
                                       {"available": True, "exposed": False},
                                       mode=MODE_CLUSTER)
        assert priority == "HIGH"
        assert note is None
