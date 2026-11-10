"""
The offline evidence corpus must not quietly become a second, looser pipeline.

Why this is tested rather than trusted
--------------------------------------
`src.dataset.evidence` re-runs the decision engine over committed scan output so that
experiments are reproducible without a cluster. That is only sound while the
reconstruction matches the pipeline it stands in for. Three ways it could stop matching,
each of which would silently change a published number:

1. **Alert filtering.** The pipeline treats an alert as evidence about an image only when
   Falco resolved the container image and it matches. A reconstruction that kept
   unresolved alerts would attribute one container's behaviour to another's findings.
2. **Attribution.** Escalation requires the alert's implicated package to be one the
   finding affects. A reconstruction that attributed image-wide would reproduce exactly
   the defect issue #17 was opened about.
3. **Missing evidence.** An image with no committed scan must raise, not return an empty
   finding list — zero findings scored would be reported as "no effect" when the truth is
   "not measured".

The counterfactual mode exists for issue #25's design comparison and is tested separately
precisely because it is *not* the shipped behaviour.
"""

import json

import pytest

from src.dataset import evidence


# EPSS 0.02 sits between epss_attend (0.01) and epss_act (0.10), which with HIGH
# severity classifies as HIGH - the one tier the runtime rule is allowed to lift.
# A higher EPSS would start the finding at CRITICAL and the test would pass without
# the rule ever firing.
def finding(cve_id, epss=0.02, cvss=8.0, severity="HIGH", kev=False,
            packages=("openssl",), rationale=""):
    return {"cve_id": cve_id, "epss_score": epss, "cvss_score": cvss,
            "cvss_severity": severity, "kev_status": kev,
            "affected_packages": list(packages), "decision_rationale": rationale}


def alert(priority="Critical", rule="Drop and execute new binary in container",
          process="mount", exepath="/usr/bin/mount", image="nginx:1.21"):
    return {"priority": priority, "rule": rule, "process": process,
            "exepath": exepath, "image": image}


def write_alerts(tmp_path, alerts):
    path = tmp_path / "falco_alerts.json"
    path.write_text(json.dumps({"alerts": alerts}), encoding="utf-8")
    return path


class TestMissingEvidenceIsAnError:

    def test_an_image_without_a_committed_scan_raises(self):
        with pytest.raises(FileNotFoundError) as excinfo:
            evidence.load_findings("not-an-image:0.0")
        # The message has to say what to do about it, because the caller is an
        # experiment that would otherwise report a measured zero.
        assert "cannot be reconstructed offline" in str(excinfo.value)

    def test_available_images_deduplicates_the_generic_copy(self):
        # experiments/evidence/ holds triage_run.json alongside the per-image files, and
        # it is a byte-identical copy of one of them. Counting files reports five images
        # where four were scanned - the inconsistency issue #26 asks us to resolve.
        images = evidence.available_images()
        assert len(images) == len(set(images))
        assert "nginx:1.21" in images


class TestAlertFilteringMatchesThePipeline:

    def test_unresolved_alerts_are_excluded_by_default(self, tmp_path):
        path = write_alerts(tmp_path, [alert(image=""), alert(image="nginx:1.21")])
        kept = evidence.load_alerts("nginx:1.21", path=path)
        assert len(kept) == 1
        assert kept[0]["image"] == "nginx:1.21"

    def test_unresolved_alerts_are_returned_only_when_asked_for(self, tmp_path):
        path = write_alerts(tmp_path, [alert(image=""), alert(image="nginx:1.21")])
        kept = evidence.load_alerts("nginx:1.21", include_unresolved=True, path=path)
        assert len(kept) == 2

    def test_an_unrelated_image_contributes_nothing(self, tmp_path):
        path = write_alerts(tmp_path, [alert(image="postgres:14")])
        assert evidence.load_alerts("nginx:1.21", path=path) == []


class TestRuntimeAttributionIsPerFinding:

    def test_an_attributed_critical_alert_escalates_only_the_finding_it_implicates(self):
        findings = [finding("CVE-MATCH", packages=("util-linux",)),
                    finding("CVE-OTHER", packages=("libssl1.1",))]
        provider = evidence.runtime_provider([alert()])
        decisions = evidence.decisions_under(findings, runtime=provider)
        assert decisions["CVE-MATCH"] == "CRITICAL"
        assert decisions["CVE-OTHER"] == "HIGH"

    def test_image_wide_mode_escalates_the_unrelated_finding_too(self):
        # The design we rejected. Asserted here so the comparison in issue #25 is
        # measuring a real difference rather than a misconfigured flag.
        findings = [finding("CVE-MATCH", packages=("util-linux",)),
                    finding("CVE-OTHER", packages=("libssl1.1",))]
        provider = evidence.runtime_provider([alert()], image_wide=True)
        decisions = evidence.decisions_under(findings, runtime=provider)
        assert decisions["CVE-MATCH"] == "CRITICAL"
        assert decisions["CVE-OTHER"] == "CRITICAL"

    def test_a_below_tier_alert_never_escalates_however_well_attributed(self):
        findings = [finding("CVE-MATCH", packages=("coreutils",))]
        provider = evidence.runtime_provider(
            [alert(priority="Warning", rule="Read sensitive file untrusted",
                   process="cat", exepath="/usr/bin/cat")])
        decisions = evidence.decisions_under(findings, runtime=provider)
        assert decisions["CVE-MATCH"] == "HIGH"


class TestExploitFlagIsReadBackNotAssumed:

    def test_the_recorded_rationale_is_the_source(self):
        with_exploit = finding("CVE-A", epss=0.02, cvss=7.5, severity="HIGH",
                               rationale="public exploit code exists; decision unchanged")
        without = finding("CVE-B", epss=0.02, cvss=7.5, severity="HIGH", rationale="")
        assert evidence.had_public_exploit(with_exploit) is True
        assert evidence.had_public_exploit(without) is False

    def test_disabling_the_component_is_not_the_same_as_erasing_the_evidence(self):
        record = finding("CVE-A", epss=0.02, cvss=7.5, severity="HIGH",
                         rationale="public exploit code exists")
        on = evidence.decisions_under([record], enable_exploit=True)
        off = evidence.decisions_under([record], enable_exploit=False)
        # The flag changes the decision; the committed artifact is untouched either way.
        assert on["CVE-A"] != off["CVE-A"]
        assert evidence.had_public_exploit(record) is True


class TestPackageNames:

    def test_versions_are_stripped_because_identity_is_the_name(self):
        findings = [finding("CVE-A", packages=("libssl1.1@1.1.1n-0+deb11u3 -> 1.1.1w",))]
        assert evidence.package_names(findings) == ["libssl1.1"]

    def test_names_are_deduplicated_across_findings(self):
        findings = [finding("CVE-A", packages=("openssl",)),
                    finding("CVE-B", packages=("openssl", "zlib1g"))]
        assert evidence.package_names(findings) == ["openssl", "zlib1g"]


class TestOnePriorityPerCve:

    def test_the_highest_priority_wins_when_a_cve_spans_packages(self):
        # Trivy reports one row per affected package. Scenario comparison is per CVE, so
        # the engine keeps the most severe - a lower row must not overwrite it.
        findings = [finding("CVE-DUP", epss=0.9, cvss=9.8, severity="CRITICAL",
                            packages=("openssl",)),
                    finding("CVE-DUP", epss=0.0, cvss=2.0, severity="LOW",
                            packages=("zlib1g",))]
        decisions = evidence.decisions_under(findings)
        assert decisions["CVE-DUP"] == "CRITICAL"
