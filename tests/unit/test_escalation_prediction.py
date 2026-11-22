"""
The escalation prediction and the label verification must be independent of the code
they test.

Why this is tested rather than trusted
--------------------------------------
Two scripts produce the ground truth for issue #25's end-to-end evaluation, and each is
only worth having if it cannot simply agree with the implementation:

* `predict_runtime_escalations.py` names, before the run, exactly which findings a
  correct system must escalate. It uses **exact package-name equality**, not the
  attributor's fuzzy matching, so an escalation outside the set exposes an attribution
  the rule did not name.
* `verify_attribution_labels.py` confirms each label by asking the distribution who owns
  the binary **Falco recorded**, not a path written in the label -- so the check cannot
  be satisfied by editing a label to match what was observed.
"""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def finding(cve, priority, *packages):
    return {"cve_id": cve, "priority": priority,
            "affected_packages": [f"{p}@1.0 -> 1.1" for p in packages]}


class TestPrediction:

    @pytest.fixture
    def predict(self):
        return load("predict_runtime_escalations").predict

    def test_only_high_findings_in_an_implicated_package_are_predicted(self, predict):
        ref = {"findings": [finding("CVE-1", "HIGH", "curl"),
                            finding("CVE-2", "MEDIUM", "curl"),
                            finding("CVE-3", "HIGH", "zlib1g"),
                            finding("CVE-4", "CRITICAL", "curl")]}
        assert predict(ref, {"curl"})["predicted_escalations"] == ["CVE-1"]

    def test_membership_is_exact_not_fuzzy(self, predict):
        # The attributor would match `perl` to `perl-base`. The prediction must not:
        # it names the package the rule implicates, and nothing near it.
        ref = {"findings": [finding("CVE-1", "HIGH", "perl-base"),
                            finding("CVE-2", "HIGH", "perl-modules-5.32")]}
        assert predict(ref, {"perl-base"})["predicted_escalations"] == ["CVE-1"]

    def test_a_cve_split_across_packages_is_judged_at_its_highest_priority(self, predict):
        ref = {"findings": [finding("CVE-1", "MEDIUM", "libcurl4"),
                            finding("CVE-1", "HIGH", "curl")]}
        assert predict(ref, {"curl"})["predicted_escalations"] == ["CVE-1"]

    def test_shared_library_findings_are_named_separately(self, predict):
        ref = {"findings": [finding("CVE-LIB", "HIGH", "libcurl4"),
                            finding("CVE-BIN", "HIGH", "curl")]}
        result = predict(ref, {"curl"})
        assert result["predicted_escalations"] == ["CVE-BIN"]
        assert result["shared_library_findings_predicted_not_to_move"] == ["CVE-LIB"]


class TestLabelVerification:

    @pytest.fixture
    def verifier(self):
        return load("verify_attribution_labels")

    def label(self, expected, process="curl", image="nginx:1.21"):
        return {"signature": {"rule": "Write below binary dir", "process": process,
                              "exepath": "/usr/bin/WRONG-ON-PURPOSE", "image": image},
                "expected_package": expected}

    def alert(self, process="curl", exepath="/usr/bin/curl",
              image="docker.io/library/nginx:1.21"):
        return {"rule": "Write below binary dir", "process": process,
                "exepath": exepath, "image": image, "source": "x/y.json"}

    def test_the_recorded_exepath_is_checked_not_the_label_s(self, verifier,
                                                              monkeypatch):
        checked = []

        def fake_owners(image, path):
            checked.append(path)
            return ["curl"], "curl: /usr/bin/curl", 0

        monkeypatch.setattr(verifier, "owners", fake_owners)
        verifier.verify([self.label("curl")], [self.alert()])
        assert checked == ["/usr/bin/curl"]
        assert "WRONG-ON-PURPOSE" not in checked[0]

    def test_images_are_matched_after_normalisation(self, verifier, monkeypatch):
        monkeypatch.setattr(verifier, "owners",
                            lambda i, p: (["curl"], "curl: /usr/bin/curl", 0))
        result = verifier.verify([self.label("curl")], [self.alert()])[0]
        assert result["alerts_in_evidence"] == 1

    def test_a_contradicting_distribution_answer_is_reported(self, verifier,
                                                              monkeypatch):
        monkeypatch.setattr(verifier, "owners",
                            lambda i, p: (["libcurl4"], "libcurl4: /usr/bin/curl", 0))
        result = verifier.verify([self.label("curl")], [self.alert()])[0]
        assert result["confirmed"] is False
        assert result["status"] == "CONTRADICTED"

    def test_a_null_label_is_confirmed_only_when_no_package_owns_the_path(
            self, verifier, monkeypatch):
        monkeypatch.setattr(verifier, "owners",
                            lambda i, p: ([], "dpkg-query: no path found", 1))
        result = verifier.verify([self.label(None, process="kcavp-dropped")],
                                 [self.alert(process="kcavp-dropped",
                                             exepath="/tmp/kcavp-dropped")])[0]
        assert result["confirmed"] is True

    def test_a_label_with_no_matching_alert_is_not_counted(self, verifier):
        result = verifier.verify([self.label("curl", process="openssl")],
                                 [self.alert()])[0]
        assert result["status"] == "not observed"
        assert result["confirmed"] is None
