"""
A noisy-context scenario must reach the live pipeline as noise.

Why this is tested rather than trusted
--------------------------------------
Issue #24's noisy-context scenarios (6C) deploy a real pod and hand the decision engine
metadata that does not describe it. The offline scorers honoured that from the start,
through `Scenario.injected_context()`. The live harness did not: `cmd_collect` invoked
`run.py pipeline <image>`, the pipeline discovered the real context from the cluster, and
the override was never consulted. A live run would have scored the actual deployment for
all three scenarios -- testing nothing -- and produced plausible numbers anyway.

So the whole path is pinned, end to end:

* the harness passes the override for exactly the scenarios that declare one;
* the CLI rejects an override it cannot parse rather than falling back to discovery,
  because a silent fallback would label a result with context it did not use;
* the pipeline's context provider returns the override without consulting the cluster;
* the decision file records that its context was overridden, so a result produced from
  fabricated metadata can never pass for one that observed the cluster.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from src import pipeline

ROOT = Path(__file__).resolve().parents[2]


def load_harness():
    spec = importlib.util.spec_from_file_location(
        "build_dataset_b", ROOT / "scripts" / "build_dataset_b.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestContextProvider:

    def test_an_override_is_returned_for_every_finding(self):
        override = {"available": True, "deployed": False}
        provider = pipeline._build_context_provider(True, "nginx:1.21",
                                                    override=override)
        assert provider({"cve_id": "CVE-A"}) == override
        assert provider({"cve_id": "CVE-B"}) == override

    def test_an_override_never_consults_the_cluster(self, monkeypatch):
        def explode(*_a, **_k):
            raise AssertionError("the cluster was consulted despite an override")

        import src.context.k8s_context as k8s
        monkeypatch.setattr(k8s, "make_context_provider", explode)
        provider = pipeline._build_context_provider(
            True, "nginx:1.21", override={"available": False})
        assert provider({}) == {"available": False}

    def test_an_override_applies_even_when_k8s_is_disabled(self):
        # --no-k8s means "do not discover", not "ignore an explicit override".
        provider = pipeline._build_context_provider(
            False, "nginx:1.21", override={"available": False})
        assert provider is not None

    def test_without_an_override_k8s_disabled_means_no_context(self):
        assert pipeline._build_context_provider(False, "nginx:1.21") is None

    def test_the_provider_holds_a_copy_not_the_caller_s_dict(self):
        override = {"available": True, "deployed": False}
        provider = pipeline._build_context_provider(True, "x", override=override)
        override["deployed"] = True
        assert provider({})["deployed"] is False

    def test_using_an_override_is_announced(self, capsys):
        pipeline._build_context_provider(True, "nginx:1.21",
                                         override={"available": False})
        assert "CONTEXT OVERRIDDEN" in capsys.readouterr().err


class TestDecisionFileRecordsTheOverride:

    def test_extra_fields_reach_the_written_file(self, tmp_path):
        from src.triage.compact import write_triage_run
        report = {"results": [], "summary": {}}
        path = write_triage_run(report, "nginx:1.21", path=tmp_path / "t.json",
                                extra={"context_source": "override (experiment harness)",
                                       "context_override": {"available": False}})
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["context_source"] == "override (experiment harness)"
        assert data["context_override"] == {"available": False}

    def test_no_extra_leaves_the_file_unchanged(self, tmp_path):
        from src.triage.compact import write_triage_run
        path = write_triage_run({"results": [], "summary": {}}, "nginx:1.21",
                                path=tmp_path / "t.json")
        assert "context_override" not in json.loads(path.read_text(encoding="utf-8"))


class TestProvenanceIsCompleteEnoughToReScore:
    """
    A decision file must carry the context and alerts the engine used.

    That is what lets the escalation-bound sweep regenerate from committed files rather
    than from an unrecorded ad-hoc run, and what lets that offline re-score be checked
    against the live decisions it is supposed to reproduce.
    """

    def test_discovered_context_is_recorded(self):
        ctx = {"available": True, "deployed": True, "exposed": True}
        out = pipeline._decision_provenance(lambda _c: ctx, None, True, None)
        assert out["context_source"] == "discovered"
        assert out["context"] == ctx

    def test_an_override_is_recorded_as_one(self):
        override = {"available": False}
        provider = pipeline._build_context_provider(True, "x", override=override)
        out = pipeline._decision_provenance(provider, None, True, override)
        assert out["context_source"] == "override (experiment harness)"
        assert out["context"] == out["context_override"] == override

    def test_no_k8s_records_no_context(self):
        out = pipeline._decision_provenance(None, None, False, None)
        assert out["context_source"] == "none" and out["context"] is None

    def test_runtime_alerts_are_recorded_with_only_the_needed_fields(self):
        def provider(_cve):
            return {}
        provider.summary = {"available": True, "count": 1, "max_priority": "Error"}
        provider.alerts = [{"rule": "Write below binary dir", "priority": "Error",
                            "process": "curl", "exepath": "/usr/bin/curl",
                            "file": "/usr/bin/kcavp-curl", "cmdline": "curl -s -o x",
                            "image": "nginx:1.21", "namespace": "dataset-b",
                            "tags": ["T1543"], "output": "full text with user ids",
                            "container": "abc123"}]
        out = pipeline._decision_provenance(None, provider, True, None)
        recorded = out["runtime_alerts"][0]
        assert set(recorded) == set(pipeline._RECORDED_ALERT_FIELDS)
        # Container ids and the full output string are deliberately left out.
        assert "output" not in recorded and "container" not in recorded
        assert out["runtime"]["max_priority"] == "Error"

    def test_an_empty_runtime_signal_is_recorded_as_empty(self):
        def provider(_cve):
            return {}
        provider.summary, provider.alerts = {"available": True, "count": 0}, []
        out = pipeline._decision_provenance(None, provider, True, None)
        assert out["runtime_alerts"] == []


class TestTheCliRefusesABadOverride:

    def run_cli(self, monkeypatch, value):
        import run as cli
        captured = {}
        monkeypatch.setattr(pipeline, "run_pipeline",
                            lambda *a, **k: captured.update(k))
        args = cli.build_parser().parse_args(
            ["pipeline", "nginx:1.21", "--context-override-json", value])
        args.func(args)
        return captured

    def test_valid_json_is_passed_through(self, monkeypatch):
        captured = self.run_cli(monkeypatch, '{"available": false}')
        assert captured["context_override"] == {"available": False}

    def test_malformed_json_stops_rather_than_falling_back(self, monkeypatch):
        with pytest.raises(SystemExit) as excinfo:
            self.run_cli(monkeypatch, "{not json")
        assert "not valid JSON" in str(excinfo.value)

    def test_an_override_must_state_available(self, monkeypatch):
        with pytest.raises(SystemExit) as excinfo:
            self.run_cli(monkeypatch, '{"deployed": false}')
        assert "available" in str(excinfo.value)

    def test_the_flag_is_hidden_from_help(self):
        import run as cli
        assert "context-override" not in cli.build_parser().format_help()


class TestTheHarnessPassesIt:
    """The defect itself: cmd_collect must hand the override to the pipeline."""

    def collect(self, monkeypatch, tmp_path):
        harness = load_harness()
        commands = []

        def fake_sh(args, check=False, timeout=300):
            commands.append(list(args))
            if args[:3] == ["kubectl", "get", "pods"]:
                return 0, "pod-0", ""
            if "pipeline" in args:
                image = args[args.index("pipeline") + 1]
                out = harness.triage_run_path(image)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps({"findings": []}), encoding="utf-8")
            return 0, "", ""

        monkeypatch.setattr(harness, "sh", fake_sh)
        monkeypatch.setattr(harness, "preflight_context", lambda: True)
        monkeypatch.setattr(harness, "apply_scenario", lambda s: (True, "ok"))
        monkeypatch.setattr(harness, "delete_scenario", lambda s: None)
        monkeypatch.setattr(harness, "DECISIONS_DIR", tmp_path / "decisions")
        monkeypatch.setattr(harness, "OUT_DIR", tmp_path)
        monkeypatch.chdir(tmp_path)

        class Args:
            runtime = False
            timeout = 60
            ready_timeout = 60

        harness.cmd_collect(Args())
        return harness, commands

    def pipeline_calls(self, commands):
        return [c for c in commands if "pipeline" in c]

    def test_a_noisy_scenario_receives_its_override(self, monkeypatch, tmp_path):
        harness, commands = self.collect(monkeypatch, tmp_path)
        noisy = {s.name: s for s in
                 __import__("src.dataset.controlled", fromlist=["x"]).load_scenarios()
                 if s.is_noisy_context}
        calls = self.pipeline_calls(commands)
        with_override = [c for c in calls if "--context-override-json" in c]
        assert len(with_override) == len(noisy), (
            "every noisy-context scenario must pass its override, and only those")
        passed = [json.loads(c[c.index("--context-override-json") + 1])
                  for c in with_override]
        assert sorted(map(json.dumps, passed)) == sorted(
            json.dumps(s.context_override) for s in noisy.values())

    def test_an_ordinary_scenario_receives_no_override(self, monkeypatch, tmp_path):
        _, commands = self.collect(monkeypatch, tmp_path)
        ordinary = [c for c in self.pipeline_calls(commands)
                    if "--context-override-json" not in c]
        assert ordinary, "ordinary scenarios must still discover their context"


class TestRuntimeEvidenceIsIsolatedPerScenario:
    """
    Each scenario sees only its own pods' runtime evidence.

    Falco's log outlives any one scenario and several scenarios run nginx:1.21 in the
    same namespace, so an image filter alone hands each scenario the alerts provoked in
    every scenario collected before it -- the runtime equivalent of deploying all the
    scenarios at once, which the harness exists to prevent.
    """

    FALCO = [
        {"priority": "Warning", "rule": "Read sensitive file untrusted",
         "output_fields": {"container.image.repository": "docker.io/library/nginx",
                           "container.image.tag": "1.21", "k8s.ns.name": "dataset-b",
                           "k8s.pod.name": "dsb-runtime-attributable-6d664-d4hbj",
                           "proc.name": "cat", "proc.exepath": "/bin/cat"}},
        {"priority": "Critical", "rule": "Drop and execute new binary in container",
         "output_fields": {"container.image.repository": "docker.io/library/nginx",
                           "container.image.tag": "1.21", "k8s.ns.name": "dataset-b",
                           "k8s.pod.name": "dsb-runtime-unattributable-critical-7f-x",
                           "proc.name": "kcavp-dropped",
                           "proc.exepath": "/tmp/kcavp-dropped"}},
    ]

    def stream(self, tmp_path):
        path = tmp_path / "falco.jsonl"
        path.write_text("\n".join(json.dumps(a) for a in self.FALCO), encoding="utf-8")
        return str(path)

    def test_without_a_prefix_both_scenarios_alerts_match_the_image(self, tmp_path):
        provider = pipeline._build_runtime_provider(self.stream(tmp_path), False,
                                                    "nginx:1.21")
        assert len(provider.alerts) == 2

    def test_a_workload_keeps_only_its_own_pods(self, tmp_path):
        provider = pipeline._build_runtime_provider(
            self.stream(tmp_path), False, "nginx:1.21",
            workload="dsb-runtime-attributable")
        assert [a["rule"] for a in provider.alerts] == ["Read sensitive file untrusted"]

    def test_a_shorter_workload_name_does_not_capture_a_longer_one(self, tmp_path):
        """
        The case a prefix filter gets wrong, and the reason it was replaced.

        "dsb-runtime-unattributable" is a prefix of every pod of
        "dsb-runtime-unattributable-critical". An earlier version of this test asserted
        that the prefix matched the critical scenario's pod -- encoding the bug as the
        expected behaviour. The shorter workload must receive nothing here.
        """
        provider = pipeline._build_runtime_provider(
            self.stream(tmp_path), False, "nginx:1.21",
            workload="dsb-runtime-unattributable")
        assert provider.alerts == []

    def test_the_longer_workload_still_gets_its_own_pod(self, tmp_path):
        provider = pipeline._build_runtime_provider(
            self.stream(tmp_path), False, "nginx:1.21",
            workload="dsb-runtime-unattributable-critical")
        assert [a["pod"] for a in provider.alerts] == \
            ["dsb-runtime-unattributable-critical-7f-x"]

    @pytest.mark.parametrize("pod,workload,expected", [
        ("dsb-baseline-6d664ccc8b-d4hbj", "dsb-baseline", True),
        ("dsb-baseline-extra-6d664ccc8b-d4hbj", "dsb-baseline", False),
        ("dsb-baseline", "dsb-baseline", False),          # not a Deployment pod name
        ("", "dsb-baseline", False),
        (None, "dsb-baseline", False),
    ])
    def test_pod_membership_is_exact(self, pod, workload, expected):
        assert pipeline.pod_belongs_to(pod, workload) is expected

    def test_the_harness_passes_each_runtime_scenario_its_own_workload(
            self, monkeypatch, tmp_path):
        harness = load_harness()
        commands = []

        def fake_sh(args, check=False, timeout=300):
            commands.append(list(args))
            if args[:3] == ["kubectl", "get", "pods"]:
                return 0, "pod-0", ""
            if "pipeline" in args:
                out = harness.triage_run_path(args[args.index("pipeline") + 1])
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps({"findings": []}), encoding="utf-8")
            return 0, "", ""

        monkeypatch.setattr(harness, "sh", fake_sh)
        monkeypatch.setattr(harness.time, "sleep", lambda _s: None)
        monkeypatch.setattr(harness, "preflight_context", lambda: True)
        monkeypatch.setattr(harness, "apply_scenario", lambda s: (True, "ok"))
        monkeypatch.setattr(harness, "delete_scenario", lambda s: None)
        monkeypatch.setattr(harness, "DECISIONS_DIR", tmp_path / "decisions")
        monkeypatch.setattr(harness, "OUT_DIR", tmp_path)
        monkeypatch.chdir(tmp_path)

        class Args:
            runtime = True
            timeout = 60
            ready_timeout = 60

        harness.cmd_collect(Args())
        from src.dataset import controlled
        runtime_scenarios = {s.workload_name for s in controlled.load_scenarios()
                             if s.runtime_actions}
        passed = {c[c.index("--falco-workload") + 1]
                  for c in commands if "--falco-workload" in c}
        assert passed == runtime_scenarios

        # Every runtime read is also bounded to its own run. A re-run deploys pods from
        # an identical template -- same replicaset hash -- so the workload filter alone
        # admitted the alerts an earlier collection of the same scenario left in the log.
        windows = [int(c[c.index("--falco-since-seconds") + 1])
                   for c in commands if "--falco-workload" in c]
        assert len(windows) == len(runtime_scenarios)
        assert all(w > 0 for w in windows)
