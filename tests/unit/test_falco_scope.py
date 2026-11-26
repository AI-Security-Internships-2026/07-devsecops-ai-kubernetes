"""
A Falco capture on a shared host must persist only what we caused.

Why this is tested rather than trusted
--------------------------------------
Falco's eBPF probe attaches to the host kernel, so it observes every process on the
machine. The evaluation host is shared by a dozen people, and the September capture
committed alerts from another project's containers on it -- a database health check and a
shell talking to a vector store. Nothing secret, but none of it ours, and none of it
evidence about any image this project triages.

The properties pinned here:

* only alerts Falco attributed to a pod in an allowed namespace are kept;
* alerts with no namespace at all -- which is how other users' containers appear,
  because Falco is not enriching their runtime -- are dropped, not kept by default;
* the dropped alerts are counted but never returned, so a caller cannot print or
  persist them by accident;
* saving without a scope warns, so an unscoped capture is a decision rather than an
  oversight.
"""

import json

from src.runtime import falco_client
from src.runtime.falco_client import scope_alerts


def alert(namespace, image="nginx:1.21", rule="Write below binary dir",
          process="curl"):
    return {"namespace": namespace, "image": image, "rule": rule,
            "priority": "Error", "process": process}


class TestScopeAlerts:

    def test_only_allowed_namespaces_are_kept(self):
        alerts = [alert("dataset-b"), alert("default"), alert("dataset-b")]
        kept, dropped = scope_alerts(alerts, ["dataset-b"])
        assert len(kept) == 2
        assert dropped == 1
        assert all(a["namespace"] == "dataset-b" for a in kept)

    def test_an_unresolved_container_is_dropped(self):
        # How another user's Docker container appears to Falco inside k3d: no
        # namespace, no image. It must never be kept by default.
        foreign = alert(None, image="", rule="Read sensitive file untrusted",
                        process="foreign-process")
        kept, dropped = scope_alerts([foreign, alert("dataset-b")], ["dataset-b"])
        assert foreign not in kept
        assert dropped == 1

    def test_an_empty_namespace_string_is_not_a_match(self):
        kept, _ = scope_alerts([alert("")], ["dataset-b"])
        assert kept == []

    def test_several_namespaces_can_be_allowed(self):
        alerts = [alert("dataset-b"), alert("falco-probe"), alert("other")]
        kept, dropped = scope_alerts(alerts, ["dataset-b", "falco-probe"])
        assert {a["namespace"] for a in kept} == {"dataset-b", "falco-probe"}
        assert dropped == 1

    def test_no_allowed_namespaces_keeps_nothing(self):
        # Fail closed: a scope that names nothing must not mean "keep everything".
        kept, dropped = scope_alerts([alert("dataset-b")], [])
        assert kept == [] and dropped == 1

    def test_dropped_alerts_are_counted_never_returned(self):
        result = scope_alerts([alert("default")], ["dataset-b"])
        assert result == ([], 1)


class TestSavingIsScoped:

    def test_a_scoped_save_writes_only_allowed_alerts(self, tmp_path, monkeypatch):
        monkeypatch.setattr(falco_client.config, "RESULTS_DIR", tmp_path)
        monkeypatch.setattr(falco_client.config, "ensure_dirs", lambda: None)
        path = falco_client._save_alerts(
            [alert("dataset-b"), alert(None, image="")], namespaces=["dataset-b"])
        saved = json.loads(path.read_text(encoding="utf-8"))
        assert saved["summary"]["total"] == 1
        assert all(a["namespace"] == "dataset-b" for a in saved["alerts"])

    def test_the_dropped_content_never_reaches_the_file(self, tmp_path, monkeypatch):
        monkeypatch.setattr(falco_client.config, "RESULTS_DIR", tmp_path)
        monkeypatch.setattr(falco_client.config, "ensure_dirs", lambda: None)
        path = falco_client._save_alerts(
            [alert(None, image="", process="foreign-process")], namespaces=["dataset-b"])
        assert "foreign-process" not in path.read_text(encoding="utf-8")

    def test_an_unscoped_save_warns_about_unresolved_containers(
            self, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(falco_client.config, "RESULTS_DIR", tmp_path)
        monkeypatch.setattr(falco_client.config, "ensure_dirs", lambda: None)
        falco_client._save_alerts([alert(None, image="")])
        assert "--scope-namespace" in capsys.readouterr().out

    def test_the_capture_cli_accepts_a_scope(self):
        import run as cli
        args = cli.build_parser().parse_args(
            ["falco-capture", "--live", "--scope-namespace", "dataset-b",
             "--scope-namespace", "falco-probe"])
        assert args.scope_namespace == ["dataset-b", "falco-probe"]


class TestLiveLogReading:
    """
    The live capture must read the raw log body.

    With default settings, kubernetes client 36.0.3 returns `str()` of a bytes object
    from `read_namespaced_pod_log`, so the whole log arrives as one line with escaped
    newlines and nothing parses. Every runtime scenario then receives an empty signal,
    which is indistinguishable from "no alert matched this image".
    """

    LOG = ('Sun Nov 22 06:56:43 2026: Falco version: 0.45.2\n'
           '{"priority":"Warning","rule":"Read sensitive file untrusted",'
           '"output_fields":{"k8s.ns.name":"dataset-b"}}\n')

    class Response:
        def __init__(self, data):
            self.data = data

    class FakeCore:
        """Mimics the client: mangled by default, correct with _preload_content=False."""

        def __init__(self, log):
            self.log = log
            self.calls = []

        def read_namespaced_pod_log(self, **kwargs):
            self.calls.append(kwargs)
            if kwargs.get("_preload_content") is False:
                return TestLiveLogReading.Response(self.log.encode("utf-8"))
            return str(self.log.encode("utf-8"))      # the bug: "b'...\n...'"

    def test_the_raw_body_is_requested(self):
        core = self.FakeCore(self.LOG)
        falco_client._read_pod_log_text(core, "falco-x", "falco", "falco", None)
        assert core.calls[0]["_preload_content"] is False

    def test_every_line_survives(self):
        core = self.FakeCore(self.LOG)
        text = falco_client._read_pod_log_text(core, "falco-x", "falco", "falco", None)
        assert len(text.splitlines()) == 2
        assert not text.startswith("b'")

    def test_the_alert_parses_from_what_is_read(self):
        core = self.FakeCore(self.LOG)
        text = falco_client._read_pod_log_text(core, "falco-x", "falco", "falco", None)
        alerts = falco_client.parse_falco_stream(text)
        assert len(alerts) == 1
        assert alerts[0]["rule"] == "Read sensitive file untrusted"

    def test_the_default_call_really_is_broken(self):
        # Documents the failure the fix exists for: read the default way, nothing parses.
        mangled = self.FakeCore(self.LOG).read_namespaced_pod_log()
        assert len(mangled.splitlines()) == 1
        assert falco_client.parse_falco_stream(mangled) == []
