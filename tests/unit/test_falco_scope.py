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
                        process="pg_isready")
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
            [alert(None, image="", process="pg_isready")], namespaces=["dataset-b"])
        assert "pg_isready" not in path.read_text(encoding="utf-8")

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
