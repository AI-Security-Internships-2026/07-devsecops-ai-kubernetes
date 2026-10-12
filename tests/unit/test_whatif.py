"""
`run.py whatif` must show the mechanism, not a flattering slice of it.

Why this is tested rather than trusted
--------------------------------------
This command exists to answer the project's central claim -- that the same vulnerability
deserves different answers in different places -- and it is the one command shown live in
the demonstration video. A command whose default quietly picked an example that looked
good would be indistinguishable, on screen, from one that picked an honest one.

So the defaults are pinned here: the chosen finding must be the one that demonstrates the
most variation (not the highest score), a KEV finding must be reported as immovable
rather than silently skipped, and the "how many findings behave this way" count must
cover the whole report so a single example cannot be mistaken for the general case.
"""

import json

import pytest

import run as cli


def finding(cve_id, epss, cvss, severity="HIGH", kev=False, packages=("openssl",)):
    return {"cve_id": cve_id, "epss_score": epss, "cvss_score": cvss,
            "cvss_severity": severity, "kev_status": kev,
            "affected_packages": list(packages)}


def write_report(tmp_path, findings, image="nginx:1.21"):
    path = tmp_path / "triage_run_test.json"
    path.write_text(json.dumps({"container_image": image, "findings": findings}),
                    encoding="utf-8")
    return path


def run(tmp_path, findings, cve=None):
    report = write_report(tmp_path, findings)
    args = cli.build_parser().parse_args(
        ["whatif", "--report", str(report)] + (["--cve", cve] if cve else []))
    return args.func(args)


class TestDefaultSelection:

    def test_prefers_the_finding_that_varies_over_the_one_that_scores_highest(
            self, tmp_path, capsys):
        # A KEV finding at EPSS 1.0 outranks everything on score, but the carve-out
        # pins it: it is the least informative thing the command could show.
        run(tmp_path, [
            finding("CVE-PINNED", epss=1.0, cvss=9.9, severity="CRITICAL", kev=True),
            finding("CVE-MOVES", epss=0.18, cvss=9.8, severity="CRITICAL"),
        ])
        out = capsys.readouterr().out
        assert "CVE-MOVES" in out.splitlines()[1]
        assert "different answers" in out

    def test_breaks_ties_away_from_a_missing_cvss_score(self, tmp_path, capsys):
        # CVSS 0.0 is an absent score, not a harmless finding. Two findings that vary
        # identically should resolve to the one carrying a real score.
        run(tmp_path, [
            finding("CVE-NOSCORE", epss=0.20, cvss=0.0, severity="LOW"),
            finding("CVE-SCORED", epss=0.18, cvss=9.8, severity="CRITICAL"),
        ])
        assert "CVE-SCORED" in capsys.readouterr().out.splitlines()[1]


class TestHonestReporting:

    def test_a_kev_finding_is_reported_as_held_not_hidden(self, tmp_path, capsys):
        run(tmp_path, [finding("CVE-KEV", epss=0.9, cvss=7.5, kev=True)],
            cve="CVE-KEV")
        out = capsys.readouterr().out
        assert "Same answer everywhere" in out
        assert "KEV carve-out" in out

    def test_counts_movers_across_the_whole_report_not_just_the_example(
            self, tmp_path, capsys):
        findings = [finding("CVE-MOVES", epss=0.18, cvss=9.8, severity="CRITICAL")]
        findings += [finding(f"CVE-FLAT-{i}", epss=0.0, cvss=1.0, severity="LOW")
                     for i in range(4)]
        run(tmp_path, findings)
        assert "of 5 findings in this report" in capsys.readouterr().out

    def test_every_scenario_row_is_printed(self, tmp_path, capsys):
        run(tmp_path, [finding("CVE-MOVES", epss=0.18, cvss=9.8, severity="CRITICAL")])
        out = capsys.readouterr().out
        for label in ("Open to the internet", "Internal only",
                      "Internal + privileged", "Not running at all"):
            assert label in out


class TestFailureModes:

    def test_unknown_cve_is_refused_rather_than_guessed(self, tmp_path, capsys):
        rc = run(tmp_path, [finding("CVE-REAL", epss=0.2, cvss=8.0)], cve="CVE-ABSENT")
        assert rc == 1
        assert "not in" in capsys.readouterr().out

    def test_empty_report_is_refused(self, tmp_path, capsys):
        rc = run(tmp_path, [])
        assert rc == 1
        assert "no findings" in capsys.readouterr().out
