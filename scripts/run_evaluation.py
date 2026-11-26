#!/usr/bin/env python3
"""
Reproducible publication evaluation (issue #22).

One command per experiment family, reading the frozen dataset and writing a
self-describing run directory. No paper number should ever be copied out of an
individual JSON file by hand.

    python scripts/run_evaluation.py --experiment historical-main
    python scripts/run_evaluation.py --experiment historical-threshold-sweep
    python scripts/run_evaluation.py --experiment determinism-check
    python scripts/run_evaluation.py --list

Output lands in experiments/publication/<run-id>/ with config, environment, summary
metrics, confidence intervals, statistical tests and the table sources.
"""

import argparse
import csv
import json
import sys
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.baselines import build_baselines                      # noqa: E402
from src.dataset import historical                             # noqa: E402
from src.evaluation import ladder as L                         # noqa: E402
from src.evaluation.runner import (EvaluationRun, capture_environment,  # noqa: E402
                                   verify_determinism, write_run)
from src.triage.thresholds import DEFAULTS                     # noqa: E402

# EPSS thresholds to sweep — the range issue #24 experiment 6D prescribes.
SWEEP_THRESHOLDS = (0.01, 0.025, 0.05, 0.075, 0.10, 0.15, 0.20)

EXPERIMENTS = {
    "historical-main": "All baselines on the historical dataset, with CIs and McNemar",
    "baseline-threshold-sweep": "EPSS-ONLY BASELINE threshold sensitivity (not K-CAVP's)",
    "kcavp-threshold-sweep": "K-CAVP's own thresholds, both arms (issue #24, exp. 6D)",
    "historical-per-snapshot": "Table R3 — every method, one snapshot at a time (#23)",
    "noise-ladder": "Progressive noise reduction, one signal layer at a time (issue #26)",
    "component-ablation": "Leave-one-out over K-CAVP components, Dataset A (#23)",
    "controlled-ablation": "The same ablation where context and runtime exist (#23)",
    "runtime-attribution": "Attribution accuracy; image-wide vs package-level (#25)",
    "ssvc-sensitivity": "How much of official SSVC's 0% is our assumptions (#20)",
    "determinism-check": "Run the comparison twice and diff the decisions",
}

# `historical-threshold-sweep` swept the EPSS-only baseline while being registered as
# experiment 6D, which asks for K-CAVP's own parameters. The name now says what it does
# and the old one is kept as an alias so previously published commands still run.
ALIASES = {"historical-threshold-sweep": "baseline-threshold-sweep"}

# Experiments that read the controlled corpus and committed scan evidence rather than
# the historical dataset. Loading 933k records for them would cost a minute and a few
# gigabytes to produce a variable nothing touches.
WITHOUT_HISTORICAL = ("controlled-ablation", "runtime-attribution")


def load_records(snapshots, eligible_only=True):
    """Load and concatenate snapshots. Ineligible rows are excluded from scoring."""
    rows = []
    for snap in snapshots:
        loaded = historical.load(snap)
        rows.extend([r for r in loaded if r["eligible"]] if eligible_only else loaded)
    return rows


def load_manifest():
    path = historical.HISTORICAL_DIR / "manifest.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def fmt_pct(value, digits=1):
    return "n/a" if value is None else f"{value:.{digits}%}"


def write_table(path: Path, rows: list[dict]) -> Path | None:
    """
    Write rows as CSV, taking the union of every row's keys as the header.

    The union rather than the first row's keys: a sweep mixes parameters whose rows carry
    different fields, and a DictWriter keyed on the first row would silently drop the
    columns that only later rows have.
    """
    if not rows:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = sorted({k for r in rows for k in r})
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return path


def run_main(args, records, manifest):
    run = EvaluationRun("historical-main", records, args.label, run_id=args.run_id)
    summary = run.run()

    print(f"\n{'method':<16}{'actionable':>12}{'reduction':>11}{'recall':>9}"
          f"{'P@20':>7}{'R@100':>8}")
    print("-" * 63)
    for name, s in summary.items():
        print(f"{name:<16}{s['actionable']:>12,}{fmt_pct(s['workload_reduction']):>11}"
              f"{fmt_pct(s['recall']):>9}{s['precision_at_20']:>7.2f}"
              f"{s['recall_at_100']:>8.2f}")

    cis = tests = None
    if not args.no_ci:
        print(f"\n[*] Bootstrap CIs ({args.resamples} resamples, clustered by cve_id)...")
        cis = run.confidence_intervals(args.resamples)
        print(f"\n{'method':<16}{'recall 95% CI':<24}{'reduction 95% CI':<24}")
        print("-" * 64)
        for name in summary:
            r, w = cis[name]["recall"], cis[name]["workload_reduction"]
            rc = (f"[{fmt_pct(r['lower'])}, {fmt_pct(r['upper'])}]"
                  if r["lower"] is not None else "n/a")
            wc = f"[{fmt_pct(w['lower'], 2)}, {fmt_pct(w['upper'], 2)}]"
            print(f"{name:<16}{rc:<24}{wc:<24}")
        print(f"\n[*] Recall CIs rest on {len(run.positives)} confirmed positives, which is "
              f"why they are wide.\n    Reduction CIs rest on {len(run.population):,} "
              f"records, which is why they are tight.")

    if args.reference:
        tests = run.paired_tests(args.reference)
        print(f"\n[*] McNemar vs {args.reference} (outcome: caught a confirmed-exploited CVE)")
        print(f"\n{'comparison':<34}{'b':>5}{'c':>5}{'p':>12}  test")
        print("-" * 72)
        for key, t in tests.items():
            print(f"{key:<34}{t['b']:>5}{t['c']:>5}{t['p_value']:>12.4g}  {t['method']}")

    out = write_run(run, summary, cis, tests, dataset_manifest=manifest,
                    config_used=vars(args) | {"snapshots": [str(s) for s in args.snapshots]},
                    write_raw=not args.no_raw)

    # The comparisons issue #23 prespecifies: K-CAVP against CVSS-only, official SSVC and
    # chaining. Written to their own file rather than appended to statistical_tests.csv,
    # because that table answers a different question (every method vs one shared
    # reference) and merging the two would make the reference column ambiguous.
    # Not gated on --no-ci. That flag skips the per-method intervals, which are the slow
    # part; these comparisons run their own much smaller bootstrap over the ~92 positives
    # and are the result issue #23 actually asks for, so they should not disappear
    # whenever someone runs the fast path.
    if "kcavp" in summary:
        prespecified = run.prespecified_comparisons(n_resamples=args.resamples)
        if prespecified:
            print(f"\n[*] Prespecified comparisons for K-CAVP (issue #23), "
                  f"{args.resamples} clustered resamples")
            print(f"\n{'comparison':<30}{'b':>4}{'c':>4}{'p':>10}{'OR':>7}"
                  f"{'g':>7}  recall difference 95% CI")
            print("-" * 92)
            for key, t in prespecified.items():
                odds = "n/a" if t["odds_ratio"] is None else f"{t['odds_ratio']:.2f}"
                g = "n/a" if t["cohens_g"] is None else f"{t['cohens_g']:.3f}"
                interval = (f"{t['recall_difference']:+.1%} "
                            f"[{t['recall_difference_lower']:+.1%}, "
                            f"{t['recall_difference_upper']:+.1%}]")
                print(f"{key:<30}{t['b']:>4}{t['c']:>4}{t['p_value']:>10.4g}"
                      f"{odds:>7}{g:>7}  {interval}")
            indistinguishable = [k for k, t in prespecified.items()
                                 if not t["recall_difference_excludes_zero"]]
            if indistinguishable:
                print(f"\n[*] Intervals spanning zero — no detectable difference in "
                      f"recall:\n      {', '.join(indistinguishable)}")
                print("    Report these as indistinguishable. An interval containing "
                      "zero is not a win\n    for whichever point estimate happens to "
                      "be higher.")
            write_table(out / "statistical_tests_prespecified.csv",
                        list(prespecified.values()))

    print(f"\n[+] {out}")
    return out


def run_sweep(args, records, manifest):
    """
    Vary the EPSS-only **baseline's** threshold and report the whole curve.

    This is a sensitivity analysis of the baseline, not of K-CAVP. It was previously
    registered as experiment 6D, which asks for the method's own parameters; that job
    now belongs to `run_kcavp_sweep`. Kept because it still earns its place: it shows the
    0.10 operating point the EPSS-only baseline was given is a conventional one rather
    than a flattering one, which is a fairness claim about the comparison.
    """
    positives = {r["cve_id"] for r in records
                 if str(r.get(args.label)).lower() in ("true", "1", "yes")}
    print(f"\nEPSS threshold sweep — {len(records):,} records, {len(positives)} positives")
    print(f"\n{'threshold':>10}{'actionable':>12}{'reduction':>11}{'recall':>9}"
          f"{'efficiency':>12}")
    print("-" * 54)

    rows = []
    for t in SWEEP_THRESHOLDS:
        run = EvaluationRun(f"sweep-{t}", records, args.label,
                            methods={"epss_only": build_baselines(
                                epss_only={"threshold": t})["epss_only"]})
        s = run.run()["epss_only"]
        rows.append({"threshold": t, **s})
        print(f"{t:>10}{s['actionable']:>12,}{fmt_pct(s['workload_reduction']):>11}"
              f"{fmt_pct(s['recall']):>9}"
              f"{(f'{s['efficiency']:.4%}' if s['efficiency'] else 'n/a'):>12}")

    print("\n[*] Report the whole curve, not the best point — #24 forbids cherry-picking "
          "the\n    optimum, and the chosen operating point has to be justified against it.")

    out_dir = (Path("experiments/publication") /
               (args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S") + "-sweep"))
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)
    import csv
    with open(out_dir / "tables" / "threshold_sweep.csv", "w", newline="",
              encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=sorted({k for r in rows for k in r}),
                           extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"\n[+] {out_dir}")
    return out_dir


def run_ssvc_sensitivity(args, records, manifest):
    """
    How much of official SSVC's result is our assumptions — issue #20.

    Registered as a first-class experiment rather than computed once and quoted, because
    the claim it supports is a negative one: that the 0% actionable rate we report is not
    a measurement of SSVC. A negative claim quoted from an unregistered calculation is
    exactly the kind a reviewer cannot check.
    """
    from src.evaluation import ssvc_sensitivity as SS

    rows = SS.sweep(records, args.label)
    print(f"\nOfficial SSVC under every combination of its two assumed inputs "
          f"({len(rows)} settings)")
    print(f"\n{'human impact':<14}{'default exposure':<18}{'actionable':>12}"
          f"{'reduction':>11}{'recall':>9}")
    print("-" * 68)
    for row in rows:
        mark = "  <- the setting we report" if row["is_reported_setting"] else ""
        print(f"{row['human_impact']:<14}{row['default_exposure']:<18}"
              f"{row['actionable']:>12,}{fmt_pct(row['workload_reduction']):>11}"
              f"{fmt_pct(row['recall']):>9}{mark}")

    verdict = SS.interpretation(rows)
    print(f"\n[*] {verdict['statement']}")
    print("\n[!] This sweep does not make the comparison fair. It bounds the effect of "
          "the two\n    assumptions, which is a more modest claim. A like-for-like "
          "comparison needs asset\n    criticality, which no public CVE dataset carries. "
          "Automatable is approximated\n    rather than assumed and is deliberately not "
          "swept here.")

    out_dir = (Path("experiments/publication") /
               (args.run_id or
                datetime.now().strftime("%Y%m%d-%H%M%S") + "-ssvc-sensitivity"))
    write_table(out_dir / "tables" / "ssvc_sensitivity.csv", rows)
    (out_dir / "interpretation.json").write_text(
        json.dumps(verdict, indent=2), encoding="utf-8")
    (out_dir / "config.json").write_text(json.dumps({
        "experiment": "ssvc-sensitivity",
        "issue": "#20 (assumption sensitivity of the official SSVC comparison)",
        "label_field": args.label,
        "snapshots": [str(s) for s in args.snapshots],
        "human_impacts": list(SS.HUMAN_IMPACT),
        "default_exposures": list(SS.EXPOSURE),
        "reported_setting": SS.REPORTED,
        "automatable": "approximated by public-exploit availability; not swept",
    }, indent=2), encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
    print(f"\n[+] {out_dir}")
    return out_dir


def run_controlled_ablation(args, records, manifest):
    """
    Component ablation on the controlled corpus — issue #23.

    Registered here rather than left as a notebook because the historical ablation it
    replaces for three of its rows *is* registered, and a reader comparing the two needs
    both to come out of the same command with the same provenance files beside them.

    Needs no historical records; the signature keeps the uniform dispatch.
    """
    from src.evaluation import controlled_ablation as CA

    observed = CA.observed_components()
    print("\nObserved — the committed cluster run")
    print(f"\n{'component':<10}{'scenario':<40}{'expect':<13}{'esc':>5}{'de-esc':>8}"
          f"{'wrong':>7}")
    print("-" * 84)
    for row in observed:
        print(f"{row['component']:<10}{row['scenario'][:40]:<40}"
              f"{row['expected_direction']:<13}{row['escalated']:>5}"
              f"{row['de_escalated']:>8}{row['wrong_direction']:>7}"
              f"  {row.get('note', '')}")

    conclusion = CA.bound_conclusion()
    print(f"\n[*] {conclusion['statement']}")
    if conclusion["establishes_an_optimum"]:
        print("    Every bound produced a distinct outcome, so a preference between "
              "them is\n    supportable from this experiment.")
    else:
        print("    Do not write 'optimal' next to the bound on the strength of this "
              "table.")

    reconstructed, skipped = CA.reconstructed_components()
    print("\nReconstructed — leave-one-out on committed decision files")
    print(f"\n{'scenario':<24}{'variant':<16}{'n':>5}{'changed':>9}{'actionable':>12}"
          f"{'CRIT':>6}{'HIGH':>6}")
    print("-" * 78)
    for row in reconstructed:
        print(f"{row['scenario']:<24}{row['variant']:<16}{row['findings']:>5}"
              f"{row['findings_changed_vs_full']:>9}{row['actionable']:>12}"
              f"{row['tier_critical']:>6}{row['tier_high']:>6}")
    if skipped:
        print(f"\n[*] Not reconstructable offline ({len(skipped)}): "
              f"{', '.join(s['scenario'] for s in skipped)}")
        print("    No committed decision file or scan evidence for them.")

    # Computed from both views, never asserted: removing runtime evidence can matter in a
    # scenario whose independent variable is not runtime at all. In
    # context-conflicting-absence it is the runtime signal that stops findings being
    # deferred on stale "not deployed" metadata.
    runtime_moved = [r for r in observed if r["component"] == "runtime" and r["moved"]]
    runtime_changed = [r for r in reconstructed
                       if r["variant"] == "minus-runtime" and r["findings_changed_vs_full"]]
    if runtime_changed:
        print("\n[*] Removing runtime evidence changes decisions in: " + ", ".join(
            f"{r['scenario']} ({r['findings_changed_vs_full']})" for r in runtime_changed))
    if not runtime_moved and not runtime_changed:
        print("\n[!] The runtime component moved nothing, on both views. That is a "
              "property of the\n    evidence available, not a measurement of the "
              "component: see\n    `python scripts/run_evaluation.py --experiment "
              "runtime-attribution` for which of the\n    three escalation conditions "
              "failed. Report it as an absence of evidence.")

    out_dir = (Path("experiments/publication") /
               (args.run_id or
                datetime.now().strftime("%Y%m%d-%H%M%S") + "-controlled-ablation"))
    write_table(out_dir / "tables" / "controlled_ablation_observed.csv", observed)
    write_table(out_dir / "tables" / "controlled_ablation_reconstructed.csv",
                reconstructed)
    write_table(out_dir / "tables" / "controlled_ablation_skipped.csv", skipped)
    (out_dir / "bound_conclusion.json").write_text(
        json.dumps(conclusion, indent=2), encoding="utf-8")
    (out_dir / "config.json").write_text(json.dumps({
        "experiment": "controlled-ablation",
        "issue": "#23 (component ablation on the appropriate corpus)",
        "observed_source": "experiments/dataset-b/results.json and bound-sweep/",
        "reconstructed_source": "experiments/evidence/triage_run_<image>.json under the "
                                "contexts in experiments/dataset-b/scenarios.yaml",
        "variants": list(CA.VARIANTS),
    }, indent=2), encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
    print(f"\n[+] {out_dir}")
    return out_dir


def run_runtime_attribution(args, records, manifest):
    """
    Runtime attribution on live-captured evidence — issue #25.

    Reads every runtime scenario's decision file -- Dataset B under Falco's default
    ruleset and the escalation experiment under its incubating ruleset -- each of which
    records the alerts that reached the engine and the findings they were scored
    against. Accuracy is measured against labels verified inside the image; the
    image-wide comparison scores the same observed alerts under the rejected design.

    Needs no historical records; the signature keeps the uniform dispatch.
    """
    from src.evaluation import runtime_attribution as RA

    summary = RA.summarise()
    labels = summary["labels"]
    print(f"\nGround-truth labels: {labels['labels']}, verified inside the image: "
          f"{labels['verified']}")
    if not labels["publishable"]:
        print(f"[!] {labels['unverified']} label(s) are not confirmed by "
              f"runtime_attribution_labels.verification.json. Run "
              f"scripts/verify_attribution_labels.py before quoting accuracy.")

    acc = summary["accuracy"]
    pct = lambda v: "n/a" if v is None else f"{v:.0%}"           # noqa: E731
    print(f"\nAttribution over {acc['cases']} recorded alert(s): "
          f"{acc['true_attributions']} correct, {acc['correct_declines']} correctly "
          f"declined, {acc['false_attributions']} false, "
          f"{acc['missed_attributions']} missed")
    print(f"  precision {pct(acc['attribution_precision'])}  recall "
          f"{pct(acc['attribution_recall'])}  F1 {pct(acc['f1'])}  false-attribution "
          f"rate {pct(acc['false_attribution_rate'])}  unattributed "
          f"{pct(acc['unattributed_rate'])}  ambiguity {pct(acc['ambiguity_rate'])}")
    print(f"[*] {acc['cases']} cases is a small sample. Report the counts, not a rate "
          f"as if it generalised.")

    print("\nThe three escalation conditions, per runtime scenario")
    print(f"\n{'scenario':<34}{'ruleset':<12}{'alerts':>7}{'crit':>6}{'attr':>6}"
          f"{'both':>6}{'eligible':>10}  blocking condition")
    print("-" * 118)
    for pre in summary["preconditions"]:
        print(f"{pre['scenario']:<34}{pre['ruleset']:<12}{pre['alerts']:>7}"
              f"{pre['alerts_critical_tier']:>6}{pre['alerts_attributable']:>6}"
              f"{pre['alerts_critical_and_attributable']:>6}"
              f"{pre['findings_meeting_all_three_conditions']:>10}  "
              f"{pre['blocking_condition']}")

    print("\nPackage-level versus image-wide, same observed alerts")
    print(f"\n{'scenario':<34}{'package-level':>15}{'image-wide':>12}"
          f"{'unsupported':>13}{'avoided':>9}")
    print("-" * 83)
    total_wide = total_unsupported = total_pkg = 0
    for cmp in summary["design_comparison"]:
        print(f"{cmp['scenario']:<34}{cmp['package_level_escalations']:>15}"
              f"{cmp['image_wide_escalations']:>12}"
              f"{cmp['image_wide_unsupported']:>13}"
              f"{cmp['escalations_avoided_by_package_level']:>9}")
        total_wide += cmp["image_wide_escalations"]
        total_unsupported += cmp["image_wide_unsupported"]
        total_pkg += cmp["package_level_unsupported"]
    print("-" * 83)
    print(f"[*] image-wide: {total_unsupported} unsupported escalation(s) of "
          f"{total_wide}; package-level: {total_pkg} unsupported.")
    for ex in summary["design_comparison_excluded"]:
        print(f"    excluded {ex['scenario']}: {ex['reason']}")

    out_dir = (Path("experiments/publication") /
               (args.run_id or
                datetime.now().strftime("%Y%m%d-%H%M%S") + "-runtime-attribution"))
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)
    write_table(out_dir / "tables" / "attribution_cases.csv", summary["cases"])
    write_table(out_dir / "tables" / "attribution_accuracy.csv",
                [{"case": "all", **{k: v for k, v in acc.items() if k != "_counts"}}]
                + [{"case": kind, **{k: v for k, v in a.items() if k != "_counts"}}
                   for kind, a in summary["accuracy_by_case"].items()])
    write_table(out_dir / "tables" / "escalation_preconditions.csv",
                summary["preconditions"])
    write_table(out_dir / "tables" / "image_wide_vs_package_level.csv",
                summary["design_comparison"])
    (out_dir / "config.json").write_text(json.dumps({
        "experiment": "runtime-attribution",
        "issue": "#25",
        "evidence": ["experiments/dataset-b/decisions/ (default ruleset)",
                     "experiments/runtime-escalation/decisions/ (incubating ruleset)"],
        "labels": "experiments/evidence/runtime_attribution_labels.yaml",
        "verification": "experiments/evidence/runtime_attribution_labels"
                        ".verification.json",
        "labels_verified": labels["publishable"],
        "scenarios": summary["scenarios"],
    }, indent=2), encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
    print(f"\n[+] {out_dir}")
    return out_dir


def run_per_snapshot(args, records, manifest):
    """
    Table R3 — every method, one snapshot at a time (issue #23).

    The aggregate pools three snapshot dates, which hides how much a method's behaviour
    depends on the day it was run. That matters for a temporal evaluation specifically:
    if recall swings widely between September 2025 and June 2026, the aggregate is a
    statement about this particular mix of dates rather than about the method.

    The positive counts per snapshot are small — 31, 37 and 24 at 90 days — so this table
    is reported for the spread it exposes, not for comparing methods within a snapshot.
    Confidence intervals are deliberately not computed here: at two dozen positives they
    would span almost the whole range and invite exactly the over-reading the table is
    meant to prevent.
    """
    by_snapshot = {}
    for record in records:
        by_snapshot.setdefault(record["snapshot_date"], []).append(record)

    rows = []
    for snapshot in sorted(by_snapshot):
        subset = by_snapshot[snapshot]
        run = EvaluationRun(f"per-snapshot-{snapshot}", subset, args.label)
        summary = run.run()
        print(f"\n{snapshot} — {len(subset):,} eligible records, "
              f"{len(run.positives)} positives")
        print(f"\n{'method':<16}{'actionable':>12}{'reduction':>11}{'recall':>9}"
              f"{'caught':>8}")
        print("-" * 56)
        for name, s in summary.items():
            print(f"{name:<16}{s['actionable']:>12,}"
                  f"{fmt_pct(s['workload_reduction']):>11}{fmt_pct(s['recall']):>9}"
                  f"{s['tp']:>8}")
            rows.append({"snapshot": snapshot, "records": len(subset),
                         "positives": len(run.positives), **s})

    spread = {}
    for row in rows:
        spread.setdefault(row["method"], []).append(row["recall"])
    print(f"\n{'method':<16}{'min recall':>12}{'max recall':>12}{'spread':>10}")
    print("-" * 50)
    for name, values in spread.items():
        known = [v for v in values if v is not None]
        if not known:
            continue
        print(f"{name:<16}{fmt_pct(min(known)):>12}{fmt_pct(max(known)):>12}"
              f"{(max(known) - min(known)) * 100:>9.1f}pp")
    print("\n[*] Read this table for the spread, not for within-snapshot comparisons: "
          "each date\n    carries only a few dozen confirmed positives.")

    out_dir = (Path("experiments/publication") /
               (args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S") + "-per-snapshot"))
    write_table(out_dir / "tables" / "per_snapshot.csv", rows)
    (out_dir / "config.json").write_text(json.dumps({
        "experiment": "historical-per-snapshot",
        "issue": "#23 (Table R3)",
        "label_field": args.label,
        "snapshots": sorted(by_snapshot),
        "confidence_intervals": "omitted by design; see the docstring",
    }, indent=2), encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
    print(f"\n[+] {out_dir}")
    return out_dir


def run_kcavp_sweep(args, records, manifest):
    """
    Experiment 6D proper — sweep K-CAVP's own thresholds, on both arms.

    Two arms because no single corpus can move all five parameters. The base thresholds
    act on CVE-level signals and are measured on Dataset A against confirmed-exploitation
    outcomes; the context thresholds and the escalation bound guard rules that need a
    cluster, and are measured on the controlled corpus reconstructed from committed scan
    evidence.

    The two context thresholds are *also* swept on Dataset A, deliberately. They cannot
    move there, and printing the flat curve is how that is demonstrated rather than
    asserted — "this corpus cannot justify this parameter" is a statement a reviewer
    should be able to check, not take on trust.
    """
    from src.evaluation import threshold_sweep as TS

    out_dir = (Path("experiments/publication") /
               (args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S") + "-kcavp-sweep"))
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------------- arm 1
    print(f"\nArm 1 — base thresholds on the historical corpus ({len(records):,} "
          f"records, label {args.label})")
    hist = TS.sweep_historical(records, args.label)
    print(f"\n{'parameter':<26}{'value':>8}{'actionable':>12}{'reduction':>11}"
          f"{'recall':>9}{'efficiency':>12}")
    print("-" * 86)
    for row in hist:
        eff = ("n/a" if not row["efficiency"] else f"{row['efficiency']:.4%}")
        mark = "  <- default" if row["is_default"] else ""
        # Measured, not asserted. The design expects the two context thresholds to be
        # flat on this corpus, but the printout reports what the sweep found, so an
        # expectation the data contradicts shows up instead of being overwritten by it.
        note = "  (flat on this corpus)" if row["parameter_inert_on_this_arm"] else ""
        print(f"{row['parameter']:<26}{row['value']:>8}{row['actionable']:>12,}"
              f"{fmt_pct(row['workload_reduction']):>11}{fmt_pct(row['recall']):>9}"
              f"{eff:>12}{mark}{note}")

    surprises = sorted({row["parameter"] for row in hist
                        if row["parameter_inert_on_this_arm"]
                        == row["expected_to_move_on_this_arm"]})
    if surprises:
        print(f"\n[*] Behaved differently from the design expectation recorded in "
              f"src/evaluation/threshold_sweep.py: {', '.join(surprises)}.")
        print("    Reported rather than reconciled; check the expectation before "
              "the result.")

    inert = TS.inert_parameters(hist)
    if inert:
        print(f"\n[*] Flat across their whole sweep on this corpus: {', '.join(inert)}.")
        print("    A flat curve is not support for the chosen value — it means this "
              "dataset\n    cannot discriminate between the values at all. Arm 2 is "
              "where they move.")

    # ---------------------------------------------------------------- arm 2
    print(f"\nArm 2 — context thresholds and the escalation bound, on committed scan "
          f"evidence")
    ctx, skipped = TS.sweep_context()
    if ctx:
        print(f"\n{'parameter':<26}{'value':>8}  {'scenario':<30}{'movable':>9}"
              f"{'esc':>6}{'de-esc':>8}{'wrong':>7}")
        print("-" * 98)
        for row in ctx:
            mark = "  <- default" if row["is_default"] else ""
            noisy = " *" if row["noisy_context"] else ""
            print(f"{row['parameter']:<26}{row['value']:>8}  "
                  f"{row['scenario'] + noisy:<30}{row['movable']:>9}"
                  f"{row['escalated']:>6}{row['de_escalated']:>8}"
                  f"{row['wrong_direction']:>7}{mark}")

        # De-escalations, not "wrong direction". A scenario expecting "unchanged" scores
        # an escalation and a de-escalation identically as wrong, and they are not
        # equivalent: withholding a de-escalation is conservative, applying one that is
        # not warranted files a live finding as deferrable.
        unsafe = [r for r in ctx
                  if r["expected_direction"] != "de-escalate" and r["de_escalated"]]
        print(f"\n[*] Findings de-escalated where de-escalation was not the "
              f"pre-registered direction, across the whole sweep: {len(unsafe)}.")
        print("    That is the unsafe direction, and it holds at every value tested "
              "rather than\n    only at the default — a robustness claim the default-"
              "only run cannot make.")

        noisy_rows = [r for r in ctx if r["noisy_context"]]
        if noisy_rows:
            off = sum(1 for r in noisy_rows if r["wrong_direction"])
            print(f"\n  * noisy-context scenario: the engine is handed metadata that "
                  f"does not describe\n    the deployed pod. {off} row(s) deviate from "
                  f"their pre-registered direction, all by\n    withholding a "
                  f"de-escalation the internal-only reference applies. Reported as a "
                  f"result;\n    the expectation is not edited after the fact.")
        print("\n[!] This arm has NO exploitation outcomes. It measures how far each "
              "rule reaches,\n    not whether reaching further would be right. It "
              "therefore bounds the parameter;\n    it does not identify an optimum, and "
              "must not be reported as one.")
    if skipped:
        print(f"\n[*] Scenarios not covered by this arm ({len(skipped)}):")
        for s in skipped:
            print(f"      {s['scenario']:<24} {s['reason']}")

    # ---------------------------------------------------------------- write
    write_table(out_dir / "tables" / "kcavp_sweep_historical.csv", hist)
    write_table(out_dir / "tables" / "kcavp_sweep_context.csv", ctx)
    write_table(out_dir / "tables" / "kcavp_sweep_skipped.csv", skipped)
    (out_dir / "config.json").write_text(json.dumps({
        "experiment": "kcavp-threshold-sweep",
        "issue": "#24 experiment 6D",
        "label_field": args.label,
        "snapshots": [str(s) for s in args.snapshots],
        "grids": {k: list(v) for k, v in TS.GRIDS.items()},
        "arm_of_parameter": TS.ARM,
        "defaults": DEFAULTS.as_dict(),
        "context_arm_source": "experiments/evidence/triage_run_<image>.json "
                              "(committed scan output) under the contexts pre-registered "
                              "in experiments/dataset-b/scenarios.yaml",
    }, indent=2), encoding="utf-8")
    (out_dir / "environment.json").write_text(
        json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
    print(f"\n[+] {out_dir}")
    return out_dir


def run_ladder(args, records, manifest):
    """
    Progressive noise reduction (issue #26) — one signal layer switched on at a time.

    Reports the marginal effect of every layer rather than a single end-to-end figure,
    so a reviewer can see which signal actually removes the noise and what recall each
    removal costs.
    """
    methods = L.build_ladder()
    run = EvaluationRun("noise-ladder", records, args.label, methods=methods,
                        run_id=args.run_id or
                        datetime.now().strftime("%Y%m%d-%H%M%S") + "-ladder")
    summary = run.run()
    rows = L.ladder_rows(summary)

    print(f"\nProgressive noise reduction — {len(run.population):,} records, "
          f"{len(run.positives)} positives, label {args.label}")
    print(f"\n{'':>3} {'layer':<26}{'actionable':>12}{'reduction':>11}{'recall':>9}"
          f"{'d(queue)':>12}{'d(recall)':>11}")
    print("-" * 87)
    for r in rows:
        da = ("" if r["delta_actionable"] is None
              else f"{r['delta_actionable']:+,}")
        dr = ("" if r["delta_recall"] is None
              else f"{r['delta_recall']:+.1%}")
        marker = " " if r["cumulative"] else "."
        print(f"{r['rung']:>3}{marker}{r['label']:<26}{r['actionable']:>12,}"
              f"{fmt_pct(r['workload_reduction']):>11}{fmt_pct(r['recall']):>9}"
              f"{da:>12}{dr:>11}")

    print("\n  . = single-signal alternative, measured against L0 rather than the rung "
          "above it.")

    flat = [r for r in L.inert_rungs(rows) if r["status"] != "inert as documented"]
    inert = [r for r in L.inert_rungs(rows) if r["status"] == "inert as documented"]
    if inert:
        print("\n[*] Rungs that cannot move on this dataset, as documented in "
              "src/evaluation/ladder.py:")
        for r in inert:
            print(f"      {r['rung']} {r['label']:<24} {r['inert']}")
    if flat:
        print("\n[!] Rungs that did not behave as documented — investigate before "
              "citing this table:")
        for r in flat:
            print(f"      {r['rung']} {r['label']:<24} {r['status']}")

    collapsed = L.collapsed_rows(rows)
    print(f"\n[*] Five-stage view for the waterfall figure:")
    for r in collapsed:
        da = "" if r["delta_actionable"] is None else f"{r['delta_actionable']:+,}"
        print(f"      {r['stage']:<20}{r['actionable']:>12,}"
              f"{fmt_pct(r['workload_reduction']):>11}{da:>12}")

    out_dir = Path("experiments/publication") / run.run_id
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)
    import csv
    for fname, data in (("noise_ladder.csv", rows),
                        ("noise_ladder_collapsed.csv", collapsed)):
        with open(out_dir / "tables" / fname, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(data[0]), extrasaction="ignore")
            w.writeheader()
            w.writerows(data)

    write_run(run, summary, None, None, dataset_manifest=manifest,
              config_used=vars(args) | {"snapshots": [str(s) for s in args.snapshots],
                                        "rungs": [r.key for r in L.RUNGS]},
              write_raw=False, out_dir=None)
    print(f"\n[+] {out_dir}")
    return out_dir


def run_ablation(args, records, manifest):
    """
    Component ablation, issue #23 experiment 5B — leave-one-out from the full method.

    Registered as a first-class experiment rather than computed ad hoc, because the
    figure previously quoted in the manuscript was produced on a single snapshot and
    then printed beside three-snapshot numbers. Running it through the same loader as
    every other experiment makes that class of mismatch impossible to reintroduce.
    """
    from src.baselines.kcavp import build_ablation

    methods = build_ablation()
    run = EvaluationRun("component-ablation", records, args.label, methods=methods,
                        run_id=args.run_id or
                        datetime.now().strftime("%Y%m%d-%H%M%S") + "-ablation")
    summary = run.run()

    print(f"\nComponent ablation — {len(run.population):,} records, "
          f"{len(run.positives)} positives, label {args.label}")
    print(f"\n{'variant':<22}{'actionable':>12}{'reduction':>11}{'recall':>9}"
          f"{'caught':>8}{'vs full':>10}")
    print("-" * 72)

    full = summary.get("full")
    rows = []
    for name, s in summary.items():
        caught = len(run._caught(name))
        delta = "" if full is None else f"{s['actionable'] - full['actionable']:+,}"
        print(f"{name:<22}{s['actionable']:>12,}{fmt_pct(s['workload_reduction']):>11}"
              f"{fmt_pct(s['recall']):>9}{caught:>8}{delta:>10}")
        rows.append({"variant": name, "actionable": s["actionable"],
                     "workload_reduction": s["workload_reduction"],
                     "recall": s["recall"], "positives_caught": caught,
                     "delta_actionable_vs_full": (None if full is None else
                                                  s["actionable"] - full["actionable"])})

    base, exploit = summary.get("base"), summary.get("base+exploit")
    if base and exploit:
        added = exploit["actionable"] - base["actionable"]
        gained = len(run._caught("base+exploit")) - len(run._caught("base"))
        print(f"\n[*] The exploit refinement adds {added:,} findings to the queue and "
              f"catches {gained:+d} additional\n    confirmed-exploited CVE(s). Quote "
              f"this figure, not a single-snapshot one.")

    out_dir = Path("experiments/publication") / run.run_id
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)
    import csv
    with open(out_dir / "tables" / "component_ablation.csv", "w", newline="",
              encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    write_run(run, summary, None, None, dataset_manifest=manifest,
              config_used=vars(args) | {"snapshots": [str(s) for s in args.snapshots],
                                        "variants": list(methods)},
              write_raw=False)
    print(f"\n[+] {out_dir}")
    return out_dir


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--experiment", default="historical-main",
                    choices=list(EXPERIMENTS) + list(ALIASES))
    ap.add_argument("--list", action="store_true", help="list experiments and exit")
    ap.add_argument("--snapshots", nargs="+",
                    type=lambda s: datetime.strptime(s, "%Y-%m-%d").date(),
                    default=list(historical.DEFAULT_SNAPSHOTS))
    ap.add_argument("--label", default="later_kev_90d",
                    help="outcome column (default: %(default)s)")
    ap.add_argument("--reference", default="epss_only",
                    help="method to run paired tests against; '' to skip")
    ap.add_argument("--resamples", type=int, default=2000)
    ap.add_argument("--no-ci", action="store_true", help="skip bootstrap CIs (faster)")
    ap.add_argument("--no-raw", action="store_true",
                    help="skip raw_results.csv (it is large)")
    ap.add_argument("--determinism-records", type=int, default=0,
                    help="records to check for determinism; 0 (default) means all of "
                         "them, which is what the manuscript's claim requires")
    ap.add_argument("--run-id", default=None)
    args = ap.parse_args()

    args.experiment = ALIASES.get(args.experiment, args.experiment)

    if args.list:
        for name, desc in EXPERIMENTS.items():
            print(f"  {name:<30} {desc}")
        return 0

    print("=" * 66)
    print(f"{args.experiment}")
    if args.experiment not in WITHOUT_HISTORICAL:
        print(f"snapshots : {', '.join(s.isoformat() for s in args.snapshots)}")
        print(f"label     : {args.label}")
    print("=" * 66)

    if args.experiment in WITHOUT_HISTORICAL:
        manifest = load_manifest()
        if args.experiment == "controlled-ablation":
            run_controlled_ablation(args, [], manifest)
        else:
            run_runtime_attribution(args, [], manifest)
        return 0

    try:
        records = load_records(args.snapshots)
    except FileNotFoundError as e:
        print(f"[!] {e}")
        print("[*] Build it first: python scripts/build_dataset.py --historical")
        return 1

    manifest = load_manifest()
    print(f"[+] {len(records):,} eligible records loaded")

    if args.experiment == "determinism-check":
        # Over the WHOLE corpus by default. This was `records[:20000]` while the
        # manuscript claimed determinism "across all 933,252 records" -- a claim the
        # check did not support, and precisely the kind of gap the evidence manifest
        # exists to surface. The sample size is now a flag, the count actually checked
        # is printed and written to the artifact, and the paper quotes that number.
        subset = records if args.determinism_records <= 0 \
            else records[:args.determinism_records]
        print(f"[*] checking {len(subset):,} of {len(records):,} records")
        result = verify_determinism(subset, args.label)
        result["records_checked"] = len(subset)
        result["records_available"] = len(records)
        print(f"\n{'DETERMINISTIC' if result['deterministic'] else 'NON-DETERMINISTIC'}"
              f" over {result['methods_checked']} methods "
              f"and {len(subset):,} records")

        out_dir = (Path("experiments/publication") /
                   (args.run_id or
                    datetime.now().strftime("%Y%m%d-%H%M%S") + "-determinism"))
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "determinism.json").write_text(
            json.dumps(result, indent=2), encoding="utf-8")
        (out_dir / "config.json").write_text(json.dumps({
            "experiment": "determinism-check",
            "issue": "#22",
            "snapshots": [str(s) for s in args.snapshots],
            "records_checked": len(subset),
            "records_available": len(records),
            "determinism_records_flag": args.determinism_records,
            "compared": "cve_id, decision, score to 9dp, and rank, per method, "
                        "as a streaming BLAKE2b digest",
            "label_field": "unused: determinism is a property of the decision path, "
                           "which never sees the outcome label",
        }, indent=2), encoding="utf-8")
        (out_dir / "environment.json").write_text(
            json.dumps(capture_environment(manifest), indent=2), encoding="utf-8")
        print(f"\n[+] {out_dir}")

        if result["mismatches"]:
            for m in result["mismatches"]:
                print(f"  {m['method']}: {m['differing_rows']} differing rows")
            return 1
        return 0

    if args.experiment == "baseline-threshold-sweep":
        run_sweep(args, records, manifest)
        return 0

    if args.experiment == "kcavp-threshold-sweep":
        run_kcavp_sweep(args, records, manifest)
        return 0

    if args.experiment == "historical-per-snapshot":
        run_per_snapshot(args, records, manifest)
        return 0

    if args.experiment == "ssvc-sensitivity":
        run_ssvc_sensitivity(args, records, manifest)
        return 0

    if args.experiment == "noise-ladder":
        run_ladder(args, records, manifest)
        return 0

    if args.experiment == "component-ablation":
        run_ablation(args, records, manifest)
        return 0

    run_main(args, records, manifest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
