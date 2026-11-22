#!/usr/bin/env python3
"""
Dataset B -- controlled Kubernetes scenarios (issues #21, #24, #25).

Four stages, deliberately separable so that only one of them needs a cluster:

    render    scenarios.yaml -> Kubernetes manifests            (no cluster)
    deploy    apply the manifests and wait for readiness        (cluster)
    collect   scan + triage each scenario, save decisions       (cluster)
    score     compare against the pre-registered expectations   (no cluster)

Splitting render from deploy means the manifests can be reviewed and committed before the
VM session, and splitting collect from score means a long capture is never at risk of
being lost to a scoring bug.

    python scripts/build_dataset_b.py render
    python scripts/build_dataset_b.py deploy
    python scripts/build_dataset_b.py collect --runtime
    python scripts/build_dataset_b.py score
    python scripts/build_dataset_b.py teardown
"""

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.dataset import controlled                                   # noqa: E402

OUT_DIR = controlled.DATASET_B_DIR
MANIFEST_PATH = OUT_DIR / "manifests.yaml"
DECISIONS_DIR = OUT_DIR / "decisions"
RESULTS_PATH = OUT_DIR / "results.json"
BOUND_SWEEP_DIR = OUT_DIR / "bound-sweep"
# None means the default matrix, experiments/dataset-b/scenarios.yaml.
SCENARIOS_PATH = None


def configure(scenarios: str | None = None, out_dir: str | None = None) -> None:
    """
    Point the harness at a different scenario matrix and output directory.

    A separate experiment -- the runtime escalation run under a non-default Falco
    ruleset -- has its own pre-registered matrix and must not overwrite Dataset B's
    decisions or results. Rebinding the paths here keeps every command identical.
    """
    global OUT_DIR, MANIFEST_PATH, DECISIONS_DIR, RESULTS_PATH, BOUND_SWEEP_DIR
    global SCENARIOS_PATH
    if scenarios:
        SCENARIOS_PATH = Path(scenarios)
    if out_dir:
        OUT_DIR = Path(out_dir)
        MANIFEST_PATH = OUT_DIR / "manifests.yaml"
        DECISIONS_DIR = OUT_DIR / "decisions"
        RESULTS_PATH = OUT_DIR / "results.json"
        BOUND_SWEEP_DIR = OUT_DIR / "bound-sweep"


def load_scenarios():
    return controlled.load_scenarios(SCENARIOS_PATH)


def sh(args, check=False, timeout=300):
    """Run a command, returning (rc, stdout, stderr) rather than raising by default."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            print(f"[!] {' '.join(args)}\n{p.stderr.strip()}")
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"{args[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"


# --------------------------------------------------------------------- render

def cmd_render(args):
    scenarios = load_scenarios()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(controlled.render_manifests(scenarios), encoding="utf-8")

    print(f"[+] {len(scenarios)} scenarios -> {MANIFEST_PATH}")
    print(f"\n{'scenario':<30}{'image':<20}{'deployed':>9}{'exposed':>15}"
          f"{'priv':>7}  expect")
    print("-" * 94)
    for s in scenarios:
        marker = " *" if s.is_noisy_context else ""
        print(f"{s.name:<30}{s.image:<20}{str(s.deployed):>9}"
              f"{(s.exposure_type or str(s.exposed)):>15}{str(s.privileged):>7}  "
              f"{s.expect}{marker}")

    noisy = [s for s in scenarios if s.is_noisy_context]
    if noisy:
        print(f"\n  * the pod is deployed as the row says; the engine is handed "
              f"metadata that does not describe it:")
        for s in noisy:
            print(f"      {s.name:<30}{s.context_override}")

    runtime = [s for s in scenarios if s.runtime_actions]
    if runtime:
        print(f"\n[*] {len(runtime)} scenario(s) provoke runtime behaviour; "
              f"collect with --runtime")
    print("\n[*] No cluster was contacted. Review the manifests, then: deploy")
    return 0


# --------------------------------------------------------------------- deploy

def cmd_deploy(args):
    """
    Apply every scenario at once.

    NOTE: this is for inspection and debugging only. Do not collect from a cluster
    deployed this way -- deployment context is resolved by image, and the six scenarios
    sharing nginx:1.21 would all observe the union of each other's exposure and
    privilege. `collect` manages its own deploy/teardown, one scenario at a time.
    """
    print("[*] NOTE: this deploys everything at once, which is only valid for")
    print("    inspection. `collect` deploys one scenario at a time; see its docstring.")
    if not MANIFEST_PATH.exists():
        print("[!] manifests not rendered yet: python scripts/build_dataset_b.py render")
        return 1

    rc, out, err = sh(["kubectl", "apply", "-f", str(MANIFEST_PATH)])
    if rc != 0:
        print(f"[!] kubectl apply failed:\n{err.strip()}")
        return 1
    print(out.strip())

    scenarios = [s for s in load_scenarios() if s.deployed]
    print(f"\n[*] waiting for {len(scenarios)} workload(s) to become ready "
          f"(timeout {args.timeout}s each)")

    not_ready = []
    for s in scenarios:
        rc, _, err = sh(["kubectl", "rollout", "status",
                         f"deployment/{s.workload_name}", "-n", s.namespace,
                         f"--timeout={args.timeout}s"], timeout=args.timeout + 30)
        status = "ready" if rc == 0 else "NOT READY"
        print(f"    {s.workload_name:<28} {status}")
        if rc != 0:
            not_ready.append(s.workload_name)

    if not_ready:
        print(f"\n[!] {len(not_ready)} workload(s) not ready. Image pulls on a fresh "
              f"node are\n    the usual cause; check: kubectl describe pod -n "
              f"{scenarios[0].namespace}")
        return 1

    print("\n[+] all workloads ready. Next: collect")
    return 0


# -------------------------------------------------------------------- collect

def preflight_context() -> bool:
    """
    Refuse to collect unless the pipeline can actually read deployment context.

    Why this is a hard failure rather than a warning
    ------------------------------------------------
    The production pipeline degrades gracefully when no cluster is reachable: it prints
    "skipping K8s context" and triages on intrinsic signals alone. For an operator that
    is correct -- a scan without a cluster is still useful.

    For *this* harness it is the worst possible behaviour. Dataset B exists solely to
    measure the effect of deployment context. Without context every scenario returns the
    same decisions, every comparison scores 0%, and the output is a clean-looking table
    of null results that is indistinguishable from "contextual prioritization does not
    work". That exact run happened: `kubectl` worked throughout, because the snap wrapper
    reads MicroK8s's own credentials, while the Python client found no ~/.kube/config and
    silently reported no cluster.

    So the harness checks the path the measurement actually depends on -- the Python
    context provider -- rather than trusting that a working `kubectl` implies one.
    """
    try:
        from src.context.k8s_context import discover_pods
    except Exception as e:                                  # pragma: no cover
        print(f"[!] cannot import the context provider: {e}")
        return False

    ctx = discover_pods()
    if ctx.get("available"):
        print(f"[+] context provider reachable ({len(ctx.get('pods', []))} pods visible)")
        return True

    print("[!] REFUSING TO COLLECT: the Python context provider cannot reach a cluster.")
    print("    Every scenario would return identical decisions and score 0%, which looks")
    print("    like a real null result. That is worse than failing.")
    print()
    print("    `kubectl` working is not sufficient -- a snap/wrapper client may read")
    print("    credentials the Python client never looks at. Fix the kubeconfig:")
    print()
    print("      MicroK8s : microk8s config > ~/.kube/config && chmod 600 ~/.kube/config")
    print("      k3s      : sudo cat /etc/rancher/k3s/k3s.yaml > ~/.kube/config")
    print("      other    : export KUBECONFIG=/path/to/config")
    return False


def triage_run_path(image: str) -> Path:
    """Where `run.py pipeline` leaves its compact per-image output."""
    safe = image.replace("/", "_").replace(":", "_").replace("@", "_")
    return Path("experiments/results") / f"triage_run_{safe}.json"


def apply_scenario(scenario):
    """Apply just this scenario's objects."""
    manifest = controlled.render_manifests([scenario])
    p = subprocess.run(["kubectl", "apply", "-f", "-"], input=manifest,
                       capture_output=True, text=True, timeout=120)
    return p.returncode == 0, (p.stdout or p.stderr).strip()


def delete_scenario(scenario):
    """Remove this scenario's workload so the next one starts from a clean cluster."""
    sh(["kubectl", "delete", "deployment,service", "-n", scenario.namespace,
        "-l", f"scenario={scenario.name}", "--ignore-not-found", "--wait=true"],
       timeout=180)


def cmd_collect(args):
    """
    Scan and triage every scenario, one at a time, saving one decision file each.

    Why strictly one scenario is live at a time
    -------------------------------------------
    The context provider resolves deployment context **by image**: it finds every pod
    running that image and aggregates with `any()` over exposure and privilege. Six of
    our scenarios run `nginx:1.21`. Deployed simultaneously, every nginx scan would
    therefore observe `exposed=True` *and* `privileged=True` -- the union of all six --
    and every scenario would receive identical context.

    That failure is silent. The scans succeed, the decisions look plausible, and the
    scoring reports that context had no differential effect, which is indistinguishable
    from the method not working. So each scenario is deployed, scanned and torn down in
    turn, and the cluster holds at most one scenario at any moment.

    It is also simply what a controlled experiment means here: the independent variable
    is the deployment context, so nothing else may vary -- including other scenarios.

    The pipeline is invoked exactly as an operator would invoke it rather than by calling
    the engine directly, because the thing under test includes the context provider and
    the scanner integration.
    """
    scenarios = load_scenarios()
    DECISIONS_DIR.mkdir(parents=True, exist_ok=True)

    if not preflight_context():
        return 1

    if args.runtime:
        rc, _, _ = sh(["kubectl", "get", "ns", "falco"])
        if rc != 0:
            print("[!] --runtime given but the falco namespace does not exist.")
            print("    Install it first: bash scripts/falco_setup.sh install")
            return 1

    # Nothing from a previous run may still be standing, for the same reason.
    print("[*] clearing any existing scenario workloads...")
    for s in scenarios:
        delete_scenario(s)

    collected, failed = [], []
    for s in scenarios:
        print(f"\n=== {s.name} ({s.image}) " + "=" * max(4, 44 - len(s.name)))
        # Recorded before anything is deployed: runtime evidence older than this belongs
        # to some other run, even when it comes from a pod of the same Deployment.
        scenario_started = time.time()

        if s.deployed:
            ok, msg = apply_scenario(s)
            if not ok:
                print(f"[!] apply failed: {msg[:300]}")
                failed.append(s.name)
                continue
            rc, _, _ = sh(["kubectl", "rollout", "status",
                           f"deployment/{s.workload_name}", "-n", s.namespace,
                           f"--timeout={args.ready_timeout}s"],
                          timeout=args.ready_timeout + 30)
            if rc != 0:
                print(f"[!] {s.workload_name} did not become ready")
                failed.append(s.name)
                delete_scenario(s)
                continue
            print(f"[+] {s.workload_name} ready")
        else:
            # The condition under test is the image's *absence*, so the correct action
            # is to deploy nothing and confirm nothing else is running it.
            print("[*] deliberately not deployed; confirming the image is absent")

        if s.runtime_actions and args.runtime:
            provoke_runtime(s)

        # A noisy-context scenario hands the engine metadata that does NOT describe the
        # pod just deployed. Without passing it explicitly, the pipeline would discover
        # the real context and the scenario would silently test the case it claims not
        # to -- which is exactly what happened until this flag existed.
        override = (["--context-override-json", json.dumps(s.context_override)]
                    if s.context_override is not None else [])
        if override:
            print(f"[*] context override: engine receives {s.context_override}, "
                  f"not what the cluster reports")
        # Runtime evidence is isolated to this scenario's own pods AND to this run.
        # Falco's log outlives any one scenario and several share an image, so the
        # workload filter stops a scenario inheriting the alerts provoked in the
        # scenarios before it. A re-run deploys pods from an identical template, so the
        # time window stops it inheriting the alerts its own earlier run left behind.
        runtime = []
        if s.runtime_actions and args.runtime:
            window = int(time.time() - scenario_started) + 5
            runtime = ["--falco-live", "--falco-workload", s.workload_name,
                       "--falco-since-seconds", str(window)]
        rc, out, err = sh([sys.executable, "run.py", "pipeline", s.image]
                          + runtime + override,
                          timeout=args.timeout)
        produced = triage_run_path(s.image)
        if rc != 0 or not produced.exists():
            print(f"[!] pipeline failed for {s.name}: {(err or out).strip()[-400:]}")
            failed.append(s.name)
            delete_scenario(s)
            continue

        # Copied immediately: the pipeline's output path is keyed on the image, so the
        # next scenario sharing this image would overwrite it.
        target = DECISIONS_DIR / f"{s.name}.json"
        target.write_text(produced.read_text(encoding="utf-8"), encoding="utf-8")
        collected.append(s.name)
        print(f"[+] decisions -> {target}")

        delete_scenario(s)

    meta = {
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scenarios_collected": collected,
        "scenarios_failed": failed,
        "runtime_enabled": bool(args.runtime),
        "git_commit": sh(["git", "rev-parse", "HEAD"])[1].strip(),
    }
    (OUT_DIR / "collection.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(f"\n[+] {len(collected)} collected, {len(failed)} failed")
    if failed:
        print(f"[!] failed: {', '.join(failed)}")
        return 1
    print("[*] Next: score")
    return 0


def provoke_runtime(scenario):
    """
    Trigger the declared runtime behaviour inside the scenario's pod.

    Actions are benign by construction -- reading a file, starting a shell that exits
    immediately. They exist to make Falco emit an alert with a known, labelled cause, so
    attribution has ground truth to be measured against. Nothing is exploited.
    """
    rc, out, _ = sh(["kubectl", "get", "pods", "-n", scenario.namespace,
                     "-l", f"app={scenario.workload_name}",
                     "-o", "jsonpath={.items[0].metadata.name}"])
    pod = out.strip()
    if rc != 0 or not pod:
        print(f"[!] no pod found for {scenario.name}; runtime actions skipped")
        return

    for action in scenario.runtime_actions:
        cmd = action.get("command") or []
        label = action.get("action", "action")
        print(f"[*] provoking {label!r} in {pod} -> expect Falco rule "
              f"{action.get('expect_falco_rule')!r}")
        sh(["kubectl", "exec", "-n", scenario.namespace, pod, "--", *cmd], timeout=60)

    # Falco buffers and the pipeline reads the alert stream afterwards, so a short
    # settle beats racing the alert out of the pod's stdout.
    time.sleep(5)


# ---------------------------------------------------------------------- score

def cmd_score(args):
    scenarios = load_scenarios()
    decisions, kev = {}, {}
    for s in scenarios:
        path = DECISIONS_DIR / f"{s.name}.json"
        if not path.exists():
            print(f"[!] missing decisions for {s.name}; run collect first")
            return 1
        report = json.loads(path.read_text(encoding="utf-8"))
        decisions[s.name] = priorities_from(report)
        kev[s.name] = kev_from(report)

    print(f"\nDataset B -- {len(scenarios)} scenarios "
          f"({sum(1 for s in scenarios if s.is_reference)} references)")
    for s in scenarios:
        if s.is_reference:
            print(f"    reference {s.name:<18} {s.image:<18} "
                  f"{len(decisions[s.name])} findings")
    print(f"\n{'scenario':<34}{'expect':<14}{'n':>6}{'as expected':>13}{'wrong':>8}"
          f"{'flat':>7}{'rate':>8}{'movable':>9}{'of movable':>11}")
    print("-" * 110)

    results = []
    for s in scenarios:
        if s.is_reference:
            continue
        r = controlled.score(decisions[s.compare_to], decisions[s.name], s,
                             kev_cves=kev[s.name])
        results.append(r)
        rate = "n/a" if r["agreement_rate"] is None else f"{r['agreement_rate']:.1%}"
        mrate = ("n/a" if r["movable_agreement_rate"] is None
                 else f"{r['movable_agreement_rate']:.1%}")
        print(f"{r['scenario']:<34}{r['expected_direction']:<14}"
              f"{r['findings_compared']:>6}{r['moved_as_expected']:>13}"
              f"{r['wrong_direction']:>8}{r['unchanged']:>7}{rate:>8}"
              f"{r['movable']:>9}{mrate:>11}")
        if r["exempt_findings_compared"]:
            er = ("n/a" if r["exempt_agreement_rate"] is None
                  else f"{r['exempt_agreement_rate']:.1%}")
            print(f"{'  └ exempt CVEs':<34}{r['exempt_expected_direction']:<14}"
                  f"{r['exempt_findings_compared']:>6}"
                  f"{r['exempt_moved_as_expected']:>13}"
                  f"{r['exempt_wrong_direction']:>8}{r['exempt_unchanged']:>7}{er:>8}")
        if r["exempt_cves_missing"]:
            print(f"    [!] exempt CVEs absent from the scan: "
                  f"{', '.join(r['exempt_cves_missing'])}")

    # If every scenario that should have moved findings moved none at all, the likely
    # cause is a systematically absent signal rather than a method that does nothing.
    # Saying so here matters because results.json outlives the run that produced it.
    movers = [r for r in results if r["expected_direction"] != controlled.SAME]
    if movers and all(r["moved_as_expected"] == 0 and r["wrong_direction"] == 0
                      for r in movers):
        print()
        print("[!] EVERY scenario that should have moved findings moved NONE.")
        print("    Before reporting this as a null result, check that the signal was")
        print("    present at all -- a context provider that cannot reach the cluster")
        print("    produces exactly this table. Verify with:")
        print("      python -c \"from src.context.k8s_context import discover_pods;"
              " print(discover_pods()['available'])\"")

    wrong = [r for r in results
             if r["wrong_direction"] or r["exempt_wrong_direction"]]
    if wrong:
        print(f"\n[!] {len(wrong)} scenario(s) moved findings the WRONG way. This is a "
              f"result, not\n    a crash -- report it. Scenarios: "
              f"{', '.join(r['scenario'] for r in wrong)}")

    RESULTS_PATH.write_text(json.dumps(
        {"scored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
         "results": results}, indent=2), encoding="utf-8")
    print(f"\n[+] {RESULTS_PATH}")
    return 0


def kev_from(report: dict) -> set:
    """CVEs the scan flagged as being in CISA KEV."""
    out = set()
    for f in report.get("findings", report.get("results", [])) or []:
        cve_id = f.get("cve_id") or f.get("id")
        if cve_id and f.get("kev_status"):
            out.add(cve_id)
    return out


def priorities_from(report: dict) -> dict:
    """cve_id -> priority, from a pipeline JSON report."""
    out = {}
    for finding in report.get("findings", report.get("results", [])) or []:
        cve_id = finding.get("cve_id") or finding.get("id")
        priority = finding.get("priority") or finding.get("severity")
        if cve_id and priority:
            # A CVE can appear once per affected package; the scenario comparison is
            # per CVE, so keep the highest priority seen for it.
            prev = out.get(cve_id)
            ladder = controlled._LADDER
            if prev is None or (priority in ladder and prev in ladder
                                and ladder.index(priority) > ladder.index(prev)):
                out[cve_id] = priority
    return out


# ---------------------------------------------------------------- bound sweep

BOUND_LEVELS = (0, 1, 2, -1)


def rescore(report: dict, scenario, level: int) -> dict:
    """
    cve_id -> priority, re-scoring one committed decision file under a given bound.

    Uses the context and the image-matched Falco alerts the live run recorded, and
    infers the mode exactly as the live pipeline does. Re-scoring at the shipped bound
    must therefore reproduce the live decisions; `cmd_bound_sweep` checks that before it
    writes anything, because a re-score that disagrees with the run it reconstructs is
    measuring the reconstruction rather than the bound.
    """
    from src.dataset import evidence
    from src.triage.thresholds import DEFAULTS

    if "context" not in report:
        raise ValueError(
            f"{scenario.name}: decision file predates context recording; re-collect it")
    runtime = None
    if "runtime_alerts" in report:
        alerts = report.get("runtime_alerts") or []
        runtime = (evidence.runtime_provider(alerts) if alerts
                   else (report.get("runtime") or {"available": True, "count": 0}))
    return evidence.decisions_under(
        report.get("findings") or [], context=report.get("context"),
        thresholds=DEFAULTS.replace(max_escalation_levels=level),
        runtime=runtime, mode=None)


def cmd_bound_sweep(args):
    """
    Experiment 6B, regenerated from committed decision files rather than ad hoc.

    The September sweep had no committed generator, so it could not be rebuilt from the
    repository. This re-scores each scenario's recorded findings, context and alerts
    under bounds 0, +1, +2 and unbounded, offline, and scores each set with the same
    `controlled.score` the live run uses.
    """
    from src.triage.thresholds import DEFAULTS

    scenarios = load_scenarios()
    reports = {}
    for s in scenarios:
        path = DECISIONS_DIR / f"{s.name}.json"
        if not path.exists():
            print(f"[!] missing decisions for {s.name}; run collect first")
            return 1
        reports[s.name] = json.loads(path.read_text(encoding="utf-8"))

    # Fidelity check first. If the reconstruction cannot reproduce the live decisions at
    # the shipped bound, every other level is meaningless.
    shipped = DEFAULTS.max_escalation_levels
    mismatched = {}
    for s in scenarios:
        live = priorities_from(reports[s.name])
        rebuilt = rescore(reports[s.name], s, shipped)
        differ = sorted(c for c in live if rebuilt.get(c) != live[c])
        if differ:
            mismatched[s.name] = differ
    if mismatched:
        print("[!] REFUSING TO WRITE: the offline re-score does not reproduce the live "
              "decisions at the shipped bound.")
        for name, cves in mismatched.items():
            print(f"    {name}: {len(cves)} finding(s) differ, e.g. {cves[:3]}")
        return 1
    print(f"[+] re-score at the shipped bound (+{shipped}) reproduces the live "
          f"decisions for all {len(scenarios)} scenarios")

    BOUND_SWEEP_DIR.mkdir(parents=True, exist_ok=True)
    print(f"\n{'bound':<10}{'escalated':>11}{'de-escalated':>14}{'wrong':>8}")
    print("-" * 43)
    for level in BOUND_LEVELS:
        decisions = {s.name: rescore(reports[s.name], s, level) for s in scenarios}
        results = []
        for s in scenarios:
            if s.is_reference:
                continue
            results.append(controlled.score(
                decisions[s.compare_to], decisions[s.name], s,
                kev_cves=kev_from(reports[s.name])))
        up = sum(1 for r in results for e in r["per_cve"]
                 if e["direction"] == controlled.UP)
        down = sum(1 for r in results for e in r["per_cve"]
                   if e["direction"] == controlled.DOWN)
        wrong = sum(r["wrong_direction"] for r in results)
        label = "unbounded" if level < 0 else f"+{level}"
        print(f"{label:<10}{up:>11}{down:>14}{wrong:>8}")
        (BOUND_SWEEP_DIR / f"results-levels-{level}.json").write_text(json.dumps({
            "scored_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "max_escalation_levels": level,
            "generated_by": "python scripts/build_dataset_b.py bound-sweep",
            "source": "decisions/ (offline re-score; verified against live at +"
                      f"{shipped})",
            "results": results}, indent=2), encoding="utf-8")
    print(f"\n[+] {BOUND_SWEEP_DIR}")
    return 0


# ------------------------------------------------------------------- teardown

def cmd_teardown(args):
    namespaces = sorted({s.namespace for s in load_scenarios()})
    for ns in namespaces:
        rc, out, err = sh(["kubectl", "delete", "namespace", ns, "--wait=false"])
        print(out.strip() or err.strip())
    print("[+] teardown requested (running in the background)")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenarios", default=None,
                    help="scenario matrix (default: experiments/dataset-b/scenarios.yaml)")
    ap.add_argument("--out-dir", default=None,
                    help="where decisions/, results.json and bound-sweep/ go "
                         "(default: experiments/dataset-b)")
    sub = ap.add_subparsers(dest="command", required=True)

    sub.add_parser("render", help="scenarios.yaml -> manifests (no cluster)")

    p = sub.add_parser("deploy", help="apply manifests and wait for readiness")
    p.add_argument("--timeout", type=int, default=180)

    p = sub.add_parser("collect", help="scan + triage every scenario")
    p.add_argument("--runtime", action="store_true",
                   help="provoke the declared runtime actions and read Falco alerts")
    p.add_argument("--timeout", type=int, default=900,
                   help="per-scenario pipeline timeout")
    p.add_argument("--ready-timeout", type=int, default=180,
                   help="how long to wait for a scenario workload to become ready")

    sub.add_parser("score", help="compare against the pre-registered expectations")
    sub.add_parser("bound-sweep",
                   help="experiment 6B: re-score decisions/ under bounds 0/1/2/unbounded")
    sub.add_parser("teardown", help="delete the scenario namespaces")

    args = ap.parse_args()
    configure(args.scenarios, args.out_dir)
    return {"render": cmd_render, "deploy": cmd_deploy, "collect": cmd_collect,
            "score": cmd_score, "bound-sweep": cmd_bound_sweep,
            "teardown": cmd_teardown}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
