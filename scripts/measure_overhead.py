#!/usr/bin/env python3
"""
Computational overhead, measured into a committed artifact (issue #26, `overhead`).

    python scripts/measure_overhead.py --image redis:6.2 --runs 5

Why this exists
---------------
The manuscript's overhead subsection was measured by hand and written to no file, so none
of its numbers regenerated from the repository, and the image it named (redis:7.0) did not
match the only committed redis evidence (redis:6.2). This script measures the same
quantities and writes them, with the environment they were measured in, to
`experiments/publication/paper-overhead/overhead.json`.

What is measured
----------------
* **Decision layer.** Every baseline and K-CAVP classify the full eligible historical
  corpus; median of `--decision-repeats` timings per method.
* **End to end, one image.** `run_pipeline` in a fresh child process per run, so each run
  pays its own imports and nothing is shared between runs. Per run: wall clock, CPU
  (user + system, the child and every process it waited for, Trivy included) and peak
  resident set of the largest single process, from `wait4`. Stage times come from
  wrapping the pipeline's own stage functions, not from a reimplementation.
* **Cold versus warm.** Run 1 follows `trivy clean --scan-cache`, so the image layers are
  analysed afresh; later runs reuse the scan cache. The vulnerability database is
  resident in both cases, and first-run database download is excluded, as stated.

LLM explanations are disabled in the child (provider variables removed), because their
cost is a network round trip to a third party, not a property of the method.

Linux only: `os.wait4` and `ru_maxrss` in kilobytes.
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

OUT_DIR = ROOT / "experiments" / "publication" / "paper-overhead"
LLM_VARIABLES = ("GOOGLE_API_KEY", "GROQ_API_KEY", "LOCAL_LLM_BASE_URL", "LLM_PROVIDER")

# Executed in the child. Wraps the pipeline's stage functions in place and reports the
# time spent inside each, then the total, as one JSON line on stdout.
CHILD = r"""
import json, sys, time
t0 = time.perf_counter()
sys.path.insert(0, {root!r})
from src import pipeline
from src.triage import triage_agent
stages = {{}}
def timed(name, fn):
    def wrapper(*a, **k):
        start = time.perf_counter()
        try:
            return fn(*a, **k)
        finally:
            stages[name] = stages.get(name, 0.0) + time.perf_counter() - start
    return wrapper
pipeline.run_trivy_scan = timed("scan", pipeline.run_trivy_scan)
pipeline.epss_client.run = timed("epss_enrichment", pipeline.epss_client.run)
pipeline._build_context_provider = timed("kubernetes_context",
                                         pipeline._build_context_provider)
pipeline._build_exploit_lookup = timed("exploit_lookup_setup",
                                       pipeline._build_exploit_lookup)
triage_agent.run_triage = timed("kev_and_decision", triage_agent.run_triage)
triage_agent.save_reports = timed("reports", triage_agent.save_reports)
pipeline.write_triage_run = timed("reports", pipeline.write_triage_run)
t1 = time.perf_counter()
report = pipeline.run_pipeline({image!r}, use_k8s_context={k8s!r})
end = time.perf_counter()
print("@@OVERHEAD@@" + json.dumps({{
    "imports_s": t1 - t0, "pipeline_s": end - t1, "stages_s": stages,
    "cves": (report or {{}}).get("summary", {{}}).get("total_cves")}}))
"""


def child_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in LLM_VARIABLES}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def one_run(image: str, k8s: bool) -> dict:
    code = CHILD.format(root=str(ROOT), image=image, k8s=k8s)
    start = time.perf_counter()
    proc = subprocess.Popen([sys.executable, "-c", code], cwd=ROOT, env=child_env(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = proc.stdout.read()
    _, status, usage = os.wait4(proc.pid, 0)
    wall = time.perf_counter() - start
    if os.waitstatus_to_exitcode(status) != 0:
        raise SystemExit(f"[!] pipeline run failed:\n{output[-3000:]}")
    line = next(l for l in output.splitlines() if l.startswith("@@OVERHEAD@@"))
    inner = json.loads(line[len("@@OVERHEAD@@"):])
    return {
        "wall_s": round(wall, 3),
        "cpu_s": round(usage.ru_utime + usage.ru_stime, 3),
        "peak_rss_mb": round(usage.ru_maxrss / 1024, 1),
        "imports_s": round(inner["imports_s"], 3),
        "pipeline_s": round(inner["pipeline_s"], 3),
        "stages_s": {k: round(v, 4) for k, v in inner["stages_s"].items()},
        "cves": inner["cves"],
    }


def end_to_end(image: str, runs: int, k8s: bool) -> dict:
    subprocess.run(["trivy", "clean", "--scan-cache"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    results = []
    for i in range(runs):
        r = one_run(image, k8s)
        r["cache"] = "cold scan cache" if i == 0 else "warm scan cache"
        results.append(r)
        print(f"  run {i + 1}: {r['wall_s']:.2f}s wall, {r['cpu_s']:.2f}s CPU, "
              f"{r['peak_rss_mb']:.0f} MB, stages {r['stages_s']}")
    warm = results[1:] or results
    med = lambda key: round(statistics.median(r[key] for r in warm), 3)   # noqa: E731
    stage_names = sorted({s for r in warm for s in r["stages_s"]})
    return {
        "image": image, "kubernetes_context": k8s, "runs": results,
        "cold": {k: results[0][k] for k in ("wall_s", "cpu_s", "peak_rss_mb")},
        "warm_median": {"wall_s": med("wall_s"), "cpu_s": med("cpu_s"),
                        "peak_rss_mb": med("peak_rss_mb"),
                        "stages_s": {s: round(statistics.median(
                            r["stages_s"].get(s, 0.0) for r in warm), 4)
                            for s in stage_names}},
    }


def decision_layer(repeats: int) -> dict:
    from src.baselines import build_baselines
    from src.dataset import historical

    # The corpus the evaluation scores: eligible rows of every default snapshot, exactly
    # as `run_evaluation.load_records` assembles it.
    records = [r for snap in historical.DEFAULT_SNAPSHOTS
               for r in historical.load(snap) if r["eligible"]]
    out = {"records": len(records), "repeats": repeats, "methods": {}}
    for name, method in build_baselines().items():
        times = []
        for _ in range(repeats):
            start = time.perf_counter()
            method.run(records)
            times.append(time.perf_counter() - start)
        median = statistics.median(times)
        out["methods"][name] = {"seconds_median": round(median, 3),
                                "seconds_all": [round(t, 3) for t in times],
                                "decisions_per_second": round(len(records) / median)}
        print(f"  {name:<20}{median:>8.2f}s  {len(records) / median:>10,.0f}/s")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--image", default="redis:6.2")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--decision-repeats", type=int, default=3)
    ap.add_argument("--no-k8s", action="store_true",
                    help="skip Kubernetes context (no cluster reachable)")
    ap.add_argument("--skip-decision", action="store_true")
    args = ap.parse_args()

    from src.evaluation.runner import capture_environment
    result = {"generated_by": "python " + " ".join(sys.argv),
              "environment": capture_environment(),
              "host": {"cpus": os.cpu_count(), "machine": os.uname().machine,
                       "system": f"{os.uname().sysname} {os.uname().release}"}}
    # End to end FIRST. Linux carries a process's RSS high-water mark into a forked child
    # across exec, so a child spawned after this process has loaded the 933k-record
    # corpus reports the corpus's peak as its own. The first version of this script did
    # that and recorded 1.5 GB for a pipeline that peaks near 150 MB.
    print(f"[*] End to end, {args.image}, {args.runs} runs")
    result["end_to_end"] = end_to_end(args.image, args.runs, not args.no_k8s)
    if not args.skip_decision:
        print("[*] Decision layer, full eligible corpus")
        result["decision_layer"] = decision_layer(args.decision_repeats)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / "overhead.json"
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"[+] {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
