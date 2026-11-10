# Evidence — real pipeline output

Collected 2026-09-01 05:57 UTC · label `week10`

Committed so the integration paths can be reviewed as *output*, not just as code.
Every file is produced by the command listed beside it and passed through
`scripts/collect_evidence.py`, which strips the operator's username, the
hostname and anything key-shaped. Regenerate with:

```bash
python scripts/collect_evidence.py --label <tag>
```

| Artifact | Produced by | What it shows | Size |
|---|---|---|---|
| `scan_cluster_report.md` | `python run.py scan-cluster --namespace default` | Cluster-wide triage: every running image, with Act/Attend/Track counts. | 412 bytes, verbatim |
| `scan_cluster_report.json` | `python run.py scan-cluster --namespace default` | Machine-readable form of the same cluster report. | 1,064 bytes, verbatim |
| `cluster_inventory.json` | `python run.py discover` | Pods, images, phase, exposure and privilege - the K8s context input. | 3,595 bytes, verbatim |
| `falco_alerts.json` | `python run.py falco-capture --live` | Normalised Falco runtime alerts as the tool consumes them. | 21,225 bytes, verbatim |
| `falco_captured.jsonl` | `bash scripts/falco_setup.sh capture 45` | Raw Falco JSONL exactly as the kernel probe emitted it. | 37,374 bytes, verbatim |
| `cve_watch_alerts.md` | `python run.py watch` | Fresh-CVE watcher output: SBOM x feed matches. | 70,462 bytes, verbatim |
| `triage_run.json` | `python run.py pipeline <image>` | Most recent single-image triage run. — vuln-demo:1.0: 175 CVEs, Act 4, Attend 15, reduction 89.1% | 120,462 bytes, verbatim |
| `eval.md` | `python scripts/evaluate_triage.py experiments/results --out eval` | Evaluation tables: baselines, KEV recall, context/runtime effect, attribution. | 3,785 bytes, verbatim |
| `eval.json` | `python scripts/evaluate_triage.py experiments/results --out eval` | Machine-readable evaluation results. | 4,455 bytes, verbatim |
| `triage_run_nginx_1.21.json` | `python run.py pipeline <image>` | Per-image triage output - the file every evaluation number is computed from. — nginx:1.21: 493 CVEs, Act 34, Attend 71, reduction 78.7% | 327,980 bytes, verbatim |
| `triage_run_nginx_latest.json` | `python run.py pipeline <image>` | Per-image triage output - the file every evaluation number is computed from. — nginx:latest: 140 CVEs, Act 5, Attend 5, reduction 92.9% | 92,858 bytes, verbatim |
| `triage_run_redis_6.2.json` | `python run.py pipeline <image>` | Per-image triage output - the file every evaluation number is computed from. — redis:6.2: 85 CVEs, Act 2, Attend 6, reduction 90.6% | 56,292 bytes, verbatim |
| `triage_run_vuln-demo_1.0.json` | `python run.py pipeline <image>` | Per-image triage output - the file every evaluation number is computed from. — vuln-demo:1.0: 175 CVEs, Act 4, Attend 15, reduction 89.1% | 120,462 bytes, verbatim |
| `gatekeeper_vuln-demo_1.0.yaml` | `python run.py pipeline <image> --gatekeeper` | Generated OPA Gatekeeper policy (generate-only; nothing applies it). | 3,381 bytes, verbatim |

> `eval.md` / `eval.json` were regenerated from the committed `triage_run_*.json` in this directory after the evaluator's runtime reporting was corrected. The evaluator is deterministic and offline, so the tables derive from the same per-CVE records already committed here — no re-scan was needed.

---

## Four images, five files (issue #26)

**Four images are scanned**: `nginx:1.21`, `nginx:latest`, `redis:6.2`, `vuln-demo:1.0`.

There are **five** `triage_run*.json` files, because `triage_run.json` is a byte-identical
copy of `triage_run_vuln-demo_1.0.json`, kept under a generic name as "the most recent
single-image run". Counting files therefore gives five images and counting images gives
four. `eval.md` states four, which is correct.

Anything that needs the image count reads it from inside each report rather than from the
filenames — `src.dataset.evidence.available_images()` deduplicates on `container_image`,
and a test pins the behaviour. The duplicate file is kept rather than deleted because
`MANIFEST.md` above has referenced it since week 10 and removing it would break that
reference for no gain.

## Images referenced in the manuscript with no scan committed here

`httpd:2.4.49` carries the CISA KEV case and is the image behind Dataset B's
`not-deployed` scenario and its 130 de-escalations. **No scan of it is committed**, so
that result's input cannot be audited from this repository. Producing it needs Trivy and
Docker but no cluster:

```bash
python run.py pipeline httpd:2.4.49
python scripts/collect_evidence.py --label <tag>
```

Tracked as `httpd-evidence` in `experiments/paper-artifacts.yaml`, where it is recorded
as `missing` rather than omitted.

## Falco capture

`falco_alerts.json` holds 20 alerts and contains **no event that is simultaneously
critical-tier, attributable to a package a finding affects, and landing on a finding at
HIGH**. All three conditions are required for a runtime escalation, which is why none is
demonstrated. The decomposition, per image and per condition, is produced by:

```bash
python scripts/run_evaluation.py --experiment runtime-attribution
```
