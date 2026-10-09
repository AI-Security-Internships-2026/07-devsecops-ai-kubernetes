#!/usr/bin/env bash
#
# demo_video.sh - a paced, self-explaining run for screen recording.
#
# Written for a video with NO narration: every step prints a banner saying what is about
# to happen and why, so the recording explains itself and a voice-over can be added later
# without re-cutting. Pauses are deliberate - a viewer needs ~2 seconds to read a line
# that took the machine 50 ms to produce.
#
#   bash scripts/demo_video.sh          # full run, about 2 minutes
#   bash scripts/demo_video.sh --fast   # no pauses, for rehearsal
#   bash scripts/demo_video.sh --check  # verify everything is ready, record nothing
#
# Record at 1920x1080 with a terminal of at least 100x30. Everything below fits that.
#
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
export PATH="$PWD/.venv/bin:$PATH"
# Explanations are not part of the decision, and a demo should not wait on a network
# call that adds nothing to what is being shown.
export LLM_PROVIDER=none

PAUSE_SHORT=2
PAUSE_LONG=4
MODE="run"

for arg in "$@"; do
  case "$arg" in
    --fast)  PAUSE_SHORT=0; PAUSE_LONG=0 ;;
    --check) MODE="check" ;;
  esac
done

if [ -t 1 ]; then
  C_T=$'\033[1;36m'; C_K=$'\033[32m'; C_W=$'\033[33m'; C_D=$'\033[2m'; C_0=$'\033[0m'
else
  C_T=""; C_K=""; C_W=""; C_D=""; C_0=""
fi

banner() {
  echo
  echo "${C_T}===============================================================${C_0}"
  echo "${C_T} $1${C_0}"
  [ -n "${2:-}" ] && echo "${C_D} $2${C_0}"
  echo "${C_T}===============================================================${C_0}"
  sleep "$PAUSE_SHORT"
}

note() { echo "${C_D}  $1${C_0}"; }
hold() { sleep "${1:-$PAUSE_SHORT}"; }

# ---------------------------------------------------------------- preflight

preflight() {
  local ok=0
  echo "Checking the demo environment..."
  for c in trivy kubectl python; do
    if command -v "$c" >/dev/null 2>&1; then
      echo "  [ ok ] $c"
    else
      echo "  [FAIL] $c missing"; ok=1
    fi
  done
  if python -c "import src.triage.ssvc" 2>/dev/null; then
    echo "  [ ok ] python package imports"
  else
    echo "  [FAIL] cannot import src.triage.ssvc (is .venv built?)"; ok=1
  fi
  if kubectl get nodes >/dev/null 2>&1; then
    echo "  [ ok ] cluster reachable"
  else
    echo "  [warn] no cluster - the context step will show 'not deployed'"
  fi
  if [ -f datasets/historical/manifest.json ]; then
    echo "  [ ok ] evaluation dataset present"
  else
    echo "  [FAIL] datasets/historical missing"; ok=1
  fi
  # A warm Trivy cache is what keeps the scan inside the video's time budget.
  if [ -d "$HOME/.cache/trivy" ]; then
    echo "  [ ok ] trivy cache warm"
  else
    echo "  [warn] trivy cache cold - first scan will be slow; run once before recording"
  fi
  return $ok
}

if [ "$MODE" = "check" ]; then
  preflight && echo && echo "${C_K}Ready to record.${C_0}" || echo "${C_W}Fix the failures above first.${C_0}"
  exit $?
fi

clear
cat <<'HEADER'

   Kubernetes Context-Aware Vulnerability Prioritization
   -----------------------------------------------------
   Turning a scanner's output into a decision an engineer can act on.

HEADER
hold "$PAUSE_LONG"

# ------------------------------------------------------------------ 1. problem

banner "STEP 1  The problem: a scanner finds too much" \
       "Scanning one ordinary web-server image with Trivy."

trivy image --severity LOW,MEDIUM,HIGH,CRITICAL --quiet --format json nginx:1.21 \
  > /tmp/demo-scan.json 2>/dev/null

TOTAL=$(python - <<'PY'
import json
d = json.load(open("/tmp/demo-scan.json"))
n = sum(len(r.get("Vulnerabilities") or []) for r in (d.get("Results") or []))
print(n)
PY
)
echo
echo "   Image scanned:            nginx:1.21"
echo "   Vulnerabilities found:    ${C_W}${TOTAL}${C_0}"
echo
note "No team can work through a list this long, so in practice none of it gets done."
hold "$PAUSE_LONG"

# ------------------------------------------------------------------ 2. decide

banner "STEP 2  Our tool decides what to actually do" \
       "Same findings, now scored against exploit data and the live cluster."

python -u run.py pipeline nginx:1.21 2>&1 \
  | grep -vE "^\[\*\] (Using|No LLM|Set )" \
  | tail -32
hold "$PAUSE_LONG"

# ------------------------------------------------------------------ 3. reasons

banner "STEP 3  Every decision carries its reason" \
       "Nothing here is a black box - each verdict says why."

python - <<'PY'
import json, pathlib
p = pathlib.Path("experiments/results/triage_run_nginx_1.21.json")
if not p.exists():
    p = pathlib.Path("experiments/results/triage_run.json")
d = json.loads(p.read_text(encoding="utf-8"))
acts = [f for f in d["findings"] if f.get("priority") == "CRITICAL"]
print()
for f in acts[:3]:
    print(f"   {f['cve_id']}   EPSS {float(f.get('epss_score') or 0):.3f}   "
          f"KEV {'yes' if f.get('kev_status') else 'no'}")
    reason = (f.get("decision_rationale") or "").split("|")[0].strip()
    print(f"      -> {reason[:150]}")
    print()
PY
hold "$PAUSE_LONG"

# ------------------------------------------------------------------ 4. context

banner "STEP 4  The same CVE, judged by where it actually runs" \
       "Deployment context changes the answer - this is what makes it different."

python - <<'PY'
from src.triage import ssvc
cve = {"cve_id": "CVE-2024-EXAMPLE", "epss_score": 0.08, "cvss_score": 8.1,
       "severity": "HIGH", "in_kev": False, "affected_packages": ["openssl"]}
rows = [
    ("Internet-facing pod", {"available": True, "deployed": True, "exposed": True}),
    ("Internal-only pod",   {"available": True, "deployed": True, "exposed": False}),
    ("Not running at all",  {"available": True, "deployed": False}),
]
print()
print(f"   {'Where it runs':<24}{'Decision':<12}Why")
print("   " + "-" * 74)
for label, ctx in rows:
    r = ssvc.analyze(cve, False, context=ctx, mode=ssvc.MODE_CLUSTER)
    why = (r["notes"][0] if r["notes"] else "base classification")
    print(f"   {label:<24}{r['decision']:<12}{why[:46]}")
print()
PY
note "One vulnerability. Three places. Three different answers."
hold "$PAUSE_LONG"

# ------------------------------------------------------------------ 5. evidence

banner "STEP 5  Does it hold up at scale?" \
       "Replaying 933,252 real CVE records with the outcome hidden."

python -u scripts/run_evaluation.py --experiment noise-ladder \
  --run-id demo-run 2>&1 | sed -n '/Progressive noise reduction/,/single-signal/p'
hold "$PAUSE_LONG"

# ---------------------------------------------------------------------- close

banner "STEP 6  Everything here is reproducible" \
       "464 automated tests, no network and no cluster needed."

python -m pytest tests/ -q 2>&1 | tail -3
echo
echo "${C_K}   Scanner finds the problems. This decides what to do about them.${C_0}"
echo
hold "$PAUSE_LONG"
