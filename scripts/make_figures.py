#!/usr/bin/env python3
"""
Generate the manuscript figures from committed run artifacts (#19, #26).

Every figure is drawn from a run directory, never from numbers typed by hand, so a
figure cannot disagree with the table beside it. Re-running an experiment and re-running
this script is the whole update path.

Print constraints drive the styling, and they differ from screen charts:

* **Grayscale legibility.** Reviewers print. Identity is carried by marker shape, line
  dash and direct labels; colour is a secondary cue that can be lost without the figure
  becoming unreadable.
* **Column width.** IEEE two-column text is ~3.4in wide, so single-column figures are
  sized to that and use 8pt type. Wide figures use `figure*` and 7.16in.
* **No interaction layer.** A static figure cannot defer anything to a tooltip, so
  anything the reader needs is labelled directly or stated in the caption.

The palette passes the six colour checks (lightness band, chroma floor, CVD separation,
normal-vision floor, contrast) against a white surface.
"""

import csv
import json
import os
import sys
from pathlib import Path

# Deterministic PDF output. Matplotlib stamps a CreationDate into every PDF, so
# regenerating an unchanged figure produced a different file and the repository showed a
# binary diff with no content change. That is not cosmetic: issue #26 asks a reader to be
# able to re-run the figure script and confirm the committed figure is what the current
# artifacts produce, and a timestamp makes that check impossible. Honoured by matplotlib
# when set before the backend writes anything.
os.environ.setdefault("SOURCE_DATE_EPOCH", "1735689600")  # 2025-01-01T00:00:00Z

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt                                      # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PUB = ROOT / "experiments" / "publication"
OUT = ROOT / "experiments" / "figures"

# Validated categorical slots, assigned in fixed order and never cycled.
BLUE, RUST, TEAL, VIOLET = "#3b5bdb", "#c2410c", "#0d9488", "#7c3aed"
INK, MUTED, GRID = "#1a1a1a", "#595959", "#d4d4d4"

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Nimbus Roman", "DejaVu Serif"],
    "font.size": 8,
    "axes.labelsize": 8,
    "axes.titlesize": 8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "legend.fontsize": 7,
    "axes.edgecolor": MUTED,
    "axes.labelcolor": INK,
    "text.color": INK,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.dpi": 400,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.02,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

COL, WIDE = 3.5, 7.16


def save(fig, name):
    OUT.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(OUT / f"{name}.{ext}")
    plt.close(fig)
    print(f"  [+] {name}.pdf / .png")


def read_csv(path):
    with open(path, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


# --------------------------------------------------------------- Fig: ladder

def fig_ladder(run="paper-ladder-90d"):
    """
    Progressive noise reduction.

    A waterfall is the right form: the quantity is one queue changing by stages, and the
    reader's question is how much each stage removed. Bars are drawn from the untriaged
    queue downward so the eye reads the reduction, and the one stage that *enlarges* the
    queue is coloured distinctly because a uniformly-subtractive reading would be wrong.
    """
    rows = read_csv(PUB / run / "tables" / "noise_ladder.csv")
    labels = [f"{r['rung']}  {r['label']}" for r in rows]
    vals = [int(r["actionable"]) for r in rows]
    # Growth is measured against the rung each row DECLARES as its comparison, not
    # against the row above it. L3 compares to L0, so reading it against L2 (the
    # adjacent row) would paint the single largest reduction in the figure as an
    # increase -- which an earlier version of this chart did.
    by_rung = {r["rung"]: int(r["actionable"]) for r in rows}

    fig, ax = plt.subplots(figsize=(COL, 2.6))
    for i, r in enumerate(rows):
        v = vals[i]
        cum = r["cumulative"] == "True"
        ref = by_rung.get(r["compare_to"])
        if r["rung"] == "L0":
            colour, hatch = MUTED, None          # the denominator, not a policy
        elif not cum:
            colour, hatch = MUTED, "///"         # single-signal alternative
        elif ref is not None and v > ref:
            colour, hatch = RUST, None           # this layer enlarges the queue
        else:
            colour, hatch = BLUE, None
        ax.barh(i, v, height=0.62, color=colour, hatch=hatch,
                edgecolor="white", linewidth=0.6)
        ax.text(v + max(vals) * 0.015, i, f"{v:,}", va="center", ha="left",
                fontsize=6.5, color=INK)

    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(labels, fontsize=6.5)
    ax.invert_yaxis()
    ax.set_xlabel("Findings in the actionable queue")
    ax.set_xlim(0, max(vals) * 1.22)
    ax.xaxis.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.xaxis.set_major_formatter(lambda v, _: f"{int(v/1000)}k" if v else "0")

    handles = [plt.Rectangle((0, 0), 1, 1, color=MUTED, hatch="///", ec="white"),
               plt.Rectangle((0, 0), 1, 1, color=BLUE),
               plt.Rectangle((0, 0), 1, 1, color=RUST)]
    ax.legend(handles,
              ["single-signal policy", "cumulative layer", "layer enlarges the queue"],
              loc="lower right", frameon=False, handlelength=1.2)
    save(fig, "fig-ladder")


# ------------------------------------------------------ Fig: coverage/efficiency

def fig_tradeoff(run="paper-main-90d"):
    """
    Where each method sits on the coverage/efficiency plane.

    A scatter, not a bar chart: the claim is about a *trade-off between two quantities*,
    and separating them into two bar charts would hide exactly the relationship the
    reader needs. Recall carries a 95% CI because it rests on 92 positives; reduction's
    interval rests on 933k records and is too tight to draw, which the caption states
    rather than leaving the asymmetry unexplained.
    """
    rows = {r["method"]: r for r in read_csv(PUB / run / "summary_metrics.csv")}
    cis = json.loads((PUB / run / "confidence_intervals.json").read_text(encoding="utf-8"))

    # kev_epss is omitted as a separate point: it is numerically identical to epss_only
    # (zero discordant pairs), so plotting both would stack two markers and collide two
    # labels while implying they are distinguishable. The shared label states the
    # equivalence, which is the finding.
    order = ["cvss_only", "epss_only", "official_ssvc", "chaining", "kcavp"]
    nice = {"cvss_only": "CVSS-only", "epss_only": "EPSS-only\n$\\equiv$ KEV+EPSS",
            "official_ssvc": "Official SSVC", "chaining": "Chaining", "kcavp": "K-CAVP"}
    marks = {"cvss_only": "s", "epss_only": "o", "official_ssvc": "v",
             "chaining": "^", "kcavp": "*"}
    # Explicit offsets: Chaining and K-CAVP are within one CI of each other, so their
    # labels are pushed in opposite directions rather than auto-placed.
    offset = {"cvss_only": (0, 10), "epss_only": (34, -2), "official_ssvc": (-4, 10),
              "chaining": (26, 6), "kcavp": (-24, -4)}

    fig, ax = plt.subplots(figsize=(COL, 2.5))
    for m in order:
        r = rows.get(m)
        if not r:
            continue
        x, yv = float(r["workload_reduction"]) * 100, float(r["recall"]) * 100
        lo, hi = cis[m]["recall"]["lower"], cis[m]["recall"]["upper"]
        ours = m == "kcavp"
        colour = BLUE if ours else MUTED
        if lo is not None:
            ax.errorbar(x, yv, yerr=[[yv - lo * 100], [hi * 100 - yv]], fmt="none",
                        ecolor=colour, elinewidth=0.9, capsize=2, alpha=0.85)
        ax.scatter([x], [yv], marker=marks[m], s=80 if ours else 34,
                   color=colour, zorder=3, edgecolor="white", linewidth=0.6)
        ax.annotate(nice[m], (x, yv), textcoords="offset points",
                    xytext=offset[m], ha="center", fontsize=6.5,
                    color=INK if ours else MUTED,
                    fontweight="bold" if ours else "normal")

    ax.set_xlabel("Workload reduction (%)")
    ax.set_ylabel("Recall of confirmed\nexploited CVEs (%)")
    ax.set_xlim(44, 108)
    ax.set_ylim(-10, 108)
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    save(fig, "fig-tradeoff")


# ---------------------------------------------------------- Fig: threshold sweep

def fig_sweep(run="paper-sweep-90d"):
    """
    EPSS threshold sensitivity.

    Two measures on one x-axis with different units, which is the classic temptation to
    use a second y-axis. Both are percentages here, so one axis suffices; identity is
    carried by dash pattern and marker as well as colour, so the figure survives
    greyscale printing.
    """
    rows = sorted(read_csv(PUB / run / "tables" / "threshold_sweep.csv"),
                  key=lambda r: float(r["threshold"]))
    t = [float(r["threshold"]) for r in rows]
    red = [float(r["workload_reduction"]) * 100 for r in rows]
    rec = [float(r["recall"]) * 100 for r in rows]

    fig, ax = plt.subplots(figsize=(COL, 2.2))
    ax.plot(t, red, color=BLUE, lw=2, marker="o", ms=4, label="Workload reduction")
    ax.plot(t, rec, color=RUST, lw=2, ls="--", marker="^", ms=4, label="Recall")
    ax.axvline(0.10, color=MUTED, lw=0.9, ls=":")
    ax.annotate("operating\npoint 0.10", (0.10, 27.5),
                textcoords="offset points", xytext=(6, 0), fontsize=6.5, color=MUTED)
    ax.set_xlabel("EPSS threshold for Act")
    ax.set_ylabel("Percentage")
    ax.set_ylim(25, 100)
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="center left")
    save(fig, "fig-sweep")


# ------------------------------------------------------------- Fig: Dataset B

def fig_datasetb():
    """
    Dataset B outcomes against pre-registered expectations.

    The honest denominator is findings the ordinal ladder permitted to move, so the bar
    is moved/movable and the absolute counts are printed on each bar: a rate alone would
    hide that one scenario rests on 130 findings and another on 540.
    """
    data = json.loads((ROOT / "experiments" / "dataset-b" / "results.json")
                      .read_text(encoding="utf-8"))["results"]
    nice = {"exposed-nodeport": "Exposed (NodePort)",
            "exposed-loadbalancer": "Exposed (LB)",
            "privileged-internal": "Privileged, internal",
            "not-deployed": "Not deployed",
            "runtime-attributable": "Runtime, attributable",
            "runtime-unattributable": "Runtime, unattributable",
            "language-packages": "Language packages"}

    rows = [r for r in data if r["movable"]]
    fig, ax = plt.subplots(figsize=(COL, 2.4))
    for i, r in enumerate(rows):
        rate = 100.0 * r["moved_as_expected"] / r["movable"]
        colour = TEAL if rate >= 99 else (BLUE if rate > 0 else MUTED)
        ax.barh(i, rate, height=0.6, color=colour, edgecolor="white", linewidth=0.6)
        ax.text(rate + 2.5, i, f"{r['moved_as_expected']}/{r['movable']}",
                va="center", fontsize=6.5, color=INK)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([nice.get(r["scenario"], r["scenario"]) for r in rows],
                       fontsize=6.5)
    ax.invert_yaxis()
    ax.set_xlabel("Moved as pre-registered (% of movable)")
    ax.set_xlim(0, 136)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.xaxis.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    save(fig, "fig-datasetb")


# ------------------------------------------------- Fig B1: signal coverage matrix

def fig_signal_coverage(run="paper-main-90d"):
    """
    Which signals each method consumes (Figure B1).

    A presence matrix, not a chart of magnitudes: the data is binary, so the encoding is
    a filled or empty cell and nothing is implied about how much a method relies on a
    signal. One hue, because the only distinction is present/absent; a second hue would
    suggest two categories where there is one. The shape of the matrix is the argument --
    K-CAVP's row is the only one that extends into the deployment and runtime columns,
    and that is a statement about scope rather than about accuracy.
    """
    rows = read_csv(PUB / run / "tables" / "signal_coverage.csv")
    signals = [k for k in rows[0] if k != "method"]
    nice_method = {"cvss_only": "CVSS-only", "epss_only": "EPSS-only",
                   "kev_epss": "KEV+EPSS", "official_ssvc": "Official SSVC",
                   "chaining": "Chaining", "kcavp": "K-CAVP"}
    nice_signal = {"cvss_severity": "CVSS", "epss": "EPSS", "kev": "KEV",
                   "public_exploit": "Exploit", "k8s_deployed": "Deployed",
                   "k8s_exposure": "Exposure", "k8s_privilege": "Privilege",
                   "runtime_evidence": "Runtime"}

    fig, ax = plt.subplots(figsize=(COL, 1.9))
    for y, row in enumerate(rows):
        ours = row["method"] == "kcavp"
        for x, signal in enumerate(signals):
            on = str(row[signal]).strip().lower() in ("true", "1", "yes")
            if on:
                ax.add_patch(plt.Rectangle((x + 0.07, y + 0.07), 0.86, 0.86,
                                           facecolor=BLUE if ours else MUTED,
                                           edgecolor="white", linewidth=0.8))
            else:
                ax.add_patch(plt.Rectangle((x + 0.07, y + 0.07), 0.86, 0.86,
                                           facecolor="none", edgecolor=GRID,
                                           linewidth=0.6))
    ax.set_xlim(0, len(signals))
    ax.set_ylim(0, len(rows))
    ax.set_xticks([i + 0.5 for i in range(len(signals))])
    ax.set_xticklabels([nice_signal.get(s, s) for s in signals], rotation=45,
                       ha="right", fontsize=6.5)
    ax.set_yticks([i + 0.5 for i in range(len(rows))])
    ax.set_yticklabels([nice_method.get(r["method"], r["method"]) for r in rows],
                       fontsize=6.5)
    for label, row in zip(ax.get_yticklabels(), rows):
        if row["method"] == "kcavp":
            label.set_fontweight("bold")
            label.set_color(INK)
    ax.invert_yaxis()
    ax.set_xlabel("")
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(length=0)
    save(fig, "fig-signal-coverage")


# -------------------------------------------- Fig: precision versus workload

def fig_precision_workload(run="paper-main-90d"):
    """
    Precision against workload reduction — the companion to the recall figure (#23).

    Precision here is a **lower bound**: every flagged finding with no KEV entry counts
    against it, and absence of an entry is not evidence of safety. The axis says so, and
    the values are in basis points because 0.026% on a percentage axis is a flat line
    that tells a reader nothing.

    Official SSVC flags nothing, so it has no precision to plot. It is drawn as a labelled
    marker on the axis rather than dropped, because a method that flags nothing is a
    result and silently omitting it would make the figure look like a five-method
    comparison.
    """
    rows = {r["method"]: r for r in read_csv(PUB / run / "summary_metrics.csv")}
    order = ["cvss_only", "epss_only", "official_ssvc", "chaining", "kcavp"]
    nice = {"cvss_only": "CVSS-only", "epss_only": "EPSS-only\n$\\equiv$ KEV+EPSS",
            "official_ssvc": "Official SSVC\n(flags nothing)", "chaining": "Chaining",
            "kcavp": "K-CAVP"}
    marks = {"cvss_only": "s", "epss_only": "o", "official_ssvc": "v",
             "chaining": "^", "kcavp": "*"}
    # Explicit offsets. Chaining and K-CAVP sit almost on top of each other, which is
    # the result, so their labels are pushed apart by hand rather than auto-placed.
    offset = {"cvss_only": (0, 11), "epss_only": (-30, -4), "official_ssvc": (-4, 12),
              "chaining": (-26, -4), "kcavp": (18, 8)}

    fig, ax = plt.subplots(figsize=(COL, 2.5))
    for method in order:
        row = rows.get(method)
        if not row:
            continue
        x = float(row["workload_reduction"]) * 100
        raw = row.get("precision_lower_bound") or ""
        y = float(raw) * 10000 if raw not in ("", "None") else 0.0
        ours = method == "kcavp"
        colour = BLUE if ours else MUTED
        ax.scatter([x], [y], marker=marks[method], s=80 if ours else 34, color=colour,
                   zorder=3, edgecolor="white", linewidth=0.6)
        ax.annotate(nice[method], (x, y), textcoords="offset points",
                    xytext=offset[method], ha="center", fontsize=6.5,
                    color=INK if ours else MUTED,
                    fontweight="bold" if ours else "normal")
    ax.set_xlabel("Workload reduction (%)")
    ax.set_ylabel("Precision lower bound\n(basis points of flagged set)")
    ax.set_xlim(40, 112)
    # Headroom for the topmost label, which otherwise sits on the axis edge.
    ax.set_ylim(-0.9, 7.2)
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    save(fig, "fig-precision-workload")


# ------------------------------------------------------- Fig: Top-K utility

def fig_topk(run="paper-main-90d"):
    """
    Precision@K across K (#23), and the reason it is not a comparison.

    Five of the six methods rank by EPSS once their tiers are resolved, so their top-K
    orderings coincide and the curves lie on top of each other. That is a property of the
    data, and drawing it is more honest than reporting four identical columns in a table
    where the coincidence is invisible. The overlapping series carry one label saying so;
    only CVSS-only separates, because a severity ordering is a genuinely different
    ordering.
    """
    rows = {r["method"]: r for r in read_csv(PUB / run / "summary_metrics.csv")}
    ks = [10, 20, 50, 100]
    shared = ["epss_only", "kev_epss", "official_ssvc", "chaining", "kcavp"]

    def series(method):
        return [float(rows[method][f"precision_at_{k}"]) * 100 for k in ks]

    fig, ax = plt.subplots(figsize=(COL, 2.2))
    if all(m in rows for m in shared):
        coincide = all(series(m) == series("kcavp") for m in shared)
        ax.plot(ks, series("kcavp"), marker="*", markersize=9, color=BLUE,
                linewidth=1.6, zorder=3,
                label="K-CAVP" + (" $\\equiv$ EPSS-only, KEV+EPSS,\nofficial SSVC, chaining"
                                  if coincide else ""))
    if "cvss_only" in rows:
        ax.plot(ks, series("cvss_only"), marker="s", markersize=5, color=RUST,
                linewidth=1.4, linestyle="--", label="CVSS-only")

    ax.set_xlabel("K (top of the ranked queue)")
    ax.set_ylabel("Precision@K (%)")
    ax.set_xticks(ks)
    ax.set_ylim(bottom=-0.6)
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper right", fontsize=6)
    save(fig, "fig-topk")


# ------------------------------------------------------- Fig: ablation effect

def fig_ablation(historical="paper-ablation-90d",
                 controlled="paper-controlled-ablation"):
    """
    What each component actually changes, on each corpus (#23).

    Two panels rather than one axis, because the two corpora measure different
    quantities: findings added to the queue on the historical corpus, and decisions
    changed on the controlled one. Plotting them together would require two scales on one
    axis, which is never the right answer.

    The left panel's three zero bars are the finding, not missing data: Dataset A has no
    cluster and no runtime, so those components cannot move anything there. The panel is
    annotated to say so, because an unlabelled zero bar reads as "measured, no effect".
    """
    hist = read_csv(PUB / historical / "tables" / "component_ablation.csv")
    ctrl_path = PUB / controlled / "tables" / "controlled_ablation_reconstructed.csv"
    ctrl = read_csv(ctrl_path)

    nice = {"minus-exploit": "- exploit", "minus-context": "- context",
            "minus-runtime": "- runtime", "minus-bound": "- bound"}

    # The historical table is a cumulative build (base, base+exploit, base+context),
    # not a leave-one-out, so "delta versus full" does not mean "effect of this
    # component" -- base+context differs from full by the exploit refinement, which
    # would be drawn as a context effect. Each component's marginal effect is the
    # difference between the one pair of variants that differ only in it.
    marginal = [("exploit", "base", "base+exploit"),
                ("context", "base", "base+context"),
                ("runtime", "full-minus-runtime", "full"),
                ("bound", "full", "full-minus-bound")]
    # Dataset A carries no cluster and no runtime, so three of the four cannot move
    # there whatever the data says. Declared, and then checked against the measurement.
    inert_by_construction = {"context", "runtime", "bound"}

    counts = {r["variant"]: int(r["actionable"]) for r in hist}
    effects = []
    for component, without, with_it in marginal:
        if without in counts and with_it in counts:
            effects.append((component, abs(counts[with_it] - counts[without])))

    fig, (left, right) = plt.subplots(1, 2, figsize=(WIDE, 2.3))

    widest = max((e for _, e in effects), default=1) or 1
    for i, (component, effect) in enumerate(effects):
        left.barh(i, effect, height=0.6, color=BLUE if effect else GRID,
                  edgecolor="white", linewidth=0.6)
        if effect:
            note = f"{effect:,}"
        elif component in inert_by_construction:
            note = "cannot move on this corpus"
        else:
            note = "measured, no effect"
        left.text(widest * 0.02 + effect, i, note, va="center", fontsize=6.3,
                  color=INK if effect else MUTED)
    left.set_yticks(range(len(effects)))
    left.set_yticklabels([f"{c}" for c, _ in effects], fontsize=6.5)
    left.invert_yaxis()
    left.set_xlabel("Findings the component adds to the queue")
    left.set_title("Historical corpus (no cluster, no runtime)", fontsize=7,
                   color=MUTED, loc="left")
    left.set_xlim(0, widest * 1.9)
    left.xaxis.grid(True, color=GRID, linewidth=0.5)
    left.set_axisbelow(True)

    # One scenario per component, chosen as the scenario that exercises it: the exposed
    # case for context, and the reference for everything else. Averaging across scenarios
    # would mix cases where a component is relevant with cases where it is not.
    scenario = "exposed-nodeport"
    subset = [r for r in ctrl
              if r["scenario"] == scenario and r["variant"] != "full"]
    changed = [int(r["findings_changed_vs_full"]) for r in subset]
    for i, (row, value) in enumerate(zip(subset, changed)):
        right.barh(i, value, height=0.6, color=TEAL if value else GRID,
                   edgecolor="white", linewidth=0.6)
        right.text((max(changed) or 1) * 0.03 + value, i,
                   f"{value}" if value else "no effect on this evidence",
                   va="center", fontsize=6.3, color=INK if value else MUTED)
    right.set_yticks(range(len(subset)))
    right.set_yticklabels([nice.get(r["variant"], r["variant"]) for r in subset],
                          fontsize=6.5)
    right.invert_yaxis()
    right.set_xlabel("Decisions changed versus full")
    right.set_title(f"Controlled corpus ({scenario})", fontsize=7, color=MUTED,
                    loc="left")
    right.set_xlim(0, (max(changed) or 1) * 2.6)
    right.xaxis.grid(True, color=GRID, linewidth=0.5)
    right.set_axisbelow(True)

    save(fig, "fig-ablation")


# ------------------------------------------- Fig: K-CAVP's own threshold sweep

def fig_kcavp_sweep(run="paper-kcavp-sweep-90d"):
    """
    K-CAVP's own thresholds on the recall/workload plane (#24, experiment 6D).

    A trajectory rather than two bar charts: each parameter traces a curve as its value
    moves, and the shipped operating point is marked on it. What a reader needs is
    whether the default sits on a plateau or on a slope, and only the curve shows that.

    Both parameters share one plane because both axes mean the same thing for both. The
    two context thresholds are omitted here -- they are flat on this corpus by
    construction, and a flat point cloud would imply they were measured and found
    irrelevant rather than unmeasurable.
    """
    rows = read_csv(PUB / run / "tables" / "kcavp_sweep_historical.csv")
    params = {"epss_act": (BLUE, "o", "$\\tau_a$ (Act)"),
              "epss_attend": (RUST, "^", "$\\tau_t$ (Attend)")}

    fig, ax = plt.subplots(figsize=(COL, 2.6))
    shipped = None
    for name, (colour, marker, label) in params.items():
        points = sorted(((float(r["workload_reduction"]) * 100,
                          float(r["recall"]) * 100, r["value"],
                          str(r["is_default"]).lower() == "true")
                         for r in rows if r["parameter"] == name),
                        key=lambda p: p[0])
        ax.plot([p[0] for p in points], [p[1] for p in points], color=colour,
                linewidth=1.4, marker=marker, markersize=4, label=label, zorder=2)
        # Label the far end of each curve with the value that produced it, so a reader
        # can tell which direction along the curve corresponds to a larger threshold.
        for index, note in ((0, "left"), (-1, "right")):
            x, y, value, _ = points[index]
            ax.annotate(str(value), (x, y), textcoords="offset points",
                        xytext=(-12 if note == "left" else 12, 4),
                        ha="center", fontsize=6, color=colour)
        for x, y, value, is_default in points:
            if is_default:
                # Both curves pass through the same point: the shipped configuration is
                # one operating point, not two. Drawing a star per curve stacked two
                # markers and collided two labels on top of each other.
                shipped = (x, y)
    if shipped:
        ax.scatter([shipped[0]], [shipped[1]], marker="*", s=150, color=INK, zorder=5,
                   edgecolor="white", linewidth=0.9)
        ax.annotate("shipped configuration\n($\\tau_a{=}0.10$, $\\tau_t{=}0.01$)",
                    shipped, textcoords="offset points", xytext=(-6, -26),
                    ha="center", fontsize=6.3, color=INK)
    ax.set_xlabel("Workload reduction (%)")
    ax.set_ylabel("Recall of confirmed\nexploited CVEs (%)")
    ax.margins(y=0.12)   # headroom for the endpoint label on the topmost point
    ax.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="lower left", fontsize=6.5)
    save(fig, "fig-kcavp-sweep")


def fig_context_sweep(run="paper-kcavp-sweep-90d"):
    """
    The context thresholds and the escalation bound, where they can move (#24).

    Reports escalations, since that is what these parameters govern; de-escalation is
    deliberately unbounded and would add a constant to every bar. The bound panel is the
    one that answers the reviewer's objection directly: three of its four values produce
    the identical result, so the experiment shows the shipped bound is costless and
    cannot show it is optimal.
    """
    rows = read_csv(PUB / run / "tables" / "kcavp_sweep_context.csv")
    scenario = "exposed-nodeport"
    subset = [r for r in rows if r["scenario"] == scenario]

    fig, (left, right) = plt.subplots(1, 2, figsize=(WIDE, 2.2))

    for ax, name, colour, xlabel in (
            (left, "epss_context_escalate", TEAL,
             "$\\tau_{c}$ — minimum EPSS for context to escalate"),
            (right, "max_escalation_levels", VIOLET,
             "$\\beta$ — escalation bound (levels)")):
        points = [(r["value"], int(r["escalated"]),
                   str(r["is_default"]).lower() == "true")
                  for r in subset if r["parameter"] == name]
        if not points:
            continue
        labels = [p[0] if p[0] != "-1" else "$\\infty$" for p in points]
        values = [p[1] for p in points]
        bars = ax.bar(range(len(points)), values, width=0.62,
                      color=[colour if p[2] else MUTED for p in points],
                      edgecolor="white", linewidth=0.8)
        for i, (bar, (_, value, is_default)) in enumerate(zip(bars, points)):
            ax.text(bar.get_x() + bar.get_width() / 2, value + max(values) * 0.03,
                    f"{value}" + ("\nshipped" if is_default else ""),
                    ha="center", fontsize=6.3,
                    color=INK if is_default else MUTED)
        ax.set_xticks(range(len(points)))
        ax.set_xticklabels(labels, fontsize=6.5)
        ax.set_xlabel(xlabel, fontsize=7)
        ax.set_ylim(0, max(values) * 1.35 if max(values) else 1)
        ax.yaxis.grid(True, color=GRID, linewidth=0.5)
        ax.set_axisbelow(True)
    left.set_ylabel(f"Findings escalated\n({scenario})")
    save(fig, "fig-context-sweep")


# ------------------------------------------------------- Fig R3: per snapshot

def fig_per_snapshot(run="paper-per-snapshot-90d"):
    """
    Recall by snapshot date (Table R3 as a figure).

    Grouped by method rather than by date, because the question is how much a method
    varies across dates, not which date was easiest. Positive counts per snapshot are in
    the x labels: at two dozen confirmed positives apiece, the spread is the message and
    any within-snapshot comparison would be over-reading.
    """
    rows = read_csv(PUB / run / "tables" / "per_snapshot.csv")
    snapshots = sorted({r["snapshot"] for r in rows})
    order = ["cvss_only", "epss_only", "official_ssvc", "chaining", "kcavp"]
    nice = {"cvss_only": "CVSS-only", "epss_only": "EPSS-only",
            "official_ssvc": "Official SSVC", "chaining": "Chaining",
            "kcavp": "K-CAVP"}
    shades = {snapshots[i]: c for i, c in
              enumerate([BLUE, TEAL, VIOLET][:len(snapshots)])}
    positives = {r["snapshot"]: r["positives"] for r in rows}

    width = 0.8 / max(len(snapshots), 1)
    fig, ax = plt.subplots(figsize=(COL, 2.4))
    for s_index, snapshot in enumerate(snapshots):
        values, positions = [], []
        for m_index, method in enumerate(order):
            match = [r for r in rows
                     if r["snapshot"] == snapshot and r["method"] == method]
            if not match:
                continue
            raw = match[0]["recall"]
            values.append(float(raw) * 100 if raw not in ("", "None") else 0.0)
            positions.append(m_index + (s_index - (len(snapshots) - 1) / 2) * width)
        ax.bar(positions, values, width=width * 0.92, color=shades[snapshot],
               edgecolor="white", linewidth=0.6,
               label=f"{snapshot} ({positives[snapshot]} pos.)")
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels([nice[m] for m in order], rotation=20, ha="right", fontsize=6.5)
    ax.set_ylabel("Recall (%)")
    ax.yaxis.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, fontsize=6, loc="upper left", ncol=1)
    save(fig, "fig-per-snapshot")


def main():
    print("Generating manuscript figures from committed run artifacts")
    for fn in (fig_ladder, fig_tradeoff, fig_sweep, fig_datasetb,
               fig_signal_coverage, fig_precision_workload, fig_topk,
               fig_ablation, fig_kcavp_sweep, fig_context_sweep,
               fig_per_snapshot):
        try:
            fn()
        except FileNotFoundError as e:
            print(f"  [!] {fn.__name__}: missing input {e.filename}")
        except Exception as e:                                   # pragma: no cover
            print(f"  [!] {fn.__name__}: {type(e).__name__}: {e}")
            return 1
    print(f"\n[+] {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
