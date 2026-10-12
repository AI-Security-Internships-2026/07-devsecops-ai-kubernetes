"""
Generate the scoring decision-flow figure.

  experiments/figures/fig-scoring.png   1920x1080, for the slide deck
  experiments/figures/fig-scoring.pdf   7.16in double column, IEEE figure*

The architecture figure says a decision happens; this one says what the decision *is*.
It answers the question an audience asks immediately after "we classify findings" --
namely, on what basis -- and it has to answer it without assuming the viewer has read
the SSVC specification.

Thresholds are imported from src.triage.thresholds rather than typed here, so a figure
shown on stage cannot disagree with the code that produced the numbers beside it.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.triage.thresholds import DEFAULTS  # noqa: E402

OUT = Path("experiments/figures")

# The official deck's theme, so the figure belongs to the slide rather than sitting on it.
NAVY = "#152B77"
MAGENTA = "#D50581"
PURPLE = "#943AAC"
PAPER = "#ffffff"
INK = "#15192b"
MUTE = "#5a6273"
RULE = "#d4d7de"
PANEL = "#f6f7fa"

FONTS_SCREEN = ["Arial", "Segoe UI", "DejaVu Sans"]
FONTS_PRINT = ["Times New Roman", "Nimbus Roman", "DejaVu Serif"]


def box(ax, x, y, w, h, face, edge, lw=1.4, radius=0.12, z=2):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle=f"round,pad=0,rounding_size={radius}",
        facecolor=face, edgecolor=edge, linewidth=lw, zorder=z))


def arrow(ax, x1, y1, x2, y2, color, lw=1.6, z=1):
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13, color=color,
        linewidth=lw, shrinkA=0, shrinkB=0, zorder=z))


def draw(ax, s):
    ax.set_xlim(0, 16)
    ax.set_ylim(0, 9)
    ax.axis("off")

    act = DEFAULTS.epss_act
    attend = DEFAULTS.epss_attend
    cvss = DEFAULTS.cvss_high

    ax.text(0.45, 8.35, "S T E P   1   —   S C O R E   T H E   F I N D I N G",
            fontsize=10 * s, color=MUTE, fontweight="600")

    # ----------------------------------------------------------------- the input
    box(ax, 0.45, 6.55, 3.0, 1.35, PANEL, RULE)
    ax.text(0.72, 7.52, "One finding", fontsize=12.5 * s, color=INK,
            fontweight="600", va="center")
    ax.text(0.72, 7.12, "EPSS, CVSS, KEV,", fontsize=10.5 * s, color=MUTE, va="center")
    ax.text(0.72, 6.82, "public exploit code", fontsize=10.5 * s, color=MUTE, va="center")

    # ------------------------------------------------------------ the four rules
    #
    # Read top to bottom: the first rule that matches wins. That ordering is the
    # whole decision, so the rows are stacked rather than drawn as a branching tree.
    rules = [
        (6.55, f"EPSS ≥ {act:.2f}   OR   in CISA KEV",
         "Act", "fix it now", MAGENTA, "#fdeaf5"),
        (5.05, f"EPSS ≥ {attend:.2f}   AND   CVSS ≥ {cvss:.1f}",
         "Attend", "schedule it", PURPLE, "#f4ecf8"),
        (3.55, f"EPSS ≥ {attend:.2f}",
         "Track*", "watch it closely", NAVY, "#eaedf6"),
        (2.05, "everything else",
         "Track", "no action needed", MUTE, PANEL),
    ]
    for y, cond, verdict, meaning, accent, tint in rules:
        box(ax, 4.30, y, 5.60, 1.15, PANEL, RULE, lw=1.0)
        ax.text(4.55, y + 0.57, cond, fontsize=11.5 * s, color=INK, va="center",
                family="monospace")
        arrow(ax, 9.90, y + 0.57, 10.55, y + 0.57, color=accent)
        box(ax, 10.60, y, 4.95, 1.15, tint, accent, lw=1.4)
        ax.text(10.88, y + 0.57, verdict, fontsize=15 * s, color=accent,
                fontweight="700", va="center")
        ax.text(12.75, y + 0.57, meaning, fontsize=11.5 * s, color=MUTE, va="center")

    ax.text(4.30, 7.95, "the first rule that matches wins", fontsize=10.5 * s,
            color=MUTE, style="italic")
    arrow(ax, 1.95, 6.55, 1.95, 2.62, color=RULE, lw=1.4)
    arrow(ax, 1.95, 2.62, 4.25, 2.62, color=RULE, lw=1.4)
    ax.text(2.15, 4.60, "scored once,\nagainst four rules", fontsize=10.5 * s,
            color=MUTE, va="center")

    # ------------------------------------------------- step 2: context refinement
    ax.plot([0.45, 15.55], [1.70, 1.70], color=RULE, lw=1.0, zorder=1)
    ax.text(0.45, 1.30, "S T E P   2   —   A P P L Y   T H E   C L U S T E R",
            fontsize=10 * s, color=MUTE, fontweight="600", va="center")
    ax.text(0.45, 0.84, "Internet-facing or privileged raises it one level. "
                        "Not deployed lowers it one level.",
            fontsize=11.5 * s, color=INK, va="center")
    ax.text(0.45, 0.42, "Never more than one level, and never lowered if the "
                        "vulnerability is being exploited right now.",
            fontsize=11.5 * s, color=MAGENTA, va="center", fontweight="600")


def render(path, figsize, dpi, scale, fonts):
    plt.rcParams["font.family"] = "sans-serif" if path.suffix == ".png" else "serif"
    key = "font.sans-serif" if path.suffix == ".png" else "font.serif"
    plt.rcParams[key] = fonts
    plt.rcParams["pdf.fonttype"] = 42
    plt.rcParams["ps.fonttype"] = 42

    fig = plt.figure(figsize=figsize, dpi=dpi)
    fig.patch.set_facecolor(PAPER)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_facecolor(PAPER)
    draw(ax, scale)
    fig.savefig(path, dpi=dpi, facecolor=PAPER)
    plt.close(fig)
    print(f"wrote {path}")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    render(OUT / "fig-scoring.png", (16, 9), 120, 1.55, FONTS_SCREEN)
    render(OUT / "fig-scoring.pdf", (7.16, 4.03), 600, 0.74, FONTS_PRINT)


if __name__ == "__main__":
    main()
