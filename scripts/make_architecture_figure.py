"""
Generate the system architecture figure.

Two renderings from one definition, so the video and the manuscript can never drift:

  experiments/figures/fig-architecture.png   1920x1080, for slides and screen recording
  experiments/figures/fig-architecture.pdf   7.16in double column, IEEE figure*

The figure has one argument to make, and every design choice serves it: signals flow
left to right into a *deterministic* decision, and the language model sits downstream of
that decision rather than inside it. A reader who takes nothing else from the diagram
should still leave knowing the model cannot change a verdict.

    python scripts/make_architecture_figure.py
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path("experiments/figures")

INK = "#15192b"      # near-black, body text and the decision core
BLUE = "#3b5bdb"     # our signal-bearing accents
RUST = "#c2410c"     # reserved for the one claim that matters most
PAPER = "#fafaf8"
RULE = "#c9cec6"
MUTE = "#5a6273"
PANEL = "#ffffff"

# Font stack: the manuscript is Times (IEEE), the slides are IBM Plex. Resolved at
# render time so one definition serves both.
FONTS_SCREEN = ["IBM Plex Sans", "Segoe UI", "DejaVu Sans", "Arial"]
FONTS_PRINT = ["Times New Roman", "Nimbus Roman", "DejaVu Serif"]


def box(ax, x, y, w, h, face, edge, lw=1.4, radius=0.12, z=2):
    ax.add_patch(FancyBboxPatch(
        (x, y), w, h, boxstyle=f"round,pad=0,rounding_size={radius}",
        facecolor=face, edgecolor=edge, linewidth=lw, zorder=z))


def arrow(ax, x1, y1, x2, y2, color=BLUE, lw=1.6, style="-|>", z=1):
    ax.add_patch(FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle=style, mutation_scale=13,
        color=color, linewidth=lw, shrinkA=0, shrinkB=0, zorder=z,
        joinstyle="miter"))


def draw(ax, s):
    """`s` scales every font size; geometry is in a fixed 16x9 user space."""
    ax.set_xlim(0, 16)
    ax.set_ylim(0, 9)
    ax.axis("off")

    # ---------------------------------------------------------------- inputs
    #
    # Three sources, grouped by what they tell us: what is broken, what is being
    # attacked, and where it is running. The third group is the contribution.
    inputs = [
        (6.30, 1.55, "Container image", ["Trivy scan", "package findings"], BLUE),
        (3.95, 1.75, "Threat intelligence", ["EPSS exploit probability",
                                             "CISA KEV", "Exploit-DB"], BLUE),
        (1.35, 2.00, "Cluster state", ["deployed / exposed / privileged",
                                       "Falco runtime evidence"], RUST),
    ]
    for y, h, title, lines, accent in inputs:
        box(ax, 0.45, y, 3.5, h, PANEL, RULE)
        ax.plot([0.45, 0.45], [y + 0.12, y + h - 0.12], color=accent, lw=3.2,
                solid_capstyle="round", zorder=3)
        ax.text(0.78, y + h - 0.42, title, fontsize=12.5 * s, color=INK,
                fontweight="600", va="center")
        for i, ln in enumerate(lines):
            ax.text(0.78, y + h - 0.82 - i * 0.37, ln, fontsize=10.5 * s,
                    color=MUTE, va="center")
        arrow(ax, 3.95, y + h / 2, 5.55, y + h / 2, color=accent)

    ax.text(0.45, 8.08, "S I G N A L S", fontsize=10 * s, color=MUTE,
            fontweight="600")

    # ------------------------------------------------------------ decision core
    box(ax, 5.60, 1.35, 4.70, 6.45, INK, INK, radius=0.16)
    ax.text(7.95, 7.42, "D E T E R M I N I S T I C   D E C I S I O N", fontsize=10 * s,
            color="#8fa4e8", fontweight="600", ha="center")

    core_rows = [
        (6.59, "SSVC classification", "exploitation × exposure × impact"),
        (5.23, "Context refinement", "raises or lowers by the cluster state"),
        (3.87, "Bounded by one level", "no signal stack can compound"),
        (2.51, "KEV carve-out", "never lower a confirmed live attack"),
    ]
    for y, title, sub in core_rows:
        box(ax, 5.95, y - 0.52, 4.00, 1.08, "#242a44", "#2f3755", lw=1.0, radius=0.10)
        ax.text(6.18, y + 0.19, title, fontsize=11.5 * s, color=PAPER,
                fontweight="600", va="center")
        ax.text(6.18, y - 0.19, sub, fontsize=9.5 * s, color="#9aa6c2", va="center")

    ax.text(7.95, 1.68, "same input, same answer — every time",
            fontsize=10 * s, color="#8fa4e8", ha="center", style="italic")

    # ----------------------------------------------------------------- outputs
    arrow(ax, 10.30, 5.60, 11.85, 5.60, color=BLUE, lw=2.0)

    box(ax, 11.90, 4.35, 3.65, 2.55, PANEL, RULE)
    ax.plot([11.90, 11.90], [4.47, 6.78], color=BLUE, lw=3.2,
            solid_capstyle="round", zorder=3)
    ax.text(12.22, 6.50, "Verdict", fontsize=12.5 * s, color=INK,
            fontweight="600", va="center")
    for i, (label, desc) in enumerate((("Act", "fix it now"),
                                       ("Attend", "schedule it"),
                                       ("Track", "watch it"))):
        yy = 6.02 - i * 0.50
        ax.text(12.22, yy, label, fontsize=11.5 * s, color=BLUE,
                fontweight="600", va="center")
        ax.text(13.35, yy, desc, fontsize=10 * s, color=MUTE, va="center")

    # The explanation hangs off the verdict, not off the core. The geometry is the
    # argument: the model reads a decision that is already final.
    arrow(ax, 13.72, 4.35, 13.72, 3.45, color=MUTE, lw=1.6)
    ax.text(13.95, 3.90, "verdict is fixed", fontsize=9.5 * s, color=MUTE,
            va="center", style="italic")

    box(ax, 11.90, 1.75, 3.65, 1.70, "#fff4ee", "#f0cdb8")
    ax.plot([11.90, 11.90], [1.87, 3.33], color=RUST, lw=3.2,
            solid_capstyle="round", zorder=3)
    ax.text(12.22, 3.05, "Explanation", fontsize=12.5 * s, color=RUST,
            fontweight="600", va="center")
    ax.text(12.22, 2.62, "A language model writes", fontsize=10 * s,
            color="#7a4426", va="center")
    ax.text(12.22, 2.28, "the reason in plain English.", fontsize=10 * s,
            color="#7a4426", va="center")
    ax.text(12.22, 1.94, "It cannot change the verdict.", fontsize=10 * s,
            color=RUST, fontweight="600", va="center")

    ax.text(11.90, 8.08, "O U T P U T", fontsize=10 * s, color=MUTE,
            fontweight="600")

    ax.plot([0.45, 15.55], [0.95, 0.95], color=RULE, lw=1.0, zorder=1)
    ax.text(0.45, 0.58, "Every verdict is produced by fixed rules and carries a written "
                        "reason. The language model explains a decision; it never makes "
                        "one.", fontsize=10.5 * s, color=MUTE, va="center")


def render(path, figsize, dpi, scale, fonts, transparent=False):
    plt.rcParams["font.family"] = "sans-serif" if path.suffix == ".png" else "serif"
    key = "font.sans-serif" if path.suffix == ".png" else "font.serif"
    plt.rcParams[key] = fonts
    plt.rcParams["pdf.fonttype"] = 42     # IEEE requires embedded Type 42
    plt.rcParams["ps.fonttype"] = 42

    fig = plt.figure(figsize=figsize, dpi=dpi)
    fig.patch.set_facecolor(PAPER)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_facecolor(PAPER)
    draw(ax, scale)
    fig.savefig(path, dpi=dpi, facecolor=PAPER, transparent=transparent)
    plt.close(fig)
    print(f"wrote {path}")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # 16x9 at 120 dpi = 1920x1080, the recording resolution.
    render(OUT / "fig-architecture.png", (16, 9), 120, 1.55, FONTS_SCREEN)
    # 7.16in double column (figure*); type shrinks with the canvas but stays >8pt.
    render(OUT / "fig-architecture.pdf", (7.16, 4.03), 600, 0.74, FONTS_PRINT)


if __name__ == "__main__":
    main()
