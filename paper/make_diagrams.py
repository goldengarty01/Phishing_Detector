"""Draws the two block diagrams used in the paper (architecture, training/export pipeline).
Usage: python make_diagrams.py figures"""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = sys.argv[1] if len(sys.argv) > 1 else "figures"
plt.rcParams.update({"font.family": "serif", "font.size": 7})
BLUE, ORANGE, GREEN, GREY = "#dbe9f4", "#fbe3d6", "#e3f0dc", "#eeeeee"


def box(ax, x, y, w, h, text, fc, bold=False, fs=7):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.01,rounding_size=0.02",
                                fc=fc, ec="#333333", lw=0.7))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", linespacing=1.25)


def arrow(ax, a, b, text=None, off=(0, 0)):
    ax.annotate("", xy=b, xytext=a, arrowprops=dict(arrowstyle="-|>", lw=0.7, color="#333333",
                                                     shrinkA=0, shrinkB=0, mutation_scale=7))
    if text:
        ax.text((a[0] + b[0]) / 2 + off[0], (a[1] + b[1]) / 2 + off[1], text, fontsize=5.8,
                ha="center", va="center", style="italic", color="#444444")


def save(fig, name):
    fig.savefig(f"{OUT}/{name}.pdf", bbox_inches="tight", pad_inches=0.02)
    fig.savefig(f"{OUT}/{name}.png", dpi=220, bbox_inches="tight", pad_inches=0.02)


# ---------- Fig: runtime architecture (two-column wide) ----------
fig, ax = plt.subplots(figsize=(7.1, 2.6))
ax.set_xlim(0, 13); ax.set_ylim(0, 4.6); ax.axis("off")
ax.add_patch(FancyBboxPatch((0.05, 0.05), 12.9, 4.5, boxstyle="round,pad=0,rounding_size=0.05",
                            fc="none", ec="#888888", lw=0.6, ls="--"))
ax.text(0.2, 4.4, "Browser (Chrome, Manifest V3): all processing on-device, no network calls",
        fontsize=6.3, color="#555555", va="top")
box(ax, 0.3, 2.7, 1.9, 1.0, "Web page\n(any http/https tab)", GREY, fs=5.7)
box(ax, 0.3, 0.6, 1.9, 1.2, "QR sources:\ntab capture,\ncamera, image file,\npaste", GREY, fs=5.7)
box(ax, 2.9, 2.7, 2.0, 1.0, "content.js\n(document_start)", BLUE, fs=5.7)
box(ax, 2.9, 0.6, 2.0, 1.2, "popup.js / scanner.js\njsQR decoding,\nshortener check", BLUE, fs=5.7)
box(ax, 5.55, 0.9, 3.6, 2.9, "", ORANGE)
ax.text(7.35, 3.55, "background.js (service worker)", ha="center", fontsize=6.0, fontweight="bold")
ax.text(7.35, 2.2, "1. scheme / local-address filter\n2. registered-domain parsing\n3. 16 domain features\n"
        "4. RF (80 trees) + XGBoost (150)\n5. mean score; thresholds 0.7 / 0.9\n6. user trust and bypass lists",
        ha="center", va="center", fontsize=5.8, linespacing=1.35)
box(ax, 9.8, 3.2, 3.0, 0.9, "model.json (3.3 MB)\nflattened trees, suffix prior", GREEN, fs=5.7)
box(ax, 9.8, 1.95, 3.0, 0.9, "chrome.storage:\ntrusted list (local),\nbypass list (session)", GREEN, fs=5.7)
box(ax, 9.8, 0.3, 3.0, 1.3, "Outputs: badge OK / ? / !!,\nblocking warning overlay,\npopup verdict with both\nmodel scores and reasons",
    GREY, fs=5.7)
arrow(ax, (2.2, 3.2), (2.9, 3.2), "URL", (0, 0.15))
arrow(ax, (2.2, 1.2), (2.9, 1.2), "image", (0, 0.15))
arrow(ax, (4.9, 3.2), (5.55, 3.0), "pageCheck", (0, 0.22))
arrow(ax, (4.9, 1.2), (5.55, 1.5), "check", (0, -0.22))
arrow(ax, (9.8, 3.65), (9.15, 3.4), "load", (0, 0.22))
arrow(ax, (9.8, 2.4), (9.15, 2.4))
arrow(ax, (9.15, 1.2), (9.8, 0.95), "verdict", (0, -0.22))
save(fig, "architecture")

# ---------- Fig: training & export pipeline (single column, vertical) ----------
fig, ax = plt.subplots(figsize=(3.4, 3.6))
ax.set_xlim(0, 4); ax.set_ylim(0, 8.2); ax.axis("off")
steps = [
    ("PhiUSIIL CSV: 235,795 URLs", GREY),
    ("Map URL -> registered domain\n(PSL-style + 37 platform suffixes)", BLUE),
    ("Group by domain: drop 148 conflicting,\nkeep one row each -> 198,023 domains", BLUE),
    ("Stratified 80/20 split (domain-disjoint)", BLUE),
    ("Suffix risk prior: smoothed target\nencoding, train split only (m = 20)", ORANGE),
    ("Train RF (80 x depth 14) and\nXGBoost (150 x depth 5)", ORANGE),
    ("Flatten trees -> model.json;\nrecover XGB bias; test vectors", GREEN),
    ("verify_js.js: JS = Python on 400 URLs\n(max |diff| < 1e-6, 0 flips)", GREEN),
]
h, gap = 0.78, 0.22
for i, (t, c) in enumerate(steps):
    y = 8.0 - (i + 1) * (h + gap) + gap
    box(ax, 0.2, y, 3.6, h, t, c, fs=6.4)
    if i:
        arrow(ax, (2.0, y + h + gap), (2.0, y + h))
save(fig, "pipeline")
print("diagrams written")
