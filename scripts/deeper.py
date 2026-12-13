"""Extra checks on data/dataset.json, written to results/deeper.md.

1. How much the main answer moves when the thresholds move.
2. Whether the weak dependencies are direct or only indirect.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
SC = D["scorecards"]
ROOTS = [r for r in D["roots"] if r["repo"]]


def score(repo):
    s = SC.get(repo) if repo else None
    return s["score"] if s else None


def action_repo(a):
    return ("github.com/" + "/".join(a.split("/")[:2])).lower()


def third_party(a):
    return not a.lower().startswith(("actions/", "github/"))


def pct(a, b):
    return f"{100 * a / b:.0f}%" if b else "n/a"


def is_weak(repo, weak):
    s = score(repo)
    return s is not None and s < weak


lines = ["# Deeper checks\n"]

# 1. thresholds ---------------------------------------------------------------------
lines.append("## 1. How much the thresholds matter\n")
lines.append("Each cell: share of well scored roots with at least one weak package dependency "
             "/ at least one weak third party action. The number in brackets is how many roots count as well scored.\n")
weaks = [3.0, 4.0, 5.0]
lines.append("| Well scored at | " + " | ".join(f"weak < {w:g}" for w in weaks) + " |")
lines.append("|---|" + "---|" * len(weaks))
for well_at in [6.0, 7.0, 8.0]:
    well = [r for r in ROOTS if (score(r["repo"]) or 0) >= well_at]
    cells = []
    for w in weaks:
        dep = sum(any(is_weak(d["repo"], w) for d in r["deps"]) for r in well)
        act = sum(any(third_party(a) and is_weak(action_repo(a), w) for a, _ in r["actions"]) for r in well)
        cells.append(f"{pct(dep, len(well))} / {pct(act, len(well))}")
    lines.append(f"| >= {well_at:g} ({len(well)} roots) | " + " | ".join(cells) + " |")
lines.append("")

# 2. direct or indirect -------------------------------------------------------------
WELL, WEAK = 7.0, 4.0
well = [r for r in ROOTS if (score(r["repo"]) or 0) >= WELL]
lines.append("## 2. Direct or indirect\n")
lines.append(f"Well scored roots (>= {WELL:g}), weak means < {WEAK:g}.\n")
rows = {"DIRECT": [0, 0, 0], "INDIRECT": [0, 0, 0]}  # deps, weak, no scorecard
for r in well:
    for d in r["deps"]:
        row = rows[d["relation"]]
        row[0] += 1
        if is_weak(d["repo"], WEAK):
            row[1] += 1
        if score(d["repo"]) is None:
            row[2] += 1
lines.append("| Relation | Dependencies | Weak | No Scorecard result |\n|---|---|---|---|")
for rel, (n, weak, unknown) in rows.items():
    lines.append(f"| {rel.lower()} | {n} | {weak} ({pct(weak, n)}) | {unknown} ({pct(unknown, n)}) |")
lines.append("")

with_weak = [r for r in well if any(is_weak(d["repo"], WEAK) for d in r["deps"])]
only_indirect = [r for r in with_weak
                 if not any(is_weak(d["repo"], WEAK) for d in r["deps"] if d["relation"] == "DIRECT")]
lines.append(f"Of the {len(with_weak)} well scored roots with a weak dependency, "
             f"{len(only_indirect)} have weak ones only below the first level: "
             + ", ".join(sorted(r["name"] for r in only_indirect)) + ". "
             "Looking at direct dependencies alone would miss them.\n")

(ROOT / "results" / "deeper.md").write_text("\n".join(lines) + "\n")
print("wrote results/deeper.md")
