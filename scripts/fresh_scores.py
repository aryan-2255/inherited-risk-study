"""Run the Scorecard CLI on a small sample and compare with the published results.

Three groups:
  missing  repos with no published Scorecard result (random sample)
  old      repos whose published result is from before 2025
  recent   repos with a recent published result, as a control

Needs the scorecard CLI and GITHUB_AUTH_TOKEN in the environment.
Writes results/fresh_scores.md. Every scan is cached in data/raw/scorecard_fresh.
"""

import concurrent.futures as cf
import hashlib
import json
import random
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
SC = D["scorecards"]
CACHE = ROOT / "data" / "raw" / "scorecard_fresh"
CACHE.mkdir(parents=True, exist_ok=True)

dep_repos = sorted({d["repo"] for r in D["roots"] for d in r["deps"] if d["repo"]})
missing = [r for r in dep_repos if not SC.get(r)]
have = sorted((SC[r]["date"][:10], r) for r in dep_repos if SC.get(r))

rng = random.Random(42)
sample = {
    "missing": sorted(rng.sample(missing, min(10, len(missing)))),
    "old": [r for d, r in have if d < "2025-01-01"][:8],
    "recent": sorted(rng.sample([r for d, r in have if d >= "2026-11-01"], 5)),
}


def fresh(repo):
    path = CACHE / (hashlib.sha1(repo.encode()).hexdigest() + ".json")
    if path.exists():
        return json.loads(path.read_text())
    p = subprocess.run(["scorecard", f"--repo={repo}", "--format=json"], capture_output=True, text=True)
    data = None
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
        except json.JSONDecodeError:
            pass
    result = {"repo": repo, "score": data["score"] if data else None,
              "error": None if data else p.stderr.strip().splitlines()[-1:]}
    path.write_text(json.dumps(result))
    return result


with cf.ThreadPoolExecutor(3) as pool:
    results = {r: res for group in sample.values()
               for r, res in zip(group, pool.map(fresh, group))}

lines = ["# Fresh Scorecard scans\n",
         f"Scorecard CLI run on {sum(len(g) for g in sample.values())} dependency repos, "
         f"compared with the published result where there is one. "
         f"{len(missing)} of {len(dep_repos)} dependency repos have no published result.\n"]
for group, repos in sample.items():
    lines.append(f"## {group}\n")
    lines.append("| Repo | Published | Published date | Fresh |\n|---|---|---|---|")
    for r in repos:
        pub = SC.get(r)
        f = results[r]
        fresh_s = f["score"] if f["score"] is not None else f"failed: {' '.join(f['error'] or [])[:60]}"
        lines.append(f"| {r} | {pub['score'] if pub else '-'} | {pub['date'][:10] if pub else '-'} | {fresh_s} |")
    lines.append("")

(ROOT / "results" / "fresh_scores.md").write_text("\n".join(lines) + "\n")
print("wrote results/fresh_scores.md")
