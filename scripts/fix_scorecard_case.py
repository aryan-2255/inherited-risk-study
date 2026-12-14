"""Redo the Scorecard lookups in data/dataset.json with each repository's real name.

deps.dev gives lowercase repo ids, and the first collection asked the Scorecard API
with them. The API is case sensitive: github.com/microsoft/tslib returns an old
2022 result while github.com/Microsoft/tslib returns the current one. This keeps
every other part of the dataset as it was, asks Scorecard for every spelling of
each repo, including the registry's spelling (see collect.scorecard), and replaces only the Scorecard results. The keys stay lowercase so the joins work.

It also re-links the few packages whose first deps.dev source link is a GitHub
Sponsors page instead of the repository (ossf/wg-bear#101).

    GITHUB_TOKEN=... uv run scripts/fix_scorecard_case.py
"""
import concurrent.futures as cf
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import ORIGINAL_CASE, source_repo, canonical_repo, load_original_case, load_registry_case, scorecard  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
path = ROOT / "data" / "dataset.json"
D = json.loads(path.read_text())
load_original_case()
for r in D["roots"]:
    for a, _ in r["actions"]:
        spelled = "github.com/" + "/".join(a.split("/")[:2])
        ORIGINAL_CASE.setdefault(spelled.lower(), spelled)
# Re-link packages whose first deps.dev source link was a GitHub Sponsors page.
relinked = []
for r in D["roots"]:
    for d in r["deps"]:
        if (d.get("repo") or "").startswith("github.com/sponsors/"):
            new_repo = source_repo(r["system"], d["name"], d["version"])
            relinked.append((d["name"], d["repo"], new_repo))
            d["repo"] = new_repo
            if new_repo:
                D["scorecards"].setdefault(new_repo, None)
D["scorecards"] = {k: v for k, v in D["scorecards"].items() if not k.startswith("github.com/sponsors/")}
for name, before, after in relinked:
    print(f"relinked {name}: {before} -> {after}", file=sys.stderr)
load_registry_case([(r["system"], r["name"], r["repo"]) for r in D["roots"]] +
                   [(r["system"], d["name"], d.get("repo")) for r in D["roots"] for d in r["deps"]])
repos = sorted(D["scorecards"])
with cf.ThreadPoolExecutor(8) as pool:
    real = dict(zip(repos, pool.map(canonical_repo, repos)))
    new = dict(zip(repos, pool.map(scorecard, repos)))

renamed = {k: v for k, v in real.items() if v.lower() != k.lower()}
recased = {k: v for k, v in real.items() if v != k and v.lower() == k.lower()}
changed = [k for k in repos if (D["scorecards"][k] or {}).get("date") != (new[k] or {}).get("date")]
print(f"repos: {len(repos)}, real name differs only in case: {len(recased)}, renamed or moved: {len(renamed)}, "
      f"Scorecard result changed: {len(changed)}", file=sys.stderr)
D["scorecards"] = new
D["scorecard_names_checked"] = time.strftime("%Y-%m-%d")
path.write_text(json.dumps(D, indent=1))
print("rewrote data/dataset.json", file=sys.stderr)
