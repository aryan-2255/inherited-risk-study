"""Redo the Scorecard lookups in data/dataset.json with each repository's real name.

deps.dev gives lowercase repo ids, and the first collection asked the Scorecard API
with them. The API is case sensitive: github.com/microsoft/tslib returns an old
2022 result while github.com/Microsoft/tslib returns the current one. This keeps
every other part of the dataset as it was, asks Scorecard for every spelling of
each repo (see collect.scorecard), and replaces only the Scorecard results. The keys stay lowercase so the joins work.

    GITHUB_TOKEN=... uv run scripts/fix_scorecard_case.py
"""
import concurrent.futures as cf
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import ORIGINAL_CASE, canonical_repo, load_original_case, scorecard  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
path = ROOT / "data" / "dataset.json"
D = json.loads(path.read_text())
load_original_case()
for r in D["roots"]:
    for a, _ in r["actions"]:
        spelled = "github.com/" + "/".join(a.split("/")[:2])
        ORIGINAL_CASE.setdefault(spelled.lower(), spelled)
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
