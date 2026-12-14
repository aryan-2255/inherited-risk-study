"""Check whether the pinned version of each third party action is inside an advisory's range.

The OSV API returns nothing for a GitHub Actions query by package URL, and a query
with a version works only when the advisory lists the affected versions. An advisory
that only gives a range gets no match (tried 14 Dec 2026 with tj-actions/changed-files
40.0.0 against GHSA-mcph-m25j-8j63, fixed in 41). So the version check is done here:
get the advisory records, then compare the pinned version with their ranges.

Pinned versions:
  full tag (v1.2.3)      compared as is
  floating tag (v4)      treated as the newest release in that major, since that is
                         what the tag points to
  commit SHA             turned into a tag with data/raw/tag_sha.json when possible,
                         otherwise counted as unresolved
"""

import json
import sys
import time
from pathlib import Path

import requests

from versions import affected, parse, repo_of

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
TAG_SHA = json.loads((ROOT / "data" / "raw" / "tag_sha.json").read_text())
CACHE = ROOT / "data" / "raw" / "osv_vulns"
CACHE.mkdir(exist_ok=True)
WELL = float(sys.argv[1]) if len(sys.argv) > 1 else 7.0
SC = D["scorecards"]


def score(repo):
    s = SC.get(repo) if repo else None
    return s["score"] if s else None


def is_sha(ref):
    return len(ref) == 40 and all(c in "0123456789abcdef" for c in ref.lower())


# commit SHA -> tag, from the tags we already looked up
SHA_TAG = {}
for key, sha in TAG_SHA.items():
    if sha:
        name, tag = key.rsplit("@", 1)
        SHA_TAG[(repo_of(name), sha.lower())] = tag

OSV_ACT = {k.lower(): v for k, v in D["osv_actions"].items()}


def vuln(vid):
    f = CACHE / f"{vid}.json"
    if not f.exists():
        r = requests.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=30)
        r.raise_for_status()
        f.write_text(r.text)
        time.sleep(0.2)
    return json.loads(f.read_text())


roots = [r for r in D["roots"] if r["repo"] and (score(r["repo"]) or 0) >= WELL]
stats = {"uses": 0, "full": 0, "floating": 0, "sha_resolved": 0, "sha_unresolved": 0, "other": 0}
hits, named = {}, set()
for r in roots:
    for action, ver in sorted(set(map(tuple, r["actions"]))):
        repo = repo_of(action)
        if repo.startswith(("actions/", "github/")):
            continue
        stats["uses"] += 1
        if OSV_ACT.get(repo):
            named.add(r["repo"])
        if is_sha(ver):
            tag = SHA_TAG.get((repo, ver.lower()))
            stats["sha_resolved" if tag else "sha_unresolved"] += 1
            if not tag:
                continue
            ver = tag
        p = parse(ver)
        if not p:
            stats["other"] += 1
            continue
        version, floating = p
        if not is_sha(ver):
            stats["floating" if floating else "full"] += 1
        for vid in OSV_ACT.get(repo, []):
            if affected(version, vuln(vid), repo):
                hits.setdefault(r["repo"], set()).add((action, ver, vid))

out = [f"# Third party actions: is the pinned version affected?\n",
       f"Well scored roots (Scorecard >= {WELL}): {len(roots)}.\n",
       "| | Roots |", "|---|---|",
       f"| At least one third party action with any advisory, by name (the number in summary.md) | {len(named)} of {len(roots)} |",
       f"| At least one third party action whose pinned version is inside an advisory's range | {len(hits)} of {len(roots)} |\n",
       "| Third party action uses checked | Count |", "|---|---|"]
out += [f"| {k} | {v} |" for k, v in stats.items()]
out.append("\nAffected pins:\n")
out.append("| Root | Action | Pinned | Advisory |")
out.append("|---|---|---|---|")
for root in sorted(hits):
    for a, v, vid in sorted(hits[root]):
        out.append(f"| {root} | {a} | {v} | {vid} |")
(ROOT / "results" / "action_versions.md").write_text("\n".join(out) + "\n")
print("\n".join(out))
