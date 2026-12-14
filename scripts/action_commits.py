"""Ask OSV about each third party action by the commit it runs, not by its version.

OSV cannot match a version of a GitHub Action against an ECOSYSTEM range
(google/osv.dev#2308), and has no package URL type for actions
(google/osv.dev#3155). Since google/osv.dev#6013 (September 2026) it adds GIT
ranges to GitHub Actions advisories, so a query by commit can work. Most
`uses:` lines are pinned to a commit already; a tag is turned into its commit
with `git ls-remote`.

Only the well scored roots are checked, so the result can be set next to
action_versions.py.
"""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import S, cached  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
WELL = float(sys.argv[1]) if len(sys.argv) > 1 else 7.0
SC = D["scorecards"]


def score(repo):
    s = SC.get(repo) if repo else None
    return s["score"] if s else None


def is_sha(ref):
    return len(ref) == 40 and all(c in "0123456789abcdef" for c in ref.lower())


def tag_commits(owner_repo):
    """tag -> commit for every tag of a repo (annotated tags resolved to their commit)."""
    def fetch():
        p = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{owner_repo}.git"],
                           capture_output=True, text=True, timeout=60)
        out = {}
        for line in p.stdout.splitlines():
            sha, ref = line.split("\t")
            tag = ref.removeprefix("refs/tags/")
            if tag.endswith("^{}"):
                out[tag[:-3]] = sha  # the commit an annotated tag points to wins
            else:
                out.setdefault(tag, sha)
        return out
    return cached("ls_remote", owner_repo, fetch)["data"]


def osv_by_commit(sha):
    def fetch():
        r = S.post("https://api.osv.dev/v1/query", json={"commit": sha}, timeout=30)
        r.raise_for_status()
        return [v["id"] for v in r.json().get("vulns", [])]
    return cached("osv_commit", sha, fetch)["data"]


def osv_record(vid):
    def fetch():
        r = S.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=30)
        r.raise_for_status()
        return r.json()
    return cached("osv_record", vid, fetch)["data"]


def names_repo(record, owner_repo):
    """True if the advisory is about this action (by package name or GIT range repo)."""
    for a in record.get("affected", []):
        name = a.get("package", {}).get("name", "").lower()
        if "/".join(name.split("/")[:2]) == owner_repo.lower():
            return True
        for rng in a.get("ranges", []):
            if rng.get("type") == "GIT" and rng.get("repo", "").lower().rstrip("/").endswith("/" + owner_repo.lower()):
                return True
    return False


roots = [r for r in D["roots"] if r["repo"] and (score(r["repo"]) or 0) >= WELL]
stats = {"uses": 0, "by_sha": 0, "by_tag": 0, "unresolved": 0}
hits, unresolved = {}, []
for r in roots:
    for u in sorted({u["uses"] for u in r.get("uses_lines", [])}):
        name, ref = u.split("@", 1)
        if name.lower().startswith(("actions/", "github/")):
            continue
        owner_repo = "/".join(name.split("/")[:2])
        stats["uses"] += 1
        if is_sha(ref):
            sha = ref.lower()
            stats["by_sha"] += 1
        else:
            sha = tag_commits(owner_repo).get(ref)
            if not sha:
                stats["unresolved"] += 1
                unresolved.append(u)
                continue
            stats["by_tag"] += 1
        for vid in osv_by_commit(sha):
            if names_repo(osv_record(vid), owner_repo):
                hits.setdefault(r["repo"], set()).add((name, ref[:12], vid))

out = ["# Third party actions: OSV asked by the commit each pin runs\n",
       f"Well scored roots (Scorecard >= {WELL}): {len(roots)}.\n",
       f"Roots with at least one third party action whose pinned commit OSV reports as affected: "
       f"{len(hits)} of {len(roots)}.\n",
       "| Distinct third party `uses:` values | Count |", "|---|---|"]
out += [f"| {k} | {v} |" for k, v in stats.items()]
out.append("\nAffected pins:\n")
out.append("| Root | Action | Ref | Advisory |")
out.append("|---|---|---|---|")
for root in sorted(hits):
    for a, ref, vid in sorted(hits[root]):
        out.append(f"| {root} | {a} | {ref} | {vid} |")
if unresolved:
    out.append("\nRefs that are not a tag of the action's repo (a branch name, or a tag that is gone):\n")
    out += [f"- `{u}`" for u in unresolved]
(ROOT / "results" / "action_commits.md").write_text("\n".join(out) + "\n")
print("\n".join(out))
