"""Check the package to repository link for the npm part of the sample.

ossf/wg-bear#101 checks each link at the commit a release was built from: npm
records it as `gitHead`. If that commit is in the linked repository, the link is
confirmed. If it is not, the link may still be fine (generated packages, packages
removed from the repo later), so those are listed for a look by hand, not counted
as errors. PyPI records no commit, so it is skipped.

    GITHUB_TOKEN=... uv run scripts/check_links.py
"""
import collections
import concurrent.futures as cf
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import S, cached  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
HEAD = {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else {}


def git_head(name, version):
    def fetch():
        r = S.get(f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version, safe='')}", timeout=30)
        return r.json().get("gitHead") if r.status_code == 200 else None
    return cached("npm_githead", f"{name}@{version}", fetch)["data"]


def commit_in(repo, sha):
    owner_name = repo.removeprefix("github.com/")
    def fetch():
        r = S.get(f"https://api.github.com/repos/{owner_name}/commits/{sha}", headers=HEAD, timeout=30)
        return r.status_code
    return cached("gh_commit", f"{owner_name}@{sha}", fetch)["data"]


pairs = sorted({(d["name"], d["version"], d.get("repo")) for r in D["roots"] if r["system"] == "npm"
                for d in r["deps"]} | {(r["name"], r["version"], r["repo"]) for r in D["roots"] if r["system"] == "npm"})


def check(p):
    name, version, repo = p
    if not repo:
        return p, "no repo link", None
    sha = git_head(name, version)
    if not sha:
        return p, "no gitHead in the registry", None
    code = commit_in(repo, sha)
    return p, {200: "commit found", 404: "commit not in repo", 422: "commit not in repo"}.get(code, f"HTTP {code}"), sha


with cf.ThreadPoolExecutor(8) as pool:
    res = list(pool.map(check, pairs))
count = collections.Counter(r[1] for r in res)
lines = ["# Package to repository link, npm (method from ossf/wg-bear#101)", "",
         f"{len(res)} npm package versions (roots and dependencies). A link is confirmed when the "
         "commit npm records as `gitHead` is in the linked repository.", "",
         "| Result | Package versions |", "|---|---|"]
lines += [f"| {k} | {v} |" for k, v in count.most_common()]
lines += ["", "## Not confirmed: look at these by hand", "", "| Package | Version | Linked repo | gitHead |", "|---|---|---|---|"]
lines += [f"| {n} | {v} | {rp} | {sha[:10]} |" for (n, v, rp), k, sha in res if k == "commit not in repo"]
(ROOT / "results" / "links.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines[:12]))
