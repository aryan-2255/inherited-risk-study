"""Turn data/dataset.json into the tables in results/.

Definitions (all in one place so they are easy to argue with):
  well scored root   Scorecard overall >= WELL
  weak dependency    Scorecard overall < WEAK
  unknown            no Scorecard result for the dependency's repo
  vulnerable         OSV has at least one advisory for the exact version
  failing check      a Scorecard check with score 0 to 4 (-1 means not applicable and is skipped)
  first party action owner is actions or github (published by GitHub)
"""

import collections
import csv
import json
import re
import subprocess
import sys
from pathlib import Path

from stats import share

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
OUT = ROOT / "results"
OUT.mkdir(exist_ok=True)

WELL = float(sys.argv[1]) if len(sys.argv) > 1 else 7.0
WEAK = float(sys.argv[2]) if len(sys.argv) > 2 else 4.0
ECO = {"pypi": "PyPI", "npm": "npm"}
SC = D["scorecards"]
# OSV keys keep the owner's case (SonarSource/...), action repos here are lower case
OSV_ACT = {k.lower(): v for k, v in D["osv_actions"].items()}


def score(repo):
    s = SC.get(repo) if repo else None
    return s["score"] if s else None


def checks(repo):
    s = SC.get(repo) if repo else None
    return {c["name"]: c["score"] for c in s["checks"]} if s else {}


def action_repo(a):
    return ("github.com/" + "/".join(a.split("/")[:2])).lower()


def is_sha(ref):
    return len(ref) == 40 and all(c in "0123456789abcdef" for c in ref.lower())


def pct(a, b):
    return f"{100 * a / b:.0f}%" if b else "n/a"


lines = [f"# Results\n\nData collected {D['collected_at']}. Well scored means Scorecard >= {WELL}. "
         f"Weak means Scorecard < {WEAK}.\n"]
roots = [r for r in D["roots"] if r["repo"]]
well = [r for r in roots if (score(r["repo"]) or 0) >= WELL]
lines.append(f"Roots: {len(D['roots'])} packages, {len(roots)} with a GitHub source repo, "
             f"{len(well)} well scored.\n")

# coverage ------------------------------------------------------------------------
all_deps = [d for r in roots for d in r["deps"]]
mapped = [d for d in all_deps if d["repo"]]
scored = [d for d in mapped if score(d["repo"]) is not None]
lines.append("## Coverage\n")
lines.append(f"- Dependency edges (root to package version): {len(all_deps)}")
lines.append(f"- Mapped to a GitHub repo by deps.dev: {len(mapped)} ({pct(len(mapped), len(all_deps))})")
lines.append(f"- With a Scorecard result: {len(scored)} ({pct(len(scored), len(all_deps))})")
dates = sorted(s["date"][:10] for s in SC.values() if s)
if dates:
    lines.append(f"- Scorecard result dates: oldest {dates[0]}, median {dates[len(dates)//2]}, newest {dates[-1]}\n")

# per root table --------------------------------------------------------------------
rows = []
for r in well:
    deps = r["deps"]
    weak = [d for d in deps if score(d["repo"]) is not None and score(d["repo"]) < WEAK]
    unknown = [d for d in deps if score(d["repo"]) is None]
    vuln = [d for d in deps if D["osv_packages"].get(f"{ECO[r['system']]}|{d['name']}|{d['version']}")]
    acts = sorted({a for a, _ in r["actions"]})
    third = sorted({action_repo(a) for a in acts if not a.lower().startswith(("actions/", "github/"))})
    weak_act = [a for a in third if score(a) is not None and score(a) < WEAK]
    adv_act = [a for a in third if OSV_ACT.get(a.removeprefix("github.com/"))]
    uses = [u for u in r.get("uses_lines", [])]
    tag_pinned = [u for u in uses if not is_sha(u["uses"].split("@", 1)[1])]
    rows.append({
        "root": f"{r['system']}/{r['name']}", "root_score": score(r["repo"]),
        "pinned_dependencies_check": checks(r["repo"]).get("Pinned-Dependencies"),
        "deps": len(deps), "weak_deps": len(weak), "unknown_deps": len(unknown), "vulnerable_deps": len(vuln),
        "third_party_actions": len(third), "weak_actions": len(weak_act), "actions_with_advisories": len(adv_act),
        "uses_lines": len(uses), "uses_not_sha_pinned": len(tag_pinned),
    })
with open(OUT / "roots.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)

n = len(rows)
lines.append("## Question 2: do well scored projects inherit risk?\n")
lines.append("Each cell is the share of the well scored roots, with its 95% Wilson interval.\n")
lines.append("| | Package dependencies | Workflow actions (third party) |\n|---|---|---|")
lines.append(f"| Roots with at least one weak one | {share(sum(r['weak_deps'] > 0 for r in rows), n)} "
             f"| {share(sum(r['weak_actions'] > 0 for r in rows), n)} |")
lines.append(f"| Roots with at least one with a known advisory | {share(sum(r['vulnerable_deps'] > 0 for r in rows), n)} "
             f"| {share(sum(r['actions_with_advisories'] > 0 for r in rows), n)} |")
lines.append(f"| Roots with at least one with no Scorecard data | {share(sum(r['unknown_deps'] > 0 for r in rows), n)} | |")
lines.append(f"| Roots that use any third party action | | {share(sum(r['third_party_actions'] > 0 for r in rows), n)} |\n")
lines.append("For actions the advisory column counts any advisory ever filed for the action, "
             "not only ones that hit the pinned version. See the pinning section.\n")

# question 1: failing checks ---------------------------------------------------------
def failing(repos):
    c = collections.Counter()
    total = collections.Counter()
    for repo in repos:
        for name, s in checks(repo).items():
            if s is None or s < 0:
                continue
            total[name] += 1
            if s < 5:
                c[name] += 1
    return c, total

pkg_repos = {d["repo"] for r in well for d in r["deps"] if score(d["repo"]) is not None}
act_repos = {action_repo(a) for r in well for a, _ in r["actions"] if score(action_repo(a)) is not None}
lines.append("## Question 1: which Scorecard checks fail most often\n")
lines.append("Share of repos where the check scores 0 to 4, among repos where the check applies, "
             "with its 95% Wilson interval. Each repo counts once, however many packages come from it.\n")
lines.append("| Check | Package dependency repos | Action repos |\n|---|---|---|")
pc, pt = failing(pkg_repos)
ac, at = failing(act_repos)
for name in sorted(pt, key=lambda k: (-pc[k] / pt[k] if pt[k] else 0, k)):
    lines.append(f"| {name} | {share(pc[name], pt[name])} of {pt[name]} | {share(ac[name], at[name])} of {at[name]} |")
lines.append("")

# question 3: shared weak points --------------------------------------------------------
lines.append("## Question 3: shared weak points\n")
weak_pkg = collections.Counter()
for r in well:
    for repo in {d["repo"] for d in r["deps"] if score(d["repo"]) is not None and score(d["repo"]) < WEAK}:
        weak_pkg[repo] += 1
weak_act = collections.Counter()
for r in well:
    for a in {action_repo(a) for a, _ in r["actions"]}:
        if score(a) is not None and score(a) < WEAK:
            weak_act[a] += 1
# most_common keeps insertion order for ties, and that order comes from sets,
# so it changes between runs. Sort ties by name to get the same table every time.
def top(counter, n=10):
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


lines.append("| Weak package repo | Roots that depend on it | Score |\n|---|---|---|")
for repo, k in top(weak_pkg):
    lines.append(f"| {repo} | {k} | {score(repo)} |")
lines.append("\n| Weak action repo | Roots that use it | Score |\n|---|---|---|")
for repo, k in top(weak_act):
    lines.append(f"| {repo} | {k} | {score(repo)} |")
lines.append("")

# pinning: what a SHA pin does and does not fix --------------------------------------
lines.append("## Pinning\n")
sha_uses = [(r, u) for r in well for u in r.get("uses_lines", []) if is_sha(u["uses"].split("@", 1)[1])]
weak_pinned = {(r["name"], u["uses"].split("@")[0]) for r, u in sha_uses
               if not u["uses"].lower().startswith(("actions/", "github/"))
               and score(action_repo(u["uses"].split("@")[0])) is not None
               and score(action_repo(u["uses"].split("@")[0])) < WEAK}
full_pin = [x for x in rows if x["pinned_dependencies_check"] == 10]
lines.append(f"- `uses:` lines pinned to a full commit SHA: {len(sha_uses)} of "
             f"{sum(len(r.get('uses_lines', [])) for r in well)}")
lines.append(f"- Roots with Pinned-Dependencies = 10: {len(full_pin)} of {n}")
lines.append(f"- SHA pinned uses of a weak third party action: {len(weak_pinned)} (root, action) pairs. "
             "Pinning stops the action from changing under you. It does not make a weak action safer.\n")

# version comments: does the comment match the SHA? -----------------------------------
cache = ROOT / "data" / "raw" / "tag_sha.json"
tag_sha = json.loads(cache.read_text()) if cache.exists() else {}
checked = mismatch = 0
bad = []
for r, u in sha_uses:
    # only exact versions (v1.2.3): a floating tag like v6 moves on every release,
    # so an older SHA under a "# v6" comment is expected, not wrong
    if not u["comment"] or not re.fullmatch(r"v?\d+\.\d+\.\d+", u["comment"]):
        continue
    name, sha = u["uses"].split("@", 1)
    owner_repo = "/".join(name.split("/")[:2])
    key = f"{owner_repo}@{u['comment']}"
    if key not in tag_sha:
        p = subprocess.run(["gh", "api", f"repos/{owner_repo}/commits/{u['comment']}", "--jq", ".sha"],
                           capture_output=True, text=True)
        tag_sha[key] = p.stdout.strip() if p.returncode == 0 else None
    if tag_sha[key] is None:
        continue
    checked += 1
    if tag_sha[key].lower() != sha.lower():
        mismatch += 1
        bad.append((r["name"], u["workflow"], u["uses"], u["comment"], tag_sha[key][:12]))
cache.write_text(json.dumps(tag_sha, indent=1))
lines.append("## Version comments next to SHA pins\n")
lines.append(f"Checked {checked} SHA pinned lines whose comment names an exact version (`# v1.2.3`). "
             f"In {mismatch} the tag in the comment points to a different commit than the SHA. "
             "Syft reports the comment's version for these, so OSV is asked about the wrong release.\n")
if bad:
    lines.append("| Root | Workflow | uses | Comment says | Tag is at |\n|---|---|---|---|---|")
    for b in bad[:20]:
        lines.append("| " + " | ".join(b) + " |")
    lines.append("")

# privilege: what weak actions can reach --------------------------------------------
lines.append("## What weak actions can reach\n")
reach = []
for r in well:
    for u, ctxs in r["action_context"].items():
        repo = action_repo(u.split("@")[0])
        if u.lower().startswith(("actions/", "github/")) or score(repo) is None or score(repo) >= WEAK:
            continue
        for c in ctxs:
            perm = c["permissions"]
            write = perm == "write-all" or (isinstance(perm, dict) and "write" in perm.values())
            reach.append((r["name"], u.split("@")[0], c["workflow"], bool(write), ",".join(c["secrets_in_job"]),
                          "pull_request_target" in c["triggers"], perm is None))
lines.append(f"Jobs that run a weak third party action: {len(reach)}. "
             f"With write permissions: {sum(x[3] for x in reach)}. "
             f"With repo secrets: {sum(bool(x[4]) for x in reach)}. "
             f"No permissions block (token gets the repo default): {sum(x[6] for x in reach)}.\n")
# The CSV leaves out which project and workflow each job is in, and the secret
# names. The point is the pattern, not a list of projects to point at.
with open(OUT / "weak_action_jobs.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["action", "write_permissions", "secrets_in_job", "pull_request_target", "no_permissions_block"])
    w.writerows(sorted((a, wr, len(sec.split(",")) if sec else 0, prt, nob)
                       for _, a, _, wr, sec, prt, nob in reach))

(OUT / "summary.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
