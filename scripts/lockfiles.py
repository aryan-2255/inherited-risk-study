"""Scan the lockfiles that the root projects commit, with osv-scanner.

deps.dev resolves every version with today's newest matching dependencies, so
it cannot show which exact versions a project really installs. A committed
lockfile can. It is what the project's own CI and contributors install.

Writes results/lockfiles.md with totals only, no project names. The per
project scans stay in data/lockfiles, which is not committed.
"""

import collections
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
WORK = ROOT / "data" / "lockfiles"
LOCKS = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
         "uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"]


def gh(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    return json.loads(p.stdout) if p.returncode == 0 else None


def fetch(root):
    """Download the lockfiles at the repo root once. Returns [(file, last change date)]."""
    d = WORK / root["name"].replace("/", "__")
    meta = d / "meta.json"
    if meta.exists():
        return json.loads(meta.read_text())
    owner_repo = root["repo"].removeprefix("github.com/")
    listing = gh(f"repos/{owner_repo}/contents/") or []
    found = []
    for f in listing:
        if f["name"] in LOCKS:
            d.mkdir(parents=True, exist_ok=True)
            raw = subprocess.run(["gh", "api", f"repos/{owner_repo}/contents/{f['name']}",
                                  "-H", "Accept: application/vnd.github.raw"], capture_output=True)
            (d / f["name"]).write_bytes(raw.stdout)
            commits = gh(f"repos/{owner_repo}/commits?path={f['name']}&per_page=1") or [{}]
            date = commits[0].get("commit", {}).get("committer", {}).get("date", "")
            found.append([f["name"], date])
    d.mkdir(parents=True, exist_ok=True)
    meta.write_text(json.dumps(found))
    return found


def scan(root, lockfile):
    """Run osv-scanner on one lockfile once and keep its JSON."""
    d = WORK / root["name"].replace("/", "__")
    out = d / (lockfile + ".osv.json")
    if not out.exists():
        # osv-scanner exits 1 when it finds something, so the exit code is not checked
        # --all-packages lists every package, not only the ones with an advisory
        p = subprocess.run(["osv-scanner", "scan", "source", "--all-packages", "--format", "json",
                            "-L", str(d / lockfile)], capture_output=True, text=True)
        out.write_text(p.stdout)
        (d / (lockfile + ".osv.err")).write_text(p.stderr)
    return json.loads(out.read_text() or "{}")


def summarize(report):
    pkgs, vuln_pkgs, advisories, high = 0, 0, set(), set()
    for res in report.get("results", []):
        for p in res.get("packages", []):
            pkgs += 1
            groups = p.get("groups", [])
            if groups:
                vuln_pkgs += 1
            for g in groups:
                key = min(g["ids"])
                advisories.add(key)
                try:
                    if float(g.get("max_severity") or 0) >= 7.0:
                        high.add(key)
                except ValueError:
                    pass
    return pkgs, vuln_pkgs, advisories, high


rows = []
for root in D["roots"]:
    if not root["repo"]:
        continue
    for lockfile, date in fetch(root):
        pkgs, vuln_pkgs, adv, high = summarize(scan(root, lockfile))
        rows.append({"system": root["system"], "lockfile": lockfile, "changed": date[:10],
                     "packages": pkgs, "vuln_packages": vuln_pkgs, "advisories": adv, "high": high})

lines = ["# Committed lockfiles\n",
         f"{len({r['system'] + r['lockfile'] for r in rows})} lockfile kinds, {len(rows)} lockfiles "
         f"from {len(D['roots'])} root projects. Counts only, no project names.\n"]
with_vuln = [r for r in rows if r["vuln_packages"]]
with_high = [r for r in rows if r["high"]]
lines.append(f"- Lockfiles with at least one package that has a known advisory: {len(with_vuln)} of {len(rows)}")
lines.append(f"- Lockfiles with at least one advisory of CVSS 7.0 or more: {len(with_high)} of {len(rows)}")
all_adv = set().union(*(r["advisories"] for r in rows)) if rows else set()
lines.append(f"- Distinct advisories across all lockfiles: {len(all_adv)}\n")

lines.append("| Ecosystem | Lockfiles | Median packages | With an advisory | Median vulnerable packages, when any |")
lines.append("|---|---|---|---|---|")
by = collections.defaultdict(list)
for r in rows:
    by[r["system"]].append(r)


def median(xs):
    xs = sorted(xs)
    return xs[len(xs) // 2] if xs else 0


for system, rs in sorted(by.items()):
    hit = [r["vuln_packages"] for r in rs if r["vuln_packages"]]
    lines.append(f"| {system} | {len(rs)} | {median([r['packages'] for r in rs])} | "
                 f"{len(hit)} of {len(rs)} | {median(hit)} |")

lines.append("\n| Lockfile last changed | Lockfiles | With an advisory |\n|---|---|---|")
buckets = [("2026-11-13", "in the last month"), ("2026-06-13", "1 to 6 months ago"), ("", "more than 6 months ago")]
for cut, label in buckets:
    rs = [r for r in rows if r["changed"] >= cut and not any(r["changed"] >= c for c, _ in buckets[:buckets.index((cut, label))])]
    lines.append(f"| {label} | {len(rs)} | {sum(1 for r in rs if r['vuln_packages'])} |")

(ROOT / "results" / "lockfiles.md").write_text("\n".join(lines) + "\n")
print("wrote results/lockfiles.md")
