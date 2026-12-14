"""Collect data for the inherited risk study.

For every root package:
  1. resolve its runtime dependency graph on deps.dev
  2. map every dependency to its source repo
  3. get the latest published Scorecard result for every repo (api.securityscorecards.dev)
  4. ask OSV for known advisories on every exact package version
  5. pull the root repo's GitHub workflows, list the actions they use (Syft),
     and get Scorecard and OSV data for those actions too

Every HTTP answer is cached under data/raw so a rerun gives the same result.
"""

import concurrent.futures as cf
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
RAW.mkdir(parents=True, exist_ok=True)
S = requests.Session()
S.headers["User-Agent"] = "inherited-risk-study"


def cached(kind, key, fetch):
    path = RAW / kind / (hashlib.sha1(key.encode()).hexdigest() + ".json")
    if path.exists():
        return json.loads(path.read_text())
    data = fetch()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"key": key, "data": data}))
    return {"key": key, "data": data}


def get_json(url, method="GET", body=None, tries=4):
    for i in range(tries):
        try:
            r = S.request(method, url, json=body, timeout=30)
            if r.status_code == 404:
                return None
            if r.status_code in (429, 500, 502, 503):
                time.sleep(2 ** i)
                continue
            r.raise_for_status()
            return r.json()
        except requests.RequestException:
            time.sleep(2 ** i)
    raise RuntimeError(f"failed: {url}")


# deps.dev ------------------------------------------------------------------

DD = "https://api.deps.dev/v3"


def default_version(system, name):
    d = cached("ddpkg", f"{system}/{name}",
               lambda: get_json(f"{DD}/systems/{system}/packages/{quote(name, safe='')}"))["data"]
    return next(v["versionKey"]["version"] for v in d["versions"] if v.get("isDefault"))


def dep_graph(system, name, version):
    return cached("ddgraph", f"{system}/{name}@{version}", lambda: get_json(
        f"{DD}/systems/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}:dependencies"))["data"]


def source_repo(system, name, version):
    d = cached("ddver", f"{system}/{name}@{version}", lambda: get_json(
        f"{DD}/systems/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}"))["data"]
    if not d:
        return None
    for p in d.get("relatedProjects", []):
        pid = p["projectKey"]["id"]
        # Some packages list a GitHub Sponsors page first (virtualenv, rpds-py), as
        # ossf/wg-bear#101 found. That is a funding link, not the source repo.
        if p.get("relationType") == "SOURCE_REPO" and pid.startswith("github.com/") \
                and not pid.lower().startswith("github.com/sponsors/"):
            return pid.lower()
    return None


# Scorecard -----------------------------------------------------------------

def canonical_repo(repo):
    """The repository's current full name on GitHub (it also follows renames)."""
    owner_name = repo.removeprefix("github.com/")
    headers = {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else {}

    def fetch():
        r = S.get(f"https://api.github.com/repos/{owner_name}", headers=headers, timeout=30)
        return r.json().get("full_name") if r.status_code == 200 else None

    full = cached("ghrepo", repo, fetch)["data"]
    return f"github.com/{full}" if full else repo


# Repo ids as deps.dev or a workflow file wrote them, before lowercasing.
ORIGINAL_CASE = {}
# Repo ids as the package's own registry entry writes them (npm "repository",
# PyPI project URLs). ossf/wg-bear#101 showed this spelling finds the current
# Scorecard result in cases GitHub's own name does not (microsoft/tslib).
REGISTRY_CASE = {}


def registry_spellings(system, name):
    """GitHub repo ids written in the registry entry of a package, with their case kept."""
    def fetch():
        if system == "npm":
            r = S.get(f"https://registry.npmjs.org/{quote(name, safe='@')}", timeout=30)
            rep = r.json().get("repository") if r.status_code == 200 else None
            return [rep.get("url") if isinstance(rep, dict) else rep] if rep else []
        r = S.get(f"https://pypi.org/pypi/{quote(name, safe='')}/json", timeout=30)
        if r.status_code != 200:
            return []
        info = r.json()["info"]
        return [*(info.get("project_urls") or {}).values(), info.get("home_page")]

    urls = cached("registry", f"{system}/{name}", fetch)["data"] or []
    out = []
    for u in urls:
        m = re.search(r"github\.com[/:]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", u or "")
        if m:
            out.append(f"github.com/{m.group(1)}/{m.group(2).removesuffix('.git')}")
    return out


def load_registry_case(packages):
    """packages: (system, name, repo id) tuples. Keep the registry's spelling of each repo."""
    for system, name, repo in packages:
        for spelled in registry_spellings(system, name):
            if repo and spelled.lower() == repo.lower():
                REGISTRY_CASE.setdefault(repo.lower(), set()).add(spelled)


def scorecard(repo):
    """deps.dev gives lowercase repo ids, but the Scorecard API is case sensitive:
    github.com/microsoft/tslib returns an old 2022 result while
    github.com/Microsoft/tslib returns the current one. The name Scorecard uses is
    not always GitHub's current name either, so ask for every spelling we have
    (lowercase, as deps.dev or the workflow wrote it, as the package registry
    writes it, and GitHub's current name) and keep the newest result."""
    names = {repo, ORIGINAL_CASE.get(repo, repo), canonical_repo(repo), *REGISTRY_CASE.get(repo, ())}
    results = [cached("scorecard", n, lambda n=n: get_json(
        f"https://api.securityscorecards.dev/projects/{n}"))["data"] for n in sorted(names)]
    results = [r for r in results if r]
    return max(results, key=lambda r: r.get("date", "")) if results else None


def load_original_case():
    """Fill ORIGINAL_CASE from the cached deps.dev version records."""
    for f in (RAW / "ddver").glob("*.json"):
        d = json.loads(f.read_text()).get("data") or {}
        for p in d.get("relatedProjects", []):
            pid = p["projectKey"]["id"]
            if p.get("relationType") == "SOURCE_REPO" and pid.startswith("github.com/"):
                ORIGINAL_CASE.setdefault(pid.lower(), pid)


# OSV -----------------------------------------------------------------------

def osv_batch(queries):
    """queries: list of (ecosystem, name, version or None). Returns list of id lists."""
    out = [None] * len(queries)
    todo = []
    for i, q in enumerate(queries):
        path = RAW / "osv" / (hashlib.sha1(json.dumps(q).encode()).hexdigest() + ".json")
        if path.exists():
            out[i] = json.loads(path.read_text())["data"]
        else:
            todo.append(i)
    for start in range(0, len(todo), 500):
        chunk = todo[start:start + 500]
        body = {"queries": []}
        for i in chunk:
            eco, name, ver = queries[i]
            q = {"package": {"ecosystem": eco, "name": name}}
            if ver:
                q["version"] = ver
            body["queries"].append(q)
        res = get_json("https://api.osv.dev/v1/querybatch", "POST", body)["results"]
        for i, r in zip(chunk, res):
            ids = [v["id"] for v in r.get("vulns", [])]
            out[i] = ids
            path = RAW / "osv" / (hashlib.sha1(json.dumps(queries[i]).encode()).hexdigest() + ".json")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"key": queries[i], "data": ids}))
    return out


# Workflows -------------------------------------------------------------------

def workflows(repo):
    """Download the repo's workflow files. Returns {filename: text}."""
    owner_repo = repo.removeprefix("github.com/")

    def fetch():
        r = subprocess.run(["gh", "api", f"repos/{owner_repo}/contents/.github/workflows"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return {}
        files = {}
        for f in json.loads(r.stdout):
            if f["name"].endswith((".yml", ".yaml")):
                files[f["name"]] = S.get(f["download_url"], timeout=30).text
        return files
    return cached("workflows", repo, fetch)["data"]


def syft_actions(files):
    """Run Syft's GitHub Actions catalogers over the workflow files."""
    with tempfile.TemporaryDirectory() as d:
        wf = Path(d) / ".github" / "workflows"
        wf.mkdir(parents=True)
        for name, text in files.items():
            (wf / name).write_text(text)
        r = subprocess.run(
            ["syft", f"dir:{d}", "-o", "json", "-q", "--override-default-catalogers",
             "github-actions-usage-cataloger"],
            capture_output=True, text=True)
        pkgs = json.loads(r.stdout).get("artifacts", []) if r.returncode == 0 else []
        return sorted({(p["name"], p.get("version", "")) for p in pkgs})


USES = re.compile(r"""uses:\s*["']?([^\s"'#]+@[^\s"'#]+)["']?\s*(?:#\s*(\S+))?""")


def raw_uses(files):
    """Every `uses:` line as written, with the version comment after it if there is one.
    YAML parsing drops comments, so this reads the raw text."""
    out = []
    for name, text in files.items():
        for line in text.splitlines():
            m = USES.search(line)
            if m and not m.group(1).startswith(("./", "docker://")):
                out.append({"workflow": name, "uses": m.group(1), "comment": m.group(2)})
    return out


def workflow_context(files):
    """Per action: what the job it runs in can touch (permissions, secrets)."""
    ctx = {}
    for name, text in files.items():
        try:
            wf = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            continue
        top_perm = wf.get("permissions")
        on = wf.get(True, wf.get("on"))
        triggers = list(on) if isinstance(on, dict) else ([on] if isinstance(on, str) else (on or []))
        for job in (wf.get("jobs") or {}).values():
            if not isinstance(job, dict):
                continue
            perm = job.get("permissions", top_perm)
            job_text = yaml.safe_dump(job)
            # secrets the job reads, apart from the GITHUB_TOKEN every job gets anyway
            uses_secrets = sorted(set(re.findall(r"secrets\.([A-Za-z0-9_]+)", job_text)) - {"GITHUB_TOKEN"})
            for step in job.get("steps") or []:
                u = step.get("uses") if isinstance(step, dict) else None
                if not u or u.startswith(("./", "docker://")) or "@" not in u:
                    continue
                ctx.setdefault(u, []).append({
                    "workflow": name,
                    "permissions": perm,
                    "secrets_in_job": uses_secrets,
                    "triggers": [str(t) for t in triggers],
                })
    return ctx


# main ------------------------------------------------------------------------

def main():
    roots = [l.split(",") for l in (ROOT / "roots.csv").read_text().split("\n")[1:] if l.strip()]
    out = {"collected_at": time.strftime("%Y-%m-%d"), "roots": []}
    pool = cf.ThreadPoolExecutor(8)

    for system, name in roots:
        ver = default_version(system, name)
        graph = dep_graph(system, name, ver)
        fallback_from = None
        if not graph:
            # deps.dev has not resolved the newest release yet: use the newest stable one it has
            info = cached("ddpkg", f"{system}/{name}", lambda: None)["data"]
            older = sorted((v for v in info["versions"] if not v.get("isDeprecated")
                            and not any(t in v["versionKey"]["version"] for t in ("a", "b", "rc", "dev", "-"))),
                           key=lambda v: v.get("publishedAt", ""), reverse=True)
            for v in older[:6]:
                g = dep_graph(system, name, v["versionKey"]["version"])
                if g:
                    fallback_from, ver, graph = ver, v["versionKey"]["version"], g
                    break
        nodes = graph.get("nodes", []) if graph else []
        print(f"{system}/{name}@{ver}: {len(nodes) - 1} deps", file=sys.stderr)
        deps = [n for n in nodes if n["relation"] != "SELF"]
        repos = list(pool.map(lambda n: source_repo(system, n["versionKey"]["name"], n["versionKey"]["version"]), deps))
        root_repo = source_repo(system, name, ver)
        files = workflows(root_repo) if root_repo else {}
        out["roots"].append({
            "system": system, "name": name, "version": ver, "repo": root_repo,
            "newest_without_graph": fallback_from,
            "edges": graph.get("edges", []) if graph else [],
            "deps": [{"name": n["versionKey"]["name"], "version": n["versionKey"]["version"],
                      "relation": n["relation"], "repo": r} for n, r in zip(deps, repos)],
            "actions": syft_actions(files) if files else [],
            "action_context": workflow_context(files),
            "uses_lines": raw_uses(files),
            "workflow_files": sorted(files),
        })

    # Scorecard for every repo we saw, including action repos
    load_original_case()
    for r in out["roots"]:
        for a, _ in r["actions"]:
            spelled = "github.com/" + "/".join(a.split("/")[:2])
            ORIGINAL_CASE.setdefault(spelled.lower(), spelled)
    repos = {r["repo"] for r in out["roots"] if r["repo"]}
    repos |= {d["repo"] for r in out["roots"] for d in r["deps"] if d["repo"]}
    action_repos = {("github.com/" + "/".join(a.split("/")[:2])).lower()
                    for r in out["roots"] for a, _ in r["actions"]}
    repos |= action_repos
    print(f"scorecard lookups: {len(repos)}", file=sys.stderr)
    out["scorecards"] = dict(zip(sorted(repos), pool.map(scorecard, sorted(repos))))

    # OSV for every exact package version, and for every action by name
    eco = {"pypi": "PyPI", "npm": "npm"}
    q = sorted({(eco[r["system"]], d["name"], d["version"]) for r in out["roots"] for d in r["deps"]})
    out["osv_packages"] = {f"{e}|{n}|{v}": ids for (e, n, v), ids in zip(q, osv_batch(q))}
    aq = sorted({("GitHub Actions", "/".join(a.split("/")[:2]), None) for r in out["roots"] for a, _ in r["actions"]})
    out["osv_actions"] = {n: ids for (_, n, _), ids in zip(aq, osv_batch(aq))}

    (ROOT / "data" / "dataset.json").write_text(json.dumps(out, indent=1))
    print("wrote data/dataset.json", file=sys.stderr)


if __name__ == "__main__":
    main()
