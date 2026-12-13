"""Load the GitHub Actions each root uses into GUAC and see what GUAC adds to them.

Steps:
  1. turn each root's saved workflow files into a CycloneDX 1.6 SBOM with Syft
     (GUAC v1.1.0 does not read CycloneDX 1.7, which is Syft's default)
  2. give the SBOM a root component and an edge from the root to every action
  3. start GUAC's GraphQL server in Docker (in memory) and ingest the SBOMs with
     --add-vuln-on-ingest and --add-depsdev-on-ingest
  4. ask GUAC how many dependencies, advisories, source links and Scorecards it has

Needs Docker and Syft. Writes results/guac.md.
"""

import json
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / "data" / "raw" / "workflows"
SBOMS = ROOT / "data" / "guac_sboms"
IMAGE = "ghcr.io/guacsec/guac:v1.1.0"
GQL = "http://localhost:8080/query"


def build_sboms():
    SBOMS.mkdir(exist_ok=True)
    for f in sorted(WORKFLOWS.glob("*.json")):
        d = json.loads(f.read_text())
        repo, files = d["key"], d["data"]
        if not files:
            continue
        with tempfile.TemporaryDirectory() as t:
            wf = Path(t) / ".github" / "workflows"
            wf.mkdir(parents=True)
            for name, text in files.items():
                (wf / name).write_text(text)
            out = subprocess.run(
                ["syft", f"dir:{t}", "-q", "--override-default-catalogers", "github-actions-usage-cataloger",
                 "--source-name", repo, "-o", "cyclonedx-json@1.6"],
                capture_output=True, text=True, check=True).stdout
        bom = json.loads(out)
        owner, name = repo.split("/")[1:3]
        root_ref = f"pkg:github/{owner}/{name}"
        bom["metadata"]["component"].update({"bom-ref": root_ref, "purl": root_ref, "type": "application"})
        # Syft lists an action once per use; keep one per purl and point the root at each
        comps, seen = [], set()
        for c in bom.get("components", []):
            p = c.get("purl")
            if p and p not in seen:
                seen.add(p)
                c["bom-ref"] = p
                comps.append(c)
        bom["components"] = comps
        bom["dependencies"] = [{"ref": root_ref, "dependsOn": sorted(seen)}] + \
                              [{"ref": p, "dependsOn": []} for p in sorted(seen)]
        (SBOMS / (repo.replace("/", "_") + ".cdx.json")).write_text(json.dumps(bom, indent=1))


def docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)


def start_guac():
    docker("rm", "-f", "bear-guac", check=False)
    docker("network", "create", "bear-guac-net", check=False)
    docker("run", "-d", "--name", "bear-guac", "--network", "bear-guac-net", "-p", "8080:8080",
           IMAGE, "/opt/guac/guacgql")
    for _ in range(30):
        try:
            urllib.request.urlopen("http://localhost:8080/", timeout=2)
        except urllib.error.HTTPError:
            return  # the server answers (404 on /), so it is up
        except OSError:
            time.sleep(1)
    raise SystemExit("GUAC did not start")


def ingest():
    r = docker("run", "--rm", "--network", "bear-guac-net", "-v", f"{SBOMS}:/sboms:ro", IMAGE,
               "/opt/guac/guacone", "collect", "files", "/sboms", "--gql-addr", "http://bear-guac:8080/query",
               "--add-vuln-on-ingest", "--add-depsdev-on-ingest")
    return (r.stdout + r.stderr).count("completed doc")


def gql(q):
    req = urllib.request.Request(GQL, json.dumps({"query": q}).encode(), {"Content-Type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=120))
    if "errors" in out:
        raise SystemExit(out["errors"])
    return out["data"]


def main():
    build_sboms()
    start_guac()
    docs = ingest()
    pkgs = gql("{ packages(pkgSpec:{type:\"github\"}) { namespaces { names { versions { id } } } } }")["packages"]
    versions = sum(len(n["versions"]) for t in pkgs for ns in t["namespaces"] for n in ns["names"])
    deps = len(gql("{ IsDependency(isDependencySpec:{}) { id } }")["IsDependency"])
    cv = gql("{ CertifyVuln(certifyVulnSpec:{}) { vulnerability { type } } }")["CertifyVuln"]
    real = sum(1 for c in cv if c["vulnerability"]["type"] != "novuln")
    src = len(gql("{ HasSourceAt(hasSourceAtSpec:{}) { id } }")["HasSourceAt"])
    sc = len(gql("{ scorecards(scorecardSpec:{}) { id } }")["scorecards"])
    docker("rm", "-f", "bear-guac", check=False)

    lines = [
        "# GitHub Actions in GUAC\n",
        f"GUAC v1.1.0, in memory, `guacone collect files` with `--add-vuln-on-ingest --add-depsdev-on-ingest`. "
        f"{docs} SBOMs ingested (one per root, actions only).\n",
        "| What GUAC has after ingest | Count |", "|---|---|",
        f"| Action versions (package type `github`) | {versions} |",
        f"| Dependency edges (root uses action) | {deps} |",
        f"| Vulnerability certifications | {len(cv)} |",
        f"| ... of which point to a real advisory | {real} |",
        f"| Source repo links (HasSourceAt) | {src} |",
        f"| Scorecards | {sc} |",
    ]
    (ROOT / "results" / "guac.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
