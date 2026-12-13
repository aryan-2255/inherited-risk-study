"""Check deps.dev's dependency list against a real install, read back with Syft.

For a few roots: install the same version into an empty folder (no install
scripts, wheels only), run Syft on it, and compare package names and versions
with the deps.dev graph in data/dataset.json.

Needs uv, npm and syft. Writes results/crosscheck.md.
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = json.loads((ROOT / "data" / "dataset.json").read_text())
PICK = sys.argv[1:] or ["flask", "requests", "express", "axios"]


def norm(system, name):
    # PyPI treats -, _ and . the same and ignores case
    return re.sub(r"[-_.]+", "-", name).lower() if system == "pypi" else name


def install(root, d):
    if root["system"] == "pypi":
        subprocess.run(["uv", "venv", "-q", str(d / "venv")], check=True)
        subprocess.run(["uv", "pip", "install", "-q", "--only-binary", ":all:",
                        "--python", str(d / "venv"), f"{root['name']}=={root['version']}"], check=True)
        return d / "venv"
    (d / "package.json").write_text("{}")
    subprocess.run(["npm", "install", "--ignore-scripts", "--omit=dev", "--no-audit", "--no-fund",
                    "--silent", f"{root['name']}@{root['version']}"], cwd=d, check=True)
    # Syft reads npm packages from the lockfile when it scans a folder
    return d


def syft_packages(path, system):
    want = "python" if system == "pypi" else "npm"
    p = subprocess.run(["syft", f"dir:{path}", "-o", "json", "-q"], capture_output=True, text=True, check=True)
    return {(norm(system, a["name"]), a["version"]) for a in json.loads(p.stdout)["artifacts"]
            if a.get("language") == ("python" if want == "python" else "javascript")}


lines = ["# deps.dev compared with a real install\n",
         "Each root installed today into an empty folder, read back with Syft. "
         "The root package itself and the installer's own packages (pip, setuptools) are left out.\n",
         "| Root | deps.dev | Syft | Same name and version | Only in deps.dev | Only in Syft | Same name, other version |",
         "|---|---|---|---|---|---|---|"]
notes = []
for name in PICK:
    root = next(r for r in D["roots"] if r["name"] == name)
    system = root["system"]
    dd = {(norm(system, d["name"]), d["version"]) for d in root["deps"]}
    with tempfile.TemporaryDirectory() as tmp:
        sy = syft_packages(install(root, Path(tmp)), system)
    skip = {norm(system, root["name"]), "pip", "setuptools", "wheel"}
    sy = {x for x in sy if x[0] not in skip}
    dd_names, sy_names = {n for n, _ in dd}, {n for n, _ in sy}
    only_dd = sorted(dd_names - sy_names)
    only_sy = sorted(sy_names - dd_names)
    diff_ver = sorted(f"{n} (deps.dev {sorted(v for m, v in dd if m == n)}, installed {sorted(v for m, v in sy if m == n)})"
                      for n in dd_names & sy_names if {v for m, v in dd if m == n} != {v for m, v in sy if m == n})
    lines.append(f"| {name} {root['version']} | {len(dd)} | {len(sy)} | {len(dd & sy)} | "
                 f"{len(only_dd)} | {len(only_sy)} | {len(diff_ver)} |")
    if only_dd or only_sy or diff_ver:
        notes.append(f"- {name}: only in deps.dev {only_dd or '-'}; only in Syft {only_sy or '-'}; "
                     f"other version {diff_ver or '-'}")

lines += [""] + notes
(ROOT / "results" / "crosscheck.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines))
