"""Version parsing and OSV range checks for GitHub Actions pins.

Kept apart from action_versions.py so the tests can use them without
loading the dataset.
"""

INF = 10**9


def repo_of(action):
    return "/".join(action.split("/")[:2]).lower()


def parse(v):
    """'v4' -> ((4, INF, INF), True), 'v1.2.3' -> ((1, 2, 3), False). None if not a version."""
    v = v.lstrip("vV")
    parts = v.split(".")
    nums = []
    for p in parts[:3]:
        digits = "".join(c for c in p if c.isdigit())
        if digits == "" or not p.startswith(digits):
            return None
        nums.append(int(digits))
    floating = len(nums) < 3
    while len(nums) < 3:
        nums.append(INF)
    return tuple(nums), floating


def ev(x):
    if x == "0":
        return (0, 0, 0)
    p = parse(x)
    return tuple(0 if n == INF else n for n in p[0]) if p else None


def affected(version, record, repo):
    for a in record.get("affected", []):
        pkg = a.get("package", {})
        if pkg.get("ecosystem") != "GitHub Actions" or repo_of(pkg.get("name", "")) != repo:
            continue
        for rng in a.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            lo = None
            for e in rng.get("events", []):
                if "introduced" in e:
                    lo = ev(e["introduced"])
                elif lo is not None and ("fixed" in e or "last_affected" in e):
                    hi = ev(e.get("fixed") or e.get("last_affected"))
                    if hi is None:
                        continue
                    inside = version < hi if "fixed" in e else version <= hi
                    if lo <= version and inside:
                        return True
                    lo = None
            if lo is not None and lo <= version:
                return True
    return False
