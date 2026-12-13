# GitHub Actions in GUAC

GUAC v1.1.0, in memory, `guacone collect files` with `--add-vuln-on-ingest --add-depsdev-on-ingest`. 39 SBOMs ingested (one per root, actions only).

| What GUAC has after ingest | Count |
|---|---|
| Action versions (package type `github`) | 333 |
| Dependency edges (root uses action) | 558 |
| Vulnerability certifications | 333 |
| ... of which point to a real advisory | 0 |
| Source repo links (HasSourceAt) | 0 |
| Scorecards | 0 |
