# Third party actions: OSV asked by the commit each pin runs

Well scored roots (Scorecard >= 7.0): 18.

Roots with at least one third party action whose pinned commit OSV reports as affected: 2 of 18.

| Distinct third party `uses:` values | Count |
|---|---|
| uses | 126 |
| by_sha | 108 |
| by_tag | 17 |
| unresolved | 1 |

Affected pins:

| Root | Action | Ref | Advisory |
|---|---|---|---|
| github.com/pallets/flask | pypa/gh-action-pypi-publish | dc37677b2e1c | GHSA-5xjx-3w67-w9x9 |
| github.com/psf/requests | pypa/gh-action-pypi-publish | cef221092ed1 | GHSA-5xjx-3w67-w9x9 |

Refs that are not a tag of the action's repo (a branch name, or a tag that is gone):

- `scikit-learn/scikit-learn-release/.github/workflows/build-wheels.yml@main`
