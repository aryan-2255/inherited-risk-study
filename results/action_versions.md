# Third party actions: is the pinned version affected?

Well scored roots (Scorecard >= 7.0): 18.

| | Roots |
|---|---|
| At least one third party action with any advisory, by name (the number in summary.md) | 9 of 18 |
| At least one third party action whose pinned version is inside an advisory's range | 2 of 18 |

| Third party action uses checked | Count |
|---|---|
| uses | 130 |
| full | 114 |
| floating | 4 |
| sha_resolved | 5 |
| sha_unresolved | 6 |
| other | 6 |

Affected pins:

| Root | Action | Pinned | Advisory |
|---|---|---|---|
| github.com/pallets/flask | pypa/gh-action-pypi-publish | v1.14.2 | GHSA-5xjx-3w67-w9x9 |
| github.com/psf/requests | pypa/gh-action-pypi-publish | v1.14.0 | GHSA-5xjx-3w67-w9x9 |
