# Results

Data collected 2026-12-13. Well scored means Scorecard >= 7.0. Weak means Scorecard < 4.0.

Roots: 40 packages, 39 with a GitHub source repo, 18 well scored.

## Coverage

- Dependency edges (root to package version): 1219
- Mapped to a GitHub repo by deps.dev: 1213 (100%)
- With a Scorecard result: 930 (76%)
- Scorecard result dates: oldest 2022-08-15, median 2026-11-30, newest 2026-12-14

## Question 2: do well scored projects inherit risk?

Each cell is the share of the well scored roots, with its 95% Wilson interval.

| | Package dependencies | Workflow actions (third party) |
|---|---|---|
| Roots with at least one weak one | 61% (39% to 80%) | 44% (25% to 66%) |
| Roots with at least one with a known advisory | 0% (0% to 18%) | 50% (29% to 71%) |
| Roots with at least one with no Scorecard data | 72% (49% to 88%) | |
| Roots that use any third party action | | 94% (74% to 99%) |

For actions the advisory column counts any advisory ever filed for the action, not only ones that hit the pinned version. See the pinning section.

## Question 1: which Scorecard checks fail most often

Share of repos where the check scores 0 to 4, among repos where the check applies, with its 95% Wilson interval. Each repo counts once, however many packages come from it.

| Check | Package dependency repos | Action repos |
|---|---|---|
| CII-Best-Practices | 96% (93% to 98%) of 268 | 100% (93% to 100%) of 52 |
| Branch-Protection | 90% (85% to 94%) of 187 | 59% (42% to 74%) of 32 |
| Fuzzing | 79% (74% to 84%) of 268 | 100% (93% to 100%) of 52 |
| SAST | 70% (64% to 75%) of 263 | 43% (30% to 57%) of 49 |
| Pinned-Dependencies | 63% (56% to 69%) of 236 | 58% (44% to 70%) of 52 |
| Signed-Releases | 62% (47% to 76%) of 40 | 0% (0% to 79%) of 1 |
| Code-Review | 62% (56% to 68%) of 266 | 33% (22% to 47%) of 51 |
| Token-Permissions | 56% (49% to 62%) of 235 | 67% (54% to 78%) of 52 |
| Maintained | 49% (43% to 54%) of 268 | 42% (30% to 56%) of 52 |
| Security-Policy | 38% (32% to 44%) of 268 | 44% (32% to 58%) of 52 |
| CI-Tests | 26% (15% to 43%) of 34 | 0% (0% to 56%) of 3 |
| Vulnerabilities | 25% (14% to 41%) of 36 | 33% (6% to 79%) of 3 |
| Dependency-Update-Tool | 6% (2% to 18%) of 36 | 0% (0% to 56%) of 3 |
| License | 1% (1% to 4%) of 268 | 0% (0% to 7%) of 52 |
| Binary-Artifacts | 1% (0% to 3%) of 268 | 0% (0% to 7%) of 52 |
| Contributors | 0% (0% to 10%) of 34 | 0% (0% to 56%) of 3 |
| Dangerous-Workflow | 0% (0% to 2%) of 235 | 0% (0% to 7%) of 52 |
| Packaging | 0% (0% to 5%) of 70 | 0% (0% to 32%) of 8 |

## Question 3: shared weak points

| Weak package repo | Roots that depend on it | Score |
|---|---|---|
| github.com/lukeed/escalade | 4 | 2.9 |
| github.com/benjaminp/six | 3 | 3.7 |
| github.com/chalk/ansi-styles | 3 | 3.7 |
| github.com/chalk/strip-ansi | 3 | 3.6 |
| github.com/chalk/wrap-ansi | 3 | 3.8 |
| github.com/debug-js/debug | 3 | 2.8 |
| github.com/mathiasbynens/emoji-regex | 3 | 3.7 |
| github.com/sindresorhus/string-width | 3 | 3.8 |
| github.com/stefanpenner/get-caller-file | 3 | 2.1 |
| github.com/ajv-validator/ajv-formats | 2 | 3.5 |

| Weak action repo | Roots that use it | Score |
|---|---|---|
| github.com/pre-commit/action | 4 | 3.6 |
| github.com/dorny/paths-filter | 2 | 3.5 |
| github.com/actions-ecosystem/action-remove-labels | 1 | 2.9 |
| github.com/andremiras/coveralls-python-action | 1 | 3 |
| github.com/andymckay/labeler | 1 | 3.2 |
| github.com/nick-fields/retry | 1 | 3.8 |
| github.com/stefanzweifel/git-auto-commit-action | 1 | 3.9 |
| github.com/tibdex/backport | 1 | 3.8 |

## Pinning

- `uses:` lines pinned to a full commit SHA: 755 of 855
- Roots with Pinned-Dependencies = 10: 4 of 18
- SHA pinned uses of a weak third party action: 8 (root, action) pairs. Pinning stops the action from changing under you. It does not make a weak action safer.

## Version comments next to SHA pins

Checked 670 SHA pinned lines whose comment names an exact version (`# v1.2.3`). In 1 the tag in the comment points to a different commit than the SHA. Syft reports the comment's version for these, so OSV is asked about the wrong release.

| Root | Workflow | uses | Comment says | Tag is at |
|---|---|---|---|---|
| pytest | stale.yml | actions/stale@4391f3da665fdf50b6810c1a66712fb9ba21aa93 | v10.1.0 | 5f858e3efba3 |

## What weak actions can reach

Jobs that run a weak third party action: 15. With write permissions: 5. With repo secrets: 2. No permissions block (token gets the repo default): 2.

