# Inherited supply chain risk: a small pilot

A first try at the BEAR question: do projects with good OpenSSF Scorecard scores still inherit risk from the things they depend on?

I took 40 popular packages (20 from PyPI, 20 from npm), found everything they pull in, and looked up each of those with public data. I looked at two ways risk comes in:

- **Package dependencies**: the full runtime dependency graph of the newest release.
- **GitHub Actions**: the third party actions in the project's own workflows. These run with the project's token and secrets, so they are a dependency too, even though they never ship to users.

Data collected 13 Dec 2026.

## Data sources

| What | Source |
|---|---|
| Dependency graph and each dependency's source repo | [deps.dev API](https://docs.deps.dev/api/v3/) |
| Scorecard result for every repo | [Scorecard API](https://api.securityscorecards.dev), the latest published result |
| Known advisories | [OSV API](https://osv.dev), by exact package version |
| Actions used in workflows | [Syft](https://github.com/anchore/syft) with its GitHub Actions cataloger, plus the raw `uses:` lines |

"Well scored" means a Scorecard score of 7.0 or more. "Weak" means less than 4.0. Both can be changed when running the analysis.

## Results

18 of the 40 packages are well scored. The numbers below are about those 18. With only 18 packages every share is wide, so each one has its 95% interval (Wilson) next to it.

| | Package dependencies | Third party actions |
|---|---|---|
| Have at least one weak one | 61% (39% to 80%) | 44% (25% to 66%) |
| Have at least one with a known advisory | 0% (0% to 18%) | 50% (29% to 71%) |
| Have at least one with no Scorecard data | 72% (49% to 88%) | |
| Use any third party action at all | | 94% (74% to 99%) |

What I take from this:

1. **A good score does not stop risk coming in, but this sample cannot say more than that.** 61% of the well scored packages (11 of 18) depend on at least one weak package, and 44% run at least one weak action in CI. The 18 packages that score below 7 look about the same (72%; 28% of their scored dependencies are weak, against 33% for the well scored ones). The share mostly follows the size of the graph: 22 of the 24 packages with 10 or more dependencies have a weak one, against 3 of the 15 smaller ones, and that is also why all 8 well scored npm packages do and only 3 of 10 PyPI ones.
2. **No known advisories in dependencies is expected here.** deps.dev resolves every release with today's newest matching dependencies, so it shows what a fresh install gets, not what people really run. The committed lockfiles tell a very different story (see [What projects really install](#what-projects-really-install)).
3. **The action advisories need care.** OSV is asked about the action by name, so the 50% counts any advisory ever filed for that action. When the pinned version is checked against each advisory's range, it is 2 of 18 (see [GitHub Actions in GUAC and OSV](#github-actions-in-guac-and-osv)).
4. **Pinning is not the same as safe.** 755 of 855 `uses:` lines are pinned to a full commit SHA, and 8 (package, action) pairs still pin a weak action. Pinning stops the action from changing under you. It does not make the action itself better maintained.
5. **Missing data is a real problem.** 72% of the well scored packages have at least one dependency with no Scorecard result. The results that do exist range from 2022-08-15 to 2026-12-14.

### Which Scorecard checks fail most often

Among the dependencies of the well scored packages, the checks that score 0 to 4 most often are CII-Best-Practices (96%), Branch-Protection (90%), Fuzzing (79%) and SAST (70%). Each repo counts once, even when several packages come from it. Many of these dependencies are tiny single purpose packages, where some of these checks fit poorly. The full table, with intervals, is in [results/summary.md](results/summary.md).

### Shared weak points

The same few weak packages show up under several well scored projects. The most shared one is used by 4 of the 18. Most of them are small terminal and string helpers from the npm ecosystem (for example colour and width helpers used by CLI tools). For actions, `pre-commit/action` is used by 4 of the 18.

### What a weak action can reach

15 jobs in 8 of the well scored projects run a weak third party action. 5 of those jobs have write permissions, 2 read repository secrets, and 2 have no `permissions` block, so they get the repository's default token permissions. 2 of the jobs with write permissions run on `pull_request_target`, so they also run for pull requests from forks. That is normal for labeling and backport bots and is not a vulnerability by itself, but it is where a compromised action would do the most harm. [results/weak_action_jobs.csv](results/weak_action_jobs.csv) lists the jobs without project names, workflow names or secret names.

### A version comment that does not match its pin

Syft takes an action's version from the comment next to a SHA pin (`uses: owner/action@<sha> # v1.2.3`). I checked 670 such comments against the real tags. One does not match: in pytest's `stale.yml`, the comment says `actions/stale` v10.1.0, but the pinned commit is v11.0.0. So the SBOM, and any vulnerability lookup based on it, gets the wrong version. It is only one in 670, but it shows that a tool which trusts the comment can be wrong without any warning.

## Checking the method

Before trusting the numbers above, I tested the parts of the method most likely to be wrong.

### How much do the thresholds matter?

Share of well scored packages with at least one weak dependency / weak action, for different cut-offs ([results/deeper.md](results/deeper.md)):

| Well scored at | weak < 3 | weak < 4 | weak < 5 |
|---|---|---|---|
| >= 6 (32 packages) | 53% / 12% | 69% / 50% | 78% / 91% |
| >= 7 (18 packages) | 56% / 6% | 61% / 44% | 72% / 94% |
| >= 8 (4 packages) | 75% / 25% | 75% / 50% | 100% / 75% |

The package answer is stable: somewhere between half and three quarters, whatever the cut-off. The action answer is not. It goes from 6% to 94% when "weak" moves from 3 to 5, because most third party actions score between 3 and 5. Any headline number about actions needs its threshold next to it.

### Direct or indirect?

Among the dependencies of the well scored packages, 15% of direct ones are weak, and 34% of indirect ones. For 2 of the 11 packages that have a weak dependency, all of the weak ones are indirect. Looking only at what a project lists in its own manifest would miss them.

### deps.dev resolves old releases with today's dependencies

I asked deps.dev for the graph of flask 3.0.3, released in April 2024. It lists click 8.5.1, released in November 2026. So deps.dev cannot answer "what did people install a year ago". For that you need a lockfile.

### What projects really install

23 of the 39 projects commit a lockfile at the root of their repo. That is what their own CI and contributors install, with exact versions. I scanned each one with osv-scanner, and checked 3 random hits against the OSV API by hand ([results/lockfiles.md](results/lockfiles.md)):

- 20 of 23 lockfiles contain at least one package with a known advisory, and 17 of 23 one with CVSS 7.0 or more.
- 661 distinct advisories across all of them.
- 18 of the lockfiles were changed in the last month, and 15 of those still have an advisory. Updating often is not the same as being clean.

These lockfiles include development tools, so many of these advisories never reach users of the package. They do reach the project's own build machines, which is the same place the GitHub Actions run. Results are reported as totals only, without project names.

### Does deps.dev match a real install?

I installed 4 packages into empty folders (no install scripts, prebuilt wheels only), read them back with Syft, and compared with deps.dev ([results/crosscheck.md](results/crosscheck.md)):

| Package | deps.dev | Installed | Same name and version |
|---|---|---|---|
| flask 3.1.3 | 6 | 6 | 6 |
| requests 2.34.2 | 4 | 4 | 3 (the fourth is `idna` 3.22.0 vs 3.22, the same version written two ways) |
| express 5.3.0 | 67 | 64 | 63 |
| axios 1.22.0 | 28 | 25 | 24 |

The npm gap has one cause. The maintainer of `get-intrinsic` keeps its `latest` tag on 1.3.0, although 1.3.1 exists. npm installs the `latest` version when it fits the range, so users get 1.3.0. deps.dev picks the highest version, 1.3.1, and with it 3 extra packages that nobody actually installs. It is a small difference, but it means a deps.dev graph can count packages that are not there.

### Missing and old Scorecard data

113 of the 595 dependency repos have no published Scorecard result (131 before the name fixes below). I ran the Scorecard CLI myself on a sample of them, on the 5 repos whose published result looked like it was from 2022, and on 5 recent ones as a control ([results/fresh_scores.md](results/fresh_scores.md)). The sample was drawn with lowercase names, so 2 of its 9 "missing" repos (`BridgeAR/safe-stable-stringify`, `ChALkeR/safer-buffer`) do have a published result under their real spelling:

- **Missing ones are not worse.** Of the 9 missing repos that could be scanned, 2 score below 4, 4 between 4 and 7, and 3 at 7 or more. Among the repos that do have a result, it is 39%, 46% and 16%. 4 of the 9 were created in 2024 or later, and most of the others are small repos with few stars, the kind the weekly Scorecard run tends not to cover. 9 is a small sample, but it does not look like missing data hides a pile of weak packages.
- **Some "missing" data is a wrong link.** The tenth repo in the sample, `github.com/sponsors/julian`, is a GitHub Sponsors page, not a repo. deps.dev gives it as the source of `rpds-py`, and `github.com/sponsors/gaborbernat` as the source of `virtualenv`. Both packages list the right repo under `Source` on PyPI, but deps.dev took the `Funding` link instead. The same problem is already reported for another package in [deps.dev#220](https://github.com/google/deps.dev/issues/220). `collect.py` now skips Sponsors links, so both packages point to their real repos.
- **Old results were mostly a name problem, not drift.** For 4 of the 5 repos with a 2022 result a current result exists under another spelling of the name, and the fresh scans are within a point of it (for example `microsoft/tslib` gives 5.5 from 2022, `Microsoft/tslib` gives 8.1 from 30 Nov 2026, the fresh scan 8.5). Only `glyph/automat` has nothing newer than 2022. The recent ones moved by 1.1 points at most. Results more than a year old should still be flagged, but first the name has to be right.

**Repo names.** deps.dev gives repo ids in lowercase, and the Scorecard API is case sensitive: the wrong spelling returns an old result or none. ossf/wg-bear#69 and #101 ran into the same thing, and #101 showed that the spelling in the package's own registry entry finds the right result. `collect.py` asks for each repo in every spelling it has (lowercase, as deps.dev or the workflow file writes it, as the npm or PyPI entry writes it, and as GitHub names it today) and keeps the newest result; `scripts/fix_scorecard_case.py` applies the same lookup to an existing dataset. The registry spelling is what gives `Microsoft/tslib` its current result (8.1 from 30 Nov 2026 instead of 5.5 from 2022). With the Sponsors links skipped as well, 930 of 1,219 dependency edges (76%) have a Scorecard result, against 882 (72%) with lowercase names only. The headline numbers are the same either way.

### Package to repository link (npm)

Every Scorecard number depends on the package being linked to the right repo. ossf/wg-bear#101 checks a link at the commit a release was built from, which npm records as `gitHead`. `scripts/check_links.py` runs that check on the npm part of this sample ([results/links.md](results/links.md)):

- 751 npm package versions. 571 record a `gitHead`, and for 568 of them the commit is in the linked repo.
- For 3 (`find-my-way` 9.10.2, `lines-and-columns` 1.2.4, `pstree.remy` 1.1.8) the commit is not in the repo history at all, which I checked by hand. The release was built from a commit that was never pushed, so the scored repo is not exactly what was published. `lines-and-columns` is also in #101's list.
- 178 record no commit, so their link can only be checked at HEAD, and 2 have no repo link.

So for the well known packages in this sample the npm links hold up. The bigger mapping errors #101 found (for example `typescript` built from a different repo) are not in this sample.

## deps.dev is stopping new dependency graphs

deps.dev [announced](https://github.com/google/deps.dev/issues/427) that from 14 Dec 2026 it stops computing dependency graphs for newly published versions on npm, PyPI, Cargo and Maven. Existing graphs stay on the API until 20 May 2027. Their reason is the same thing the checks above show: one precomputed graph often does not match what people really install.

So this method only works for releases published before 14 Dec 2026. For anything newer, the graph has to be resolved by the study itself. Two ways already tried here: install into an empty folder and read it back with Syft (`crosscheck_syft.py`), and scan committed lockfiles with osv-scanner (`lockfiles.py`). I think a BEAR pipeline should be built on those rather than on a precomputed graph.

## GitHub Actions in GUAC and OSV

The BEAR plan links the data in [GUAC](https://github.com/guacsec/guac). I loaded the actions each root uses into GUAC v1.1.0 to see what it adds to them ([results/guac.md](results/guac.md), `scripts/guac_actions.py`). Each root became one CycloneDX 1.6 SBOM made by Syft from its workflow files, ingested with `--add-vuln-on-ingest --add-depsdev-on-ingest`.

| What GUAC has after ingest | Count |
|---|---|
| Action versions | 333 |
| Dependency edges (root uses action) | 558 |
| Vulnerability certifications | 333, all "no vulnerability" |
| Source repo links | 0 |
| Scorecards | 0 |

GUAC stores the actions and the edges correctly, but it adds nothing to them:

- **No Scorecards or source links.** GUAC gets both from deps.dev, and deps.dev has no package entries for GitHub Actions (a package lookup for `actions/checkout` returns 404, although the repo itself has a project entry). In this study the actions' Scorecards came straight from the Scorecard API by repo.
- **No advisories, even where they exist.** GUAC asks OSV by package URL (`pkg:github/...`), and for GitHub Actions that query returns nothing, with or without a version, so every action comes out as "no vulnerability". A query by ecosystem, name and version works only when the advisory lists the affected versions: it returns GHSA-5xjx-3w67-w9x9 for `pypa/gh-action-pypi-publish` 1.14.2, but nothing for `tj-actions/changed-files` 40.0.0 or v35, whose advisory GHSA-mcph-m25j-8j63 only gives a range (affected below 41). Asked by name alone, OSV returns the advisories for both. Both limits are known on the OSV side: there is no package URL converter for GitHub Actions ([google/osv.dev#3155](https://github.com/google/osv.dev/issues/3155)), and versions of an action are not matched against ECOSYSTEM ranges ([google/osv.dev#2308](https://github.com/google/osv.dev/issues/2308), open since 2024). What this study adds is what they mean for a GUAC based pipeline.

So in a GUAC based pipeline, actions would look clean and unscored. They need their own path: Scorecard by repo, and advisory ranges checked by the pipeline.

I did that check here ([results/action_versions.md](results/action_versions.md), `scripts/action_versions.py`): fetch each advisory, take the pinned version (a full tag as is, a floating tag like `v4` as the newest release in that major, a commit SHA turned into its tag where known), and compare it with the advisory's ranges. For the 18 well scored roots:

| | Roots |
|---|---|
| Use a third party action with any advisory, by name | 9 of 18 |
| Pin a version that is inside an advisory's range | 2 of 18 |

Both are `pypa/gh-action-pypi-publish` below 1.14.3 (GHSA-5xjx-3w67-w9x9, from 30 Oct 2026). Of the 130 third party action uses, 6 SHA pins could not be turned into a tag and 6 refs were not versions, so those were not checked.

### Asking OSV by commit

Since September 2026 OSV adds `GIT` ranges to GitHub Actions advisories ([google/osv.dev#6013](https://github.com/google/osv.dev/issues/6013)), so it can also be asked by the commit a pin runs. That avoids both the version matching problem and the version comment Syft trusts. `scripts/action_commits.py` asks OSV for the commit of every distinct third party `uses:` value in the well scored roots, using the SHA where the line pins one and the tag's commit from `git ls-remote` where it does not ([results/action_commits.md](results/action_commits.md)):

| | Count |
|---|---|
| Distinct third party `uses:` values | 126 |
| Checked by the pinned SHA | 108 |
| Checked by the tag's commit | 17 |
| Not checked (a branch, `main`) | 1 |
| Roots with a pinned commit OSV reports as affected | 2 of 18 |

The two methods agree: the same 2 roots, the same advisory. The commit check covers 125 of 126 pins, against 118 of 130 for the version check, and needs no version parsing. A commit match still depends on the advisory having a `GIT` range, so for a real pipeline I would run both and report any difference.

The lookup by name ignores case, because OSV keeps the owner's spelling (`SonarSource/sonarqube-scan-action`) while workflow files often do not.

## Thoughts on the open design questions

- **Thresholds**: 7 and 4 are a starting point, and `analyze.py` takes them as arguments. The test above shows the package answer barely moves but the action answer swings from 6% to 94%, so I would report actions with a range of thresholds, not one number.
- **Missing data**: a dependency with no Scorecard result is counted separately, not as weak or safe. The fresh scans suggest the missing ones look like the rest, so leaving them out probably does not bias the answer much. Two fixes are worth making first: refresh results older than a year, and check that a source repo is really a repo before treating it as missing.
- **Dependency depth**: indirect dependencies are weak twice as often as direct ones (34% vs 15%), so stopping at the first level would undercount. Depth should be reported, not cut off.
- **Sampling**: 40 well known packages is not a random sample. A next step is to sample by OpenSSF Criticality Score.
- **Reporting without shaming**: the tables name repositories because all of this data is already public. A low Scorecard score is not a judgment of the people maintaining a package, and many low scores come from checks that do not fit very small packages. A real report should lead with patterns and keep named lists in the appendix.

## Limits

- Only PyPI and npm. Only runtime dependencies. Only the newest release of each package.
- Scorecard results come from the public API. Only 20 repos were scanned fresh, as a check.
- One package (httpx) has no source repo on deps.dev. For 4 packages deps.dev had not resolved the newest release yet, so the newest release it had was used instead (the dataset records which).
- Only public advisories from OSV are used. Nothing here is a new vulnerability.

## Run it yourself

You need [uv](https://docs.astral.sh/uv/), [Syft](https://github.com/anchore/syft), and the [GitHub CLI](https://cli.github.com) logged in. The extra checks also use [osv-scanner](https://github.com/google/osv-scanner), the [Scorecard CLI](https://github.com/ossf/scorecard) and npm.

```sh
uv sync
uv run scripts/collect.py           # writes data/dataset.json, caches every API answer in data/raw
uv run scripts/analyze.py 7 4       # main tables (well scored threshold, weak threshold)
uv run scripts/deeper.py            # thresholds and depth
uv run scripts/lockfiles.py         # committed lockfiles, needs osv-scanner
uv run scripts/crosscheck_syft.py   # deps.dev against a real install, needs npm
GITHUB_AUTH_TOKEN=$(gh auth token) uv run scripts/fresh_scores.py   # needs the scorecard CLI
uv run scripts/action_versions.py   # pinned action versions against advisory ranges
uv run scripts/action_commits.py    # pinned action commits against OSV, needs git
uv run scripts/guac_actions.py      # actions through GUAC, needs Docker
GITHUB_TOKEN=$(gh auth token) uv run scripts/check_links.py   # npm package to repo links at the published commit
```

`data/raw` holds every API answer from the run above, so the analysis gives the same tables without going online.

### Tests

```sh
scripts/verify.sh
```

This runs the unit tests in `tests/`, then rebuilds the main results from `data/raw` and fails if any file differs from the committed one, or if a script had to go online. The same check runs on every push ([.github/workflows/check.yml](.github/workflows/check.yml)). The tests cover the parts a wrong answer would come from:

- the version range check for action pins, against a real OSV advisory and the range-only shape OSV's own query misses (`tests/test_versions.py`)
- the package to repo link: the registry spelling for `tslib`, Sponsors links skipped for `virtualenv` and `rpds-py`, read from the cached answers with the network turned off (`tests/test_links.py`)
- the Wilson interval (`tests/test_stats.py`)

## Layout

| Path | What it holds |
|---|---|
| `roots.csv` | The 40 packages |
| `scripts/collect.py` | Collects dependencies, Scorecard, OSV and workflow data |
| `scripts/analyze.py` | Turns the dataset into the main tables |
| `scripts/deeper.py`, `lockfiles.py`, `crosscheck_syft.py`, `fresh_scores.py` | The checks in "Checking the method" |
| `scripts/action_versions.py`, `action_commits.py`, `guac_actions.py` | The checks in "GitHub Actions in GUAC and OSV" |
| `scripts/check_links.py` | Checks each npm package to repo link at the commit the release was built from |
| `scripts/fix_scorecard_case.py` | Redoes the Scorecard lookups on an existing dataset with each repo's real name (see "Repo names") |
| `scripts/versions.py`, `stats.py` | Version range check and Wilson interval, shared by the scripts and the tests |
| `scripts/verify.sh`, `tests/` | Unit tests and the rebuild check |
| `data/` | The dataset and the cached API answers |
| `results/` | `summary.md`, per-package numbers, the weak action jobs, and one file per check |
