# Deeper checks

## 1. How much the thresholds matter

Each cell: share of well scored roots with at least one weak package dependency / at least one weak third party action. The number in brackets is how many roots count as well scored.

| Well scored at | weak < 3 | weak < 4 | weak < 5 |
|---|---|---|---|
| >= 6 (32 roots) | 53% / 12% | 69% / 50% | 78% / 91% |
| >= 7 (18 roots) | 56% / 6% | 61% / 44% | 72% / 94% |
| >= 8 (4 roots) | 75% / 25% | 75% / 50% | 100% / 75% |

## 2. Direct or indirect

Well scored roots (>= 7), weak means < 4.

| Relation | Dependencies | Weak | No Scorecard result |
|---|---|---|---|
| direct | 165 | 25 (15%) | 27 (16%) |
| indirect | 286 | 98 (34%) | 51 (18%) |

Of the 11 well scored roots with a weak dependency, 2 have weak ones only below the first level: boto3, jupyterlab. Looking at direct dependencies alone would miss them.

