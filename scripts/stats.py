"""Small statistics helpers."""

import math


def wilson(k, n, z=1.96):
    """95% Wilson score interval for k successes out of n, as (low, high) shares.

    With samples this small (18 roots) a plain k/n +- 1.96*se interval can go
    below 0 or above 1. The Wilson interval stays inside [0, 1].
    """
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def share(k, n):
    """'61% (39% to 80%)' for a count, with its 95% interval."""
    if not n:
        return "n/a"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% ({100 * lo:.0f}% to {100 * hi:.0f}%)"
