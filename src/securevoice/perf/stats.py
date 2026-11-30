"""Descriptive statistics and confidence intervals (stdlib only).

summarize(): n, mean, standard deviation (sample, n-1), median, p95, p99, min, max and a 95 %
confidence interval for the mean (Student t for n <= 30, normal approximation above).
wilson(): 95 % Wilson score interval for a proportion (detection rates), valid also at 0/n and n/n.
Percentiles use linear interpolation between closest ranks (same as numpy's default).
"""

from __future__ import annotations

import math
import statistics
from typing import Iterable, Sequence

# two-sided 97.5 % Student t quantiles, df = 1..30
_T975 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145,
         2.131, 2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048,
         2.045, 2.042]
Z975 = 1.959964


def percentile(sorted_values: Sequence[float], q: float) -> float:
    if not sorted_values:
        raise ValueError("percentile of empty data")
    if not 0 <= q <= 100:
        raise ValueError("q must be within 0..100")
    pos = (len(sorted_values) - 1) * q / 100.0
    lo, hi = math.floor(pos), math.ceil(pos)
    if lo == hi:
        return float(sorted_values[lo])
    return float(sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo))


def t975(df: int) -> float:
    if df < 1:
        return float("nan")
    return _T975[df - 1] if df <= 30 else Z975


def summarize(values: Iterable[float]) -> dict:
    v = sorted(float(x) for x in values)
    n = len(v)
    if n == 0:
        raise ValueError("no samples")
    mean = statistics.fmean(v)
    sd = statistics.stdev(v) if n > 1 else 0.0
    half = t975(n - 1) * sd / math.sqrt(n) if n > 1 else float("nan")
    return {"n": n, "mean": mean, "sd": sd, "median": percentile(v, 50), "p95": percentile(v, 95),
            "p99": percentile(v, 99), "min": v[0], "max": v[-1], "ci95_low": mean - half, "ci95_high": mean + half}


def wilson(successes: int, n: int, z: float = Z975) -> tuple[float, float]:
    if n <= 0:
        return float("nan"), float("nan")
    if not 0 <= successes <= n:
        raise ValueError("successes must be within 0..n")
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    lo = 0.0 if successes == 0 else max(0.0, centre - half)   # exact bounds at the edges (no float residue)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return lo, hi
