#!/usr/bin/env python3
"""Computes tier-by-tier Recall@10, Cliff's Delta, and Wilcoxon signed-rank p-values."""

import csv
import math
import statistics
from collections import defaultdict
from pathlib import Path


def wilcoxon_p_approx(x: list, y: list) -> float:
    """Two-sided normal-approximation Wilcoxon signed-rank p-value (zero external deps)."""
    diffs = [a - b for a, b in zip(x, y) if abs(a - b) > 1e-12]
    n = len(diffs)
    if n < 5:
        return 1.0
    ranked = sorted(enumerate(diffs), key=lambda t: abs(t[1]))
    w_plus = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(abs(ranked[j + 1][1]) - abs(ranked[i][1])) < 1e-12:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            if ranked[k][1] > 0:
                w_plus += avg_rank
        i = j + 1
    mean_w = n * (n + 1) / 4.0
    sd_w = math.sqrt(n * (n + 1) * (2 * n + 1) / 24.0)
    z = (w_plus - mean_w) / max(1e-9, sd_w)
    return math.erfc(abs(z) / math.sqrt(2.0))


def main():
    csv_path = Path("benchmark/results/raw_trials.csv")
    with csv_path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    by_sys = defaultdict(list)
    by_sys_tier = defaultdict(list)
    for r in rows:
        by_sys[r["system"]].append(float(r["recall_at_10"]))
        by_sys_tier[(r["system"], r["tier"])].append(float(r["recall_at_10"]))

    crs = by_sys["CRS Forge (--workspace)"]
    print("\n=== Statistical Significance & Effect Size (Recall@10) ===")
    for sys_name, vals in by_sys.items():
        if sys_name == "CRS Forge (--workspace)":
            continue
        wins = sum(1 for a, b in zip(crs, vals) if a > b)
        losses = sum(1 for a, b in zip(crs, vals) if a < b)
        cliffs_delta = (wins - losses) / len(crs)
        diff = statistics.mean(crs) - statistics.mean(vals)
        p_val = wilcoxon_p_approx(crs, vals)
        print(f"CRS Forge vs {sys_name:24s} | Diff = {diff:+.3f} | Cliff's d = {cliffs_delta:+.3f} | p = {p_val:.2e}")

    print("\n=== Multi-Hop Complexity Tier Breakdown (Mean Recall@10) ===")
    tiers = ["tier1_local", "tier2_two_hop", "tier3_arch"]
    for sys_name in by_sys:
        t_str = " | ".join(
            f"{t}: {statistics.mean(by_sys_tier[(sys_name, t)]):.3f}"
            for t in tiers if by_sys_tier[(sys_name, t)]
        )
        print(f"{sys_name:24s} -> {t_str}")


if __name__ == "__main__":
    main()
