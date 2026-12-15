# CRS Forge — Reproducible Artifact & Journal Verification Guide

## Run In-Place Verification (< 20 Minutes)
1. Point `CRS_CMD` to your CRS Forge entry point (for example `crs` or `python -m crs_forge`):
   `$env:CRS_CMD = "crs"`
2. Execute the comparison runner:
   `powershell -ExecutionPolicy Bypass -File benchmark\compare_baselines.ps1`

## Generated Research Outputs
- `benchmark/results/summary.json`: Aggregated Mean ± SD metrics across 60 tasks × 10 trials.
- `benchmark/results/raw_trials.csv`: Full per-trial telemetry log for statistical tests.
- `benchmark/results/paper_table.tex`: Ready-to-compile IEEE / ACM LaTeX `booktabs` table.
