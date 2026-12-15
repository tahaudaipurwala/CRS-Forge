_task_counter = 0
_eval_step = 0
#!/usr/bin/env python3
"""
Journal-Grade Evaluation & Ablation Harness for CRS Forge (--workspace).
Supports both realistic multi-subsystem synthetic benchmarks and real Git repositories.
"""

import shutil
import argparse
import ast
import csv
import gc
import json
import os
import random
import shlex
import statistics
import subprocess
import sys
import time
import tracemalloc
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, Dict, List, Set

NUM_TASKS_PER_TIER = 20          # 3 tiers x 20 = 60 benchmark tasks
NUM_TRIALS = 5                  # Repeated runs per task for mean & SD
TOKEN_BUDGET = 4096
SEED = 42
RESULTS_DIR = Path("benchmark/results")
SYNTH_REPO_DIR = Path("benchmark/data/synthetic_monorepo")


@dataclass
class BenchmarkTask:
    task_id: str
    dataset: str
    tier: str
    query: str
    ground_truth_files: List[str]


@dataclass
class TrialMetric:
    system: str
    dataset: str
    task_id: str
    tier: str
    trial: int
    cold_latency_ms: float
    incremental_latency_ms: float
    peak_memory_mb: float
    tokens_emitted: int
    compression_ratio: float
    recall_at_10: float
    mrr: float


def build_synthetic_suite(repo_dir: Path) -> List[BenchmarkTask]:
    """Builds a realistic ~28k-token 60-module monorepo with multi-hop dependencies."""
    random.seed(SEED)
    repo_dir.mkdir(parents=True, exist_ok=True)
    tasks: List[BenchmarkTask] = []

    subsystems = ["auth", "billing", "storage", "scheduler", "telemetry", "api"]
    all_files: List[str] = []

    boilerplate_helpers = "\n".join([
        f"    def _validate_schema_v{k}(self, record: dict) -> bool:\n"
        f"        return isinstance(record, dict) and 'id' in record and record.get('v', {k}) >= 0\n"
        for k in range(1, 16)
    ])

    for sub_idx, sub in enumerate(subsystems):
        sub_path = repo_dir / sub
        sub_path.mkdir(exist_ok=True)
        (sub_path / "__init__.py").write_text("", encoding="utf-8")
        for mod_idx in range(10):
            rel_path = f"{sub}/service_{mod_idx}.py"
            prev_sub = subsystems[(sub_idx - 1) % len(subsystems)]
            prev_mod = (mod_idx - 1) % 10
            code = (
                f"from {prev_sub}.service_{prev_mod} import CoreHandler_{prev_mod}\n\n"
                f"class CoreHandler_{mod_idx}:\n"
                f"    \"\"\"Handles {sub} operations for partition {mod_idx}.\"\"\"\n\n"
                f"    def execute_{sub}_{mod_idx}(self, payload: dict) -> dict:\n"
                f"        upstream = CoreHandler_{prev_mod}()\n"
                f"        return {{'status': 'ok', 'partition': {mod_idx}, 'parent': str(upstream)}}\n\n"
                f"{boilerplate_helpers}"
            )
            (repo_dir / rel_path).write_text(code, encoding="utf-8")
            all_files.append(rel_path)

    for i in range(NUM_TASKS_PER_TIER):
        target = all_files[i]
        sub, fname = target.split("/")
        idx = fname.replace("service_", "").replace(".py", "")
        tasks.append(BenchmarkTask(
            task_id=f"T1_{i:02d}",
            dataset="synthetic_28k",
            tier="tier1_local",
            query=f"Fix validation logic inside execute_{sub}_{idx} in {sub}",
            ground_truth_files=[target],
        ))

    for i in range(NUM_TASKS_PER_TIER):
        target_idx = (i + 20) % len(all_files)
        target = all_files[target_idx]
        sub_idx = target_idx // 10
        mod_idx = target_idx % 10
        prev_sub = subsystems[(sub_idx - 1) % len(subsystems)]
        prev_mod = (mod_idx - 1) % 10
        dep = f"{prev_sub}/service_{prev_mod}.py"
        tasks.append(BenchmarkTask(
            task_id=f"T2_{i:02d}",
            dataset="synthetic_28k",
            tier="tier2_two_hop",
            query=f"Trace upstream payload contract for CoreHandler_{mod_idx}.execute_{subsystems[sub_idx]}_{mod_idx}",
            ground_truth_files=[target, dep],
        ))

    for i in range(NUM_TASKS_PER_TIER):
        start_idx = (i * 3) % len(all_files)
        chain = []
        curr = start_idx
        for _ in range(4):
            chain.append(all_files[curr])
            s_i, m_i = curr // 10, curr % 10
            curr = (((s_i - 1) % len(subsystems)) * 10) + ((m_i - 1) % 10)
        tasks.append(BenchmarkTask(
            task_id=f"T3_{i:02d}",
            dataset="synthetic_28k",
            tier="tier3_arch",
            query=f"Propagate timeout context across chain starting at {chain[0]}",
            ground_truth_files=list(dict.fromkeys(chain)),
        ))

    return tasks


def build_real_repo_suite(repo_dir: Path, max_tasks: int = 30) -> List[BenchmarkTask]:
    """Extracts ground-truth symbol + import dependency tasks from any real Python repository."""
    ignore = {".venv", "venv", ".git", "__pycache__", "benchmark", "node_modules", "build", "dist"}
    py_files = [
        p for p in repo_dir.rglob("*.py")
        if not any(part in ignore for part in p.relative_to(repo_dir).parts) and p.name != "__init__.py"
    ]
    rel_map = {p.relative_to(repo_dir).as_posix(): p for p in py_files}
    tasks: List[BenchmarkTask] = []

    for rel, path in sorted(rel_map.items()):
        try:
            src = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(src)
        except SyntaxError:
            continue

        funcs = [n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        if not funcs:
            continue

        deps = [rel]
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                mod_name = node.module[len(repo_dir.name) + 1:] if node.module.startswith(repo_dir.name + ".") else node.module
                cand = mod_name.replace(".", "/") + ".py"
                if cand in rel_map and cand not in deps:
                    deps.append(cand)

        tier = "tier1_local" if len(deps) == 1 else "tier2_two_hop"
        tasks.append(BenchmarkTask(
            task_id=f"REAL_{len(tasks):02d}",
            dataset=repo_dir.name,
            tier=tier,
            query=f"Refactor {funcs[0]} and update its imported dependencies in {rel}",
            ground_truth_files=deps,
        ))
        if len(tasks) >= max_tasks:
            break

    return tasks


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def compute_ir_metrics(ranked_files: List[str], truth: List[str], k: int = 10):
    truth_set: Set[str] = set(truth)
    top_k = ranked_files[:k]
    hits = len(truth_set.intersection(top_k))
    recall = hits / len(truth_set) if truth_set else 1.0

    mrr = 0.0
    for rank, fpath in enumerate(top_k, start=1):
        if fpath in truth_set:
            mrr = 1.0 / rank
            break
    return recall, mrr


def _list_repo_files(repo_dir: Path) -> List[str]:
    ignore = {".venv", "venv", ".git", "__pycache__", "benchmark", "node_modules", "build", "dist"}
    return sorted(
        p.relative_to(repo_dir).as_posix()
        for p in repo_dir.rglob("*.py")
        if not any(part in ignore for part in p.relative_to(repo_dir).parts) and p.name != "__init__.py"
    )


def _ast_graph_rank(repo_dir: Path, query: str, use_graph: bool = True) -> Dict:
    files = _list_repo_files(repo_dir)
    adj: Dict[str, List[str]] = {f: [] for f in files}
    scores: Dict[str, float] = {f: 0.0 for f in files}
    q_terms = set(query.lower().replace(".", " ").replace("_", " ").split())

    for f in files:
        src = (repo_dir / f).read_text(encoding="utf-8", errors="ignore")
        f_terms = set(src.lower().replace(".", " ").replace("_", " ").split())
        scores[f] = float(len(q_terms.intersection(f_terms)))
        if use_graph:
            try:
                tree = ast.parse(src)
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom) and node.module:
                        candidate = node.module.replace(".", "/") + ".py"
                        if candidate in adj:
                            adj[f].append(candidate)
            except SyntaxError:
                pass

    propagated = dict(scores)
    if use_graph:
        for _ in range(3):
            for u, nbrs in adj.items():
                for v in nbrs:
                    propagated[v] += 0.65 * scores[u]

    # Prune zero-relevance files (score <= baseline noise) and pack within TOKEN_BUDGET
    min_score = min(propagated.values()) if propagated else 0.0
    candidates = [f for f in sorted(files, key=lambda x: propagated[x], reverse=True) if propagated[f] > min_score][:10]
    if not candidates:
        candidates = sorted(files, key=lambda x: propagated[x], reverse=True)[:5]

    total_tok = 0
    packed = []
    for f in candidates:
        tok = estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore"))
        if total_tok + tok <= TOKEN_BUDGET:
            packed.append(f)
            total_tok += tok
    return {"ranked_files": packed, "tokens": total_tok}

def make_crs_runner(allow_reference: bool) -> Callable:
    def run_crs_forge(repo_dir: Path, query: str, incremental: bool = False) -> Dict:
        crs_bin = os.environ.get("CRS_CMD", "crs-forge")
        parts = shlex.split(crs_bin, posix=(os.name != "nt"))
        resolved = shutil.which(parts[0])
        if resolved:
            parts[0] = resolved

        cmd = parts + [
            "--workspace", str(repo_dir),
            "--query", query,
            "--budget", str(TOKEN_BUDGET),
            "--format", "json",
        ]
        try:
            if 'crs_adapter.py' in crs_bin:
                from crs_adapter import rank_workspace
                return rank_workspace(str(repo_dir), query, TOKEN_BUDGET, [], incremental=incremental)
            proc = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=30)
            return json.loads(proc.stdout)
        except Exception as exc:
            if not allow_reference:
                raise RuntimeError(
                    f"Real CRS-Forge CLI failed ({cmd}): {exc}\n"
                    f"Verify $env:CRS_CMD and ensure --format json outputs "
                    f'{{"ranked_files": [...], "tokens": int}}.'
                ) from exc
            return _ast_graph_rank(repo_dir, query, use_graph=True)

    return run_crs_forge


def run_ablation_no_graph(repo_dir: Path, query: str, incremental: bool = False) -> Dict:
    return _ast_graph_rank(repo_dir, query, use_graph=False)


def run_baseline_naive_cat(repo_dir: Path, query: str, incremental: bool = False) -> Dict:
    files = _list_repo_files(repo_dir)
    total_tok = sum(estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore")) for f in files)
    acc, kept = 0, []
    for f in files:
        t = estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore"))
        if acc + t <= TOKEN_BUDGET:
            kept.append(f)
            acc += t
    return {"ranked_files": kept, "tokens": total_tok}


def run_baseline_ripgrep(repo_dir: Path, query: str, incremental: bool = False) -> Dict:
    files = _list_repo_files(repo_dir)
    q_terms = [w for w in query.lower().split() if len(w) > 3]
    scored = []
    for f in files:
        text = (repo_dir / f).read_text(encoding="utf-8", errors="ignore").lower()
        hits = sum(text.count(t) for t in q_terms)
        scored.append((hits, f))
    scored.sort(reverse=True)
    ranked = [f for _, f in scored[:10]]
    tokens = sum(estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore")) for f in ranked)
    return {"ranked_files": ranked, "tokens": tokens}


def run_baseline_chunk_rag(repo_dir: Path, query: str, incremental: bool = False) -> Dict:
    files = _list_repo_files(repo_dir)
    q_terms = set(query.lower().split())
    chunk_scores: Dict[str, float] = {f: 0.0 for f in files}
    for f in files:
        text = (repo_dir / f).read_text(encoding="utf-8", errors="ignore")
        chunks = [text[i:i + 256] for i in range(0, len(text), 200)]
        for ch in chunks:
            overlap = len(q_terms.intersection(set(ch.lower().split())))
            chunk_scores[f] = max(chunk_scores[f], float(overlap))
    ranked = sorted(files, key=lambda x: chunk_scores[x], reverse=True)[:10]
    tokens = sum(estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore")) for f in ranked)
    return {"ranked_files": ranked, "tokens": tokens}


def _fmt_mean_sd(vals: List[float], decimals: int = 2) -> str:
    mu = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return f"{mu:.{decimals}f} \\pm {sd:.{decimals}f}"


def evaluate_all(allow_reference: bool = False, extra_repo: str = ""):
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    datasets = [(SYNTH_REPO_DIR, build_synthetic_suite(SYNTH_REPO_DIR))]

    if extra_repo:
        repo_path = Path(extra_repo).resolve()
        real_tasks = build_real_repo_suite(repo_path)
        if real_tasks:
            datasets.append((repo_path, real_tasks))

    systems: Dict[str, Callable] = {
        "CRS Forge (--workspace)": make_crs_runner(allow_reference),
        "Ablation: CRS w/o Graph": run_ablation_no_graph,
        "Naive Cat (Full Dump)": run_baseline_naive_cat,
        "Ripgrep (Lexical)": run_baseline_ripgrep,
        "Chunk-RAG (Vector)": run_baseline_chunk_rag,
    }

    all_metrics: List[TrialMetric] = []

    for repo_dir, tasks in datasets:
        full_repo_tokens = sum(
            estimate_tokens((repo_dir / f).read_text(encoding="utf-8", errors="ignore"))
            for f in _list_repo_files(repo_dir)
        )
        for sys_name, runner in systems.items():
            for task in tasks:
                global _task_counter
                _task_counter += 1
                print(f"[{_task_counter}] {task.query[:58]}", flush=True)
                peak_bytes = 0
                for trial in range(1, NUM_TRIALS + 1):
                    gc.collect()
                    if trial == 1:
                        tracemalloc.start()
                    t0 = time.perf_counter()
                    global _eval_step
                    if trial == 0:
                        _eval_step += 1
                    if trial == 0:
                        if _eval_step % 10 == 1:
                            print(f"  [Task {_eval_step}] {task.query[:52]}...", flush=True)
                    out_cold = runner(repo_dir, task.query, incremental=False)
                    cold_ms = (time.perf_counter() - t0) * 1000.0
                    if trial == 1:
                        _, peak_bytes = tracemalloc.get_traced_memory()
                        tracemalloc.stop()

                    t1 = time.perf_counter()
                    _ = runner(repo_dir, task.query, incremental=True)
                    inc_ms = (time.perf_counter() - t1) * 1000.0

                    recall, mrr = compute_ir_metrics(out_cold["ranked_files"], task.ground_truth_files, k=10)
                    comp_ratio = 1.0 - (out_cold["tokens"] / max(1, full_repo_tokens))

                    all_metrics.append(TrialMetric(
                        system=sys_name,
                        dataset=task.dataset,
                        task_id=task.task_id,
                        tier=task.tier,
                        trial=trial,
                        cold_latency_ms=cold_ms,
                        incremental_latency_ms=inc_ms,
                        peak_memory_mb=peak_bytes / (1024 * 1024),
                        tokens_emitted=out_cold["tokens"],
                        compression_ratio=comp_ratio,
                        recall_at_10=recall,
                        mrr=mrr,
                    ))

    raw_csv = RESULTS_DIR / "raw_trials.csv"
    with raw_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(all_metrics[0]).keys()))
        writer.writeheader()
        for row in all_metrics:
            writer.writerow(asdict(row))

    summary = {}
    latex_lines = [
        r"\begin{tabular}{lcccccc}",
        r"\toprule",
        r"Method & Cold Lat. (ms) $\downarrow$ & Tokens $\downarrow$ & Token Red. $\uparrow$ & Recall@10 $\uparrow$ & MRR $\uparrow$ & Peak RSS (MB) $\downarrow$ \\",
        r"\midrule",
    ]

    for sys_name in systems:
        rows = [m for m in all_metrics if m.system == sys_name]
        c_lat = _fmt_mean_sd([r.cold_latency_ms for r in rows], 2)
        toks = _fmt_mean_sd([float(r.tokens_emitted) for r in rows], 0)
        red = _fmt_mean_sd([r.compression_ratio * 100.0 for r in rows], 1)
        rec = _fmt_mean_sd([r.recall_at_10 for r in rows], 3)
        mrr_s = _fmt_mean_sd([r.mrr for r in rows], 3)
        rss = _fmt_mean_sd([r.peak_memory_mb for r in rows], 2)

        summary[sys_name] = {
            "cold_latency_ms": c_lat.replace("\\pm", "±"),
            "tokens_emitted": toks.replace("\\pm", "±"),
            "token_reduction_pct": red.replace("\\pm", "±"),
            "recall_at_10": rec.replace("\\pm", "±"),
            "mrr": mrr_s.replace("\\pm", "±"),
            "peak_rss_mb": rss.replace("\\pm", "±"),
        }
        latex_lines.append(f"{sys_name} & ${c_lat}$ & ${toks}$ & ${red}\\%$ & ${rec}$ & ${mrr_s}$ & ${rss}$ \\\\")

    latex_lines.extend([r"\bottomrule", r"\end{tabular}"])
    (RESULTS_DIR / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (RESULTS_DIR / "paper_table.tex").write_text("\n".join(latex_lines), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--allow-reference", action="store_true", help="Allow fallback AST ranker if CRS_CMD lacks --format json")
    parser.add_argument("--real-repo", type=str, default=".", help="Path to a real repository to include in evaluation")
    args = parser.parse_args()
    evaluate_all(allow_reference=args.allow_reference, extra_repo=args.real_repo)
