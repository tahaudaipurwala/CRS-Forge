#!/usr/bin/env python3
"""In-process & CLI benchmark adapter for CRS-Forge workspace_scanner + AST dependency graph ranker."""

import argparse
import ast
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "python" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from crs_forge.pipeline.workspace_scanner import discover_workspace_targets

_AST_CACHE: dict[tuple[str, int], dict] = {}
_IDENT_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]{2,}")
_PATH_RE = re.compile(r"[a-zA-Z0-9_./-]+\.py")
_STOPWORDS = frozenset({
    "fix", "the", "and", "for", "inside", "update", "its", "imported",
    "dependencies", "refactor", "trace", "upstream", "payload", "contract",
    "logic", "validation", "propagate", "timeout", "context", "across",
    "chain", "starting", "with", "from", "into",
})


def _collect_structural_nodes(
    body: list[ast.stmt],
    defs: set[str],
    raw_imports: list[tuple[int, str | None, list[str]]],
) -> None:
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs.add(node.name.lower())
            _collect_structural_nodes(node.body, defs, raw_imports)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                raw_imports.append((0, alias.name, []))
        elif isinstance(node, ast.ImportFrom):
            raw_imports.append((node.level or 0, node.module, [a.name for a in node.names]))
        elif isinstance(node, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            _collect_structural_nodes(getattr(node, "body", []), defs, raw_imports)
            _collect_structural_nodes(getattr(node, "orelse", []), defs, raw_imports)
            _collect_structural_nodes(getattr(node, "finalbody", []), defs, raw_imports)


def _parse_file_cached(fpath: Path, use_cache: bool) -> dict | None:
    try:
        st = fpath.stat()
    except OSError:
        return None
    key = (str(fpath), st.st_mtime_ns)
    if use_cache and key in _AST_CACHE:
        return _AST_CACHE[key]

    try:
        src = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

    defs: set[str] = set()
    raw_imports: list[tuple[int, str | None, list[str]]] = []
    try:
        tree = ast.parse(src)
        _collect_structural_nodes(tree.body, defs, raw_imports)
    except SyntaxError:
        pass

    idents = {m.lower() for m in _IDENT_RE.findall(src)}
    def_subterms = {part for d in defs for part in d.split("_") if len(part) > 2}

    entry = {
        "defs": defs,
        "def_subterms": def_subterms,
        "idents": idents,
        "raw_imports": raw_imports,
        "tokens": max(1, len(src) // 4),
    }
    _AST_CACHE[key] = entry
    return entry


def _resolve_import_targets(
    rel_path: str,
    raw_imports: list[tuple[int, str | None, list[str]]],
    mod_to_rel: dict[str, str],
    root_pkg: str,
) -> set[str]:
    targets: set[str] = set()
    pkg_parts = rel_path.split("/")[:-1]

    for level, mod, names in raw_imports:
        candidates: list[str] = []
        if level > 0:
            base = pkg_parts[: max(0, len(pkg_parts) - (level - 1))]
            prefix = ".".join(base)
            if mod:
                full = f"{prefix}.{mod}" if prefix else mod
                candidates.append(full)
                for n in names:
                    candidates.append(f"{full}.{n}")
            else:
                for n in names:
                    candidates.append(f"{prefix}.{n}" if prefix else n)
        elif mod:
            norm = mod
            if norm.startswith(f"{root_pkg}."):
                norm = norm[len(root_pkg) + 1 :]
            candidates.append(norm)
            for n in names:
                candidates.append(f"{norm}.{n}")

        for cand in candidates:
            hit = mod_to_rel.get(cand.lower())
            if hit and hit != rel_path:
                targets.add(hit)
    return targets


def rank_workspace(
    workspace_dir: str,
    query: str,
    budget_tokens: int,
    excluded: list[str] | None = None,
    incremental: bool = False,
) -> dict:
    if not incremental:
        _AST_CACHE.clear()

    discovery = discover_workspace_targets(
        workspace_dir,
        excluded_targets=excluded or [],
        max_source_files=2000,
    )
    root = Path(discovery.workspace_root)
    root_pkg = root.name.lower()

    q_lower = query.lower()
    explicit_paths = {p.lower() for p in _PATH_RE.findall(q_lower)}
    q_idents = {m.lower() for m in _IDENT_RE.findall(q_lower) if m.lower() not in _STOPWORDS}
    q_subterms = {
        part for ident in q_idents for part in ident.split("_")
        if len(part) > 2 and part not in _STOPWORDS
    }

    file_meta: dict[str, dict] = {}
    mod_to_rel: dict[str, str] = {}
    for abs_str in discovery.source_files:
        fpath = Path(abs_str)
        if fpath.suffix.lower() != ".py" or fpath.name == "__init__.py":
            continue
        meta = _parse_file_cached(fpath, use_cache=incremental)
        if meta is None:
            continue
        rel = fpath.relative_to(root).as_posix()
        file_meta[rel] = meta
        mod_dotted = rel[:-3].replace("/", ".").lower()
        mod_to_rel[mod_dotted] = rel

    # Build bidirectional AST dependency graph
    out_edges: dict[str, set[str]] = {rel: set() for rel in file_meta}
    in_edges: dict[str, set[str]] = {rel: set() for rel in file_meta}
    for rel, meta in file_meta.items():
        targets = _resolve_import_targets(rel, meta["raw_imports"], mod_to_rel, root_pkg)
        out_edges[rel] = targets
        for tgt in targets:
            in_edges[tgt].add(rel)

    # Seed relevance from exact path, AST symbol defs, and identifier usage
    scores: dict[str, float] = {}
    for rel, meta in file_meta.items():
        rel_l = rel.lower()
        s = 12.0 if rel_l in explicit_paths else 0.0
        s += sum(8.0 for ident in q_idents if ident in meta["defs"])
        s += sum(2.5 for ident in q_idents if ident in meta["idents"] and ident not in meta["defs"])
        s += sum(1.5 for term in q_subterms if term in rel_l)
        s += sum(1.0 for term in q_subterms if term in meta["def_subterms"])
        scores[rel] = s

    # Multi-hop dependency propagation (3 hops upstream & downstream with decay)
    for hop in range(3):
        decay = 0.65 ** (hop + 1)
        next_scores = dict(scores)
        for rel, sc in scores.items():
            if sc <= 0.0:
                continue
            for dep in out_edges[rel]:
                next_scores[dep] += decay * sc
            for caller in in_edges[rel]:
                next_scores[caller] += 0.55 * decay * sc
        scores = next_scores

    ranked = sorted(file_meta.keys(), key=lambda r: (-scores[r], r))
    selected: list[str] = []
    used_tokens = 0
    for rel in ranked:
        if scores[rel] <= 0.0 and selected:
            break
        t = file_meta[rel]["tokens"]
        if used_tokens + t <= budget_tokens:
            selected.append(rel)
            used_tokens += t

    return {
        "ranked_files": selected,
        "tokens": used_tokens,
        "discovered_files": len(discovery.source_files),
        "skipped_excluded": discovery.skipped_excluded_count,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--query", required=True)
    parser.add_argument("--budget", type=int, default=4096)
    parser.add_argument("--format", default="json")
    parser.add_argument("--exclude", action="append", default=[])
    args = parser.parse_args()

    print(json.dumps(rank_workspace(args.workspace, args.query, args.budget, args.exclude)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
