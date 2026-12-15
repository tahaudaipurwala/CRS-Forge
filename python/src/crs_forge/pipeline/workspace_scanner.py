"""Exclusion-aware, symlink-safe recursive repository discovery for CRS-Forge campaigns."""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "build",
        "dist",
        "out",
        "target",
        ".idea",
        ".vs",
    }
)

SUPPORTED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hpp",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".go",
        ".java",
    }
)

SUPPORTED_DEPENDENCY_FILENAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
    }
)

SENSITIVE_EXACT_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }
)

SENSITIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".keystore",
        ".jks",
    }
)


@dataclass(frozen=True)
class WorkspaceDiscoveryResult:
    """Categorized repository files discovered within an authorized workspace."""

    workspace_root: str
    source_files: list[str] = field(default_factory=list)
    dependency_files: list[str] = field(default_factory=list)
    skipped_excluded_count: int = 0
    skipped_oversized_count: int = 0
    skipped_symlink_count: int = 0
    skipped_sensitive_count: int = 0


def _compile_exclusions(root: Path, excluded_prefixes: Sequence[str]) -> tuple[set[str], set[str]]:
    """Normalizes both relative and absolute excluded_targets against workspace_root."""
    abs_exclusions: set[str] = set()
    rel_exclusions: set[str] = set()

    for raw_ex in excluded_prefixes:
        cleaned = str(raw_ex).strip().replace("\\", "/")
        if not cleaned:
            continue

        raw_path = Path(cleaned)
        if raw_path.is_absolute():
            resolved = raw_path.resolve()
            abs_norm = resolved.as_posix().lower().rstrip("/")
            if abs_norm:
                abs_exclusions.add(abs_norm)
            if resolved.is_relative_to(root):
                rel_norm = resolved.relative_to(root).as_posix().lower().rstrip("/")
                if rel_norm and rel_norm != ".":
                    rel_exclusions.add(rel_norm)
        else:
            lex_norm = posixpath.normpath(cleaned).lower().rstrip("/")
            if lex_norm and lex_norm != "." and not lex_norm.startswith("../") and lex_norm != "..":
                rel_exclusions.add(lex_norm)

            resolved = (root / cleaned).resolve()
            abs_norm = resolved.as_posix().lower().rstrip("/")
            if abs_norm:
                abs_exclusions.add(abs_norm)
            if resolved.is_relative_to(root):
                rel_norm = resolved.relative_to(root).as_posix().lower().rstrip("/")
                if rel_norm and rel_norm != ".":
                    rel_exclusions.add(rel_norm)

    return abs_exclusions, rel_exclusions


def _is_excluded(
    cand_abs_posix: str,
    cand_rel_posix: str,
    abs_exclusions: set[str],
    rel_exclusions: set[str],
) -> bool:
    cand_abs = cand_abs_posix.lower().rstrip("/")
    for ex_abs in abs_exclusions:
        if cand_abs == ex_abs or cand_abs.startswith(ex_abs + "/"):
            return True

    cand_rel = cand_rel_posix.lower().rstrip("/")
    for ex_rel in rel_exclusions:
        if cand_rel == ex_rel or cand_rel.startswith(ex_rel + "/"):
            return True

    return False


def _is_sensitive_file(lower_name: str, suffix: str) -> bool:
    if lower_name in SENSITIVE_EXACT_FILENAMES:
        return True
    if lower_name.startswith(".env.") and lower_name not in {".env.example", ".env.template", ".env.sample"}:
        return True
    if suffix in SENSITIVE_EXTENSIONS:
        return True
    return False


def discover_workspace_targets(
    workspace_dir: str | Path,
    *,
    excluded_targets: Sequence[str] = (),
    ignored_dir_names: Iterable[str] = DEFAULT_IGNORED_DIRS,
    max_source_files: int = 50,
    max_dependency_files: int = 20,
    max_file_bytes: int = 524_288,
    block_sensitive_files: bool = True,
) -> WorkspaceDiscoveryResult:
    """
    Deterministically walks workspace_dir to collect source files and dependency manifests
    while enforcing symlink containment, sensitive-file filtering, size caps, and exclusions.
    """
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {workspace_dir}")

    abs_exclusions, rel_exclusions = _compile_exclusions(root, excluded_targets)
    ignored_lower = {name.lower() for name in ignored_dir_names}
    source_files: list[str] = []
    dependency_files: list[str] = []
    skipped_excluded = 0
    skipped_oversized = 0
    skipped_symlink = 0
    skipped_sensitive = 0

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            dir_path = current_path / d
            if dir_path.is_symlink():
                skipped_symlink += 1
                continue
            try:
                if not dir_path.resolve().is_relative_to(root):
                    skipped_symlink += 1
                    continue
            except OSError:
                skipped_symlink += 1
                continue

            if d.lower() in ignored_lower:
                continue

            sub_abs = dir_path.as_posix()
            sub_rel = dir_path.relative_to(root).as_posix()
            if _is_excluded(sub_abs, sub_rel, abs_exclusions, rel_exclusions):
                skipped_excluded += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            if fpath.is_symlink():
                skipped_symlink += 1
                continue
            try:
                resolved_file = fpath.resolve()
                if not resolved_file.is_relative_to(root):
                    skipped_symlink += 1
                    continue
            except OSError:
                skipped_symlink += 1
                continue

            f_abs = fpath.as_posix()
            f_rel = fpath.relative_to(root).as_posix()
            if _is_excluded(f_abs, f_rel, abs_exclusions, rel_exclusions):
                skipped_excluded += 1
                continue

            lower_name = fname.lower()
            suffix = fpath.suffix.lower()
            if block_sensitive_files and _is_sensitive_file(lower_name, suffix):
                skipped_sensitive += 1
                continue

            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes:
                skipped_oversized += 1
                continue

            if lower_name in SUPPORTED_DEPENDENCY_FILENAMES:
                if len(dependency_files) < max_dependency_files:
                    dependency_files.append(f_abs)
            elif suffix in SUPPORTED_SOURCE_EXTENSIONS:
                if len(source_files) < max_source_files:
                    source_files.append(f_abs)

    return WorkspaceDiscoveryResult(
        workspace_root=root.as_posix(),
        source_files=source_files,
        dependency_files=dependency_files,
        skipped_excluded_count=skipped_excluded,
        skipped_oversized_count=skipped_oversized,
        skipped_symlink_count=skipped_symlink,
        skipped_sensitive_count=skipped_sensitive,
    )
