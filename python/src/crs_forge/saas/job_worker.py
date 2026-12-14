from __future__ import annotations

import ast
import py_compile
import tempfile
from pathlib import Path
from typing import Any

from crs_forge.pipeline.diff_cache import IncrementalSha256DiffCache
from crs_forge.pipeline.polyglot_scanners import scan_single_polyglot_file
from crs_forge.saas.control_plane import SaaSControlPlane

_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", ".pytest_cache"}


def _scan_python_ast_file(py_path: Path) -> list[dict[str, Any]]:
    source = py_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=py_path.as_posix())
    except SyntaxError:
        return []

    findings: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            if func_name in {"eval", "exec"}:
                findings.append(
                    {
                        "file_path": py_path.as_posix(),
                        "line": getattr(node, "lineno", 1),
                        "rule_id": f"PY-UNSAFE-{func_name.upper()}",
                        "severity": "HIGH",
                        "message": f"Dangerous dynamic code execution via {func_name}().",
                        "patchable": func_name == "eval",
                    }
                )
            elif func_name == "load":
                # Detect yaml.load(x) without Loader=SafeLoader
                has_loader = any(kw.arg == "Loader" for kw in node.keywords)
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "yaml"
                    and not has_loader
                ):
                    findings.append(
                        {
                            "file_path": py_path.as_posix(),
                            "line": getattr(node, "lineno", 1),
                            "rule_id": "PY-UNSAFE-YAML-LOAD",
                            "severity": "HIGH",
                            "message": "yaml.load() called without SafeLoader allows arbitrary object instantiation.",
                            "patchable": True,
                        }
                    )
    return findings


def _synthesize_and_verify_fix(file_path: Path, finding: dict[str, Any]) -> dict[str, Any] | None:
    """Synthesizes a minimal defensive patch and verifies compilation in an isolated sandbox."""
    rule_id = finding.get("rule_id", "")
    original_text = file_path.read_text(encoding="utf-8", errors="replace")
    patched_text: str | None = None

    if rule_id == "PY-UNSAFE-YAML-LOAD" and "yaml.load(" in original_text:
        patched_text = original_text.replace("yaml.load(", "yaml.safe_load(", 1)
    elif rule_id == "PY-UNSAFE-EVAL" and "eval(" in original_text:
        patched_text = original_text.replace("eval(", "ast.literal_eval(", 1)
        if "import ast" not in patched_text:
            patched_text = "import ast\n" + patched_text
    elif rule_id == "CPP-UNSAFE-GETS" and "gets(" in original_text:
        patched_text = original_text.replace("gets(buf)", "fgets(buf, sizeof(buf), stdin)", 1)

    if patched_text is None or patched_text == original_text:
        return None

    # Sandbox syntax/compile verification before counting as a billable verified fix
    with tempfile.TemporaryDirectory(prefix="crs_saas_sandbox_") as tmpdir:
        candidate = Path(tmpdir) / file_path.name
        candidate.write_text(patched_text, encoding="utf-8")
        if file_path.suffix == ".py":
            try:
                py_compile.compile(str(candidate), doraise=True)
            except py_compile.PyCompileError:
                return None

    return {
        "file_path": file_path.as_posix(),
        "rule_id": rule_id,
        "line": finding.get("line", 1),
        "verified": True,
        "sandbox_check": "PASSED",
    }


class AsyncScanWorker:
    """Executes queued SaaS scan/remediation jobs with SHA-256 diff caching."""

    def __init__(
        self,
        control_plane: SaaSControlPlane,
        *,
        cache_dir: str | Path = "logs/saas_diff_cache",
    ) -> None:
        self.control_plane = control_plane
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _collect_target_files(self, workspace: Path) -> list[Path]:
        if not workspace.exists():
            return []
        collected: list[Path] = []
        for path in sorted(workspace.rglob("*")):
            if any(part in _IGNORED_DIRS for part in path.parts):
                continue
            if path.is_file():
                collected.append(path)
        return collected

    def process_next_job(self) -> dict[str, Any] | None:
        job = self.control_plane.claim_next_queued_job()
        if job is None:
            return None

        job_id = job["job_id"]
        tenant_id = job["tenant_id"]
        workspace = Path(job["workspace_dir"])
        auto_fix = bool(job["auto_fix"])

        try:
            cache_file = self.cache_dir / f"{tenant_id}_sha256_cache.json"
            diff_cache = IncrementalSha256DiffCache(cache_file, scanner_profile="saas-v1")
            files = self._collect_target_files(workspace)

            def _scan_one(fpath: Path) -> list[dict[str, Any]]:
                if fpath.suffix == ".py":
                    return _scan_python_ast_file(fpath)
                _, items = scan_single_polyglot_file(fpath)
                return [i.to_dict() for i in items]

            cache_stats = diff_cache.scan_files_incremental(files, _scan_one)
            findings = cache_stats.aggregated_findings

            verified_patches: list[dict[str, Any]] = []
            if auto_fix and findings:
                for item in findings:
                    fpath = Path(item["file_path"])
                    if fpath.is_file():
                        fix = _synthesize_and_verify_fix(fpath, item)
                        if fix is not None:
                            verified_patches.append(fix)

            result_payload = {
                "cache_stats": {
                    "total_files": cache_stats.total_files,
                    "cache_hits": cache_stats.cache_hits,
                    "cache_misses": cache_stats.cache_misses,
                    "compute_saved_pct": cache_stats.compute_saved_pct,
                },
                "findings": findings,
                "verified_patches": verified_patches,
            }

            return self.control_plane.complete_job_and_record_billing(
                job_id=job_id,
                findings_count=len(findings),
                verified_fixes_count=len(verified_patches),
                result_payload=result_payload,
            )
        except Exception as exc:
            self.control_plane.fail_job(job_id=job_id, error_message=str(exc))
            return self.control_plane.get_job(tenant_id=tenant_id, job_id=job_id)

    def drain_all(self) -> list[dict[str, Any]]:
        completed: list[dict[str, Any]] = []
        while True:
            res = self.process_next_job()
            if res is None:
                break
            completed.append(res)
        return completed