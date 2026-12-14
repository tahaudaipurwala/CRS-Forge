from __future__ import annotations

import ast
import difflib
import json
import py_compile
import re
import tempfile
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.models.guard_contracts import (
    ActionRequestModel,
    OperationCategory,
    TrustZone,
)
from crs_forge.pipeline.polyglot_scanners import scan_single_polyglot_file
from crs_forge.pipeline.supply_chain_guard import (
    audit_dependencies_for_slopsquatting,
    parse_package_json,
    parse_requirements_lines,
)

_SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?P<prefix>\b(?:API_KEY|SECRET_KEY|PASSWORD|DB_PASSWORD|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\s*=\s*)(?P<quote>["'])(?P<val>[A-Za-z0-9_\-\/+=]{12,})(?P=quote)""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class VibeShieldFinding:
    rule_id: str
    severity: str
    line: int
    column: int
    end_column: int
    message: str
    fix_title: str | None = None
    auto_fixable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VibeShieldReport:
    file_path: str
    safe_to_launch: bool
    badge_state: str  # SAFE_TO_LAUNCH | ISSUES_DETECTED
    badge_label: str
    findings_count: int
    fixes_applied_count: int
    findings: list[VibeShieldFinding]
    patched_content: str | None
    unified_diff: str
    guard_audit_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "safe_to_launch": self.safe_to_launch,
            "badge_state": self.badge_state,
            "badge_label": self.badge_label,
            "findings_count": self.findings_count,
            "fixes_applied_count": self.fixes_applied_count,
            "findings": [f.to_dict() for f in self.findings],
            "patched_content": self.patched_content,
            "unified_diff": self.unified_diff,
            "guard_audit_hash": self.guard_audit_hash,
        }


def _scan_python_source(source: str, file_label: str) -> list[VibeShieldFinding]:
    findings: list[VibeShieldFinding] = []
    lines = source.splitlines()

    for idx, line_text in enumerate(lines, start=1):
        m = _SECRET_ASSIGNMENT_RE.search(line_text)
        if m and not line_text.lstrip().startswith("#"):
            findings.append(
                VibeShieldFinding(
                    rule_id="VIBE-HARDCODED-SECRET",
                    severity="CRITICAL",
                    line=idx,
                    column=m.start() + 1,
                    end_column=m.end() + 1,
                    message="Hardcoded secret/API key detected in source file.",
                    fix_title="Replace hardcoded secret with os.environ.get(...)",
                    auto_fixable=True,
                )
            )

    try:
        tree = ast.parse(source, filename=file_label)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        end_col = getattr(node, "end_col_offset", col + 10) + 1

        if isinstance(node.func, ast.Name) and node.func.id == "eval":
            findings.append(
                VibeShieldFinding(
                    rule_id="PY-UNSAFE-EVAL",
                    severity="HIGH",
                    line=lineno,
                    column=col,
                    end_column=end_col,
                    message="eval() executes arbitrary Python expressions; use ast.literal_eval().",
                    fix_title="Replace eval() with ast.literal_eval()",
                    auto_fixable=True,
                )
            )
        elif isinstance(node.func, ast.Name) and node.func.id == "exec":
            findings.append(
                VibeShieldFinding(
                    rule_id="PY-UNSAFE-EXEC",
                    severity="HIGH",
                    line=lineno,
                    column=col,
                    end_column=end_col,
                    message="exec() executes arbitrary dynamic code.",
                    fix_title=None,
                    auto_fixable=False,
                )
            )
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "yaml"
            and node.func.attr == "load"
        ):
            has_loader = any(kw.arg == "Loader" for kw in node.keywords)
            if not has_loader:
                findings.append(
                    VibeShieldFinding(
                        rule_id="PY-UNSAFE-YAML-LOAD",
                        severity="HIGH",
                        line=lineno,
                        column=col,
                        end_column=end_col,
                        message="yaml.load() without SafeLoader allows arbitrary object deserialization.",
                        fix_title="Upgrade yaml.load() to yaml.safe_load()",
                        auto_fixable=True,
                    )
                )
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            and node.func.attr in {"run", "Popen", "call", "check_output"}
        ):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append(
                        VibeShieldFinding(
                            rule_id="PY-SUBPROCESS-SHELL-TRUE",
                            severity="HIGH",
                            line=lineno,
                            column=col,
                            end_column=end_col,
                            message="subprocess(..., shell=True) exposes command injection risk.",
                            fix_title="Set shell=False on subprocess call",
                            auto_fixable=True,
                        )
                    )
    return findings


def _apply_python_auto_fixes(source: str, findings: list[VibeShieldFinding]) -> tuple[str, int]:
    patched = source
    applied = 0
    rule_ids = {f.rule_id for f in findings if f.auto_fixable}

    if "VIBE-HARDCODED-SECRET" in rule_ids:
        def _env_sub(match: re.Match[str]) -> str:
            var_name = match.group("prefix").split("=")[0].strip()
            return f'{match.group("prefix")}os.environ.get("{var_name}", "")'

        new_text, count = _SECRET_ASSIGNMENT_RE.subn(_env_sub, patched)
        if count > 0:
            patched = new_text
            if "import os" not in patched:
                patched = "import os\n" + patched
            applied += count

    if "PY-UNSAFE-YAML-LOAD" in rule_ids and "yaml.load(" in patched:
        patched = patched.replace("yaml.load(", "yaml.safe_load(")
        applied += 1

    if "PY-UNSAFE-EVAL" in rule_ids and "eval(" in patched:
        patched = patched.replace("eval(", "ast.literal_eval(")
        if "import ast" not in patched:
            patched = "import ast\n" + patched
        applied += 1

    if "PY-SUBPROCESS-SHELL-TRUE" in rule_ids and "shell=True" in patched:
        patched = patched.replace("shell=True", "shell=False")
        applied += 1

    if applied > 0:
        with tempfile.TemporaryDirectory(prefix="crs_vibe_verify_") as tmpdir:
            cand = Path(tmpdir) / "candidate.py"
            cand.write_text(patched, encoding="utf-8")
            try:
                py_compile.compile(str(cand), doraise=True)
            except py_compile.PyCompileError:
                return source, 0

    return patched, applied


def _apply_polyglot_auto_fixes(source: str, suffix: str) -> tuple[str, int]:
    patched = source
    applied = 0
    if suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
        new_text, cnt = re.subn(r"\bgets\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", r"fgets(\1, sizeof(\1), stdin)", patched)
        if cnt > 0:
            patched = new_text
            applied += cnt
    elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
        if "innerHTML =" in patched:
            patched = patched.replace("innerHTML =", "textContent =")
            applied += 1
    return patched, applied


def run_vibe_shield_on_content(
    *,
    file_path: str | Path,
    content: str,
    auto_fix: bool = False,
    raw_scope_json: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    audit_log_path: str | Path | None = None,
    approval_token: str | None = None,
) -> VibeShieldReport:
    """Runs 1-second Vibe-Coder Shield analysis and optional sandbox-verified auto-patching."""
    fpath = Path(file_path)
    name_lower = fpath.name.lower()
    suffix = fpath.suffix.lower()

    findings: list[VibeShieldFinding] = []
    patched_content: str | None = None
    fixes_applied = 0

    if name_lower == "requirements.txt":
        deps = [("pypi", pkg, ver) for pkg, ver in parse_requirements_lines(content)]
        sc_report = audit_dependencies_for_slopsquatting(dependencies=deps)
        for item in sc_report.findings:
            findings.append(
                VibeShieldFinding(
                    rule_id=item.rule_id,
                    severity=item.severity,
                    line=1,
                    column=1,
                    end_column=40,
                    message=item.message,
                    fix_title=getattr(item, "remediation_hint", getattr(item, "remediation", None)),
                    auto_fixable=False,
                )
            )
    elif name_lower == "package.json":
        deps = [("npm", pkg, ver) for pkg, ver in parse_package_json(content)]
        sc_report = audit_dependencies_for_slopsquatting(dependencies=deps)
        for item in sc_report.findings:
            findings.append(
                VibeShieldFinding(
                    rule_id=item.rule_id,
                    severity=item.severity,
                    line=1,
                    column=1,
                    end_column=40,
                    message=item.message,
                    fix_title=getattr(item, "remediation_hint", getattr(item, "remediation", None)),
                    auto_fixable=False,
                )
            )
    elif suffix == ".py":
        findings = _scan_python_source(content, fpath.as_posix())
        if auto_fix and findings:
            candidate, cnt = _apply_python_auto_fixes(content, findings)
            if cnt > 0 and candidate != content:
                patched_content = candidate
                fixes_applied = cnt
                findings = _scan_python_source(patched_content, fpath.as_posix())
    else:
        with tempfile.TemporaryDirectory(prefix="crs_vibe_poly_") as tmpdir:
            tmp_target = Path(tmpdir) / fpath.name
            tmp_target.write_text(content, encoding="utf-8")
            _, poly_items = scan_single_polyglot_file(tmp_target)
            for item in poly_items:
                can_fix = item.rule_id in {"CPP-UNSAFE-GETS", "JSTS-DOM-XSS-INNERHTML"}
                findings.append(
                    VibeShieldFinding(
                        rule_id=item.rule_id,
                        severity=item.severity,
                        line=int(getattr(item, "line_number", getattr(item, "lineno", getattr(item, "line", 1)))),
                        column=1,
                        end_column=80,
                        message=item.message,
                        fix_title=getattr(item, "remediation_hint", getattr(item, "remediation", None)) if can_fix else None,
                        auto_fixable=can_fix,
                    )
                )
        if auto_fix and findings:
            candidate, cnt = _apply_polyglot_auto_fixes(content, suffix)
            if cnt > 0 and candidate != content:
                patched_content = candidate
                fixes_applied = cnt
                with tempfile.TemporaryDirectory(prefix="crs_vibe_poly_rescan_") as tmpdir:
                    tmp_target = Path(tmpdir) / fpath.name
                    tmp_target.write_text(patched_content, encoding="utf-8")
                    _, post_items = scan_single_polyglot_file(tmp_target)
                    findings = [
                        VibeShieldFinding(
                            rule_id=i.rule_id,
                            severity=i.severity,
                            line=int(getattr(i, "line_number", getattr(i, "lineno", getattr(i, "line", 1)))),
                            column=1,
                            end_column=80,
                            message=i.message,
                            fix_title=None,
                            auto_fixable=False,
                        )
                        for i in post_items
                    ]

    # Optional C++17 Guard FFI cryptographic mediation & audit logging
    guard_audit_hash: str | None = None
    if raw_scope_json and trusted_public_keys and audit_log_path:
        scope_obj = json.loads(raw_scope_json)
        now_dt = datetime.now(timezone.utc)
        op = OperationCategory.PATCH_GENERATION if (auto_fix and fixes_applied > 0) else OperationCategory.STATIC_ANALYSIS
        req = ActionRequestModel(
            correlation_id=f"vibe-{uuid.uuid4().hex[:12]}",
            agent_id="agent-vibe-coder-shield-01",
            operator_id="ide-user@crs-forge.local",
            requested_zone=TrustZone(str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV"))),
            project_id=str(scope_obj.get("authorized_project", "crs-forge-ide")),
            operation=op,
            target=fpath.as_posix(),
            tool_name="vscode:vibe-coder-shield",
            tool_arguments_canonical=json.dumps({"auto_fix": auto_fix, "file": fpath.name}, sort_keys=True),
            approval_token=approval_token,
            nonce=f"vibe-nonce-{uuid.uuid4().hex[:16]}",
            request_timestamp_utc=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        with GuardClient(
            audit_log_path=audit_log_path,
            trusted_public_keys=trusted_public_keys,
        ) as guard:
            dec = guard.authorize_from_scope_json(
                raw_scope_json=raw_scope_json,
                request=req.to_ffi_dict(),
                current_epoch_seconds=int(now_dt.timestamp()),
            )
            guard_audit_hash = dec.audit_entry_hash
            if not dec.is_allowed:
                # Fail closed: discard auto-patch if C++17 Guard denies patch authorization
                patched_content = None
                fixes_applied = 0

    unified_diff = ""
    if patched_content is not None and patched_content != content:
        diff_lines = difflib.unified_diff(
            content.splitlines(keepends=True),
            patched_content.splitlines(keepends=True),
            fromfile=f"a/{fpath.name}",
            tofile=f"b/{fpath.name}",
        )
        unified_diff = "".join(diff_lines)

    safe_to_launch = len(findings) == 0
    badge_state = "SAFE_TO_LAUNCH" if safe_to_launch else "ISSUES_DETECTED"
    badge_label = "Safe to Launch" if safe_to_launch else f"CRS-Forge: {len(findings)} Issue(s)"

    return VibeShieldReport(
        file_path=fpath.as_posix(),
        safe_to_launch=safe_to_launch,
        badge_state=badge_state,
        badge_label=badge_label,
        findings_count=len(findings),
        fixes_applied_count=fixes_applied,
        findings=findings,
        patched_content=patched_content,
        unified_diff=unified_diff,
        guard_audit_hash=guard_audit_hash,
    )


def run_vibe_shield_on_file(
    *,
    file_path: str | Path,
    auto_fix: bool = False,
    write_in_place: bool = False,
    raw_scope_json: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    audit_log_path: str | Path | None = None,
    approval_token: str | None = None,
) -> VibeShieldReport:
    """Reads a local file, runs Vibe-Coder Shield, and optionally writes verified fixes in-place."""
    target = Path(file_path)
    original = target.read_text(encoding="utf-8", errors="replace")
    report = run_vibe_shield_on_content(
        file_path=target,
        content=original,
        auto_fix=auto_fix,
        raw_scope_json=raw_scope_json,
        trusted_public_keys=trusted_public_keys,
        audit_log_path=audit_log_path,
        approval_token=approval_token,
    )
    if write_in_place and report.patched_content is not None:
        target.write_text(report.patched_content, encoding="utf-8")
    return report