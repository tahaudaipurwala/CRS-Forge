from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.models.guard_contracts import (
    ActionRequestModel,
    OperationCategory,
    TrustZone,
)

_SEVERITY_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    ".pytest_cache",
    ".mypy_cache",
}

_CPP_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
_JSTS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_TF_EXTS = {".tf"}


@dataclass(frozen=True)
class PolyglotFinding:
    finding_id: str
    language: str
    rule_id: str
    severity: str
    cwe_id: str
    file_path: str
    line_number: int
    code_excerpt: str
    message: str
    remediation_hint: str
    proposed_replacement_line: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PolyglotScanReport:
    scanned_files_count: int
    total_findings: int
    severity_counts: dict[str, int]
    languages_scanned: list[str]
    findings: list[PolyglotFinding]
    guard_authorized: bool | None = None
    guard_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_files_count": self.scanned_files_count,
            "total_findings": self.total_findings,
            "severity_counts": dict(self.severity_counts),
            "languages_scanned": list(self.languages_scanned),
            "guard_authorized": self.guard_authorized,
            "guard_reason": self.guard_reason,
            "findings": [f.to_dict() for f in self.findings],
        }

    def exceeds_threshold(self, fail_on_severity: str) -> bool:
        sev = fail_on_severity.strip().upper()
        if sev not in _SEVERITY_RANK:
            raise ValueError(f"Unsupported fail_on_severity: {fail_on_severity!r}")
        if sev == "NONE":
            return False
        threshold = _SEVERITY_RANK[sev]
        return any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)


def classify_target_language(file_path: str | Path) -> str | None:
    """Identifies supported C/C++, JS/TS, Dockerfile, or Terraform targets."""
    p = Path(file_path)
    name_lower = p.name.lower()
    suffix_lower = p.suffix.lower()

    if (
        name_lower == "dockerfile"
        or name_lower.startswith("dockerfile.")
        or suffix_lower == ".dockerfile"
    ):
        return "dockerfile"
    if suffix_lower in _CPP_EXTS:
        return "c_cpp"
    if suffix_lower in _JSTS_EXTS:
        return "javascript_typescript"
    if suffix_lower in _TF_EXTS:
        return "terraform"
    return None


def _strip_c_style_comments(lines: list[str]) -> list[str]:
    """Replaces // and /* ... */ comment text with spaces while preserving line numbers."""
    cleaned: list[str] = []
    in_block = False
    for line in lines:
        out_chars: list[str] = []
        i = 0
        n = len(line)
        in_str: str | None = None
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    out_chars.extend([" ", " "])
                    i += 2
                else:
                    out_chars.append(" ")
                    i += 1
                continue

            if in_str is not None:
                out_chars.append(ch)
                if ch == "\\" and i + 1 < n:
                    out_chars.append(nxt)
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue

            if ch in {'"', "'", "`"}:
                in_str = ch
                out_chars.append(ch)
                i += 1
                continue

            if ch == "/" and nxt == "/":
                out_chars.extend([" "] * (n - i))
                break

            if ch == "/" and nxt == "*":
                in_block = True
                out_chars.extend([" ", " "])
                i += 2
                continue

            out_chars.append(ch)
            i += 1
        cleaned.append("".join(out_chars))
    return cleaned


def _scan_cpp_lines(file_path: str, raw_lines: list[str]) -> list[PolyglotFinding]:
    findings: list[PolyglotFinding] = []
    code_lines = _strip_c_style_comments(raw_lines)

    re_gets = re.compile(r"\bgets\s*\(\s*([A-Za-z_][A-Za-z0-9_.\->]*)\s*\)")
    re_strcpy = re.compile(r"\b(strcpy|strcat)\s*\(")
    re_system = re.compile(r"\b(system|popen)\s*\(")
    re_printf = re.compile(r"\b(printf|fprintf|sprintf)\s*\(\s*(?:[^,\"]+\s*,\s*)?([A-Za-z_][A-Za-z0-9_.\->]*)\s*\)")

    for idx, (raw_ln, code_ln) in enumerate(zip(raw_lines, code_lines), start=1):
        stripped = code_ln.strip()
        if not stripped:
            continue

        m_gets = re_gets.search(code_ln)
        if m_gets:
            buf_expr = m_gets.group(1)
            safe_line = re_gets.sub(f"fgets({buf_expr}, sizeof({buf_expr}), stdin)", raw_ln)
            findings.append(
                PolyglotFinding(
                    finding_id=f"cpp-{uuid.uuid4().hex[:8]}",
                    language="c_cpp",
                    rule_id="CPP-UNSAFE-GETS",
                    severity="CRITICAL",
                    cwe_id="CWE-242",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message="Unbounded gets() causes guaranteed stack buffer overflow.",
                    remediation_hint=f"Replace gets({buf_expr}) with bounded fgets({buf_expr}, sizeof({buf_expr}), stdin).",
                    proposed_replacement_line=safe_line.rstrip("\r\n"),
                )
            )

        m_cpy = re_strcpy.search(code_ln)
        if m_cpy:
            fn_name = m_cpy.group(1)
            findings.append(
                PolyglotFinding(
                    finding_id=f"cpp-{uuid.uuid4().hex[:8]}",
                    language="c_cpp",
                    rule_id="CPP-UNSAFE-STRCPY",
                    severity="HIGH",
                    cwe_id="CWE-120",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message=f"Unbounded {fn_name}() copies bytes without destination buffer length check.",
                    remediation_hint="Use bounded snprintf(dst, sizeof(dst), \"%s\", src) or std::string.",
                )
            )

        m_sys = re_system.search(code_ln)
        if m_sys:
            fn_name = m_sys.group(1)
            findings.append(
                PolyglotFinding(
                    finding_id=f"cpp-{uuid.uuid4().hex[:8]}",
                    language="c_cpp",
                    rule_id="CPP-COMMAND-SYSTEM",
                    severity="HIGH",
                    cwe_id="CWE-78",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message=f"Shell command execution via {fn_name}() risks OS command injection.",
                    remediation_hint="Replace shell invocation with execve/posix_spawn using an explicit argument array.",
                )
            )

        m_fmt = re_printf.search(code_ln)
        if m_fmt:
            fn_name = m_fmt.group(1)
            findings.append(
                PolyglotFinding(
                    finding_id=f"cpp-{uuid.uuid4().hex[:8]}",
                    language="c_cpp",
                    rule_id="CPP-FORMAT-STRING",
                    severity="HIGH",
                    cwe_id="CWE-134",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message=f"Non-literal format argument passed to {fn_name}().",
                    remediation_hint=f"Pass an explicit \"%s\" format literal to {fn_name}().",
                )
            )

    return findings


def _scan_jsts_lines(file_path: str, raw_lines: list[str]) -> list[PolyglotFinding]:
    findings: list[PolyglotFinding] = []
    code_lines = _strip_c_style_comments(raw_lines)

    re_eval = re.compile(r"\b(eval|Function)\s*\(")
    re_exec = re.compile(r"\b(?:child_process\.)?(exec|execSync)\s*\(")
    re_xss = re.compile(r"(\.innerHTML\s*=|dangerouslySetInnerHTML)")
    re_secret = re.compile(
        r"\b(?:const|let|var)\s+[A-Za-z0-9_]*(?:api[_-]?key|secret|password|auth[_-]?token)[A-Za-z0-9_]*\s*(?::\s*string\s*)?=\s*['\"]([A-Za-z0-9_\-./+=]{12,})['\"]",
        re.I,
    )

    for idx, (raw_ln, code_ln) in enumerate(zip(raw_lines, code_lines), start=1):
        if not code_ln.strip():
            continue

        if re_eval.search(code_ln):
            safe_line = re.sub(r"\beval\s*\(", "JSON.parse(", raw_ln)
            findings.append(
                PolyglotFinding(
                    finding_id=f"js-{uuid.uuid4().hex[:8]}",
                    language="javascript_typescript",
                    rule_id="JS-EVAL-INJECTION",
                    severity="CRITICAL",
                    cwe_id="CWE-95",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message="Dynamic code evaluation via eval()/Function() allows arbitrary JS execution.",
                    remediation_hint="Parse structured data with JSON.parse() instead of eval().",
                    proposed_replacement_line=safe_line.rstrip("\r\n") if "eval(" in raw_ln else None,
                )
            )

        m_exec = re_exec.search(code_ln)
        if m_exec:
            fn_name = m_exec.group(1)
            findings.append(
                PolyglotFinding(
                    finding_id=f"js-{uuid.uuid4().hex[:8]}",
                    language="javascript_typescript",
                    rule_id="JS-CHILD-PROCESS-EXEC",
                    severity="HIGH",
                    cwe_id="CWE-78",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message=f"Shell-spawning child_process.{fn_name}() is vulnerable to command injection.",
                    remediation_hint="Use execFile() or execFileSync() with an explicit argument array.",
                )
            )

        if re_xss.search(code_ln):
            findings.append(
                PolyglotFinding(
                    finding_id=f"js-{uuid.uuid4().hex[:8]}",
                    language="javascript_typescript",
                    rule_id="JS-XSS-INNERHTML",
                    severity="MEDIUM",
                    cwe_id="CWE-79",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=raw_ln.strip(),
                    message="Direct HTML sink assignment enables DOM Cross-Site Scripting (XSS).",
                    remediation_hint="Assign plain text via .textContent or sanitize HTML with DOMPurify.",
                )
            )

        if re_secret.search(code_ln):
            findings.append(
                PolyglotFinding(
                    finding_id=f"js-{uuid.uuid4().hex[:8]}",
                    language="javascript_typescript",
                    rule_id="JS-HARDCODED-SECRET",
                    severity="HIGH",
                    cwe_id="CWE-798",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt="<REDACTED_SECRET_ASSIGNMENT>",
                    message="Hardcoded credential or API key literal detected in source file.",
                    remediation_hint="Load secrets at runtime from process.env instead of source literals.",
                )
            )

    return findings


def _scan_dockerfile_lines(file_path: str, raw_lines: list[str]) -> list[PolyglotFinding]:
    findings: list[PolyglotFinding] = []
    last_from_line = 0
    has_non_root_user = False

    re_from_latest = re.compile(r"^\s*FROM\s+([^\s:]+)(?::latest)?(?:\s+AS\s+\S+)?\s*$", re.I)
    re_from_any = re.compile(r"^\s*FROM\s+", re.I)
    re_user = re.compile(r"^\s*USER\s+(\S+)", re.I)
    re_add_url = re.compile(r"^\s*ADD\s+https?://", re.I)

    for idx, raw_ln in enumerate(raw_lines, start=1):
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if re_from_any.match(stripped):
            last_from_line = idx
            has_non_root_user = False
            m_lat = re_from_latest.match(stripped)
            if m_lat and "@" not in stripped:
                image_name = m_lat.group(1)
                if image_name.lower() != "scratch":
                    findings.append(
                        PolyglotFinding(
                            finding_id=f"dkr-{uuid.uuid4().hex[:8]}",
                            language="dockerfile",
                            rule_id="IAC-DOCKER-LATEST-TAG",
                            severity="MEDIUM",
                            cwe_id="CWE-1188",
                            file_path=file_path,
                            line_number=idx,
                            code_excerpt=stripped,
                            message="Container base image uses mutable :latest or unpinned tag.",
                            remediation_hint="Pin an immutable version tag and SHA-256 image digest.",
                        )
                    )

        m_usr = re_user.match(stripped)
        if m_usr:
            user_val = m_usr.group(1).lower()
            if user_val in {"root", "0", "0:0"}:
                has_non_root_user = False
            else:
                has_non_root_user = True

        if re_add_url.match(stripped):
            findings.append(
                PolyglotFinding(
                    finding_id=f"dkr-{uuid.uuid4().hex[:8]}",
                    language="dockerfile",
                    rule_id="IAC-DOCKER-ADD-REMOTE",
                    severity="HIGH",
                    cwe_id="CWE-494",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=stripped,
                    message="Dockerfile ADD fetches a remote URL without cryptographic checksum verification.",
                    remediation_hint="Download artifacts with curl -fsSL and verify sha256sum in a RUN layer.",
                )
            )

    if last_from_line > 0 and not has_non_root_user:
        findings.append(
            PolyglotFinding(
                finding_id=f"dkr-{uuid.uuid4().hex[:8]}",
                language="dockerfile",
                rule_id="IAC-DOCKER-ROOT-USER",
                severity="HIGH",
                cwe_id="CWE-250",
                file_path=file_path,
                line_number=last_from_line,
                code_excerpt=raw_lines[last_from_line - 1].strip(),
                message="Final container stage runs as privileged root user (missing non-root USER).",
                remediation_hint="Create an unprivileged user and add 'USER appuser' before ENTRYPOINT/CMD.",
            )
        )

    return findings


def _scan_terraform_lines(file_path: str, raw_lines: list[str]) -> list[PolyglotFinding]:
    findings: list[PolyglotFinding] = []
    re_open_cidr = re.compile(r"""["'](0\.0\.0\.0/0|::/0)["']""")
    re_unencrypted = re.compile(r"\b(storage_encrypted|encrypted)\s*=\s*false\b", re.I)
    re_public_acl = re.compile(r"""\bacl\s*=\s*["'](public-read|public-read-write)["']""", re.I)

    for idx, raw_ln in enumerate(raw_lines, start=1):
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        if re_open_cidr.search(stripped) and "egress" not in stripped.lower():
            findings.append(
                PolyglotFinding(
                    finding_id=f"tf-{uuid.uuid4().hex[:8]}",
                    language="terraform",
                    rule_id="IAC-TF-OPEN-CIDR",
                    severity="HIGH",
                    cwe_id="CWE-284",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=stripped,
                    message="Unrestricted internet CIDR (0.0.0.0/0 or ::/0) exposed in Terraform rule.",
                    remediation_hint="Restrict ingress CIDR blocks to corporate VPN or VPC private subnets.",
                )
            )

        m_enc = re_unencrypted.search(stripped)
        if m_enc:
            safe_line = re_unencrypted.sub(r"\1 = true", raw_ln)
            findings.append(
                PolyglotFinding(
                    finding_id=f"tf-{uuid.uuid4().hex[:8]}",
                    language="terraform",
                    rule_id="IAC-TF-UNENCRYPTED-STORAGE",
                    severity="HIGH",
                    cwe_id="CWE-311",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=stripped,
                    message="Storage encryption at rest is explicitly disabled.",
                    remediation_hint=f"Set {m_enc.group(1)} = true with a KMS customer-managed key.",
                    proposed_replacement_line=safe_line.rstrip("\r\n"),
                )
            )

        m_acl = re_public_acl.search(stripped)
        if m_acl:
            safe_line = re_public_acl.sub('acl = "private"', raw_ln)
            findings.append(
                PolyglotFinding(
                    finding_id=f"tf-{uuid.uuid4().hex[:8]}",
                    language="terraform",
                    rule_id="IAC-TF-PUBLIC-ACL",
                    severity="CRITICAL",
                    cwe_id="CWE-732",
                    file_path=file_path,
                    line_number=idx,
                    code_excerpt=stripped,
                    message=f"Cloud storage bucket exposes public ACL ({m_acl.group(1)}).",
                    remediation_hint='Enforce acl = "private" and enable public access blocks.',
                    proposed_replacement_line=safe_line.rstrip("\r\n"),
                )
            )

    return findings


def scan_single_polyglot_file(file_path: str | Path) -> tuple[str | None, list[PolyglotFinding]]:
    """Scans a single C/C++, JS/TS, Dockerfile, or Terraform file if supported."""
    p = Path(file_path)
    lang = classify_target_language(p)
    if lang is None or not p.is_file():
        return None, []

    raw_lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    norm_path = p.as_posix()

    if lang == "c_cpp":
        return lang, _scan_cpp_lines(norm_path, raw_lines)
    if lang == "javascript_typescript":
        return lang, _scan_jsts_lines(norm_path, raw_lines)
    if lang == "dockerfile":
        return lang, _scan_dockerfile_lines(norm_path, raw_lines)
    if lang == "terraform":
        return lang, _scan_terraform_lines(norm_path, raw_lines)
    return None, []


def _collect_polyglot_files(
    workspace_dir: str | Path | None = None,
    target_files: Iterable[str | Path] | None = None,
) -> list[Path]:
    seen: set[Path] = set()
    ordered: list[Path] = []

    if workspace_dir is not None:
        root = Path(workspace_dir)
        if root.is_dir():
            for path_obj in sorted(root.rglob("*")):
                if any(part in _SKIP_DIRS for part in path_obj.parts):
                    continue
                if path_obj.is_file() and classify_target_language(path_obj) is not None:
                    res = path_obj.resolve()
                    if res not in seen:
                        seen.add(res)
                        ordered.append(path_obj)

    for tf in target_files or []:
        p = Path(tf)
        if p.is_file() and classify_target_language(p) is not None:
            res = p.resolve()
            if res not in seen:
                seen.add(res)
                ordered.append(p)

    return ordered


def scan_polyglot_targets(
    *,
    workspace_dir: str | Path | None = None,
    target_files: Iterable[str | Path] | None = None,
    guard_authorized: bool | None = None,
    guard_reason: str | None = None,
) -> PolyglotScanReport:
    """Runs static and IaC security analysis across C/C++, JS/TS, Dockerfile, and Terraform files."""
    files = _collect_polyglot_files(workspace_dir=workspace_dir, target_files=target_files)
    all_findings: list[PolyglotFinding] = []
    langs: set[str] = set()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for fpath in files:
        lang, file_findings = scan_single_polyglot_file(fpath)
        if lang is not None:
            langs.add(lang)
        for item in file_findings:
            all_findings.append(item)
            if item.severity in sev_counts:
                sev_counts[item.severity] += 1

    return PolyglotScanReport(
        scanned_files_count=len(files),
        total_findings=len(all_findings),
        severity_counts=sev_counts,
        languages_scanned=sorted(langs),
        findings=all_findings,
        guard_authorized=guard_authorized,
        guard_reason=guard_reason,
    )


def run_guard_mediated_polyglot_scan(
    *,
    raw_scope_json: str,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path,
    operator_id: str = "polyglot-scanner@crs-forge.local",
    workspace_dir: str | Path | None = None,
    target_files: Iterable[str | Path] | None = None,
) -> PolyglotScanReport:
    """Authorizes every target via C++ Guard STATIC_ANALYSIS policy before scanning."""
    scope_obj = json.loads(raw_scope_json)
    project_id = str(scope_obj.get("authorized_project", "unknown-project"))
    zone = TrustZone(str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")))
    now_dt = datetime.now(timezone.utc)
    now_epoch = int(now_dt.timestamp())
    now_utc_str = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    explicit_targets = [Path(t) for t in (target_files or [])]
    probe_targets: list[Path] = []
    if workspace_dir is not None:
        probe_targets.append(Path(workspace_dir))
    probe_targets.extend(explicit_targets)
    if not probe_targets:
        raise ValueError("Either workspace_dir or target_files must be supplied.")

    with GuardClient(
        audit_log_path=audit_log_path,
        trusted_public_keys=trusted_public_keys,
    ) as guard:
        for target_obj in probe_targets:
            req = ActionRequestModel(
                correlation_id=f"poly-{uuid.uuid4().hex[:12]}",
                agent_id="agent-polyglot-scanner-01",
                operator_id=operator_id,
                requested_zone=zone,
                project_id=project_id,
                operation=OperationCategory.STATIC_ANALYSIS,
                target=target_obj.as_posix(),
                tool_name="scan_polyglot_targets",
                tool_arguments_canonical="{}",
                approval_token=None,
                nonce=f"poly-nonce-{uuid.uuid4().hex[:16]}",
                request_timestamp_utc=now_utc_str,
            )
            decision = guard.authorize_from_scope_json(
                raw_scope_json=raw_scope_json,
                request=req.to_ffi_dict(),
                current_epoch_seconds=now_epoch,
            )
            if not decision.is_allowed:
                reason = decision.explanation or decision.deny_reason
                return PolyglotScanReport(
                    scanned_files_count=0,
                    total_findings=0,
                    severity_counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                    languages_scanned=[],
                    findings=[],
                    guard_authorized=False,
                    guard_reason=str(reason),
                )

    return scan_polyglot_targets(
        workspace_dir=workspace_dir,
        target_files=explicit_targets,
        guard_authorized=True,
        guard_reason="Authorized by C++ Guard STATIC_ANALYSIS policy.",
    )


def polyglot_report_to_sarif(report: PolyglotScanReport) -> dict[str, Any]:
    """Exports PolyglotScanReport into a SARIF v2.1.0 compliant JSON document."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "help": {"text": f.remediation_hint},
                "properties": {"tags": [f.language, f.cwe_id]},
            }
        level = "error" if f.severity in {"CRITICAL", "HIGH"} else "warning"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"{f.message} ({f.cwe_id})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": f.line_number},
                        }
                    }
                ],
            }
        )

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CRS-Forge Polyglot & IaC Scanner",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }