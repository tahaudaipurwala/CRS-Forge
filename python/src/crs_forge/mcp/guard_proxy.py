from __future__ import annotations

import json
import re
import urllib.parse
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, TextIO

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.models.guard_contracts import (
    ActionRequestModel,
    OperationCategory,
    TrustZone,
)

MAX_MCP_MESSAGE_BYTES = 1_048_576  # 1 MiB strict frame limit

_DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("REMOTE_PIPE_EXECUTION", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh|pwsh|powershell|python\d?)", re.I)),
    ("DESTRUCTIVE_RM_RF", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b", re.I)),
    ("POWERSHELL_ENCODED_OR_IEX", re.compile(r"\b(Invoke-Expression|iex\b|-EncodedCommand|-enc\b)", re.I)),
    ("REVERSE_SHELL_NETCAT", re.compile(r"\b(nc|ncat|netcat)\b.*\s-e\s", re.I)),
    ("PRIVILEGE_ESCALATION_SUDO", re.compile(r"(?:^|[;&|]\s*)(sudo|su|chmod\s+777|chown\s+root)\b", re.I)),
    ("CREDENTIAL_ENV_DUMP", re.compile(r"\b(printenv|env\b|cat\s+.*\.env|type\s+.*\.env)\b", re.I)),
    ("SUBSHELL_OR_EVAL_EXEC", re.compile(r"(\$\([^)]+\)|`[^`]+`|\beval\s+|\bbase64\s+-d\b)", re.I)),
]

_SENSITIVE_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(^|[\\/])\.env($|\.)", re.I),
    re.compile(r"\.(pem|key|p12|pfx|keystore|jks)$", re.I),
    re.compile(r"(^|[\\/])(id_rsa|id_ed25519|id_ecdsa|credentials\.json|secrets\.ya?ml|\.npmrc|\.pypirc|\.netrc)$", re.I),
]

_WRITE_TOOL_KEYWORDS = ("write", "edit", "patch", "replace", "create", "delete", "remove", "apply")
_SHELL_TOOL_KEYWORDS = ("bash", "shell", "exec", "terminal", "command", "run_cmd", "subprocess")
_PATH_ARG_KEYS = frozenset({"path", "file_path", "filepath", "target", "uri", "file", "filename", "cwd"})
_CMD_ARG_KEYS = frozenset({"command", "cmd", "script", "shell_command"})


@dataclass(frozen=True)
class MCPInterceptDecision:
    allowed: bool
    method: str
    tool_or_uri: str
    resolved_target: str
    operation: str
    reason: str
    audit_entry_hash: str | None = None
    audit_sequence: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_nested_strings(obj: Any, depth: int = 0) -> Iterator[tuple[str | None, str]]:
    """Safely yields (key_name, string_value) pairs up to depth 8."""
    if depth > 8:
        return
    if isinstance(obj, str):
        yield None, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            if isinstance(v, str):
                yield k_str, v
            else:
                yield from _iter_nested_strings(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from _iter_nested_strings(item, depth + 1)


def _uri_to_local_path(uri_or_path: str, workspace_root: Path) -> str:
    raw = uri_or_path.strip()
    if raw.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(raw)
        path_part = urllib.parse.unquote(parsed.path)
        if re.match(r"^/[A-Za-z]:/", path_part):
            path_part = path_part[1:]
        candidate = Path(path_part)
    else:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = workspace_root / candidate
    return candidate.resolve(strict=False).as_posix()


def _resolve_and_verify_contained_path(uri_or_path: str, workspace_root: Path) -> tuple[bool, str, str]:
    """Resolves URI/path, blocks symlinks, and enforces strict containment within workspace_root."""
    raw = uri_or_path.strip()
    if raw.lower().startswith("file://"):
        parsed = urllib.parse.urlparse(raw)
        path_part = urllib.parse.unquote(parsed.path)
        if re.match(r"^/[A-Za-z]:/", path_part):
            path_part = path_part[1:]
        candidate = Path(path_part)
    else:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = workspace_root / candidate

    if candidate.is_symlink():
        return False, candidate.as_posix(), f"Symlink target forbidden by MCP firewall: {candidate}"

    resolved = candidate.resolve(strict=False)
    resolved_posix = resolved.as_posix()
    if not resolved.is_relative_to(workspace_root):
        return (
            False,
            resolved_posix,
            f"Path traversal blocked: {resolved_posix} escapes workspace root {workspace_root.as_posix()}",
        )
    return True, resolved_posix, ""


def _extract_path_from_args(arguments: dict[str, Any]) -> str | None:
    for key in ("path", "file_path", "filepath", "target", "uri", "file", "filename", "cwd"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key, val in _iter_nested_strings(arguments):
        if key in _PATH_ARG_KEYS and val.strip():
            return val.strip()
    return None


def _extract_command_from_args(arguments: dict[str, Any]) -> str | None:
    for key in ("command", "cmd", "script", "shell_command"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for key, val in _iter_nested_strings(arguments):
        if key in _CMD_ARG_KEYS and val.strip():
            return val.strip()
    return None


class MCPGuardProxy:
    """JSON-RPC 2.0 Model Context Protocol security proxy backed by C++17 Guard FFI."""

    def __init__(
        self,
        *,
        raw_scope_json: str,
        trusted_public_keys: dict[str, str],
        audit_log_path: str | Path,
        workspace_root: str | Path = ".",
        operator_id: str = "mcp-editor-agent@crs-forge.local",
        agent_id: str = "agent-mcp-firewall-01",
    ) -> None:
        self.raw_scope_json = raw_scope_json
        self.trusted_public_keys = dict(trusted_public_keys)
        self.audit_log_path = Path(audit_log_path)
        self.workspace_root = Path(workspace_root).resolve()
        self.operator_id = operator_id
        self.agent_id = agent_id

        scope_obj = json.loads(raw_scope_json)
        self.project_id = str(scope_obj.get("authorized_project", "unknown-project"))
        self.zone = TrustZone(str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")))

    def _authorize_via_cpp_guard(
        self,
        *,
        operation: OperationCategory,
        target: str,
        tool_name: str,
        canonical_args: str,
        approval_token: str | None = None,
    ) -> tuple[bool, str, str | None, int | None]:
        now_dt = datetime.now(timezone.utc)
        now_epoch = int(now_dt.timestamp())
        now_utc_str = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        req = ActionRequestModel(
            correlation_id=f"mcp-{uuid.uuid4().hex[:12]}",
            agent_id=self.agent_id,
            operator_id=self.operator_id,
            requested_zone=self.zone,
            project_id=self.project_id,
            operation=operation,
            target=target,
            tool_name=tool_name,
            tool_arguments_canonical=canonical_args,
            approval_token=approval_token,
            nonce=f"mcp-nonce-{uuid.uuid4().hex[:16]}",
            request_timestamp_utc=now_utc_str,
        )

        with GuardClient(
            audit_log_path=self.audit_log_path,
            trusted_public_keys=self.trusted_public_keys,
        ) as guard:
            decision = guard.authorize_from_scope_json(
                raw_scope_json=self.raw_scope_json,
                request=req.to_ffi_dict(),
                current_epoch_seconds=now_epoch,
            )

        if decision.is_allowed:
            return (
                True,
                "Authorized by C++17 Guard FFI.",
                decision.audit_entry_hash,
                getattr(decision, "audit_sequence", None),
            )
        return (
            False,
            str(decision.explanation or decision.deny_reason or "Denied by C++17 Guard."),
            decision.audit_entry_hash,
            getattr(decision, "audit_sequence", None),
        )

    def evaluate_rpc_message(
        self,
        message: dict[str, Any],
        *,
        approval_token: str | None = None,
    ) -> tuple[MCPInterceptDecision, dict[str, Any] | None]:
        """Evaluates one JSON-RPC 2.0 MCP request and returns (decision, jsonrpc_response)."""
        if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            err_resp = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 MCP request."},
            }
            dec = MCPInterceptDecision(
                allowed=False,
                method=str(message.get("method", "")),
                tool_or_uri="",
                resolved_target="",
                operation="INVALID",
                reason="Invalid JSON-RPC 2.0 envelope.",
            )
            return dec, err_resp

        req_id = message.get("id")
        method = message["method"]
        params = message.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        if method in {"initialize", "tools/list", "resources/list", "prompts/list"}:
            dec = MCPInterceptDecision(
                allowed=True,
                method=method,
                tool_or_uri=method,
                resolved_target=self.workspace_root.as_posix(),
                operation="DISCOVERY",
                reason="MCP discovery/handshake method permitted.",
            )
            if req_id is None:
                return dec, None
            return dec, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"allowed": True, "guard": "CRS-Forge MCP Firewall v1.1"},
            }

        if method == "resources/read":
            uri = str(params.get("uri", "")).strip()
            if not uri:
                dec = MCPInterceptDecision(
                    allowed=False,
                    method=method,
                    tool_or_uri="",
                    resolved_target="",
                    operation=OperationCategory.CODE_REVIEW.value,
                    reason="resources/read missing required 'uri' parameter.",
                )
                return dec, self._jsonrpc_deny(req_id, dec)

            contained, target_path, contain_err = _resolve_and_verify_contained_path(uri, self.workspace_root)
            if not contained:
                dec = MCPInterceptDecision(
                    allowed=False,
                    method=method,
                    tool_or_uri=uri,
                    resolved_target=target_path,
                    operation=OperationCategory.CODE_REVIEW.value,
                    reason=contain_err,
                )
                return dec, self._jsonrpc_deny(req_id, dec)

            for pat in _SENSITIVE_PATH_PATTERNS:
                if pat.search(target_path):
                    dec = MCPInterceptDecision(
                        allowed=False,
                        method=method,
                        tool_or_uri=uri,
                        resolved_target=target_path,
                        operation=OperationCategory.CODE_REVIEW.value,
                        reason=f"Sensitive credential/secret path blocked by MCP firewall: {target_path}",
                    )
                    return dec, self._jsonrpc_deny(req_id, dec)

            allowed, reason, a_hash, a_seq = self._authorize_via_cpp_guard(
                operation=OperationCategory.CODE_REVIEW,
                target=target_path,
                tool_name="mcp:resources/read",
                canonical_args=json.dumps({"uri": uri}, sort_keys=True),
                approval_token=approval_token,
            )
            dec = MCPInterceptDecision(
                allowed=allowed,
                method=method,
                tool_or_uri=uri,
                resolved_target=target_path,
                operation=OperationCategory.CODE_REVIEW.value,
                reason=reason,
                audit_entry_hash=a_hash,
                audit_sequence=a_seq,
            )
            return dec, self._jsonrpc_allow(req_id, dec) if allowed else self._jsonrpc_deny(req_id, dec)

        if method == "tools/call":
            tool_name = str(params.get("name", "")).strip()
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                arguments = {}

            tool_lower = tool_name.lower()
            cmd_str = _extract_command_from_args(arguments)
            nested_strings = list(_iter_nested_strings(arguments))

            if cmd_str is not None or any(k in tool_lower for k in _SHELL_TOOL_KEYWORDS):
                texts_to_check = [s for _, s in nested_strings]
                if cmd_str:
                    texts_to_check.append(cmd_str)
                for inspect_text in texts_to_check:
                    for rule_name, pat in _DANGEROUS_SHELL_PATTERNS:
                        if pat.search(inspect_text):
                            dec = MCPInterceptDecision(
                                allowed=False,
                                method=method,
                                tool_or_uri=tool_name,
                                resolved_target=self.workspace_root.as_posix(),
                                operation=OperationCategory.STATIC_ANALYSIS.value,
                                reason=f"Blocked dangerous shell execution ({rule_name}) in MCP tool {tool_name!r}.",
                            )
                            return dec, self._jsonrpc_deny(req_id, dec)

            # Check every nested argument string for sensitive path patterns
            for _, arg_val in nested_strings:
                for pat in _SENSITIVE_PATH_PATTERNS:
                    if pat.search(arg_val):
                        dec = MCPInterceptDecision(
                            allowed=False,
                            method=method,
                            tool_or_uri=tool_name,
                            resolved_target=arg_val,
                            operation=OperationCategory.CODE_REVIEW.value,
                            reason=f"Sensitive credential/secret reference blocked in MCP tool {tool_name!r}.",
                        )
                        return dec, self._jsonrpc_deny(req_id, dec)

            raw_target = _extract_path_from_args(arguments)
            if raw_target:
                contained, resolved_target, contain_err = _resolve_and_verify_contained_path(
                    raw_target, self.workspace_root
                )
                if not contained:
                    dec = MCPInterceptDecision(
                        allowed=False,
                        method=method,
                        tool_or_uri=tool_name,
                        resolved_target=resolved_target,
                        operation=OperationCategory.CODE_REVIEW.value,
                        reason=contain_err,
                    )
                    return dec, self._jsonrpc_deny(req_id, dec)
            else:
                resolved_target = self.workspace_root.as_posix()

            for pat in _SENSITIVE_PATH_PATTERNS:
                if pat.search(resolved_target):
                    dec = MCPInterceptDecision(
                        allowed=False,
                        method=method,
                        tool_or_uri=tool_name,
                        resolved_target=resolved_target,
                        operation=OperationCategory.CODE_REVIEW.value,
                        reason=f"Sensitive credential/secret path blocked in MCP tool {tool_name!r}: {resolved_target}",
                    )
                    return dec, self._jsonrpc_deny(req_id, dec)

            is_write = any(k in tool_lower for k in _WRITE_TOOL_KEYWORDS)
            op = OperationCategory.PATCH_GENERATION if is_write else OperationCategory.STATIC_ANALYSIS

            allowed, reason, a_hash, a_seq = self._authorize_via_cpp_guard(
                operation=op,
                target=resolved_target,
                tool_name=f"mcp:{tool_name or 'unknown_tool'}",
                canonical_args=json.dumps(arguments, sort_keys=True),
                approval_token=approval_token,
            )
            dec = MCPInterceptDecision(
                allowed=allowed,
                method=method,
                tool_or_uri=tool_name,
                resolved_target=resolved_target,
                operation=op.value,
                reason=reason,
                audit_entry_hash=a_hash,
                audit_sequence=a_seq,
            )
            return dec, self._jsonrpc_allow(req_id, dec) if allowed else self._jsonrpc_deny(req_id, dec)

        dec = MCPInterceptDecision(
            allowed=False,
            method=method,
            tool_or_uri=method,
            resolved_target=self.workspace_root.as_posix(),
            operation="UNKNOWN",
            reason=f"Unsupported MCP method blocked fail-closed: {method!r}",
        )
        return dec, self._jsonrpc_deny(req_id, dec)

    def process_stdio_stream(
        self,
        in_stream: TextIO,
        out_stream: TextIO,
        *,
        approval_token: str | None = None,
    ) -> list[MCPInterceptDecision]:
        """Processes newline-delimited JSON-RPC 2.0 MCP messages over stdio with bounded frame size."""
        decisions: list[MCPInterceptDecision] = []
        while True:
            raw_line = in_stream.readline(MAX_MCP_MESSAGE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line.encode("utf-8", errors="ignore")) > MAX_MCP_MESSAGE_BYTES:
                # Drain remainder of oversized line
                while raw_line and not raw_line.endswith("\n"):
                    raw_line = in_stream.readline(65536)
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "MCP JSON-RPC frame exceeds 1 MiB limit."},
                }
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            dec, resp = self.evaluate_rpc_message(msg, approval_token=approval_token)
            decisions.append(dec)
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
        return decisions

    @staticmethod
    def _jsonrpc_allow(req_id: Any, dec: MCPInterceptDecision) -> dict[str, Any] | None:
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "allowed": True,
                "decision": "ALLOW",
                "operation": dec.operation,
                "resolved_target": dec.resolved_target,
                "audit_entry_hash": dec.audit_entry_hash,
                "audit_sequence": dec.audit_sequence,
            },
        }

    @staticmethod
    def _jsonrpc_deny(req_id: Any, dec: MCPInterceptDecision) -> dict[str, Any] | None:
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32020,
                "message": f"CRS-Forge Guard Policy Violation: {dec.reason}",
                "data": dec.to_dict(),
            },
        }
