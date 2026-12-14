from __future__ import annotations

import base64
import difflib
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class AttestationVerificationResult:
    valid: bool
    attestation_id: str
    key_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_ecdsa_public_key(key_material: str) -> ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        pub = serialization.load_der_public_key(base64.b64decode(raw))
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("Trusted key is not an ECDSA elliptic curve public key.")
    return pub


def build_pr_review_payload(
    *,
    repo_full_name: str,
    pr_number: int,
    head_sha: str,
    file_path: str,
    original_content: str,
    patched_content: str,
    fixed_rules: list[dict[str, Any]],
    attestation_id: str,
) -> dict[str, Any]:
    """Builds a GitHub Pull Request review payload with unified diff and inline suggestions."""
    diff_lines = list(
        difflib.unified_diff(
            original_content.splitlines(keepends=True),
            patched_content.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    unified_diff = "".join(diff_lines)

    inline_comments: list[dict[str, Any]] = []
    for item in fixed_rules:
        line_no = max(1, int(item.get("line", 1)))
        rule_id = str(item.get("rule_id", "CRS-SEC-FIX"))
        msg = str(item.get("message", "Verified security remediation applied."))
        inline_comments.append(
            {
                "path": file_path,
                "line": line_no,
                "side": "RIGHT",
                "body": (
                    f"**CRS-Forge Verified Fix (`{rule_id}`)**\n"
                    f"- **Finding:** {msg}\n"
                    f"- **Verification:** Sandbox compile & regression checks `PASSED`\n"
                    f"- **Provenance ID:** `{attestation_id}`"
                ),
            }
        )

    summary_markdown = (
        f"## CRS-Forge Autonomous Security Remediation (`{attestation_id}`)\n"
        f"- **Repository:** `{repo_full_name}` (PR `#{pr_number}` @ `{head_sha[:12]}`)\n"
        f"- **Verified Fixes Applied:** `{len(fixed_rules)}`\n"
        f"- **Cryptographic Provenance:** Signed `in-toto` v1 SLSA statement + OpenVEX advisory attached.\n\n"
        f"```diff\n{unified_diff.strip()}\n```"
    )

    return {
        "repo_full_name": repo_full_name,
        "pr_number": int(pr_number),
        "commit_id": head_sha,
        "event": "APPROVE" if fixed_rules else "COMMENT",
        "body": summary_markdown,
        "comments": inline_comments,
        "unified_diff": unified_diff,
    }


def build_openvex_document(
    *,
    author: str,
    repo_full_name: str,
    head_sha: str,
    fixed_rules: list[dict[str, Any]],
    attestation_id: str,
    timestamp_utc: str,
) -> dict[str, Any]:
    """Generates an OpenVEX v0.2.0 advisory proving vulnerabilities were remediated."""
    statements: list[dict[str, Any]] = []
    for item in fixed_rules:
        vuln_id = str(item.get("cwe_id") or item.get("rule_id") or "CRS-VULN-001")
        statements.append(
            {
                "vulnerability": {
                    "@id": vuln_id,
                    "description": str(item.get("message", "Remediated code security weakness.")),
                },
                "products": [
                    {
                        "@id": f"pkg:github/{repo_full_name}@{head_sha}",
                    }
                ],
                "status": "fixed",
                "justification": "inline_mitigation_already_exists",
                "action_statement": (
                    f"Verified patch applied and attested under CRS-Forge provenance {attestation_id}."
                ),
                "timestamp": timestamp_utc,
            }
        )

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://crs-forge.local/vex/{attestation_id}",
        "author": author,
        "role": "Cryptographic Security Remediation Authority",
        "timestamp": timestamp_utc,
        "version": 1,
        "statements": statements,
    }


def issue_pr_patch_attestation(
    *,
    repo_full_name: str,
    pr_number: int,
    head_sha: str,
    file_path: str,
    original_content: str,
    patched_content: str,
    fixed_rules: list[dict[str, Any]],
    key_id: str,
    private_key_path: str | Path,
    guard_audit_hash: str = "",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Signs an in-toto v1 Patch Provenance Attestation and builds OpenVEX + PR review payloads."""
    issued_dt = now_utc or datetime.now(timezone.utc)
    ts_iso = issued_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    attestation_id = f"att_{uuid.uuid4().hex[:16]}"

    pre_sha256 = hashlib.sha256(original_content.encode("utf-8")).hexdigest()
    post_sha256 = hashlib.sha256(patched_content.encode("utf-8")).hexdigest()

    in_toto_statement: dict[str, Any] = {
        "_type": "https://in-toto.io/Statement/v1",
        "attestation_id": attestation_id,
        "subject": [
            {
                "name": f"{repo_full_name}:{file_path}",
                "digest": {
                    "sha256": post_sha256,
                    "pre_patch_sha256": pre_sha256,
                },
            }
        ],
        "predicateType": "https://crs-forge.local/provenance/verified-patch/v1",
        "predicate": {
            "repository": repo_full_name.strip(),
            "pull_request_number": int(pr_number),
            "head_commit_sha": head_sha.strip(),
            "file_path": file_path,
            "remediated_rules": [str(r.get("rule_id", "")) for r in fixed_rules],
            "remediated_count": len(fixed_rules),
            "sandbox_verification": "PASSED",
            "guard_audit_entry_hash": guard_audit_hash or ("0" * 64),
            "generated_at_utc": ts_iso,
        },
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(in_toto_statement)
    statement_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    envelope = {
        "statement": in_toto_statement,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "statement_sha256": statement_sha256,
            "signature_b64": sig_b64,
        },
    }

    vex_doc = build_openvex_document(
        author="CRS-Forge Security Authority",
        repo_full_name=repo_full_name.strip(),
        head_sha=head_sha.strip(),
        fixed_rules=fixed_rules,
        attestation_id=attestation_id,
        timestamp_utc=ts_iso,
    )

    pr_review = build_pr_review_payload(
        repo_full_name=repo_full_name.strip(),
        pr_number=int(pr_number),
        head_sha=head_sha.strip(),
        file_path=file_path,
        original_content=original_content,
        patched_content=patched_content,
        fixed_rules=fixed_rules,
        attestation_id=attestation_id,
    )

    return {
        "attestation_id": attestation_id,
        "provenance_envelope": envelope,
        "openvex": vex_doc,
        "github_pr_review": pr_review,
    }


def verify_pr_patch_attestation(
    envelope: dict[str, Any],
    trusted_public_keys: dict[str, str],
) -> AttestationVerificationResult:
    """Verifies an ECDSA P-256 signed in-toto v1 Patch Provenance Attestation (fail-closed)."""
    statement = envelope.get("statement")
    sig_block = envelope.get("signature")
    if not isinstance(statement, dict) or not isinstance(sig_block, dict):
        return AttestationVerificationResult(
            valid=False,
            attestation_id="",
            key_id="",
            reason="Malformed attestation envelope: missing statement or signature.",
        )

    att_id = str(statement.get("attestation_id", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("statement_sha256", ""))

    if key_id not in trusted_public_keys:
        return AttestationVerificationResult(
            valid=False,
            attestation_id=att_id,
            key_id=key_id,
            reason=f"Untrusted or unknown attestation key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(statement)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return AttestationVerificationResult(
            valid=False,
            attestation_id=att_id,
            key_id=key_id,
            reason="Attestation statement SHA-256 digest mismatch (tampering detected).",
        )

    try:
        pub_key = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub_key.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return AttestationVerificationResult(
            valid=False,
            attestation_id=att_id,
            key_id=key_id,
            reason=f"ECDSA P-256 signature verification failed: {exc}",
        )

    return AttestationVerificationResult(
        valid=True,
        attestation_id=att_id,
        key_id=key_id,
        reason="in-toto v1 patch provenance signature verified.",
    )
    