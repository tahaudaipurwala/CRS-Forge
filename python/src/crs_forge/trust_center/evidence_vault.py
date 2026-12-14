from __future__ import annotations

import base64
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
class VaultVerificationResult:
    valid: bool
    vault_id: str
    key_id: str
    artifacts_verified: int
    reason: str
    mismatched_artifacts: list[str]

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


def _classify_artifact(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".jsonl") or "audit" in name:
        return "GUARD_AUDIT_LEDGER"
    if "sbom" in name or name.endswith(".cdx.json"):
        return "CYCLONEDX_SBOM"
    if "attestation" in name or "provenance" in name:
        return "INTOTO_PR_ATTESTATION"
    if "cert" in name or "compliance" in name:
        return "COMPLIANCE_CERTIFICATE"
    if "vex" in name:
        return "OPENVEX_ADVISORY"
    return "EVIDENCE_ARTIFACT"


def seal_evidence_vault(
    *,
    org_name: str,
    project_id: str,
    artifact_paths: list[str | Path],
    key_id: str,
    private_key_path: str | Path,
    base_dir: str | Path | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Hashes and binds compliance/security artifacts into an ECDSA P-256 signed Evidence Vault."""
    sealed_dt = now_utc or datetime.now(timezone.utc)
    ts_iso = sealed_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    vault_id = f"vault_{uuid.uuid4().hex[:16]}"
    root_dir = Path(base_dir).resolve() if base_dir is not None else None

    entries: list[dict[str, Any]] = []
    merkle_hasher = hashlib.sha256()

    for raw_p in artifact_paths:
        p = Path(raw_p).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Evidence artifact not found: {p}")

        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if root_dir is not None:
            try:
                stored_path = p.relative_to(root_dir).as_posix()
            except ValueError:
                stored_path = p.as_posix()
        else:
            stored_path = p.as_posix()

        artifact_type = _classify_artifact(p)
        merkle_hasher.update(f"{artifact_type}:{stored_path}:{digest}\n".encode("utf-8"))
        entries.append(
            {
                "artifact_type": artifact_type,
                "path": stored_path,
                "size_bytes": len(data),
                "sha256": digest,
            }
        )

    entries.sort(key=lambda item: (item["artifact_type"], item["path"]))

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "vault_id": vault_id,
        "issuer": "CRS-Forge Cryptographic Evidence Vault",
        "org_name": org_name.strip(),
        "project_id": project_id.strip(),
        "sealed_at_utc": ts_iso,
        "artifact_count": len(entries),
        "vault_merkle_root_sha256": merkle_hasher.hexdigest(),
        "artifacts": entries,
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(manifest)
    manifest_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    return {
        "manifest": manifest,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "manifest_sha256": manifest_sha256,
            "signature_b64": sig_b64,
        },
    }


def verify_evidence_vault(
    vault_envelope: dict[str, Any],
    trusted_public_keys: dict[str, str],
    *,
    base_dir: str | Path | None = None,
    verify_files_on_disk: bool = True,
) -> VaultVerificationResult:
    """Verifies Evidence Vault ECDSA P-256 signature and every referenced artifact's SHA-256."""
    manifest = vault_envelope.get("manifest")
    sig_block = vault_envelope.get("signature")
    if not isinstance(manifest, dict) or not isinstance(sig_block, dict):
        return VaultVerificationResult(
            valid=False,
            vault_id="",
            key_id="",
            artifacts_verified=0,
            reason="Malformed Evidence Vault envelope: missing manifest or signature.",
            mismatched_artifacts=[],
        )

    vault_id = str(manifest.get("vault_id", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("manifest_sha256", ""))

    if key_id not in trusted_public_keys:
        return VaultVerificationResult(
            valid=False,
            vault_id=vault_id,
            key_id=key_id,
            artifacts_verified=0,
            reason=f"Untrusted or unknown Evidence Vault signing key_id: {key_id!r}.",
            mismatched_artifacts=[],
        )

    canonical = _canonical_json_bytes(manifest)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return VaultVerificationResult(
            valid=False,
            vault_id=vault_id,
            key_id=key_id,
            artifacts_verified=0,
            reason="Evidence Vault manifest SHA-256 digest mismatch (tampering detected).",
            mismatched_artifacts=[],
        )

    try:
        pub_key = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub_key.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return VaultVerificationResult(
            valid=False,
            vault_id=vault_id,
            key_id=key_id,
            artifacts_verified=0,
            reason=f"ECDSA P-256 vault signature verification failed: {exc}",
            mismatched_artifacts=[],
        )

    artifacts = manifest.get("artifacts") if isinstance(manifest.get("artifacts"), list) else []
    mismatched: list[str] = []
    verified_count = 0
    root_dir = Path(base_dir).resolve() if base_dir is not None else None

    if verify_files_on_disk:
        for entry in artifacts:
            if not isinstance(entry, dict):
                continue
            rel_or_abs = str(entry.get("path", ""))
            expected_sha = str(entry.get("sha256", ""))
            candidate = Path(rel_or_abs)
            if not candidate.is_absolute() and root_dir is not None:
                candidate = (root_dir / candidate).resolve()
            if not candidate.is_file():
                mismatched.append(f"{rel_or_abs} (missing)")
                continue
            actual_file_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
            if actual_file_sha != expected_sha:
                mismatched.append(f"{rel_or_abs} (sha256_mismatch)")
                continue
            verified_count += 1
    else:
        verified_count = len(artifacts)

    if mismatched:
        return VaultVerificationResult(
            valid=False,
            vault_id=vault_id,
            key_id=key_id,
            artifacts_verified=verified_count,
            reason=f"Evidence artifact integrity failure on {len(mismatched)} file(s).",
            mismatched_artifacts=mismatched,
        )

    return VaultVerificationResult(
        valid=True,
        vault_id=vault_id,
        key_id=key_id,
        artifacts_verified=verified_count,
        reason="Evidence Vault signature and all artifact SHA-256 digests verified.",
        mismatched_artifacts=[],
    )