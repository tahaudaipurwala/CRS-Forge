from __future__ import annotations

import base64
import hashlib
import json
import uuid
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


@dataclass(frozen=True)
class AuditRoomVerificationResult:
    valid: bool
    room_id: str
    key_id: str
    files_verified: int
    reason: str
    mismatched_files: list[str]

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


def _is_safe_archive_member(member_name: str) -> bool:
    if not member_name or member_name.startswith("/") or member_name.startswith("\\"):
        return False
    parts = Path(member_name).parts
    return ".." not in parts


def _write_deterministic_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def export_auditor_data_room(
    *,
    org_name: str,
    project_id: str,
    auditor_name: str = "External Compliance Auditor",
    out_zip_path: str | Path,
    vault_envelope: dict[str, Any] | None = None,
    certificate_envelope: dict[str, Any] | None = None,
    questionnaire_envelope: dict[str, Any] | None = None,
    certin_dossier_envelope: dict[str, Any] | None = None,
    extra_artifact_paths: list[str | Path] | None = None,
    base_dir: str | Path | None = None,
    key_id: str,
    private_key_path: str | Path,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Exports an ECDSA P-256 signed, self-verifying Auditor & Buyer Data Room ZIP archive."""
    exported_dt = now_utc or datetime.now(timezone.utc)
    room_id = f"room_{uuid.uuid4().hex[:16]}"
    root_dir = Path(base_dir).resolve() if base_dir is not None else None

    bundled_blobs: list[tuple[str, str, bytes]] = []

    if vault_envelope is not None:
        bundled_blobs.append(
            ("EVIDENCE_VAULT", "vault/evidence_vault.json", json.dumps(vault_envelope, indent=2).encode("utf-8"))
        )
        v_manifest = vault_envelope.get("manifest") or {}
        for art in v_manifest.get("artifacts") or []:
            if not isinstance(art, dict):
                continue
            raw_path = str(art.get("path", ""))
            if not raw_path:
                continue
            cand = Path(raw_path)
            if not cand.is_absolute() and root_dir is not None:
                cand = (root_dir / cand).resolve()
            if cand.is_file():
                safe_name = f"artifacts/{cand.name}"
                existing_names = {b[1] for b in bundled_blobs}
                if safe_name in existing_names:
                    safe_name = f"artifacts/{hashlib.sha256(raw_path.encode('utf-8')).hexdigest()[:8]}_{cand.name}"
                bundled_blobs.append((str(art.get("artifact_type", "EVIDENCE_ARTIFACT")), safe_name, cand.read_bytes()))

    if certificate_envelope is not None:
        bundled_blobs.append(
            (
                "COMPLIANCE_CERTIFICATE",
                "compliance/compliance_certificate.json",
                json.dumps(certificate_envelope, indent=2).encode("utf-8"),
            )
        )

    if questionnaire_envelope is not None:
        bundled_blobs.append(
            (
                "SECURITY_QUESTIONNAIRE",
                "compliance/security_questionnaire_signed.json",
                json.dumps(questionnaire_envelope, indent=2).encode("utf-8"),
            )
        )

    if certin_dossier_envelope is not None:
        bundled_blobs.append(
            (
                "CERTIN_INCIDENT_DOSSIER",
                "incidents/certin_incident_dossier.json",
                json.dumps(certin_dossier_envelope, indent=2).encode("utf-8"),
            )
        )

    for extra_p in extra_artifact_paths or []:
        p = Path(extra_p).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Auditor data room artifact not found: {p}")
        safe_name = f"artifacts/{p.name}"
        existing_names = {b[1] for b in bundled_blobs}
        if safe_name in existing_names:
            safe_name = f"artifacts/{hashlib.sha256(p.as_posix().encode('utf-8')).hexdigest()[:8]}_{p.name}"
        bundled_blobs.append(("SUPPLEMENTAL_ARTIFACT", safe_name, p.read_bytes()))

    bundled_blobs.sort(key=lambda item: item[1])

    file_records: list[dict[str, Any]] = []
    merkle_hasher = hashlib.sha256()
    for category, arc_path, blob in bundled_blobs:
        digest = hashlib.sha256(blob).hexdigest()
        merkle_hasher.update(f"{category}:{arc_path}:{digest}\n".encode("utf-8"))
        file_records.append(
            {
                "category": category,
                "archive_path": arc_path,
                "size_bytes": len(blob),
                "sha256": digest,
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "room_id": room_id,
        "issuer": "CRS-Forge Signed Auditor Data Room",
        "org_name": org_name.strip(),
        "project_id": project_id.strip(),
        "auditor_name": auditor_name.strip(),
        "exported_at_utc": exported_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_count": len(file_records),
        "room_merkle_root_sha256": merkle_hasher.hexdigest(),
        "files": file_records,
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(manifest)
    manifest_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    envelope: dict[str, Any] = {
        "manifest": manifest,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "manifest_sha256": manifest_sha256,
            "signature_b64": sig_b64,
        },
    }

    zip_out = Path(out_zip_path)
    zip_out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_out, mode="w") as zf:
        _write_deterministic_zip_entry(
            zf,
            "AUDIT_ROOM_MANIFEST.json",
            json.dumps(envelope, indent=2).encode("utf-8"),
        )
        for _, arc_path, blob in bundled_blobs:
            _write_deterministic_zip_entry(zf, arc_path, blob)

    return {
        "zip_path": str(zip_out),
        "room_envelope": envelope,
    }


def verify_auditor_data_room(
    zip_path: str | Path,
    trusted_public_keys: dict[str, str],
) -> AuditRoomVerificationResult:
    """Verifies an exported Auditor Data Room ZIP archive offline against trusted ECDSA P-256 keys."""
    zp = Path(zip_path)
    if not zp.is_file():
        return AuditRoomVerificationResult(
            valid=False,
            room_id="",
            key_id="",
            files_verified=0,
            reason=f"Auditor Data Room ZIP not found: {zp}",
            mismatched_files=[],
        )

    try:
        with zipfile.ZipFile(zp, mode="r") as zf:
            names = zf.namelist()
            for name in names:
                if not _is_safe_archive_member(name):
                    return AuditRoomVerificationResult(
                        valid=False,
                        room_id="",
                        key_id="",
                        files_verified=0,
                        reason=f"Unsafe archive member path detected: {name!r}",
                        mismatched_files=[name],
                    )
            if "AUDIT_ROOM_MANIFEST.json" not in names:
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id="",
                    key_id="",
                    files_verified=0,
                    reason="Missing AUDIT_ROOM_MANIFEST.json inside Auditor Data Room ZIP.",
                    mismatched_files=[],
                )

            envelope = json.loads(zf.read("AUDIT_ROOM_MANIFEST.json").decode("utf-8"))
            manifest = envelope.get("manifest")
            sig_block = envelope.get("signature")
            if not isinstance(manifest, dict) or not isinstance(sig_block, dict):
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id="",
                    key_id="",
                    files_verified=0,
                    reason="Malformed AUDIT_ROOM_MANIFEST.json structure.",
                    mismatched_files=[],
                )

            room_id = str(manifest.get("room_id", ""))
            key_id = str(sig_block.get("key_id", ""))
            sig_b64 = str(sig_block.get("signature_b64", ""))
            claimed_sha = str(sig_block.get("manifest_sha256", ""))

            if key_id not in trusted_public_keys:
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id=room_id,
                    key_id=key_id,
                    files_verified=0,
                    reason=f"Untrusted signing key_id: {key_id!r}.",
                    mismatched_files=[],
                )

            canonical = _canonical_json_bytes(manifest)
            actual_sha = hashlib.sha256(canonical).hexdigest()
            if claimed_sha and claimed_sha != actual_sha:
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id=room_id,
                    key_id=key_id,
                    files_verified=0,
                    reason="AUDIT_ROOM_MANIFEST.json SHA-256 digest mismatch.",
                    mismatched_files=[],
                )

            try:
                pub_key = _load_ecdsa_public_key(trusted_public_keys[key_id])
                pub_key.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError, Exception) as exc:
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id=room_id,
                    key_id=key_id,
                    files_verified=0,
                    reason=f"ECDSA P-256 manifest signature verification failed: {exc}",
                    mismatched_files=[],
                )

            files = manifest.get("files") if isinstance(manifest.get("files"), list) else []
            mismatched: list[str] = []
            verified_count = 0
            merkle_hasher = hashlib.sha256()

            for entry in files:
                if not isinstance(entry, dict):
                    continue
                arc_path = str(entry.get("archive_path", ""))
                expected_sha = str(entry.get("sha256", ""))
                category = str(entry.get("category", ""))
                if arc_path not in names:
                    mismatched.append(f"{arc_path} (missing)")
                    continue
                blob = zf.read(arc_path)
                actual_file_sha = hashlib.sha256(blob).hexdigest()
                if actual_file_sha != expected_sha:
                    mismatched.append(f"{arc_path} (sha256_mismatch)")
                    continue
                merkle_hasher.update(f"{category}:{arc_path}:{actual_file_sha}\n".encode("utf-8"))
                verified_count += 1

            expected_merkle = str(manifest.get("room_merkle_root_sha256", ""))
            if not mismatched and expected_merkle and merkle_hasher.hexdigest() != expected_merkle:
                mismatched.append("room_merkle_root_sha256 (merkle_mismatch)")

            if mismatched:
                return AuditRoomVerificationResult(
                    valid=False,
                    room_id=room_id,
                    key_id=key_id,
                    files_verified=verified_count,
                    reason=f"Auditor Data Room integrity failure on {len(mismatched)} item(s).",
                    mismatched_files=mismatched,
                )

            return AuditRoomVerificationResult(
                valid=True,
                room_id=room_id,
                key_id=key_id,
                files_verified=verified_count,
                reason="Auditor Data Room signature, Merkle root, and all bundled artifacts verified.",
                mismatched_files=[],
            )
    except zipfile.BadZipFile as exc:
        return AuditRoomVerificationResult(
            valid=False,
            room_id="",
            key_id="",
            files_verified=0,
            reason=f"Invalid ZIP archive: {exc}",
            mismatched_files=[],
        )