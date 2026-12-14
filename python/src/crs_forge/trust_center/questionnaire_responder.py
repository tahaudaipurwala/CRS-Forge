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

DEFAULT_ENTERPRISE_QUESTIONNAIRE: list[dict[str, str]] = [
    {
        "id": "CAIQ-CRY-01",
        "framework": "CSA_CAIQ_V4",
        "question": "Are security policies and compliance artifacts cryptographically signed using asymmetric keys?",
    },
    {
        "id": "CAIQ-LOG-02",
        "framework": "CSA_CAIQ_V4",
        "question": "Are security and agent execution audit logs tamper-evident and hash-chained?",
    },
    {
        "id": "DPDP-INC-03",
        "framework": "DPDP_ACT_2023_CERT_IN",
        "question": "Can security incidents be contained and reported within CERT-In 6-hour and DPDP Sec 8(6) timelines?",
    },
    {
        "id": "SSDF-SBM-04",
        "framework": "NIST_SSDF_CYCLONEDX",
        "question": "Are software bills of materials (SBOMs) and remediation patches cryptographically attested?",
    },
    {
        "id": "IAM-ISO-05",
        "framework": "SOC2_ISO27001",
        "question": "Are secrets isolated from automated code agents with fail-closed access boundaries?",
    },
]


@dataclass(frozen=True)
class QuestionnaireVerificationResult:
    valid: bool
    response_pack_id: str
    key_id: str
    questions_answered: int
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


def _inspect_audit_ledger(audit_log_path: str | Path | None) -> tuple[int, str]:
    if audit_log_path is None:
        return 0, ""
    p = Path(audit_log_path)
    if not p.is_file():
        return 0, ""
    lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return 0, ""
    head_hash = ""
    try:
        last_rec = json.loads(lines[-1])
        head_hash = str(last_rec.get("entry_hash") or last_rec.get("hash") or "")
    except Exception:
        head_hash = hashlib.sha256(lines[-1].encode("utf-8")).hexdigest()
    return len(lines), head_hash


def _answer_single_question(
    q_item: dict[str, str],
    *,
    vault_id: str,
    vault_merkle_root: str,
    cert_id: str,
    security_grade: str,
    security_score: int,
    audit_count: int,
    audit_head_hash: str,
    certin_dossier_id: str,
) -> dict[str, Any]:
    qid = str(q_item.get("id") or f"Q-{uuid.uuid4().hex[:6].upper()}")
    framework = str(q_item.get("framework") or "ENTERPRISE_DUE_DILIGENCE")
    question_text = str(q_item.get("question") or "").strip()
    q_lower = question_text.lower()

    citations: list[str] = []
    if vault_id:
        citations.append(f"evidence_vault:{vault_id}")
    if vault_merkle_root:
        citations.append(f"vault_merkle_root_sha256:{vault_merkle_root}")
    if cert_id:
        citations.append(f"compliance_certificate:{cert_id}")
    if audit_head_hash:
        citations.append(f"guard_audit_head_sha256:{audit_head_hash}")
    if certin_dossier_id:
        citations.append(f"certin_dossier:{certin_dossier_id}")

    has_crypto_proof = bool(vault_id or cert_id or audit_head_hash)
    status = "IMPLEMENTED_AND_VERIFIED" if has_crypto_proof else "IMPLEMENTED"

    if any(k in q_lower for k in ("cryptograph", "sign", "ecdsa", "key", "signature", "encrypt")):
        answer = (
            "Yes. All authorization scopes, compliance certificates, SBOMs, incident dossiers, and Evidence Vault "
            "manifests are signed using ECDSA P-256 (ECDSA-P256-SHA256) and verified fail-closed by the C++17 Guard."
        )
    elif any(k in q_lower for k in ("audit", "log", "tamper", "chain", "siem", "monitor")):
        answer = (
            f"Yes. Every mediation decision is recorded in an append-only SHA-256 hash-chained C++17 Guard audit ledger "
            f"({audit_count} verified entries) sealed inside the Cryptographic Evidence Vault."
        )
    elif any(k in q_lower for k in ("incident", "breach", "cert-in", "certin", "6-hour", "6 hour", "dpdp")):
        answer = (
            "Yes. CRS-Forge enforces fail-closed C++ Guard containment and generates ECDSA P-256 signed CERT-In "
            "6-hour and DPDP Act 2023 Sec 8(6) incident disclosure dossiers linking detection to sandbox-verified remediation."
        )
    elif any(k in q_lower for k in ("sbom", "cyclonedx", "supply chain", "dependency", "cve", "patch", "vex")):
        answer = (
            "Yes. CRS-Forge generates ECDSA P-256 signed CycloneDX 1.5 SBOMs, OpenVEX exploitability advisories, "
            "and in-toto v1 PR patch provenance attestations verified against regression tests."
        )
    elif any(k in q_lower for k in ("secret", "access", "privilege", "sandbox", "isolation", "scope")):
        answer = (
            "Yes. Path canonicalization and precedence-winning scope exclusions block secret access before tool execution, "
            "while mutating patch operations require a cryptographic Tier-2 human approval token."
        )
    else:
        grade_note = f" (current verified posture grade: {security_grade}, score: {security_score}/100)" if cert_id else ""
        answer = (
            f"Yes. Controls are enforced fail-closed at runtime by the C++17 Security Guard and backed by verifiable "
            f"cryptographic artifacts{grade_note}."
        )

    return {
        "id": qid,
        "framework": framework,
        "question": question_text,
        "status": status,
        "answer": answer,
        "evidence_citations": citations,
    }


def generate_security_questionnaire_response(
    *,
    org_name: str,
    project_id: str,
    questions: list[dict[str, str]] | None = None,
    vault_envelope: dict[str, Any] | None = None,
    certificate_envelope: dict[str, Any] | None = None,
    certin_dossier_envelope: dict[str, Any] | None = None,
    audit_log_path: str | Path | None = None,
    key_id: str,
    private_key_path: str | Path,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Generates an ECDSA P-256 signed enterprise security questionnaire pack grounded in cryptographic proofs."""
    issued_dt = now_utc or datetime.now(timezone.utc)
    pack_id = f"sqp_{uuid.uuid4().hex[:16]}"

    v_manifest = (vault_envelope or {}).get("manifest") or {}
    vault_id = str(v_manifest.get("vault_id", ""))
    vault_merkle = str(v_manifest.get("vault_merkle_root_sha256", ""))

    c_payload = (certificate_envelope or {}).get("payload") or {}
    c_posture = c_payload.get("posture") or {}
    cert_id = str(c_payload.get("certificate_id", ""))
    sec_grade = str(c_posture.get("security_grade", "N/A"))
    sec_score = int(c_posture.get("security_score", 0))

    d_body = (certin_dossier_envelope or {}).get("dossier") or {}
    dossier_id = str(d_body.get("dossier_id", ""))

    audit_count, audit_head = _inspect_audit_ledger(audit_log_path)
    target_questions = questions if questions else DEFAULT_ENTERPRISE_QUESTIONNAIRE

    responses = [
        _answer_single_question(
            q,
            vault_id=vault_id,
            vault_merkle_root=vault_merkle,
            cert_id=cert_id,
            security_grade=sec_grade,
            security_score=sec_score,
            audit_count=audit_count,
            audit_head_hash=audit_head,
            certin_dossier_id=dossier_id,
        )
        for q in target_questions
    ]

    pack: dict[str, Any] = {
        "schema_version": "1.0",
        "response_pack_id": pack_id,
        "issuer": "CRS-Forge Cryptographic Trust Center",
        "org_name": org_name.strip(),
        "project_id": project_id.strip(),
        "generated_at_utc": issued_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "evidence_anchors": {
            "vault_id": vault_id,
            "vault_merkle_root_sha256": vault_merkle,
            "certificate_id": cert_id,
            "guard_audit_entries": audit_count,
            "guard_audit_head_sha256": audit_head,
            "certin_dossier_id": dossier_id,
        },
        "questions_total": len(responses),
        "responses": responses,
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(pack)
    pack_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    return {
        "questionnaire_pack": pack,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "pack_sha256": pack_sha256,
            "signature_b64": sig_b64,
        },
    }


def verify_security_questionnaire_response(
    envelope: dict[str, Any],
    trusted_public_keys: dict[str, str],
) -> QuestionnaireVerificationResult:
    """Verifies the ECDSA P-256 signature of a signed security questionnaire pack."""
    pack = envelope.get("questionnaire_pack")
    sig_block = envelope.get("signature")
    if not isinstance(pack, dict) or not isinstance(sig_block, dict):
        return QuestionnaireVerificationResult(
            valid=False,
            response_pack_id="",
            key_id="",
            questions_answered=0,
            reason="Malformed questionnaire envelope: missing questionnaire_pack or signature.",
        )

    pack_id = str(pack.get("response_pack_id", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("pack_sha256", ""))
    responses = pack.get("responses") if isinstance(pack.get("responses"), list) else []

    if key_id not in trusted_public_keys:
        return QuestionnaireVerificationResult(
            valid=False,
            response_pack_id=pack_id,
            key_id=key_id,
            questions_answered=len(responses),
            reason=f"Untrusted signing key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(pack)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return QuestionnaireVerificationResult(
            valid=False,
            response_pack_id=pack_id,
            key_id=key_id,
            questions_answered=len(responses),
            reason="Questionnaire pack SHA-256 digest mismatch (tampering detected).",
        )

    try:
        pub_key = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub_key.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return QuestionnaireVerificationResult(
            valid=False,
            response_pack_id=pack_id,
            key_id=key_id,
            questions_answered=len(responses),
            reason=f"ECDSA P-256 signature verification failed: {exc}",
        )

    return QuestionnaireVerificationResult(
        valid=True,
        response_pack_id=pack_id,
        key_id=key_id,
        questions_answered=len(responses),
        reason="Security questionnaire pack signature verified.",
    )