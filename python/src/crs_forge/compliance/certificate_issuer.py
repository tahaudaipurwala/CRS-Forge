from __future__ import annotations

import base64
import hashlib
import html
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.compliance.control_mappings import evaluate_compliance_posture


@dataclass(frozen=True)
class CertificateVerificationResult:
    valid: bool
    certificate_id: str
    key_id: str
    reason: str
    expired: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _inspect_audit_ledger(audit_log_path: str | Path | None) -> tuple[bool, int, str, str]:
    """Verifies JSONL hash-chain linkage and returns (intact, count, head_hash, file_sha256)."""
    if audit_log_path is None:
        return True, 0, "0" * 64, "0" * 64

    path = Path(audit_log_path)
    if not path.is_file():
        return False, 0, "0" * 64, "0" * 64

    raw_bytes = path.read_bytes()
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    lines = [ln.strip() for ln in raw_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    if not lines:
        return True, 0, "0" * 64, file_sha256

    prev_entry_hash: str | None = None
    rolling_digest = hashlib.sha256()

    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            return False, len(lines), "0" * 64, file_sha256
        if not isinstance(rec, dict):
            return False, len(lines), "0" * 64, file_sha256

        rolling_digest.update(line.encode("utf-8"))
        recorded_prev = rec.get("prev_hash")
        recorded_hash = rec.get("entry_hash")
        if prev_entry_hash is not None and isinstance(recorded_prev, str):
            if recorded_prev != prev_entry_hash:
                return False, len(lines), str(recorded_hash or ""), file_sha256
        if isinstance(recorded_hash, str) and recorded_hash:
            prev_entry_hash = recorded_hash

    head_hash = prev_entry_hash if prev_entry_hash else rolling_digest.hexdigest()
    return True, len(lines), head_hash, file_sha256


def _load_public_key_from_trusted_entry(key_material: str) -> ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        der = base64.b64decode(raw)
        pub = serialization.load_der_public_key(der)
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("Trusted key is not an ECDSA elliptic curve public key.")
    return pub


def issue_compliance_certificate(
    *,
    org_name: str,
    project_id: str,
    key_id: str,
    private_key_path: str | Path,
    audit_log_path: str | Path | None = None,
    open_critical: int = 0,
    open_high: int = 0,
    open_medium: int = 0,
    verified_fixes_count: int = 0,
    secrets_excluded: bool = True,
    egress_restricted: bool = True,
    tier2_approval_enforced: bool = True,
    valid_days: int = 90,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Issues an ECDSA P-256 signed DPDP / SOC 2 / ISO 27001 compliance certificate."""
    issued_dt = now_utc or datetime.now(timezone.utc)
    expires_dt = issued_dt + timedelta(days=max(1, int(valid_days)))

    intact, entry_count, head_hash, file_sha256 = _inspect_audit_ledger(audit_log_path)
    posture = evaluate_compliance_posture(
        audit_chain_intact=intact,
        audit_entry_count=entry_count,
        audit_chain_head_hash=head_hash,
        open_critical=open_critical,
        open_high=open_high,
        open_medium=open_medium,
        verified_fixes_count=verified_fixes_count,
        secrets_excluded=secrets_excluded,
        egress_restricted=egress_restricted,
        tier2_approval_enforced=tier2_approval_enforced,
    )

    cert_id = f"cert_{uuid.uuid4().hex[:16]}"
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "certificate_id": cert_id,
        "issuer": "CRS-Forge Cryptographic Compliance Authority",
        "org_name": org_name.strip(),
        "project_id": project_id.strip(),
        "issued_at_utc": issued_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at_utc": expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "audit_anchor": {
            "audit_chain_intact": intact,
            "audit_entry_count": entry_count,
            "audit_chain_head_hash": head_hash,
            "audit_log_sha256": file_sha256,
        },
        "vulnerability_summary": {
            "open_critical": int(open_critical),
            "open_high": int(open_high),
            "open_medium": int(open_medium),
            "verified_fixes_count": int(verified_fixes_count),
        },
        "posture": posture,
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(payload)
    payload_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    return {
        "payload": payload,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "payload_sha256": payload_sha256,
            "signature_b64": sig_b64,
        },
    }


def verify_compliance_certificate(
    certificate_doc: dict[str, Any],
    trusted_public_keys: dict[str, str],
    *,
    now_utc: datetime | None = None,
) -> CertificateVerificationResult:
    """Verifies ECDSA P-256 signature, canonical digest, and expiration (fail-closed)."""
    payload = certificate_doc.get("payload")
    sig_block = certificate_doc.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_block, dict):
        return CertificateVerificationResult(
            valid=False,
            certificate_id="",
            key_id="",
            reason="Malformed certificate envelope: missing payload or signature block.",
        )

    cert_id = str(payload.get("certificate_id", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("payload_sha256", ""))

    if key_id not in trusted_public_keys:
        return CertificateVerificationResult(
            valid=False,
            certificate_id=cert_id,
            key_id=key_id,
            reason=f"Untrusted or revoked signing key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(payload)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return CertificateVerificationResult(
            valid=False,
            certificate_id=cert_id,
            key_id=key_id,
            reason="Certificate payload SHA-256 digest mismatch (tampering detected).",
        )

    try:
        pub_key = _load_public_key_from_trusted_entry(trusted_public_keys[key_id])
        sig_bytes = base64.b64decode(sig_b64)
        pub_key.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return CertificateVerificationResult(
            valid=False,
            certificate_id=cert_id,
            key_id=key_id,
            reason=f"ECDSA P-256 signature verification failed: {exc}",
        )

    expires_str = str(payload.get("expires_at_utc", ""))
    try:
        expires_dt = datetime.strptime(expires_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return CertificateVerificationResult(
            valid=False,
            certificate_id=cert_id,
            key_id=key_id,
            reason=f"Invalid expires_at_utc timestamp: {expires_str!r}.",
        )

    check_dt = now_utc or datetime.now(timezone.utc)
    if check_dt >= expires_dt:
        return CertificateVerificationResult(
            valid=False,
            certificate_id=cert_id,
            key_id=key_id,
            reason=f"Certificate expired at {expires_str}.",
            expired=True,
        )

    return CertificateVerificationResult(
        valid=True,
        certificate_id=cert_id,
        key_id=key_id,
        reason="ECDSA P-256 signature and validity window verified.",
        expired=False,
    )


def render_certificate_html(certificate_doc: dict[str, Any]) -> str:
    """Renders an executive-ready Deal-Closer Compliance Certificate HTML report."""
    payload = certificate_doc.get("payload") or {}
    sig = certificate_doc.get("signature") or {}
    posture = payload.get("posture") or {}
    anchor = payload.get("audit_anchor") or {}
    frameworks = posture.get("frameworks") or {}
    controls = posture.get("controls") or []

    fw_cards = []
    for fw_name, info in frameworks.items():
        status = html.escape(str(info.get("status", "UNKNOWN")))
        badge_cls = "pass" if status == "COMPLIANT" else "fail"
        fw_cards.append(
            f"<div class='card'><div class='fw'>{html.escape(fw_name)}</div>"
            f"<div class='st {badge_cls}'>{status}</div>"
            f"<div class='sub'>{info.get('controls_passed', 0)}/{info.get('controls_total', 0)} Controls Passed</div></div>"
        )

    rows = []
    for ctrl in controls:
        st = html.escape(str(ctrl.get("status", "")))
        cls = "pass" if st == "PASS" else "fail"
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(ctrl.get('framework', '')))}</code></td>"
            f"<td><strong>{html.escape(str(ctrl.get('control_id', '')))}</strong></td>"
            f"<td>{html.escape(str(ctrl.get('title', '')))}</td>"
            f"<td><span class='pill {cls}'>{st}</span></td>"
            f"<td>{html.escape(str(ctrl.get('evidence', '')))}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CRS-Forge Security &amp; Compliance Certificate — {html.escape(str(payload.get('certificate_id', '')))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
  .sheet {{ max-width: 980px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 36px; box-shadow: 0 20px 45px rgba(0,0,0,0.45); }}
  .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 20px; }}
  .title {{ font-size: 24px; font-weight: 700; color: #f8fafc; }}
  .subtitle {{ color: #94a3b8; font-size: 13px; margin-top: 4px; }}
  .grade-box {{ text-align: center; background: #064e3b; border: 1px solid #10b981; border-radius: 12px; padding: 12px 22px; }}
  .grade {{ font-size: 32px; font-weight: 800; color: #34d399; }}
  .score {{ font-size: 12px; color: #a7f3d0; }}
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin: 24px 0; }}
  .card {{ background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .fw {{ font-size: 12px; color: #94a3b8; font-weight: 600; }}
  .st {{ font-size: 18px; font-weight: 700; margin: 6px 0; }}
  .st.pass {{ color: #34d399; }}
  .st.fail {{ color: #f87171; }}
  .sub {{ font-size: 12px; color: #cbd5e1; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 18px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  .pill {{ padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }}
  .pill.pass {{ background: #064e3b; color: #34d399; }}
  .pill.fail {{ background: #7f1d1d; color: #fca5a5; }}
  .crypto {{ margin-top: 24px; background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 16px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color: #93c5fd; }}
</style>
</head>
<body>
<div class="sheet">
  <div class="header">
    <div>
      <div class="title">CRS-Forge Cryptographic Security &amp; Compliance Certificate</div>
      <div class="subtitle">Organization: <strong>{html.escape(str(payload.get('org_name', '')))}</strong> &bull; Project: <strong>{html.escape(str(payload.get('project_id', '')))}</strong> &bull; ID: <code>{html.escape(str(payload.get('certificate_id', '')))}</code></div>
      <div class="subtitle">Issued: {html.escape(str(payload.get('issued_at_utc', '')))} &bull; Valid Until: {html.escape(str(payload.get('expires_at_utc', '')))}</div>
    </div>
    <div class="grade-box">
      <div class="grade">{html.escape(str(posture.get('security_grade', 'N/A')))}</div>
      <div class="score">Score {html.escape(str(posture.get('security_score', 0)))}/100</div>
    </div>
  </div>

  <div class="grid">{''.join(fw_cards)}</div>

  <table>
    <thead>
      <tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Status</th><th>Cryptographic Evidence</th></tr>
    </thead>
    <tbody>{''.join(rows)}</tbody>
  </table>

  <div class="crypto">
    <div><strong>Audit Ledger Anchor:</strong> entries={anchor.get('audit_entry_count', 0)} | intact={anchor.get('audit_chain_intact', False)} | head_hash={html.escape(str(anchor.get('audit_chain_head_hash', '')))}</div>
    <div style="margin-top:6px;"><strong>Digital Signature ({html.escape(str(sig.get('algorithm', '')))} / key_id={html.escape(str(sig.get('key_id', '')))}):</strong> {html.escape(str(sig.get('signature_b64', '')))}</div>
  </div>
</div>
</body>
</html>
"""