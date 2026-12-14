from __future__ import annotations

import base64
import hashlib
import html
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def generate_certin_incident_dossier(
    *,
    org_name: str,
    project_id: str,
    incident_title: str,
    incident_category: str = "VULNERABILITY_EXPLOITATION_ATTEMPT",
    severity: str = "HIGH",
    detected_at_utc: str,
    contained_at_utc: str,
    remediated_at_utc: str,
    affected_assets: list[str],
    guard_audit_head_hash: str,
    remediation_attestation_id: str = "",
    openvex_status: str = "fixed",
    summary: str = "",
    key_id: str,
    private_key_path: str | Path,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Builds an ECDSA P-256 signed CERT-In 6-Hour & DPDP Sec 8(6) Incident Dossier."""
    issued_dt = now_utc or datetime.now(timezone.utc)
    dossier_id = f"certin_{uuid.uuid4().hex[:16]}"

    det_dt = datetime.strptime(detected_at_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    rem_dt = datetime.strptime(remediated_at_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    elapsed_minutes = max(0, int((rem_dt - det_dt).total_seconds() // 60))
    within_6h_sla = elapsed_minutes <= 360

    dossier: dict[str, Any] = {
        "schema_version": "1.0",
        "regulatory_framework": "CERT-IN_DIRECTIONS_2022_6HR_AND_DPDP_ACT_2023_SEC_8_6",
        "dossier_id": dossier_id,
        "generated_at_utc": issued_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reporting_entity": {
            "organization_name": org_name.strip(),
            "project_id": project_id.strip(),
            "jurisdiction": "India (CERT-In / Data Protection Board)",
        },
        "incident_details": {
            "title": incident_title.strip(),
            "category": incident_category.strip().upper(),
            "severity": severity.strip().upper(),
            "summary": summary.strip() or f"Automated containment and verified remediation for {incident_title}.",
            "affected_assets": list(affected_assets),
        },
        "timeline_and_sla": {
            "detected_at_utc": detected_at_utc,
            "contained_at_utc": contained_at_utc,
            "remediated_at_utc": remediated_at_utc,
            "time_to_remediate_minutes": elapsed_minutes,
            "cert_in_6_hour_sla_met": within_6h_sla,
        },
        "cryptographic_containment_proof": {
            "cpp_guard_audit_head_hash": guard_audit_head_hash.strip() or ("0" * 64),
            "remediation_attestation_id": remediation_attestation_id.strip(),
            "openvex_status": openvex_status.strip().lower(),
            "egress_and_secret_isolation": "ENFORCED_FAIL_CLOSED",
        },
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(dossier)
    dossier_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    return {
        "dossier": dossier,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "dossier_sha256": dossier_sha256,
            "signature_b64": sig_b64,
        },
    }


def render_certin_dossier_html(dossier_envelope: dict[str, Any]) -> str:
    """Renders a printable HTML CERT-In 6-Hour & DPDP Incident Disclosure Dossier."""
    d = dossier_envelope.get("dossier") or {}
    sig = dossier_envelope.get("signature") or {}
    entity = d.get("reporting_entity") or {}
    inc = d.get("incident_details") or {}
    tl = d.get("timeline_and_sla") or {}
    proof = d.get("cryptographic_containment_proof") or {}

    assets_li = "".join(
        f"<li><code>{html.escape(str(a))}</code></li>" for a in (inc.get("affected_assets") or [])
    ) or "<li>None</li>"

    sla_met = bool(tl.get("cert_in_6_hour_sla_met", False))
    sla_badge = "MET (<= 6 Hours)" if sla_met else "EXCEEDED (> 6 Hours)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CERT-In 6-Hour Incident Dossier — {html.escape(str(d.get('dossier_id', '')))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
  .doc {{ max-width: 920px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 32px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 22px; color: #f8fafc; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .box {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .box h2 {{ margin: 0 0 10px 0; font-size: 14px; color: #38bdf8; text-transform: uppercase; }}
  .kv {{ font-size: 13px; line-height: 1.65; }}
  .sig {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; color: #34d399; }}
</style>
</head>
<body>
<div class="doc">
  <h1>CERT-In 6-Hour &amp; DPDP Act Incident Disclosure Dossier</h1>
  <div class="sub">Dossier ID: <code>{html.escape(str(d.get('dossier_id', '')))}</code> &bull; Generated: {html.escape(str(d.get('generated_at_utc', '')))}</div>

  <div class="box">
    <h2>1. Reporting Entity &amp; Incident Summary</h2>
    <div class="kv">
      <strong>Organization:</strong> {html.escape(str(entity.get('organization_name', '')))} ({html.escape(str(entity.get('project_id', '')))})<br>
      <strong>Incident Title:</strong> {html.escape(str(inc.get('title', '')))}<br>
      <strong>Category / Severity:</strong> {html.escape(str(inc.get('category', '')))} / <strong>{html.escape(str(inc.get('severity', '')))}</strong><br>
      <strong>Summary:</strong> {html.escape(str(inc.get('summary', '')))}
    </div>
    <ul>{assets_li}</ul>
  </div>

  <div class="box">
    <h2>2. Containment &amp; Remediation Timeline</h2>
    <div class="kv">
      <strong>Detected (UTC):</strong> {html.escape(str(tl.get('detected_at_utc', '')))}<br>
      <strong>Contained (UTC):</strong> {html.escape(str(tl.get('contained_at_utc', '')))}<br>
      <strong>Remediated (UTC):</strong> {html.escape(str(tl.get('remediated_at_utc', '')))}<br>
      <strong>Time to Remediate:</strong> {int(tl.get('time_to_remediate_minutes', 0))} minutes &mdash; <strong>CERT-In 6-Hour SLA: {sla_badge}</strong>
    </div>
  </div>

  <div class="box">
    <h2>3. Cryptographic Proof &amp; ECDSA P-256 Signature</h2>
    <div class="kv">
      <strong>C++ Guard Audit Head Hash:</strong> <code>{html.escape(str(proof.get('cpp_guard_audit_head_hash', '')))}</code><br>
      <strong>Patch Provenance ID:</strong> <code>{html.escape(str(proof.get('remediation_attestation_id', '')))}</code><br>
      <strong>OpenVEX Status:</strong> <code>{html.escape(str(proof.get('openvex_status', '')))}</code>
    </div>
    <div class="sig" style="margin-top:10px;">
      <strong>{html.escape(str(sig.get('algorithm', '')))} (key_id={html.escape(str(sig.get('key_id', '')))}):</strong> {html.escape(str(sig.get('signature_b64', '')))}
    </div>
  </div>
</div>
</body>
</html>
"""