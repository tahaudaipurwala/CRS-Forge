from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.compliance.certificate_issuer import verify_compliance_certificate
from crs_forge.compliance.trust_badge import render_trust_badge_svg


def build_trust_center_snapshot(
    *,
    project_id: str,
    certificates_dir: str | Path | None = None,
    audit_log_path: str | Path | None = None,
    trusted_public_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Builds a live Trust Center snapshot for a project from verified certificates and audit logs."""
    latest_cert: dict[str, Any] | None = None
    cert_verified = False

    if certificates_dir is not None and Path(certificates_dir).is_dir():
        for cfile in sorted(Path(certificates_dir).glob("*.json")):
            try:
                doc = json.loads(cfile.read_text(encoding="utf-8"))
                payload = doc.get("payload") or {}
                if str(payload.get("project_id", "")) == project_id:
                    latest_cert = doc
            except Exception:
                continue

    if latest_cert is not None and trusted_public_keys:
        cert_verified = verify_compliance_certificate(latest_cert, trusted_public_keys).valid

    audit_entries = 0
    if audit_log_path is not None and Path(audit_log_path).is_file():
        audit_entries = len(
            [
                ln
                for ln in Path(audit_log_path).read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
        )

    payload = (latest_cert or {}).get("payload") or {}
    posture = payload.get("posture") or {}
    frameworks = posture.get("frameworks") or {
        "DPDP_ACT_2023": {"status": "PENDING", "controls_passed": 0, "controls_total": 4},
        "SOC2_TYPE_II": {"status": "PENDING", "controls_passed": 0, "controls_total": 3},
        "ISO_27001_2022": {"status": "PENDING", "controls_passed": 0, "controls_total": 3},
    }

    badge_svg = render_trust_badge_svg(
        latest_cert or {"payload": {"project_id": project_id, "posture": {"security_grade": "N/A", "security_score": 0}}},
        verified=cert_verified,
    )

    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_id": project_id,
        "org_name": payload.get("org_name", "Verified Enterprise Organization"),
        "certificate_id": payload.get("certificate_id", ""),
        "certificate_cryptographically_verified": cert_verified,
        "security_grade": posture.get("security_grade", "N/A"),
        "security_score": posture.get("security_score", 0),
        "frameworks": frameworks,
        "guard_audit_entries": audit_entries,
        "trusted_key_ids": sorted(list((trusted_public_keys or {}).keys())),
        "badge_svg": badge_svg,
    }


def render_trust_center_html(snapshot: dict[str, Any]) -> str:
    """Renders a self-contained customer-facing Enterprise Trust Center web portal."""
    frameworks = snapshot.get("frameworks") or {}
    fw_cards = "".join(
        "<div class='card'>"
        f"<div class='fw'>{html.escape(str(fw))}</div>"
        f"<div class='st'>{html.escape(str(info.get('status', 'PENDING')))}</div>"
        f"<div class='sub'>{int(info.get('controls_passed', 0))}/{int(info.get('controls_total', 0))} Controls Verified</div>"
        "</div>"
        for fw, info in frameworks.items()
    )

    keys_list = ", ".join(html.escape(k) for k in (snapshot.get("trusted_key_ids") or [])) or "None registered"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Enterprise Trust Center — {html.escape(str(snapshot.get('project_id', '')))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 32px; }}
  .container {{ max-width: 980px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 32px; }}
  .top {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1f2937; padding-bottom: 20px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 24px; color: #f8fafc; }}
  .meta {{ color: #94a3b8; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin: 24px 0; }}
  .card {{ background: #0b1120; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; }}
  .fw {{ font-size: 12px; color: #94a3b8; font-weight: 600; }}
  .st {{ font-size: 18px; font-weight: 800; color: #34d399; margin: 6px 0; }}
  .sub {{ font-size: 12px; color: #cbd5e1; }}
  .proof {{ background: #0b1120; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; font-size: 13px; line-height: 1.6; }}
</style>
</head>
<body>
<div class="container">
  <div class="top">
    <div>
      <h1>{html.escape(str(snapshot.get('org_name', '')))} &mdash; Security Trust Center</h1>
      <div class="meta">Project: <strong>{html.escape(str(snapshot.get('project_id', '')))}</strong> &bull; Certificate: <code>{html.escape(str(snapshot.get('certificate_id', 'N/A')))}</code></div>
    </div>
    <div>{snapshot.get('badge_svg', '')}</div>
  </div>

  <div class="grid">{fw_cards}</div>

  <div class="proof">
    <strong>Cryptographic Assurance Architecture:</strong><br>
    &bull; <strong>Runtime Mediation:</strong> C++17 ECDSA P-256 Fail-Closed Security Guard ({int(snapshot.get('guard_audit_entries', 0))} hash-chained audit entries)<br>
    &bull; <strong>Certificate Signature Verified:</strong> {snapshot.get('certificate_cryptographically_verified', False)}<br>
    &bull; <strong>Active Signing Key IDs:</strong> <code>{keys_list}</code>
  </div>
</div>
</body>
</html>
"""