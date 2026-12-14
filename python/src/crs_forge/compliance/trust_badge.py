from __future__ import annotations

import html
from typing import Any


def render_trust_badge_svg(
    certificate_doc: dict[str, Any],
    *,
    verified: bool = True,
) -> str:
    """Renders an embeddable shields-style SVG trust badge for READMEs and buyer portals."""
    payload = certificate_doc.get("payload") or {}
    sig = certificate_doc.get("signature") or {}
    posture = payload.get("posture") or {}

    cert_id = html.escape(str(payload.get("certificate_id", "unverified")))
    grade = html.escape(str(posture.get("security_grade", "F")))
    score = int(posture.get("security_score", 0))
    sig_prefix = html.escape(str(sig.get("signature_b64", ""))[:12])

    left_text = "Verified Safe by CRS-Forge" if verified else "CRS-Forge Verification Failed"
    right_text = f"Grade {grade} ({score}/100)" if verified else "UNVERIFIED"

    if not verified or grade == "F":
        right_color = "#dc2626"
    elif grade in {"A+", "A"}:
        right_color = "#059669"
    else:
        right_color = "#d97706"

    left_width = 186
    right_width = 128
    total_width = left_width + right_width
    left_center = left_width // 2
    right_center = left_width + (right_width // 2)

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="24" '
        f'role="img" aria-label="{left_text}: {right_text}" '
        f'data-cert-id="{cert_id}" data-grade="{grade}" data-score="{score}" '
        f'data-signature-prefix="{sig_prefix}">'
        f"<title>{left_text}: {right_text}</title>"
        f'<linearGradient id="s" x2="0" y2="100%">'
        f'<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        f'<stop offset="1" stop-opacity=".1"/>'
        f"</linearGradient>"
        f'<clipPath id="r"><rect width="{total_width}" height="24" rx="4" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{left_width}" height="24" fill="#1e293b"/>'
        f'<rect x="{left_width}" width="{right_width}" height="24" fill="{right_color}"/>'
        f'<rect width="{total_width}" height="24" fill="url(#s)"/>'
        f"</g>"
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        f'text-rendering="geometricPrecision" font-size="11">'
        f'<text x="{left_center}" y="16" fill="#010101" fill-opacity=".3">{left_text}</text>'
        f'<text x="{left_center}" y="15">{left_text}</text>'
        f'<text x="{right_center}" y="16" fill="#010101" fill-opacity=".3" font-weight="bold">{right_text}</text>'
        f'<text x="{right_center}" y="15" font-weight="bold">{right_text}</text>'
        f"</g>"
        f"</svg>"
    )