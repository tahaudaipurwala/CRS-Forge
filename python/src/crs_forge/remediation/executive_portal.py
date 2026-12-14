from __future__ import annotations

import html
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def compute_executive_posture_summary(
    *,
    saas_db_path: str | Path | None = None,
    certificates_dir: str | Path | None = None,
    audit_log_path: str | Path | None = None,
    manual_triage_hours_per_fix: float = 3.5,
    engineer_hourly_rate_inr: int = 2500,
) -> dict[str, Any]:
    """Aggregates multi-tenant SaaS jobs, verified fixes, ROI savings, and issued certificates."""
    tenants_count = 0
    repos_count = 0
    completed_jobs = 0
    total_findings = 0
    total_verified_fixes = 0
    total_billed_inr = 0
    tenant_rows: list[dict[str, Any]] = []

    if saas_db_path is not None and Path(saas_db_path).is_file():
        conn = sqlite3.connect(str(saas_db_path))
        conn.row_factory = sqlite3.Row
        try:
            t_list = conn.execute("SELECT * FROM tenants ORDER BY created_at_utc ASC").fetchall()
            tenants_count = len(t_list)
            r_cnt = conn.execute("SELECT COUNT(*) AS c FROM tenant_repos").fetchone()
            repos_count = int(r_cnt["c"]) if r_cnt else 0

            for t in t_list:
                tid = t["tenant_id"]
                j_stats = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS jobs_cnt,
                        COALESCE(SUM(findings_count), 0) AS f_cnt,
                        COALESCE(SUM(verified_fixes_count), 0) AS fix_cnt
                    FROM async_jobs
                    WHERE tenant_id = ? AND status = 'COMPLETED'
                    """,
                    (tid,),
                ).fetchone()
                b_stats = conn.execute(
                    "SELECT COALESCE(SUM(amount_inr), 0) AS amt FROM billing_ledger WHERE tenant_id = ?",
                    (tid,),
                ).fetchone()

                j_c = int(j_stats["jobs_cnt"]) if j_stats else 0
                f_c = int(j_stats["f_cnt"]) if j_stats else 0
                fix_c = int(j_stats["fix_cnt"]) if j_stats else 0
                amt = int(b_stats["amt"]) if b_stats else 0

                completed_jobs += j_c
                total_findings += f_c
                total_verified_fixes += fix_c
                total_billed_inr += amt

                tenant_rows.append(
                    {
                        "tenant_id": tid,
                        "org_name": t["org_name"],
                        "plan_tier": t["plan_tier"],
                        "completed_jobs": j_c,
                        "findings_detected": f_c,
                        "verified_fixes": fix_c,
                        "billed_inr": amt,
                    }
                )
        finally:
            conn.close()

    certificates: list[dict[str, Any]] = []
    if certificates_dir is not None and Path(certificates_dir).is_dir():
        for cfile in sorted(Path(certificates_dir).glob("*.json")):
            try:
                doc = json.loads(cfile.read_text(encoding="utf-8"))
                payload = doc.get("payload") or {}
                posture = payload.get("posture") or {}
                certificates.append(
                    {
                        "certificate_id": payload.get("certificate_id", cfile.stem),
                        "org_name": payload.get("org_name", ""),
                        "project_id": payload.get("project_id", ""),
                        "security_grade": posture.get("security_grade", "N/A"),
                        "security_score": posture.get("security_score", 0),
                        "overall_status": posture.get("overall_status", "UNKNOWN"),
                        "expires_at_utc": payload.get("expires_at_utc", ""),
                    }
                )
            except Exception:
                continue

    audit_entries = 0
    if audit_log_path is not None and Path(audit_log_path).is_file():
        lines = [
            ln
            for ln in Path(audit_log_path).read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        audit_entries = len(lines)

    hours_saved = round(total_verified_fixes * manual_triage_hours_per_fix, 2)
    gross_value_saved_inr = int(round(hours_saved * engineer_hourly_rate_inr))
    net_roi_savings_inr = max(0, gross_value_saved_inr - total_billed_inr)

    return {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fleet_metrics": {
            "active_tenants": tenants_count,
            "protected_repositories": repos_count,
            "completed_pr_scans": completed_jobs,
            "vulnerabilities_detected": total_findings,
            "verified_fixes_shipped": total_verified_fixes,
            "guard_audit_records": audit_entries,
            "issued_compliance_certificates": len(certificates),
        },
        "economics_inr": {
            "billing_model": "PAY_ONLY_WHEN_FIXED",
            "total_billed_inr": total_billed_inr,
            "engineering_hours_saved": hours_saved,
            "gross_value_saved_inr": gross_value_saved_inr,
            "net_roi_savings_inr": net_roi_savings_inr,
            "currency": "INR",
        },
        "tenants": tenant_rows,
        "certificates": certificates,
    }


def render_executive_portal_html(summary: dict[str, Any]) -> str:
    """Renders a self-contained dark-mode Executive Security Posture & ROI Portal."""
    fleet = summary.get("fleet_metrics") or {}
    econ = summary.get("economics_inr") or {}
    tenants = summary.get("tenants") or []
    certs = summary.get("certificates") or []

    tenant_trs = "".join(
        "<tr>"
        f"<td><strong>{html.escape(str(t.get('org_name', '')))}</strong><br><code>{html.escape(str(t.get('tenant_id', '')))}</code></td>"
        f"<td>{html.escape(str(t.get('plan_tier', '')))}</td>"
        f"<td>{int(t.get('completed_jobs', 0))}</td>"
        f"<td>{int(t.get('findings_detected', 0))}</td>"
        f"<td><strong>{int(t.get('verified_fixes', 0))}</strong></td>"
        f"<td>₹{int(t.get('billed_inr', 0)):,}</td>"
        "</tr>"
        for t in tenants
    ) or "<tr><td colspan='6'>No multi-tenant SaaS organizations provisioned yet.</td></tr>"

    cert_trs = "".join(
        "<tr>"
        f"<td><code>{html.escape(str(c.get('certificate_id', '')))}</code></td>"
        f"<td>{html.escape(str(c.get('org_name', '')))}</td>"
        f"<td>{html.escape(str(c.get('project_id', '')))}</td>"
        f"<td><strong>{html.escape(str(c.get('security_grade', '')))}</strong> ({int(c.get('security_score', 0))}/100)</td>"
        f"<td>{html.escape(str(c.get('overall_status', '')))}</td>"
        f"<td>{html.escape(str(c.get('expires_at_utc', '')))}</td>"
        "</tr>"
        for c in certs
    ) or "<tr><td colspan='6'>No compliance certificates issued yet.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>CRS-Forge Executive Security Posture &amp; ROI Portal</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 32px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .hero {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; border-bottom: 1px solid #1e293b; padding-bottom: 18px; }}
  .hero h1 {{ margin: 0; font-size: 24px; color: #f8fafc; }}
  .hero .meta {{ color: #94a3b8; font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px; }}
  .kpi {{ background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px; }}
  .kpi .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 28px; font-weight: 800; color: #34d399; margin-top: 6px; }}
  .kpi .sub {{ font-size: 12px; color: #cbd5e1; margin-top: 4px; }}
  .panel {{ background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 20px; margin-bottom: 24px; }}
  .panel h2 {{ margin: 0 0 14px 0; font-size: 16px; color: #f1f5f9; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1f2937; }}
  th {{ color: #94a3b8; background: #0b1120; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>CRS-Forge Executive Security Posture &amp; ROI Portal</h1>
      <div class="meta">Cryptographic C++17 Guard FFI &bull; Pay-Only-When-Fixed SaaS Telemetry &bull; DPDP / SOC 2 / ISO 27001</div>
    </div>
    <div class="meta">Generated: {html.escape(str(summary.get('generated_at_utc', '')))}</div>
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="lbl">Verified Fixes Shipped</div>
      <div class="val">{int(fleet.get('verified_fixes_shipped', 0))}</div>
      <div class="sub">Out of {int(fleet.get('vulnerabilities_detected', 0))} detected</div>
    </div>
    <div class="kpi">
      <div class="lbl">Net Engineering ROI Saved</div>
      <div class="val">₹{int(econ.get('net_roi_savings_inr', 0)):,}</div>
      <div class="sub">{econ.get('engineering_hours_saved', 0)} eng hrs saved</div>
    </div>
    <div class="kpi">
      <div class="lbl">Pay-Only-When-Fixed Spend</div>
      <div class="val">₹{int(econ.get('total_billed_inr', 0)):,}</div>
      <div class="sub">₹0 charged for clean scans</div>
    </div>
    <div class="kpi">
      <div class="lbl">Deal-Closer Certificates</div>
      <div class="val">{int(fleet.get('issued_compliance_certificates', 0))}</div>
      <div class="sub">{int(fleet.get('guard_audit_records', 0))} signed audit entries</div>
    </div>
  </div>

  <div class="panel">
    <h2>Multi-Tenant Organizations &amp; Remediation Ledger</h2>
    <table>
      <thead><tr><th>Organization</th><th>Plan</th><th>Completed Scans</th><th>Findings</th><th>Verified Fixes</th><th>Billed (INR)</th></tr></thead>
      <tbody>{tenant_trs}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2>Issued DPDP / SOC 2 / ISO 27001 Compliance Certificates</h2>
    <table>
      <thead><tr><th>Certificate ID</th><th>Organization</th><th>Project</th><th>Grade</th><th>Status</th><th>Expires (UTC)</th></tr></thead>
      <tbody>{cert_trs}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""