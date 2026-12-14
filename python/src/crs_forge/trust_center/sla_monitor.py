from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.compliance.certificate_issuer import verify_compliance_certificate
from crs_forge.trust_center.evidence_vault import verify_evidence_vault


def _parse_utc(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_trust_sla(
    *,
    project_id: str,
    certificate_envelope: dict[str, Any] | None = None,
    vault_envelope: dict[str, Any] | None = None,
    audit_log_path: str | Path | None = None,
    certin_dossiers: list[dict[str, Any]] | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    min_days_remaining: int = 14,
    base_dir: str | Path | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Evaluates continuous compliance SLA health, certificate expiry, vault drift, and audit chain integrity."""
    eval_dt = now_utc or datetime.now(timezone.utc)
    violations: list[dict[str, str]] = []
    checks_total = 0
    checks_passed = 0

    # 1. Compliance Certificate signature & expiry window
    if certificate_envelope is not None:
        checks_total += 1
        cert_ok = True
        if trusted_public_keys:
            c_res = verify_compliance_certificate(certificate_envelope, trusted_public_keys)
            if not c_res.valid:
                cert_ok = False
                violations.append(
                    {
                        "code": "CERTIFICATE_SIGNATURE_INVALID",
                        "severity": "CRITICAL",
                        "message": f"Compliance certificate verification failed: {c_res.reason}",
                    }
                )
        payload = certificate_envelope.get("payload") or {}
        expires_raw = str(payload.get("expires_at_utc") or payload.get("valid_until_utc") or "")
        if expires_raw:
            try:
                exp_dt = _parse_utc(expires_raw)
                days_left = (exp_dt - eval_dt).total_seconds() / 86400.0
                if days_left <= 0:
                    cert_ok = False
                    violations.append(
                        {
                            "code": "CERTIFICATE_EXPIRED",
                            "severity": "CRITICAL",
                            "message": f"Compliance certificate expired at {expires_raw}.",
                        }
                    )
                elif days_left < float(min_days_remaining):
                    cert_ok = False
                    violations.append(
                        {
                            "code": "CERTIFICATE_EXPIRING_SOON",
                            "severity": "HIGH",
                            "message": f"Compliance certificate expires in {int(days_left)} day(s) (< {min_days_remaining}d threshold).",
                        }
                    )
            except Exception:
                pass
        if cert_ok:
            checks_passed += 1

    # 2. Evidence Vault on-disk SHA-256 drift check
    if vault_envelope is not None and trusted_public_keys:
        checks_total += 1
        v_res = verify_evidence_vault(
            vault_envelope,
            trusted_public_keys,
            base_dir=base_dir,
            verify_files_on_disk=True,
        )
        if v_res.valid:
            checks_passed += 1
        else:
            violations.append(
                {
                    "code": "EVIDENCE_VAULT_DRIFT_DETECTED",
                    "severity": "CRITICAL",
                    "message": f"{v_res.reason} Mismatched: {', '.join(v_res.mismatched_artifacts)}",
                }
            )

    # 3. Hash-chained C++ Guard audit ledger continuity
    if audit_log_path is not None:
        checks_total += 1
        ap = Path(audit_log_path)
        if not ap.is_file():
            violations.append(
                {
                    "code": "AUDIT_LOG_MISSING",
                    "severity": "CRITICAL",
                    "message": f"Audit log file missing at {ap}.",
                }
            )
        else:
            lines = [ln.strip() for ln in ap.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            if not lines:
                violations.append(
                    {
                        "code": "AUDIT_LOG_EMPTY",
                        "severity": "HIGH",
                        "message": "Audit log file contains zero records.",
                    }
                )
            else:
                chain_ok = True
                prev_entry_hash: str | None = None
                for idx, raw_ln in enumerate(lines, start=1):
                    try:
                        rec = json.loads(raw_ln)
                    except Exception:
                        chain_ok = False
                        violations.append(
                            {
                                "code": "AUDIT_CHAIN_CORRUPT_JSON",
                                "severity": "CRITICAL",
                                "message": f"Malformed JSON record in audit log at line {idx}.",
                            }
                        )
                        break
                    cur_prev = rec.get("prev_hash")
                    cur_hash = rec.get("entry_hash") or rec.get("hash")
                    if prev_entry_hash is not None and cur_prev is not None and str(cur_prev) != prev_entry_hash:
                        chain_ok = False
                        violations.append(
                            {
                                "code": "AUDIT_CHAIN_BROKEN",
                                "severity": "CRITICAL",
                                "message": f"Hash chain discontinuity at audit record {idx}.",
                            }
                        )
                        break
                    if cur_hash:
                        prev_entry_hash = str(cur_hash)
                if chain_ok:
                    checks_passed += 1

    # 4. CERT-In 6-Hour Incident SLA compliance
    for d_env in certin_dossiers or []:
        checks_total += 1
        d_body = (d_env or {}).get("dossier") or {}
        tl = d_body.get("timeline_and_sla") or {}
        if bool(tl.get("cert_in_6_hour_sla_met", False)):
            checks_passed += 1
        else:
            violations.append(
                {
                    "code": "CERTIN_6HR_SLA_BREACHED",
                    "severity": "CRITICAL",
                    "message": (
                        f"Incident {d_body.get('dossier_id', 'unknown')} exceeded CERT-In 6-hour SLA "
                        f"({tl.get('time_to_remediate_minutes', 'N/A')} minutes)."
                    ),
                }
            )

    has_critical = any(v["severity"] == "CRITICAL" for v in violations)
    if not violations:
        status = "HEALTHY"
    elif has_critical:
        status = "BREACHED"
    else:
        status = "AT_RISK"

    return {
        "project_id": project_id,
        "checked_at_utc": eval_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sla_compliant": len(violations) == 0,
        "status": status,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "violations": violations,
    }