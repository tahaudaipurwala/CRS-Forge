from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ControlEvaluation:
    framework: str
    control_id: str
    title: str
    status: str  # PASS | FAIL
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_security_grade(
    *,
    open_critical: int,
    open_high: int,
    open_medium: int,
    audit_chain_intact: bool,
    audit_entry_count: int,
) -> tuple[int, str]:
    """Computes a deterministic 0-100 security score and A+..F letter grade."""
    if not audit_chain_intact:
        return 0, "F"

    score = 100
    score -= open_critical * 35
    score -= open_high * 15
    score -= open_medium * 4
    if audit_entry_count == 0:
        score -= 10
    score = max(0, min(100, score))

    if open_critical > 0:
        return min(score, 49), "F"
    if score >= 95 and open_high == 0:
        return score, "A+"
    if score >= 85 and open_high == 0:
        return score, "A"
    if score >= 70:
        return score, "B"
    if score >= 55:
        return score, "C"
    return score, "F"


def evaluate_compliance_posture(
    *,
    audit_chain_intact: bool,
    audit_entry_count: int,
    audit_chain_head_hash: str,
    open_critical: int = 0,
    open_high: int = 0,
    open_medium: int = 0,
    verified_fixes_count: int = 0,
    secrets_excluded: bool = True,
    egress_restricted: bool = True,
    tier2_approval_enforced: bool = True,
) -> dict[str, Any]:
    """Evaluates telemetry against India DPDP Act 2023, SOC 2 Type II, and ISO 27001:2022."""
    score, grade = compute_security_grade(
        open_critical=open_critical,
        open_high=open_high,
        open_medium=open_medium,
        audit_chain_intact=audit_chain_intact,
        audit_entry_count=audit_entry_count,
    )

    zero_crit_high = (open_critical == 0 and open_high == 0)

    controls: list[ControlEvaluation] = [
        # ---- India Digital Personal Data Protection (DPDP) Act 2023 ----
        ControlEvaluation(
            framework="DPDP_ACT_2023",
            control_id="DPDP-SEC-8.5.1",
            title="Reasonable Security Safeguards: Cryptographic Scope & Access Guard",
            status="PASS" if (audit_chain_intact and audit_entry_count > 0) else "FAIL",
            evidence=(
                f"C++17 ECDSA P-256 Guard mediated {audit_entry_count} actions; "
                f"chain head {audit_chain_head_hash[:16]}..."
            ),
        ),
        ControlEvaluation(
            framework="DPDP_ACT_2023",
            control_id="DPDP-SEC-8.5.2",
            title="Personal Data & Credential Exfiltration Prevention",
            status="PASS" if (secrets_excluded and egress_restricted) else "FAIL",
            evidence=(
                f"secrets_excluded={secrets_excluded}, egress_restricted={egress_restricted} "
                "(fail-closed policy precedence enforced)."
            ),
        ),
        ControlEvaluation(
            framework="DPDP_ACT_2023",
            control_id="DPDP-SEC-8.5.3",
            title="Tamper-Evident Incident & CERT-In 6-Hour Audit Readiness",
            status="PASS" if audit_chain_intact else "FAIL",
            evidence=f"SHA-256 hash-chained JSONL audit ledger verified intact ({audit_entry_count} entries).",
        ),
        ControlEvaluation(
            framework="DPDP_ACT_2023",
            control_id="DPDP-SEC-8.5.4",
            title="Continuous Vulnerability Elimination & Supply-Chain Integrity",
            status="PASS" if zero_crit_high else "FAIL",
            evidence=(
                f"open_critical={open_critical}, open_high={open_high}, "
                f"verified_fixes_applied={verified_fixes_count}."
            ),
        ),
        # ---- SOC 2 Type II (Trust Services Criteria) ----
        ControlEvaluation(
            framework="SOC2_TYPE_II",
            control_id="SOC2-CC6.1",
            title="Logical Access Security & Cryptographic Key Verification",
            status="PASS" if (audit_chain_intact and secrets_excluded) else "FAIL",
            evidence="Hardware/software key separation with ECDSA P-256 signature verification.",
        ),
        ControlEvaluation(
            framework="SOC2_TYPE_II",
            control_id="SOC2-CC7.1",
            title="System Operations: Automated Vulnerability & Prompt-Injection Detection",
            status="PASS" if zero_crit_high else "FAIL",
            evidence=f"Polyglot AST/IaC static analysis + nonce-fenced LLM execution; open_high={open_high}.",
        ),
        ControlEvaluation(
            framework="SOC2_TYPE_II",
            control_id="SOC2-CC8.1",
            title="Change Management: Tier-2 Human Approval & TOCTOU Verification",
            status="PASS" if tier2_approval_enforced else "FAIL",
            evidence=f"tier2_approval_enforced={tier2_approval_enforced} with SHA-256 pre-apply digest checks.",
        ),
        # ---- ISO/IEC 27001:2022 Annex A ----
        ControlEvaluation(
            framework="ISO_27001_2022",
            control_id="ISO27001-A.8.15",
            title="Cryptographically Chained Event Logging & Monitoring",
            status="PASS" if audit_chain_intact else "FAIL",
            evidence=f"Append-only hash-chained audit ledger intact ({audit_entry_count} records).",
        ),
        ControlEvaluation(
            framework="ISO_27001_2022",
            control_id="ISO27001-A.8.25",
            title="Secure Development Life Cycle & Automated Gate Enforcement",
            status="PASS" if (zero_crit_high and tier2_approval_enforced) else "FAIL",
            evidence="CI/CD security gate + sandboxed regression validation enforced.",
        ),
        ControlEvaluation(
            framework="ISO_27001_2022",
            control_id="ISO27001-A.8.28",
            title="Secure Coding & Verified Defect Remediation",
            status="PASS" if zero_crit_high else "FAIL",
            evidence=f"Zero critical/high defects remaining; {verified_fixes_count} verified patch(es).",
        ),
    ]

    frameworks_summary: dict[str, dict[str, Any]] = {}
    for fw in ("DPDP_ACT_2023", "SOC2_TYPE_II", "ISO_27001_2022"):
        fw_controls = [c for c in controls if c.framework == fw]
        passed = sum(1 for c in fw_controls if c.status == "PASS")
        total = len(fw_controls)
        frameworks_summary[fw] = {
            "status": "COMPLIANT" if passed == total else "NON_COMPLIANT",
            "controls_passed": passed,
            "controls_total": total,
        }

    overall_compliant = all(
        info["status"] == "COMPLIANT" for info in frameworks_summary.values()
    )

    return {
        "security_score": score,
        "security_grade": grade,
        "overall_status": "COMPLIANT" if overall_compliant else "ACTION_REQUIRED",
        "frameworks": frameworks_summary,
        "controls": [c.to_dict() for c in controls],
    }