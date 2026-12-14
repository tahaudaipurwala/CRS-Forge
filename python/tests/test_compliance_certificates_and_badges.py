from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.compliance.certificate_issuer import verify_compliance_certificate


def test_phase23_deal_closer_dpdp_soc2_certificates_and_live_trust_badges(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p23_issuer.pem"
    trusted_json = tmp_path / "p23_trusted.json"
    audit_log = tmp_path / "p23_audit.jsonl"
    ops_log = tmp_path / "p23_ops.jsonl"
    db_path = tmp_path / "p23.sqlite3"
    cert_out = tmp_path / "deal_closer_cert.json"
    html_out = tmp_path / "deal_closer_cert.html"
    badge_out = tmp_path / "trust_badge.svg"

    # Seed an intact hash-chained audit ledger
    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "a" * 64, "decision": "ALLOW"}) + "\n"
        + json.dumps({"seq": 2, "prev_hash": "a" * 64, "entry_hash": "b" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    # 1. Generate ECDSA P-256 issuer keypair
    assert cli_main([
        "keygen",
        "--key-id", "compliance-ca-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 2. Issue signed DPDP + SOC 2 + ISO 27001 Deal-Closer Certificate + HTML + SVG Badge via CLI
    assert cli_main([
        "issue-certificate",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-upi-core",
        "--key-id", "compliance-ca-01",
        "--private-key", str(priv_pem),
        "--audit-log", str(audit_log),
        "--open-critical", "0",
        "--open-high", "0",
        "--open-medium", "0",
        "--verified-fixes", "4",
        "--valid-days", "90",
        "--out", str(cert_out),
        "--html-out", str(html_out),
        "--badge-out", str(badge_out),
    ]) == 0
    capsys.readouterr()

    assert cert_out.is_file()
    assert html_out.is_file()
    assert badge_out.is_file()

    cert_doc = json.loads(cert_out.read_text(encoding="utf-8"))
    posture = cert_doc["payload"]["posture"]
    assert posture["security_grade"] == "A+"
    assert posture["security_score"] == 100
    assert posture["overall_status"] == "COMPLIANT"
    assert posture["frameworks"]["DPDP_ACT_2023"]["status"] == "COMPLIANT"
    assert posture["frameworks"]["SOC2_TYPE_II"]["status"] == "COMPLIANT"
    assert posture["frameworks"]["ISO_27001_2022"]["status"] == "COMPLIANT"

    html_text = html_out.read_text(encoding="utf-8")
    assert "FinScale Technologies Pvt Ltd" in html_text
    assert "DPDP-SEC-8.5.1" in html_text

    svg_text = badge_out.read_text(encoding="utf-8")
    assert "<svg" in svg_text
    assert "Verified Safe by CRS-Forge" in svg_text
    assert "Grade A+ (100/100)" in svg_text

    # 3. Cryptographic verification passes on genuine certificate and fails closed on tampering
    assert cli_main([
        "verify-certificate",
        "--certificate-file", str(cert_out),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    tampered = copy.deepcopy(cert_doc)
    tampered["payload"]["posture"]["security_score"] = 999
    tamper_res = verify_compliance_certificate(tampered, trusted_keys)
    assert tamper_res.valid is False
    assert "mismatch" in tamper_res.reason.lower() or "failed" in tamper_res.reason.lower()

    # 4. FastAPI Certificate Issue, Verify, HTML Report & Live SVG Trust Badge Endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        issue_res = client.post(
            "/api/v1/compliance/certificates/issue",
            json={
                "org_name": "FinScale Technologies Pvt Ltd",
                "project_id": "finscale-upi-core",
                "key_id": "compliance-ca-01",
                "private_key_path": str(priv_pem),
                "open_critical": 0,
                "open_high": 0,
                "verified_fixes_count": 4,
            },
        )
        assert issue_res.status_code == 200
        body = issue_res.json()
        issued_cert = body["certificate"]
        cert_id = issued_cert["payload"]["certificate_id"]

        verify_res = client.post(
            "/api/v1/compliance/certificates/verify",
            json={"certificate": issued_cert},
        )
        assert verify_res.status_code == 200
        assert verify_res.json()["valid"] is True

        html_res = client.get(body["report_html_url"])
        assert html_res.status_code == 200
        assert "text/html" in html_res.headers["content-type"]
        assert cert_id in html_res.text

        badge_res = client.get(body["badge_svg_url"])
        assert badge_res.status_code == 200
        assert "image/svg+xml" in badge_res.headers["content-type"]
        assert "Verified Safe by CRS-Forge" in badge_res.text