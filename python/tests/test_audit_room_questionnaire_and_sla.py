from __future__ import annotations

import json
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.trust_center.audit_room import verify_auditor_data_room
from crs_forge.trust_center.questionnaire_responder import verify_security_questionnaire_response


def test_phase28_questionnaire_responder_auditor_data_room_and_trust_sla(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p28_authority.pem"
    trusted_json = tmp_path / "p28_trusted.json"
    audit_log = tmp_path / "p28_audit.jsonl"
    ops_log = tmp_path / "p28_ops.jsonl"
    db_path = tmp_path / "p28.sqlite3"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "a" * 64, "decision": "ALLOW"}) + "\n"
        + json.dumps({"seq": 2, "prev_hash": "a" * 64, "entry_hash": "b" * 64, "decision": "DENY"}) + "\n",
        encoding="utf-8",
    )

    # 1. Generate keypair, certificate, and sealed Evidence Vault
    assert cli_main([
        "keygen",
        "--key-id", "audit-room-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    cert_file = tmp_path / "compliance_cert.json"
    assert cli_main([
        "issue-certificate",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--key-id", "audit-room-01",
        "--private-key", str(priv_pem),
        "--audit-log", str(audit_log),
        "--out", str(cert_file),
    ]) == 0
    capsys.readouterr()

    vault_file = tmp_path / "evidence_vault.json"
    assert cli_main([
        "seal-evidence-vault",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--artifacts", str(audit_log), str(cert_file),
        "--key-id", "audit-room-01",
        "--private-key", str(priv_pem),
        "--out", str(vault_file),
    ]) == 0
    capsys.readouterr()

    # 2. Answer Enterprise Security Questionnaire via CLI and verify signature
    q_out = tmp_path / "questionnaire_signed.json"
    assert cli_main([
        "answer-questionnaire",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--vault-file", str(vault_file),
        "--certificate-file", str(cert_file),
        "--audit-log", str(audit_log),
        "--key-id", "audit-room-01",
        "--private-key", str(priv_pem),
        "--out", str(q_out),
    ]) == 0
    capsys.readouterr()

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    q_doc = json.loads(q_out.read_text(encoding="utf-8"))
    q_ver = verify_security_questionnaire_response(q_doc, trusted_keys)
    assert q_ver.valid is True
    assert q_ver.questions_answered == 5
    assert all(r["status"] == "IMPLEMENTED_AND_VERIFIED" for r in q_doc["questionnaire_pack"]["responses"])

    # 3. Export & verify Signed Auditor Data Room ZIP via CLI
    room_zip = tmp_path / "finscale_auditor_room.zip"
    assert cli_main([
        "export-audit-room",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--auditor-name", "Deloitte India SOC2 & DPDP Review",
        "--vault-file", str(vault_file),
        "--certificate-file", str(cert_file),
        "--questionnaire-file", str(q_out),
        "--key-id", "audit-room-01",
        "--private-key", str(priv_pem),
        "--out-zip", str(room_zip),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-audit-room",
        "--zip-file", str(room_zip),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # Tampering with an archived file inside the ZIP must fail closed
    tampered_zip = tmp_path / "tampered_room.zip"
    with zipfile.ZipFile(room_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "compliance/compliance_certificate.json":
                data = data + b"\n "
            zout.writestr(item, data)

    tamper_room_res = verify_auditor_data_room(tampered_zip, trusted_keys)
    assert tamper_room_res.valid is False
    assert "compliance/compliance_certificate.json (sha256_mismatch)" in tamper_room_res.mismatched_files

    # 4. Continuous Trust SLA check via CLI
    assert cli_main([
        "check-trust-sla",
        "--project-id", "finscale-core",
        "--certificate-file", str(cert_file),
        "--vault-file", str(vault_file),
        "--audit-log", str(audit_log),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 5. FastAPI Phase 28 endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    vault_doc = json.loads(vault_file.read_text(encoding="utf-8"))
    cert_doc = json.loads(cert_file.read_text(encoding="utf-8"))

    with TestClient(app) as client:
        api_q = client.post(
            "/api/v1/trust-center/questionnaire/answer",
            json={
                "org_name": "FinScale Technologies Pvt Ltd",
                "project_id": "finscale-core",
                "vault_envelope": vault_doc,
                "certificate_envelope": cert_doc,
                "key_id": "audit-room-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert api_q.status_code == 200
        assert api_q.json()["questionnaire_pack"]["questions_total"] == 5

        api_room_zip = tmp_path / "api_room.zip"
        api_exp = client.post(
            "/api/v1/trust-center/audit-room/export",
            json={
                "org_name": "FinScale Technologies Pvt Ltd",
                "project_id": "finscale-core",
                "out_zip_path": str(api_room_zip),
                "vault_envelope": vault_doc,
                "certificate_envelope": cert_doc,
                "questionnaire_envelope": api_q.json(),
                "key_id": "audit-room-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert api_exp.status_code == 200

        api_ver = client.post(
            "/api/v1/trust-center/audit-room/verify",
            json={"zip_path": str(api_room_zip)},
        )
        assert api_ver.status_code == 200
        assert api_ver.json()["valid"] is True

        api_sla = client.post(
            "/api/v1/trust-center/sla/check",
            json={
                "project_id": "finscale-core",
                "certificate_envelope": cert_doc,
                "vault_envelope": vault_doc,
            },
        )
        assert api_sla.status_code == 200
        assert api_sla.json()["sla_compliant"] is True
        assert api_sla.json()["status"] == "HEALTHY"