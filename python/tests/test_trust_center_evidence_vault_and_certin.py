from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.trust_center.evidence_vault import verify_evidence_vault


def test_phase27_cryptographic_evidence_vault_certin_dossier_and_trust_center(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p27_authority.pem"
    trusted_json = tmp_path / "p27_trusted.json"
    audit_log = tmp_path / "p27_audit.jsonl"
    ops_log = tmp_path / "p27_ops.jsonl"
    db_path = tmp_path / "p27.sqlite3"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "e" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    # 1. Generate ECDSA P-256 keypair
    assert cli_main([
        "keygen",
        "--key-id", "trust-vault-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 2. Produce Compliance Certificate & SBOM artifacts to seal into the Evidence Vault
    cert_file = tmp_path / "compliance_cert.json"
    assert cli_main([
        "issue-certificate",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--key-id", "trust-vault-01",
        "--private-key", str(priv_pem),
        "--audit-log", str(audit_log),
        "--out", str(cert_file),
    ]) == 0
    capsys.readouterr()

    ws = tmp_path / "ws_core"
    ws.mkdir()
    (ws / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    sbom_file = tmp_path / "core_sbom.cdx.json"
    assert cli_main([
        "generate-sbom",
        "--workspace-dir", str(ws),
        "--project-id", "finscale-core",
        "--repo", "finscale/core",
        "--key-id", "trust-vault-01",
        "--private-key", str(priv_pem),
        "--out", str(sbom_file),
    ]) == 0
    capsys.readouterr()

    # 3. Seal & verify Evidence Vault via CLI
    vault_file = tmp_path / "evidence_vault.json"
    assert cli_main([
        "seal-evidence-vault",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--artifacts", str(audit_log), str(cert_file), str(sbom_file),
        "--key-id", "trust-vault-01",
        "--private-key", str(priv_pem),
        "--out", str(vault_file),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-evidence-vault",
        "--vault-file", str(vault_file),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # Mutating an artifact on disk must fail closed on SHA-256 verification
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    vault_doc = json.loads(vault_file.read_text(encoding="utf-8"))
    orig_sbom_bytes = sbom_file.read_bytes()
    sbom_file.write_bytes(orig_sbom_bytes + b"\n")
    tamper_res = verify_evidence_vault(vault_doc, trusted_keys)
    assert tamper_res.valid is False
    assert len(tamper_res.mismatched_artifacts) == 1
    sbom_file.write_bytes(orig_sbom_bytes)

    # 4. Generate CERT-In 6-Hour Incident & Remediation Dossier via CLI
    dossier_json = tmp_path / "certin_dossier.json"
    dossier_html = tmp_path / "certin_dossier.html"
    assert cli_main([
        "generate-certin-dossier",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--title", "Unsafe YAML Deserialization Remediated in API Gateway",
        "--detected-at", "2026-12-14T04:00:00Z",
        "--contained-at", "2026-12-14T04:02:00Z",
        "--remediated-at", "2026-12-14T04:15:00Z",
        "--assets", "finscale/core:src/config.py",
        "--guard-audit-hash", "e" * 64,
        "--attestation-id", "att_demo1234567890",
        "--key-id", "trust-vault-01",
        "--private-key", str(priv_pem),
        "--out", str(dossier_json),
        "--html-out", str(dossier_html),
    ]) == 0
    capsys.readouterr()

    d_doc = json.loads(dossier_json.read_text(encoding="utf-8"))
    assert d_doc["dossier"]["timeline_and_sla"]["cert_in_6_hour_sla_met"] is True
    assert d_doc["dossier"]["timeline_and_sla"]["time_to_remediate_minutes"] == 15
    assert "CERT-In 6-Hour" in dossier_html.read_text(encoding="utf-8")

    # 5. FastAPI Evidence Vault, CERT-In Dossier & Customer-Facing Trust Center Portal
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        # Issue a certificate through the API so the Trust Center picks it up
        client.post(
            "/api/v1/compliance/certificates/issue",
            json={
                "org_name": "FinScale Technologies Pvt Ltd",
                "project_id": "finscale-core",
                "key_id": "trust-vault-01",
                "private_key_path": str(priv_pem),
            },
        )

        v_res = client.post(
            "/api/v1/trust-center/evidence-vault/verify",
            json={"vault_envelope": vault_doc},
        )
        assert v_res.status_code == 200
        assert v_res.json()["valid"] is True

        tc_json = client.get("/api/v1/trust-center/finscale-core")
        assert tc_json.status_code == 200
        snap = tc_json.json()
        assert snap["certificate_cryptographically_verified"] is True
        assert snap["security_grade"] == "A+"

        tc_html = client.get("/api/v1/trust-center/finscale-core.html")
        assert tc_html.status_code == 200
        assert "text/html" in tc_html.headers["content-type"]
        assert "Security Trust Center" in tc_html.text
        assert "Verified Safe by CRS-Forge" in tc_html.text