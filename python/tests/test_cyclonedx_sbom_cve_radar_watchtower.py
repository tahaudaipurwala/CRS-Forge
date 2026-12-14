from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.sbom.cyclonedx_sbom import verify_signed_cyclonedx_sbom


def test_phase26_signed_cyclonedx_sbom_cve_radar_and_watchtower(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p26_sbom_signer.pem"
    trusted_json = tmp_path / "p26_trusted.json"
    audit_log = tmp_path / "p26_audit.jsonl"
    ops_log = tmp_path / "p26_ops.jsonl"
    db_path = tmp_path / "p26.sqlite3"
    sbom_out = tmp_path / "finscale_sbom.cdx.json"
    vex_file = tmp_path / "finscale_openvex.json"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "d" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    # 1. Generate ECDSA P-256 keypair
    assert cli_main([
        "keygen",
        "--key-id", "sbom-authority-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 2. Build a polyglot workspace with Python + Node manifests
    ws = tmp_path / "repo_payments"
    ws.mkdir()
    (ws / "requirements.txt").write_text("fastapi==0.115.0\nrequests==2.25.0\n", encoding="utf-8")
    (ws / "package.json").write_text(
        json.dumps({"name": "payments-ui", "dependencies": {"lodash": "^4.17.15"}}),
        encoding="utf-8",
    )

    # 3. Generate & cryptographically verify CycloneDX v1.5 SBOM via CLI
    assert cli_main([
        "generate-sbom",
        "--workspace-dir", str(ws),
        "--project-id", "finscale-payments",
        "--repo", "finscale/payments",
        "--key-id", "sbom-authority-01",
        "--private-key", str(priv_pem),
        "--out", str(sbom_out),
    ]) == 0
    capsys.readouterr()

    sbom_doc = json.loads(sbom_out.read_text(encoding="utf-8"))
    assert sbom_doc["bom"]["bomFormat"] == "CycloneDX"
    assert sbom_doc["bom"]["specVersion"] == "1.5"
    assert len(sbom_doc["bom"]["components"]) == 3

    assert cli_main([
        "verify-sbom",
        "--sbom-file", str(sbom_out),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # Tampering fails closed
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    tampered = copy.deepcopy(sbom_doc)
    tampered["bom"]["components"][0]["version"] = "9.9.9"
    assert verify_signed_cyclonedx_sbom(tampered, trusted_keys).valid is False

    # 4. Zero-Day CVE Blast-Radius Radar detects EXPOSED status before OpenVEX mitigation
    rc_exposed = cli_main([
        "cve-radar",
        "--sbom-files", str(sbom_out),
        "--cve-id", "CVE-2023-32681",
        "--ecosystem", "pypi",
        "--package", "requests",
        "--fixed-version", "2.31.0",
        "--trusted-keys", str(trusted_json),
    ])
    assert rc_exposed == 1
    radar_exposed = json.loads(capsys.readouterr().out)
    assert radar_exposed["fleet_blast_radius"]["exposed_repositories"] == 1
    assert radar_exposed["repositories"][0]["status"] == "EXPOSED"

    # Supplying an OpenVEX "fixed" advisory transitions the repository to MITIGATED_BY_OPENVEX
    vex_file.write_text(
        json.dumps({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": {"@id": "CVE-2023-32681"},
                    "status": "fixed",
                }
            ],
        }),
        encoding="utf-8",
    )
    rc_mitigated = cli_main([
        "cve-radar",
        "--sbom-files", str(sbom_out),
        "--cve-id", "CVE-2023-32681",
        "--ecosystem", "pypi",
        "--package", "requests",
        "--fixed-version", "2.31.0",
        "--trusted-keys", str(trusted_json),
        "--openvex-files", str(vex_file),
    ])
    assert rc_mitigated == 0
    radar_mitigated = json.loads(capsys.readouterr().out)
    assert radar_mitigated["fleet_blast_radius"]["exposed_repositories"] == 0
    assert radar_mitigated["fleet_blast_radius"]["mitigated_by_openvex"] == 1
    assert radar_mitigated["repositories"][0]["status"] == "MITIGATED_BY_OPENVEX"

    # 5. FastAPI SBOM, CVE Radar & Continuous Watchtower endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        gen_res = client.post(
            "/api/v1/sbom/generate",
            json={
                "workspace_dir": ws.as_posix(),
                "project_id": "finscale-payments",
                "repo_full_name": "finscale/payments",
                "key_id": "sbom-authority-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert gen_res.status_code == 200
        api_sbom = gen_res.json()

        ver_res = client.post("/api/v1/sbom/verify", json={"sbom_envelope": api_sbom})
        assert ver_res.status_code == 200
        assert ver_res.json()["valid"] is True

        radar_res = client.post(
            "/api/v1/sbom/cve-radar",
            json={
                "sbom_envelopes": [api_sbom],
                "cve_id": "CVE-2021-23337",
                "ecosystem": "npm",
                "package_name": "lodash",
                "fixed_version": "4.17.21",
            },
        )
        assert radar_res.status_code == 200
        radar_body = radar_res.json()
        assert radar_body["fleet_blast_radius"]["exposed_repositories"] == 1

        wt_res = client.post(
            "/api/v1/watchtower/evaluate",
            json={"radar_reports": [radar_body], "expiry_warning_days": 14},
        )
        assert wt_res.status_code == 200
        wt_body = wt_res.json()
        assert wt_body["watchtower_status"] == "CRITICAL_ALERT"
        assert wt_body["audit_chain_intact"] is True
        assert any(a["code"] == "ZERO_DAY_FLEET_EXPOSURE" for a in wt_body["alerts"])