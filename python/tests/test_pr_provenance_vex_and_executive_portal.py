from __future__ import annotations

import copy
import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.remediation.pr_bot import verify_pr_patch_attestation


def test_phase25_pr_provenance_intoto_openvex_and_executive_portal(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p25_signer.pem"
    trusted_json = tmp_path / "p25_trusted.json"
    audit_log = tmp_path / "p25_audit.jsonl"
    ops_log = tmp_path / "p25_ops.jsonl"
    db_path = tmp_path / "p25_campaigns.sqlite3"
    att_out = tmp_path / "pr_attestation_bundle.json"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "c" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    # 1. Generate ECDSA P-256 signing keypair
    assert cli_main([
        "keygen",
        "--key-id", "pr-provenance-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    orig_file = tmp_path / "orig_config.py"
    patched_file = tmp_path / "patched_config.py"
    findings_file = tmp_path / "findings.json"

    orig_file.write_text("import yaml\ndef load(s):\n    return yaml.load(s)\n", encoding="utf-8")
    patched_file.write_text("import yaml\ndef load(s):\n    return yaml.safe_load(s)\n", encoding="utf-8")
    findings_file.write_text(
        json.dumps([
            {
                "rule_id": "PY-UNSAFE-YAML-LOAD",
                "cwe_id": "CWE-502",
                "line": 3,
                "message": "yaml.load() without SafeLoader replaced with yaml.safe_load().",
            }
        ]),
        encoding="utf-8",
    )

    # 2. Issue signed in-toto v1 PR Patch Provenance + OpenVEX + PR Review payload via CLI
    assert cli_main([
        "attest-pr-fix",
        "--repo", "finscale/payments-api",
        "--pr-number", "108",
        "--head-sha", "abc123def4567890",
        "--repo-file-path", "src/config.py",
        "--original-file", str(orig_file),
        "--patched-file", str(patched_file),
        "--findings-json", str(findings_file),
        "--key-id", "pr-provenance-01",
        "--private-key", str(priv_pem),
        "--guard-audit-hash", "c" * 64,
        "--out", str(att_out),
    ]) == 0
    capsys.readouterr()

    bundle = json.loads(att_out.read_text(encoding="utf-8"))
    assert bundle["provenance_envelope"]["statement"]["_type"] == "https://in-toto.io/Statement/v1"
    assert bundle["openvex"]["statements"][0]["status"] == "fixed"
    assert bundle["github_pr_review"]["event"] == "APPROVE"
    assert "yaml.safe_load" in bundle["github_pr_review"]["unified_diff"]

    # 3. Verify genuine attestation passes and tampered statement fails closed
    assert cli_main([
        "verify-pr-attestation",
        "--attestation-file", str(att_out),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    tampered_env = copy.deepcopy(bundle["provenance_envelope"])
    tampered_env["statement"]["predicate"]["remediated_count"] = 99
    tamper_res = verify_pr_patch_attestation(tampered_env, trusted_keys)
    assert tamper_res.valid is False

    # 4. Test FastAPI PR Attestation + Executive Security Posture & ROI Portal
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        # Seed a SaaS tenant & completed job with 1 verified fix
        t_res = client.post(
            "/api/v1/saas/tenants",
            json={"org_name": "FinScale Technologies", "owner_email": "sec@finscale.local", "plan_tier": "STARTUP_SHIELD"},
        )
        api_key = t_res.json()["api_key"]
        client.post(
            "/api/v1/saas/repos",
            headers={"X-CRS-Tenant-Key": api_key},
            json={"repo_full_name": "finscale/payments-api"},
        )
        ws = tmp_path / "exec_ws"
        ws.mkdir()
        (ws / "loader.py").write_text("import yaml\ndef f(x):\n    return yaml.load(x)\n", encoding="utf-8")
        client.post(
            "/api/v1/saas/jobs",
            headers={"X-CRS-Tenant-Key": api_key},
            json={"repo_full_name": "finscale/payments-api", "workspace_dir": ws.as_posix(), "drain_worker": True},
        )

        # Verify PR attestation over REST
        ver_res = client.post(
            "/api/v1/remediation/pr-attestation/verify",
            json={"provenance_envelope": bundle["provenance_envelope"]},
        )
        assert ver_res.status_code == 200
        assert ver_res.json()["valid"] is True

        # Check Executive Summary JSON & HTML Portal
        sum_res = client.get("/api/v1/executive/summary")
        assert sum_res.status_code == 200
        summary = sum_res.json()
        assert summary["fleet_metrics"]["verified_fixes_shipped"] == 1
        assert summary["economics_inr"]["total_billed_inr"] == 199
        assert summary["economics_inr"]["net_roi_savings_inr"] > 0

        portal_res = client.get("/api/v1/executive/portal.html")
        assert portal_res.status_code == 200
        assert "text/html" in portal_res.headers["content-type"]
        assert "CRS-Forge Executive Security Posture &amp; ROI Portal" in portal_res.text
        assert "FinScale Technologies" in portal_res.text