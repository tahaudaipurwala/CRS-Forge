from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.saas.github_webhook import compute_github_signature


def test_phase22_multitenant_saas_async_queue_github_webhooks_and_pay_only_when_fixed(
    tmp_path: Path,
) -> None:
    audit_log = tmp_path / "p22_audit.jsonl"
    ops_log = tmp_path / "p22_ops.jsonl"
    db_path = tmp_path / "p22_campaigns.sqlite3"

    clean_ws = tmp_path / "clean_repo"
    clean_ws.mkdir()
    (clean_ws / "safe.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    vuln_ws = tmp_path / "vuln_repo"
    vuln_ws.mkdir()
    (vuln_ws / "loader.py").write_text(
        "import yaml\n\ndef parse_cfg(raw: str):\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={},
        campaign_db_path=db_path,
    )

    with TestClient(app) as client:
        # 1. Provision FREE tenant & verify 3-repo plan quota enforcement
        free_res = client.post(
            "/api/v1/saas/tenants",
            json={
                "org_name": "IndieBuilder",
                "owner_email": "indie@example.local",
                "plan_tier": "FREE",
            },
        )
        assert free_res.status_code == 200
        free_key = free_res.json()["api_key"]
        assert free_key.startswith("crsf_live_")

        for idx in range(3):
            r = client.post(
                "/api/v1/saas/repos",
                headers={"X-CRS-Tenant-Key": free_key},
                json={"repo_full_name": f"indie/repo-{idx}"},
            )
            assert r.status_code == 200

        # 4th repo on FREE plan must fail with HTTP 402 Payment Required
        r_over = client.post(
            "/api/v1/saas/repos",
            headers={"X-CRS-Tenant-Key": free_key},
            json={"repo_full_name": "indie/repo-4"},
        )
        assert r_over.status_code == 402

        # 2. Provision STARTUP_SHIELD tenant with Pay-Only-When-Fixed metering
        startup_res = client.post(
            "/api/v1/saas/tenants",
            json={
                "org_name": "FinScale Technologies",
                "owner_email": "cto@finscale.local",
                "plan_tier": "STARTUP_SHIELD",
            },
        )
        assert startup_res.status_code == 200
        startup_key = startup_res.json()["api_key"]
        unit_price = startup_res.json()["unit_price_inr"]
        assert unit_price == 199

        webhook_secret = "whsec_finscale_998877"
        reg_clean = client.post(
            "/api/v1/saas/repos",
            headers={"X-CRS-Tenant-Key": startup_key},
            json={"repo_full_name": "finscale/core-clean", "webhook_secret": webhook_secret},
        )
        assert reg_clean.status_code == 200

        reg_vuln = client.post(
            "/api/v1/saas/repos",
            headers={"X-CRS-Tenant-Key": startup_key},
            json={"repo_full_name": "finscale/payments-api", "webhook_secret": webhook_secret},
        )
        assert reg_vuln.status_code == 200

        # 3. Cross-tenant isolation check: FREE tenant cannot register or query STARTUP repo/jobs
        cross_res = client.post(
            "/api/v1/saas/jobs",
            headers={"X-CRS-Tenant-Key": free_key},
            json={"repo_full_name": "finscale/payments-api", "workspace_dir": vuln_ws.as_posix()},
        )
        assert cross_res.status_code == 401

        # 4. Clean repo scan -> 0 verified fixes -> INR 0 billed (SCAN_FREE)
        clean_job_res = client.post(
            "/api/v1/saas/jobs",
            headers={"X-CRS-Tenant-Key": startup_key},
            json={
                "repo_full_name": "finscale/core-clean",
                "workspace_dir": clean_ws.as_posix(),
                "drain_worker": True,
            },
        )
        assert clean_job_res.status_code == 200
        clean_job = clean_job_res.json()
        assert clean_job["status"] == "COMPLETED"
        assert clean_job["verified_fixes_count"] == 0
        assert clean_job["billable_units"] == 0

        # 5. GitHub PR Webhook with invalid HMAC signature -> fail-closed HTTP 401
        pr_payload = json.dumps({
            "action": "opened",
            "repository": {"full_name": "finscale/payments-api"},
            "pull_request": {"number": 42, "head": {"sha": "deadbeef1234"}},
        }).encode("utf-8")

        bad_wh = client.post(
            "/api/v1/webhooks/github",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": "sha256=0000bad",
                "X-CRS-Workspace-Dir": vuln_ws.as_posix(),
            },
            content=pr_payload,
        )
        assert bad_wh.status_code == 401

        # 6. GitHub PR Webhook with valid HMAC-SHA256 signature -> enqueues async job
        valid_sig = compute_github_signature(pr_payload, webhook_secret)
        good_wh = client.post(
            "/api/v1/webhooks/github",
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": valid_sig,
                "X-CRS-Workspace-Dir": vuln_ws.as_posix(),
            },
            content=pr_payload,
        )
        assert good_wh.status_code == 200
        wh_doc = good_wh.json()
        assert wh_doc["accepted"] is True
        assert wh_doc["job"]["status"] == "QUEUED"
        assert wh_doc["job"]["pr_number"] == 42

        # Run second job with drain_worker=True to process the queued webhook job + new job
        vuln_job_res = client.post(
            "/api/v1/saas/jobs",
            headers={"X-CRS-Tenant-Key": startup_key},
            json={
                "repo_full_name": "finscale/payments-api",
                "workspace_dir": vuln_ws.as_posix(),
                "drain_worker": True,
            },
        )
        assert vuln_job_res.status_code == 200
        vuln_job = vuln_job_res.json()
        assert vuln_job["status"] == "COMPLETED"
        assert vuln_job["verified_fixes_count"] == 1
        assert vuln_job["billable_units"] == 1
        # Second scan hit the SHA-256 diff cache (100% cache hit)
        assert vuln_job["result"]["cache_stats"]["cache_hits"] == 1

        # 7. Verify Pay-Only-When-Fixed billing summary (1 free scan + 2 verified fixes = 2 * 199 = 398 INR)
        bill_res = client.get(
            "/api/v1/saas/billing",
            headers={"X-CRS-Tenant-Key": startup_key},
        )
        assert bill_res.status_code == 200
        bill = bill_res.json()
        assert bill["billing_model"] == "PAY_ONLY_WHEN_FIXED"
        assert bill["free_scans_count"] == 1
        assert bill["total_verified_fixes"] == 2
        assert bill["total_amount_inr"] == 2 * unit_price