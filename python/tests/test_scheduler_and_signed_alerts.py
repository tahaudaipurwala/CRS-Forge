from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.automation.alert_dispatcher import (
    AlertEvent,
    AlertStateStore,
    SignedAlertDispatcher,
    verify_webhook_alert_signatures,
)
from crs_forge.automation.scheduler import ContinuousTrustScheduler
from crs_forge.cli.main import main as cli_main


def test_phase29_scheduler_and_dual_signed_alert_dispatcher(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p29_authority.pem"
    trusted_json = tmp_path / "p29_trusted.json"
    audit_log = tmp_path / "p29_audit.jsonl"
    ops_log = tmp_path / "p29_ops.jsonl"
    db_path = tmp_path / "p29.sqlite3"
    state_json = tmp_path / "alert_state.json"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "c" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "alert-signer-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))

    # 1. PagerDuty Events API v2 formatting, dual HMAC + ECDSA signing, retry backoff & cooldown
    received_calls: list[tuple[str, bytes, dict[str, str]]] = []
    attempt_counter = {"n": 0}

    def flaky_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, str]:
        attempt_counter["n"] += 1
        received_calls.append((url, body, headers))
        if attempt_counter["n"] < 3:
            return 503, '{"status":"temporary_unavailable"}'
        return 202, '{"status":"success","message":"Event processed"}'

    dispatcher = SignedAlertDispatcher(
        state_store=AlertStateStore(state_json),
        transport=flaky_transport,
        cooldown_seconds=3600,
        max_retries=4,
        backoff_base_seconds=0.001,
    )

    ev = AlertEvent(
        project_id="finscale-core",
        code="EVIDENCE_VAULT_DRIFT_DETECTED",
        severity="CRITICAL",
        title="Evidence Vault SHA-256 Drift",
        summary="Artifact core_sbom.cdx.json modified on disk outside approved change window.",
        dedup_key="vault-drift-finscale-core",
    )
    res1 = dispatcher.dispatch(
        ev,
        webhook_url="https://events.pagerduty.com/v2/enqueue",
        channel="pagerduty",
        routing_key="pd-routing-key-1234567890",
        hmac_secret="super-secret-hmac-key",
        key_id="alert-signer-01",
        private_key_path=priv_pem,
    )
    assert res1.delivered is True
    assert res1.attempts == 3
    assert res1.http_status == 202

    _, last_body, last_headers = received_calls[-1]
    pd_payload = json.loads(last_body.decode("utf-8"))
    assert pd_payload["event_action"] == "trigger"
    assert pd_payload["routing_key"] == "pd-routing-key-1234567890"
    assert pd_payload["dedup_key"] == "vault-drift-finscale-core"
    assert pd_payload["payload"]["severity"] == "critical"

    sig_ok, sig_msg = verify_webhook_alert_signatures(
        last_body,
        last_headers,
        hmac_secret="super-secret-hmac-key",
        trusted_public_keys=trusted_keys,
    )
    assert sig_ok is True, sig_msg

    # Tampered body must fail HMAC + ECDSA verification
    tamper_ok, _ = verify_webhook_alert_signatures(
        last_body + b" ",
        last_headers,
        hmac_secret="super-secret-hmac-key",
        trusted_public_keys=trusted_keys,
    )
    assert tamper_ok is False

    # Immediate duplicate dispatch must be suppressed by cooldown
    res2 = dispatcher.dispatch(
        ev,
        webhook_url="https://events.pagerduty.com/v2/enqueue",
        channel="pagerduty",
        routing_key="pd-routing-key-1234567890",
        hmac_secret="super-secret-hmac-key",
    )
    assert res2.delivered is False
    assert res2.suppressed_by_cooldown is True
    assert res2.attempts == 0

    # 2. Issue certificate & seal Evidence Vault, then simulate on-disk drift for ContinuousTrustScheduler
    cert_file = tmp_path / "compliance_cert.json"
    assert cli_main([
        "issue-certificate",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--key-id", "alert-signer-01",
        "--private-key", str(priv_pem),
        "--audit-log", str(audit_log),
        "--out", str(cert_file),
    ]) == 0
    capsys.readouterr()

    target_artifact = tmp_path / "sbom_snapshot.json"
    target_artifact.write_text('{"bomFormat":"CycloneDX","specVersion":"1.5"}\n', encoding="utf-8")

    vault_file = tmp_path / "evidence_vault.json"
    assert cli_main([
        "seal-evidence-vault",
        "--org-name", "FinScale Technologies Pvt Ltd",
        "--project-id", "finscale-core",
        "--artifacts", str(audit_log), str(target_artifact),
        "--key-id", "alert-signer-01",
        "--private-key", str(priv_pem),
        "--out", str(vault_file),
    ]) == 0
    capsys.readouterr()

    # Mutate sealed artifact on disk to trigger EVIDENCE_VAULT_DRIFT_DETECTED
    target_artifact.write_text('{"bomFormat":"CycloneDX","tampered":true}\n', encoding="utf-8")

    sched_state = tmp_path / "sched_state.json"
    sched_log = tmp_path / "scheduler_runs.jsonl"
    cert_doc = json.loads(cert_file.read_text(encoding="utf-8"))
    vault_doc = json.loads(vault_file.read_text(encoding="utf-8"))

    scheduler = ContinuousTrustScheduler(
        project_id="finscale-core",
        certificate_envelope=cert_doc,
        vault_envelope=vault_doc,
        audit_log_path=audit_log,
        trusted_public_keys=trusted_keys,
        dispatcher=SignedAlertDispatcher(
            state_store=AlertStateStore(sched_state),
            cooldown_seconds=3600,
        ),
        channel="slack",
        hmac_secret="slack-hmac-secret",
        key_id="alert-signer-01",
        private_key_path=priv_pem,
        dry_run=True,
        run_log_path=sched_log,
    )

    tick1 = scheduler.run_once()
    assert tick1["sla_compliant"] is False
    assert tick1["status"] == "BREACHED"
    assert tick1["alerts_dispatched"] == 1
    assert tick1["alert_results"][0]["payload"]["blocks"][0]["type"] == "header"

    # Second tick suppresses duplicate alert via cooldown
    tick2 = scheduler.run_once()
    assert tick2["alerts_dispatched"] == 0
    assert tick2["alerts_suppressed"] == 1

    # Background thread lifecycle smoke check
    scheduler.start(interval_seconds=0.05)
    time.sleep(0.08)
    scheduler.stop()
    assert scheduler.runs_completed >= 3

    # 3. CLI dispatch-alert & FastAPI Phase 29 endpoints
    assert cli_main([
        "dispatch-alert",
        "--project-id", "finscale-core",
        "--title", "CERT-In 6-Hour Countdown Alert",
        "--summary", "Incident containment verified; disclosure packet staged.",
        "--channel", "slack",
        "--hmac-secret", "cli-secret",
        "--dry-run",
    ]) == 0
    capsys.readouterr()

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        d_res = client.post(
            "/api/v1/automation/alerts/dispatch",
            json={
                "project_id": "finscale-core",
                "code": "MANUAL_AUDIT_PING",
                "severity": "INFO",
                "title": "Trust Monitor Heartbeat",
                "summary": "Scheduled verification ping.",
                "hmac_secret": "api-secret",
                "key_id": "alert-signer-01",
                "private_key_path": str(priv_pem),
                "dry_run": True,
            },
        )
        assert d_res.status_code == 200
        assert d_res.json()["delivered"] is True

        t_res = client.post(
            "/api/v1/automation/scheduler/tick",
            json={
                "project_id": "finscale-core",
                "certificate_envelope": cert_doc,
                "vault_envelope": vault_doc,
                "dry_run": True,
            },
        )
        assert t_res.status_code == 200
        assert t_res.json()["status"] == "BREACHED"

        h_res = client.get("/api/v1/automation/scheduler/history?limit=10")
        assert h_res.status_code == 200
        assert h_res.json()["count"] >= 1