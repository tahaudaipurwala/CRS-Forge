from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.admission.gatekeeper import DeploymentAdmissionGatekeeper
from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.crypto.kms_signer import LocalPemSignerBackend
from crs_forge.crypto.transparency_log import TransparencyLog
from crs_forge.federation.trust_mesh import FederatedTrustMesh, MultiPartyQuorumEngine
from crs_forge.governance.command_center import (
    aggregate_command_center_posture,
    export_auditor_verification_kit,
    verify_offline_auditor_kit,
)


def test_phase35_command_center_and_portable_offline_auditor_kit(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p35_root.pem"
    trusted_json = tmp_path / "p35_trusted.json"
    audit_log = tmp_path / "audit.jsonl"
    ops_log = tmp_path / "ops.jsonl"
    db_path = tmp_path / "p35.sqlite3"
    tlog_path = tmp_path / "transparency_log.jsonl"
    mesh_path = tmp_path / "federated_mesh_state.json"
    adm_log = tmp_path / "admission_decisions.jsonl"

    assert cli_main([
        "keygen",
        "--key-id", "aud-kit-root-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    signer = LocalPemSignerBackend(key_id="aud-kit-root-01", private_key_path=priv_pem)

    # 1. Populate valid hash-chained C++17 Guard audit log (2 records)
    h1 = hashlib.sha256(b"guard-rec-1").hexdigest()
    h2 = hashlib.sha256(b"guard-rec-2").hexdigest()
    audit_log.write_text(
        "\n".join([
            json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": h1, "decision": "ALLOW"}),
            json.dumps({"seq": 2, "prev_hash": h1, "entry_hash": h2, "decision": "DENY"}),
        ]) + "\n",
        encoding="utf-8",
    )

    # 2. Populate RFC 6962 Transparency Log
    tlog = TransparencyLog(tlog_path)
    art_sha = hashlib.sha256(b"finscale-release-v3.5.0").hexdigest()
    anc = tlog.append_artifact(
        project_id="finscale-core",
        artifact_type="RELEASE_PROVENANCE",
        artifact_sha256=art_sha,
        artifact_id="release-3.5.0",
    )

    # 3. Populate Federated Trust Mesh & Admission Gatekeeper decision
    mesh = FederatedTrustMesh(mesh_path)
    mesh.register_peer(
        region_id="ap-south-1",
        origin="crs-forge.transparency.local",
        trusted_public_keys=trusted_keys,
    )
    cp_env = tlog.sign_checkpoint(origin="crs-forge.transparency.local", signer=signer)
    assert mesh.ingest_peer_checkpoint(region_id="ap-south-1", checkpoint_envelope=cp_env).accepted is True

    att_body = {"project_id": "finscale-core", "artifact_sha256": art_sha}
    att_canon = json.dumps(att_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    rel_att = {
        "attestation": att_body,
        "signature": {"key_id": "aud-kit-root-01", "signature_b64": signer.sign_base64(att_canon)},
    }
    gate = DeploymentAdmissionGatekeeper(
        trusted_public_keys=trusted_keys,
        decision_log_path=adm_log,
    )
    dec = gate.evaluate_deployment(
        project_id="finscale-core",
        workload_name="settlement-api",
        artifact_sha256=art_sha,
        release_attestation=rel_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anc["inclusion_proof"],
        transparency_entry=anc["entry"],
    )
    assert dec.allowed is True

    # 4. Create a 1-of-1 signed Quorum Governance proposal
    q_engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_keys)
    q_env = q_engine.create_proposal(
        project_id="finscale-core",
        action_type="POLICY_BASELINE_LOCK",
        target_digest=art_sha,
        required_quorum=1,
    )
    q_env = q_engine.cosign_proposal(
        envelope=q_env,
        approver_sub="okta|ciso-01",
        approver_role="security_approver",
        signer=signer,
    )

    # 5. Aggregate Command Center posture and export portable Offline Auditor Kit
    posture = aggregate_command_center_posture(
        project_id="finscale-core",
        audit_log_path=audit_log,
        trusted_public_keys=trusted_keys,
    )
    assert posture["overall_status"] == "VERIFIED_HEALTHY"
    assert posture["guard_audit_chain"]["valid"] is True
    assert posture["transparency_log"]["tree_size"] == 1
    assert posture["admission_gatekeeper"]["allowed_count"] == 1

    kit = export_auditor_verification_kit(
        project_id="finscale-core",
        trusted_public_keys=trusted_keys,
        audit_log_path=audit_log,
        quorum_proposals=[q_env],
        signer=signer,
    )
    ver_ok = verify_offline_auditor_kit(kit)
    assert ver_ok.valid is True, ver_ok.errors
    assert ver_ok.audit_chain_valid is True
    assert ver_ok.transparency_tree_valid is True
    assert ver_ok.checkpoint_signature_valid is True
    assert ver_ok.quorum_proofs_valid is True

    # Tampering with an audit record prev_hash must fail offline verification closed
    tampered_kit = json.loads(json.dumps(kit))
    tampered_kit["audit_records"][1]["prev_hash"] = "f" * 64
    ver_tampered = verify_offline_auditor_kit(tampered_kit)
    assert ver_tampered.valid is False
    assert ver_tampered.audit_chain_valid is False

    # 6. CLI export-auditor-kit, standalone verify_bundle_offline.py execution, and verify-auditor-kit
    kit_out = tmp_path / "exported_auditor_kit.json"
    standalone_py = tmp_path / "verify_bundle_offline.py"
    assert cli_main([
        "export-auditor-kit",
        "--project-id", "finscale-core",
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
        "--key-id", "aud-kit-root-01",
        "--private-key", str(priv_pem),
        "--out", str(kit_out),
        "--verifier-script-out", str(standalone_py),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-auditor-kit",
        "--kit-file", str(kit_out),
    ]) == 0
    capsys.readouterr()

    proc = subprocess.run(
        [sys.executable, str(standalone_py), str(kit_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # 7. FastAPI Phase 35 Command Center endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        sum_res = client.get("/api/v1/command-center/summary", params={"project_id": "finscale-core"})
        assert sum_res.status_code == 200
        assert sum_res.json()["overall_status"] == "VERIFIED_HEALTHY"

        html_res = client.get("/api/v1/command-center", params={"project_id": "finscale-core"})
        assert html_res.status_code == 200
        assert "CRS-Forge Enterprise Command Center" in html_res.text

        exp_res = client.post(
            "/api/v1/command-center/auditor-kit/export",
            json={
                "project_id": "finscale-core",
                "key_id": "aud-kit-root-01",
                "private_key_path": str(priv_pem),
                "quorum_proposals": [q_env],
            },
        )
        assert exp_res.status_code == 200
        exp_body = exp_res.json()
        assert "standalone_verifier_py" in exp_body

        ver_res = client.post(
            "/api/v1/command-center/auditor-kit/verify",
            json={"kit": exp_body["kit"]},
        )
        assert ver_res.status_code == 200
        assert ver_res.json()["valid"] is True