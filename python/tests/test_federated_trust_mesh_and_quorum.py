from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from crs_forge.admission.gatekeeper import RuntimeQuarantineEngine
from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.crypto.kms_signer import LocalPemSignerBackend
from crs_forge.crypto.transparency_log import TransparencyLog
from crs_forge.federation.trust_mesh import (
    FederatedTrustMesh,
    MultiPartyQuorumEngine,
)


def test_phase34_federated_trust_mesh_quorum_cosigning_and_quarantine_replication(
    tmp_path: Path, capsys
) -> None:
    audit_log = tmp_path / "p34_audit.jsonl"
    ops_log = tmp_path / "p34_ops.jsonl"
    db_path = tmp_path / "p34.sqlite3"
    mesh_state = tmp_path / "mesh_state.json"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "b" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    # Generate 3 distinct ECDSA P-256 authority keypairs for 2-of-3 quorum & multi-region federation
    trusted_keys: dict[str, str] = {}
    priv_paths: dict[str, Path] = {}
    for idx in (1, 2, 3):
        kid = f"quorum-signer-0{idx}"
        pem_p = tmp_path / f"{kid}.pem"
        tk_p = tmp_path / f"{kid}.json"
        assert cli_main([
            "keygen",
            "--key-id", kid,
            "--private-key", str(pem_p),
            "--trusted-keys", str(tk_p),
        ]) == 0
        capsys.readouterr()
        priv_paths[kid] = pem_p
        trusted_keys.update(json.loads(tk_p.read_text(encoding="utf-8")))

    combined_trusted_file = tmp_path / "all_trusted_keys.json"
    combined_trusted_file.write_text(json.dumps(trusted_keys, indent=2), encoding="utf-8")

    # 1. 2-of-3 Multi-Party Quorum Co-Signing
    q_engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_keys)
    target_digest = hashlib.sha256(b"root-key-rotation-bundle-2026").hexdigest()
    env = q_engine.create_proposal(
        project_id="finscale-core",
        action_type="ROOT_KEY_ROTATION",
        target_digest=target_digest,
        required_quorum=2,
        allowed_key_ids=["quorum-signer-01", "quorum-signer-02", "quorum-signer-03"],
        payload={"new_key_id": "kms-root-2027"},
    )

    # First co-signature (1 of 2 -> quorum not met yet)
    env = q_engine.cosign_proposal(
        envelope=env,
        approver_sub="okta|sec-lead-01",
        approver_role="security_approver",
        key_id="quorum-signer-01",
        private_key_path=priv_paths["quorum-signer-01"],
    )
    v1 = q_engine.verify_quorum(envelope=env, expected_action_type="ROOT_KEY_ROTATION")
    assert v1.valid is False
    assert v1.quorum_met is False
    assert v1.valid_signatures_count == 1

    # Duplicate co-signature from the same key_id must fail closed
    with pytest.raises(ValueError, match="Duplicate co-signature"):
        q_engine.cosign_proposal(
            envelope=env,
            approver_sub="okta|sec-lead-99",
            approver_role="security_approver",
            key_id="quorum-signer-01",
            private_key_path=priv_paths["quorum-signer-01"],
        )

    # Second distinct co-signature satisfies 2-of-3 quorum
    env = q_engine.cosign_proposal(
        envelope=env,
        approver_sub="okta|ciso-02",
        approver_role="tenant_admin",
        key_id="quorum-signer-02",
        private_key_path=priv_paths["quorum-signer-02"],
    )
    v2 = q_engine.verify_quorum(
        envelope=env,
        expected_action_type="ROOT_KEY_ROTATION",
        expected_target_digest=target_digest,
    )
    assert v2.valid is True
    assert v2.quorum_met is True
    assert v2.valid_signatures_count == 2

    # 2. Cross-Region Federated Trust Mesh & RFC 6962 Split-View Equivocation Detection
    mesh = FederatedTrustMesh(mesh_state)
    mesh.register_peer(
        region_id="ap-south-1",
        origin="tlog.ap-south-1.finscale.in",
        trusted_public_keys={"quorum-signer-01": trusted_keys["quorum-signer-01"]},
        endpoint_url="https://crs-mumbai.finscale.in",
    )

    mumbai_signer = LocalPemSignerBackend(
        key_id="quorum-signer-01",
        private_key_path=priv_paths["quorum-signer-01"],
    )
    tlog_mumbai = TransparencyLog(tmp_path / "mumbai_tlog.jsonl")
    tlog_mumbai.append_artifact(
        project_id="finscale-core",
        artifact_type="RELEASE_MANIFEST",
        artifact_sha256=hashlib.sha256(b"release-v3.4.0").hexdigest(),
    )
    cp1 = tlog_mumbai.sign_checkpoint(origin="tlog.ap-south-1.finscale.in", signer=mumbai_signer)
    fed_ok = mesh.ingest_peer_checkpoint(region_id="ap-south-1", checkpoint_envelope=cp1)
    assert fed_ok.accepted is True
    assert fed_ok.equivocation_detected is False
    assert fed_ok.tree_size == 1

    # Simulate split-view equivocation: a second log fork with the same tree_size=1 but different root_hash
    tlog_fork = TransparencyLog(tmp_path / "mumbai_fork_tlog.jsonl")
    tlog_fork.append_artifact(
        project_id="finscale-core",
        artifact_type="RELEASE_MANIFEST",
        artifact_sha256=hashlib.sha256(b"malicious-backdoored-release").hexdigest(),
    )
    cp_fork = tlog_fork.sign_checkpoint(origin="tlog.ap-south-1.finscale.in", signer=mumbai_signer)
    fed_equiv = mesh.ingest_peer_checkpoint(region_id="ap-south-1", checkpoint_envelope=cp_fork)
    assert fed_equiv.accepted is False
    assert fed_equiv.equivocation_detected is True
    assert mesh.get_mesh_status()["equivocation_alerts_count"] == 1

    # 3. Cross-Cluster Signed Quarantine Replication
    rt_engine = RuntimeQuarantineEngine(signer=mumbai_signer)
    q_res = rt_engine.evaluate_and_quarantine(
        project_id="finscale-core",
        workload_id="pod/ledger-worker-9a21",
        expected_artifact_sha256="1" * 64,
        observed_artifact_sha256="9" * 64,
        unauthorized_capabilities=["CAP_SYS_ADMIN"],
    )
    assert q_res["quarantined"] is True

    rep_res = mesh.replicate_quarantine_order(
        source_region_id="ap-south-1",
        quarantine_envelope=q_res["quarantine_envelope"],
    )
    assert rep_res["replicated"] is True

    # Replaying the exact same quarantine_id must be rejected as duplicate
    rep_dup = mesh.replicate_quarantine_order(
        source_region_id="ap-south-1",
        quarantine_envelope=q_res["quarantine_envelope"],
    )
    assert rep_dup["replicated"] is False
    assert rep_dup["duplicate"] is True

    # 4. CLI quorum-cosign (exit code 2 on 1/2, exit code 0 on 2/2) & federate-checkpoint
    cli_prop = tmp_path / "cli_proposal.json"
    rc1 = cli_main([
        "quorum-cosign",
        "--proposal-file", str(cli_prop),
        "--project-id", "finscale-core",
        "--action-type", "EMERGENCY_BREAK_GLASS",
        "--target-digest", target_digest,
        "--required-quorum", "2",
        "--approver-sub", "okta|lead-1",
        "--key-id", "quorum-signer-01",
        "--private-key", str(priv_paths["quorum-signer-01"]),
        "--trusted-keys", str(combined_trusted_file),
    ])
    assert rc1 == 2
    capsys.readouterr()

    rc2 = cli_main([
        "quorum-cosign",
        "--proposal-file", str(cli_prop),
        "--approver-sub", "okta|lead-2",
        "--key-id", "quorum-signer-02",
        "--private-key", str(priv_paths["quorum-signer-02"]),
        "--trusted-keys", str(combined_trusted_file),
    ])
    assert rc2 == 0
    capsys.readouterr()

    tlog_mumbai.append_artifact(
        project_id="finscale-core",
        artifact_type="EVIDENCE_VAULT",
        artifact_sha256=hashlib.sha256(b"vault-v2").hexdigest(),
    )
    cp2 = tlog_mumbai.sign_checkpoint(origin="tlog.ap-south-1.finscale.in", signer=mumbai_signer)
    cp2_file = tmp_path / "cp2.json"
    cp2_file.write_text(json.dumps(cp2), encoding="utf-8")

    assert cli_main([
        "federate-checkpoint",
        "--mesh-state", str(mesh_state),
        "--region-id", "ap-south-1",
        "--origin", "tlog.ap-south-1.finscale.in",
        "--checkpoint-file", str(cp2_file),
    ]) == 0
    capsys.readouterr()

    # 5. FastAPI Phase 34 endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        cosign_1 = client.post(
            "/api/v1/federation/quorum/cosign",
            json={
                "project_id": "finscale-core",
                "action_type": "CROSS_REGION_QUARANTINE",
                "target_digest": target_digest,
                "required_quorum": 2,
                "approver_sub": "okta|ops-1",
                "key_id": "quorum-signer-01",
                "private_key_path": str(priv_paths["quorum-signer-01"]),
            },
        )
        assert cosign_1.status_code == 200
        assert cosign_1.json()["verification"]["quorum_met"] is False

        cosign_2 = client.post(
            "/api/v1/federation/quorum/cosign",
            json={
                "envelope": cosign_1.json()["envelope"],
                "approver_sub": "okta|ops-2",
                "key_id": "quorum-signer-03",
                "private_key_path": str(priv_paths["quorum-signer-03"]),
            },
        )
        assert cosign_2.status_code == 200
        assert cosign_2.json()["verification"]["quorum_met"] is True

        reg_res = client.post(
            "/api/v1/federation/peers/register",
            json={
                "region_id": "eu-central-1",
                "origin": "tlog.eu-central-1.finscale.in",
                "trusted_public_keys": {"quorum-signer-03": trusted_keys["quorum-signer-03"]},
            },
        )
        assert reg_res.status_code == 200

        eu_signer = LocalPemSignerBackend(
            key_id="quorum-signer-03",
            private_key_path=priv_paths["quorum-signer-03"],
        )
        tlog_eu = TransparencyLog(tmp_path / "eu_tlog.jsonl")
        tlog_eu.append_artifact(
            project_id="finscale-core",
            artifact_type="COMPLIANCE_CERT",
            artifact_sha256=hashlib.sha256(b"eu-soc2-cert").hexdigest(),
        )
        eu_cp = tlog_eu.sign_checkpoint(origin="tlog.eu-central-1.finscale.in", signer=eu_signer)
        ing_res = client.post(
            "/api/v1/federation/checkpoints/ingest",
            json={"region_id": "eu-central-1", "checkpoint_envelope": eu_cp},
        )
        assert ing_res.status_code == 200
        assert ing_res.json()["accepted"] is True

        status_res = client.get("/api/v1/federation/status")
        assert status_res.status_code == 200
        assert status_res.json()["peer_count"] == 1