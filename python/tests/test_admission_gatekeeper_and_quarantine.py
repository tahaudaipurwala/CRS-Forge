from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from crs_forge.admission.gatekeeper import (
    DeploymentAdmissionGatekeeper,
    RuntimeQuarantineEngine,
)
from crs_forge.api.app import create_app
from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority
from crs_forge.cli.main import main as cli_main
from crs_forge.crypto.kms_signer import LocalPemSignerBackend
from crs_forge.crypto.transparency_log import TransparencyLog


def _sign_release_attestation(
    *,
    signer: LocalPemSignerBackend,
    project_id: str,
    artifact_sha256: str,
    version: str = "v3.3.0",
) -> dict[str, object]:
    att = {
        "schema_version": "1.0",
        "project_id": project_id,
        "artifact_sha256": artifact_sha256.lower(),
        "version": version,
    }
    canonical = json.dumps(att, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {
        "attestation": att,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": signer.descriptor.key_id,
            "signature_b64": signer.sign_base64(canonical),
        },
    }


def _load_pub_any(raw_key: str) -> ec.EllipticCurvePublicKey:
    raw = raw_key.strip()
    pub = (
        serialization.load_pem_public_key(raw.encode("utf-8"))
        if raw.startswith("-----BEGIN ")
        else serialization.load_der_public_key(base64.b64decode(raw))
    )
    assert isinstance(pub, ec.EllipticCurvePublicKey)
    return pub


def test_phase33_zero_trust_admission_gatekeeper_k8s_webhook_and_quarantine(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p33_authority.pem"
    trusted_json = tmp_path / "p33_trusted.json"
    tlog_path = tmp_path / "p33_tlog.jsonl"
    replay_db = tmp_path / "p33_replay.sqlite3"
    decision_log = tmp_path / "p33_decisions.jsonl"
    audit_log = tmp_path / "p33_audit.jsonl"
    ops_log = tmp_path / "p33_ops.jsonl"
    db_path = tmp_path / "p33.sqlite3"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "a" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "adm-root-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))

    signer = LocalPemSignerBackend(key_id="adm-root-01", private_key_path=priv_pem)
    artifact_digest = hashlib.sha256(b"finscale-payment-engine-v3.3.0-image").hexdigest()
    release_att = _sign_release_attestation(
        signer=signer,
        project_id="finscale-core",
        artifact_sha256=artifact_digest,
    )

    # 1. Anchor release artifact into RFC 6962 Transparency Log and sign Tree Head checkpoint
    tlog = TransparencyLog(tlog_path)
    anchored = tlog.append_artifact(
        project_id="finscale-core",
        artifact_type="CONTAINER_RELEASE",
        artifact_sha256=artifact_digest,
        artifact_id="finscale-payment-engine:3.3.0",
    )
    cp_env = tlog.sign_checkpoint(origin="transparency.finscale.in", signer=signer)

    t2_auth = Tier2ApprovalAuthority(
        trusted_public_keys=trusted_keys,
        signer=signer,
        replay_db_path=replay_db,
    )
    gate = DeploymentAdmissionGatekeeper(
        trusted_public_keys=trusted_keys,
        require_transparency_proof=True,
        max_critical_cves=0,
        max_high_cves=0,
        tier2_authority=t2_auth,
        decision_log_path=decision_log,
    )

    hardened_k8s_manifest = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "payment-engine"},
        "spec": {
            "template": {
                "spec": {
                    "hostNetwork": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                    "containers": [
                        {
                            "name": "payment-engine",
                            "securityContext": {
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                            },
                        }
                    ],
                }
            }
        },
    }

    # Happy path: signed release + RFC 6962 proof + hardened PodSpec + 0 CVEs
    ok_dec = gate.evaluate_deployment(
        project_id="finscale-core",
        environment="production",
        workload_name="payment-engine",
        artifact_sha256=artifact_digest,
        release_attestation=release_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anchored["inclusion_proof"],
        transparency_entry=anchored["entry"],
        manifest=hardened_k8s_manifest,
    )
    assert ok_dec.allowed is True
    assert ok_dec.break_glass_used is False

    # 2. Reject privileged container in production
    privileged_manifest = {
        "spec": {
            "template": {
                "spec": {
                    "hostNetwork": True,
                    "containers": [{"name": "payment-engine", "securityContext": {"privileged": True}}],
                }
            }
        }
    }
    blocked_priv = gate.evaluate_deployment(
        project_id="finscale-core",
        environment="production",
        workload_name="payment-engine",
        artifact_sha256=artifact_digest,
        release_attestation=release_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anchored["inclusion_proof"],
        transparency_entry=anchored["entry"],
        manifest=privileged_manifest,
    )
    assert blocked_priv.allowed is False
    assert any("privileged=true" in v for v in blocked_priv.policy_violations)

    # 3. Single-use Tier-2 Break-Glass Override allows 1 High CVE once, blocks replay
    bg_mint = t2_auth.mint_tier2_token(
        project_id="finscale-core",
        approver_sub="okta|ciso-01",
        approver_email="ciso@finscale.in",
        approver_role="security_approver",
        action_scope="deploy:override",
        target_digest=artifact_digest,
        ttl_seconds=300,
        single_use=True,
    )
    bg_token = bg_mint["tier2_approval_token"]

    allowed_bg = gate.evaluate_deployment(
        project_id="finscale-core",
        environment="production",
        workload_name="payment-engine",
        artifact_sha256=artifact_digest,
        release_attestation=release_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anchored["inclusion_proof"],
        transparency_entry=anchored["entry"],
        manifest=hardened_k8s_manifest,
        high_cve_count=1,
        tier2_break_glass_token=bg_token,
    )
    assert allowed_bg.allowed is True
    assert allowed_bg.break_glass_used is True

    replay_bg = gate.evaluate_deployment(
        project_id="finscale-core",
        environment="production",
        workload_name="payment-engine",
        artifact_sha256=artifact_digest,
        release_attestation=release_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anchored["inclusion_proof"],
        transparency_entry=anchored["entry"],
        manifest=hardened_k8s_manifest,
        high_cve_count=1,
        tier2_break_glass_token=bg_token,
    )
    assert replay_bg.allowed is False

    # 4. Forged cryptographic signature is NEVER bypassable even with a fresh Tier-2 token
    bg_mint2 = t2_auth.mint_tier2_token(
        project_id="finscale-core",
        approver_sub="okta|ciso-01",
        approver_email="ciso@finscale.in",
        approver_role="security_approver",
        action_scope="deploy:override",
        target_digest=artifact_digest,
        ttl_seconds=300,
        single_use=True,
    )
    forged_att = json.loads(json.dumps(release_att))
    forged_att["attestation"]["version"] = "v9.9.9-tampered"
    blocked_forged = gate.evaluate_deployment(
        project_id="finscale-core",
        environment="production",
        workload_name="payment-engine",
        artifact_sha256=artifact_digest,
        release_attestation=forged_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=anchored["inclusion_proof"],
        transparency_entry=anchored["entry"],
        tier2_break_glass_token=bg_mint2["tier2_approval_token"],
    )
    assert blocked_forged.allowed is False
    assert len(blocked_forged.crypto_violations) >= 1

    # 5. Signed Runtime Drift & Quarantine Engine
    q_engine = RuntimeQuarantineEngine(signer=signer)
    clean_rt = q_engine.evaluate_and_quarantine(
        project_id="finscale-core",
        workload_id="pod/payment-engine-7f9c",
        expected_artifact_sha256=artifact_digest,
        observed_artifact_sha256=artifact_digest,
    )
    assert clean_rt["drifted"] is False
    assert clean_rt["quarantined"] is False

    drifted_rt = q_engine.evaluate_and_quarantine(
        project_id="finscale-core",
        workload_id="pod/payment-engine-7f9c",
        expected_artifact_sha256=artifact_digest,
        observed_artifact_sha256="9" * 64,
        unauthorized_capabilities=["CAP_SYS_PTRACE"],
    )
    assert drifted_rt["drifted"] is True
    assert drifted_rt["quarantined"] is True
    q_env = drifted_rt["quarantine_envelope"]
    q_canonical = json.dumps(
        q_env["quarantine_order"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    pub_key = _load_pub_any(trusted_keys["adm-root-01"])
    pub_key.verify(base64.b64decode(q_env["signature"]["signature_b64"]), q_canonical, ec.ECDSA(hashes.SHA256()))

    # 6. CLI & FastAPI Phase 33 endpoints (including native Kubernetes AdmissionReview webhook)
    att_file = tmp_path / "release_att.json"
    att_file.write_text(json.dumps(release_att), encoding="utf-8")
    proof_file = tmp_path / "proof_bundle.json"
    proof_file.write_text(
        json.dumps({"checkpoint_envelope": cp_env, "anchored": anchored}),
        encoding="utf-8",
    )

    assert cli_main([
        "evaluate-admission",
        "--project-id", "finscale-core",
        "--workload-name", "payment-engine",
        "--artifact-sha256", artifact_digest,
        "--attestation-file", str(att_file),
        "--proof-file", str(proof_file),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "issue-quarantine",
        "--project-id", "finscale-core",
        "--workload-id", "pod/payment-engine-7f9c",
        "--expected-sha256", artifact_digest,
        "--observed-sha256", "8" * 64,
        "--key-id", "adm-root-01",
        "--private-key", str(priv_pem),
    ]) == 1
    capsys.readouterr()

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        ev_res = client.post(
            "/api/v1/admission/evaluate",
            json={
                "project_id": "finscale-core",
                "environment": "production",
                "workload_name": "payment-engine",
                "artifact_sha256": artifact_digest,
                "release_attestation": release_att,
                "checkpoint_envelope": cp_env,
                "inclusion_proof": anchored["inclusion_proof"],
                "transparency_entry": anchored["entry"],
                "manifest": hardened_k8s_manifest,
            },
        )
        assert ev_res.status_code == 200
        assert ev_res.json()["allowed"] is True

        k8s_res = client.post(
            "/api/v1/admission/kubernetes-webhook",
            json={
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "request": {
                    "uid": "k8s-req-uid-5512",
                    "object": {
                        "metadata": {
                            "name": "payment-engine",
                            "annotations": {
                                "crs-forge.io/project-id": "finscale-core",
                                "crs-forge.io/artifact-sha256": artifact_digest,
                                "crs-forge.io/release-attestation": json.dumps(release_att),
                            },
                        },
                        "spec": {"containers": [{"name": "app", "securityContext": {"privileged": False}}]},
                    },
                },
            },
        )
        assert k8s_res.status_code == 200
        k8s_body = k8s_res.json()
        assert k8s_body["response"]["uid"] == "k8s-req-uid-5512"
        assert k8s_body["response"]["allowed"] is True

        q_res = client.post(
            "/api/v1/admission/quarantine",
            json={
                "project_id": "finscale-core",
                "workload_id": "pod/payment-engine-7f9c",
                "expected_artifact_sha256": artifact_digest,
                "observed_artifact_sha256": "7" * 64,
                "key_id": "adm-root-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert q_res.status_code == 200
        assert q_res.json()["quarantined"] is True

        hist_res = client.get("/api/v1/admission/decisions")
        assert hist_res.status_code == 200
        assert hist_res.json()["count"] >= 2