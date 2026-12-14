from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.crypto.kms_signer import LocalPemSignerBackend
from crs_forge.crypto.transparency_log import TransparencyLog
from crs_forge.enclave.attestation import (
    AirGapDiodeTransferEngine,
    compute_consistency_proof,
    compute_pcr_extend_digest,
    generate_enclave_quote_envelope,
    verify_enclave_quote_envelope,
    verify_merkle_consistency_proof,
)


def test_phase36_hardware_enclave_quotes_and_airgap_diode_transfer(
    tmp_path: Path, capsys
) -> None:
    plat_priv = tmp_path / "tpm_endorsement.pem"
    plat_trusted = tmp_path / "tpm_trusted.json"
    wk_priv = tmp_path / "enclave_workload.pem"
    wk_trusted = tmp_path / "enclave_workload_trusted.json"

    audit_log = tmp_path / "audit.jsonl"
    ops_log = tmp_path / "ops.jsonl"
    db_path = tmp_path / "p36.sqlite3"
    tlog_path = tmp_path / "transparency_log.jsonl"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "c" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "tpm2-ek-root-01",
        "--private-key", str(plat_priv),
        "--trusted-keys", str(plat_trusted),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "keygen",
        "--key-id", "enclave-ephemeral-01",
        "--private-key", str(wk_priv),
        "--trusted-keys", str(wk_trusted),
    ]) == 0
    capsys.readouterr()

    plat_keys = json.loads(plat_trusted.read_text(encoding="utf-8"))
    wk_keys = json.loads(wk_trusted.read_text(encoding="utf-8"))
    combined_keys = {**plat_keys, **wk_keys}

    plat_signer = LocalPemSignerBackend(key_id="tpm2-ek-root-01", private_key_path=plat_priv)
    wk_signer = LocalPemSignerBackend(key_id="enclave-ephemeral-01", private_key_path=wk_priv)
    wk_pub_pem = wk_signer.export_public_key_pem()

    # 1. Hardware Enclave / TPM 2.0 Quote Generation & Verification
    fw_meas = hashlib.sha256(b"uefi-secureboot-v2.4").hexdigest()
    guard_meas = hashlib.sha256(b"crs_guard.dll-release-sha256").hexdigest()
    scope_meas = hashlib.sha256(b"signed-scope-policy-v1").hexdigest()

    pcr_log = {
        "0": [fw_meas],
        "4": [guard_meas],
        "7": [scope_meas],
    }
    golden_pcrs = {
        "0": compute_pcr_extend_digest("00" * 32, [fw_meas]),
        "4": compute_pcr_extend_digest("00" * 32, [guard_meas]),
        "7": compute_pcr_extend_digest("00" * 32, [scope_meas]),
    }

    quote_env = generate_enclave_quote_envelope(
        enclave_type="TPM2_QUOTE",
        platform_signer=plat_signer,
        pcr_extend_log=pcr_log,
        bound_public_key=wk_pub_pem,
        challenge_nonce="nonce-2026-12-14-xyz",
    )

    ok_quote = verify_enclave_quote_envelope(
        quote_envelope=quote_env,
        trusted_platform_keys=plat_keys,
        expected_pcrs=golden_pcrs,
        expected_enclave_type="TPM2_QUOTE",
        expected_nonce="nonce-2026-12-14-xyz",
    )
    assert ok_quote.valid is True, ok_quote.reason
    assert ok_quote.verified_pcrs == golden_pcrs

    # Tampered golden PCR expectation must fail closed
    bad_pcr_res = verify_enclave_quote_envelope(
        quote_envelope=quote_env,
        trusted_platform_keys=plat_keys,
        expected_pcrs={**golden_pcrs, "4": "f" * 64},
    )
    assert bad_pcr_res.valid is False
    assert len(bad_pcr_res.mismatched_pcrs) == 1

    # 2. RFC 6962 Merkle Consistency Proof across tree sizes 1 -> 2 -> 3 -> 4
    tlog = TransparencyLog(tlog_path)
    roots_by_size: dict[int, str] = {}
    for idx in range(4):
        tlog.append_artifact(
            project_id="sovereign-core",
            artifact_type="GUARD_BATCH_ANCHOR",
            artifact_sha256=hashlib.sha256(f"batch-{idx}".encode("utf-8")).hexdigest(),
            artifact_id=f"batch_{idx}",
        )
        head = tlog.get_tree_head()
        roots_by_size[head["tree_size"]] = head["root_hash"]

    all_leaves = [str(e["leaf_hash"]) for e in tlog._read_entries()]
    for m_size in (1, 2, 3, 4):
        c_path = compute_consistency_proof(m_size, all_leaves)
        assert verify_merkle_consistency_proof(
            first_size=m_size,
            second_size=4,
            first_root_hash=roots_by_size[m_size],
            second_root_hash=roots_by_size[4],
            consistency_path=c_path,
        ) is True

    # 3. Unidirectional Air-Gap Data Diode Export -> Ingest (2 sequential capsules)
    low_side_tlog = TransparencyLog(tmp_path / "low_side_tlog.jsonl")
    for idx in range(2):
        low_side_tlog.append_artifact(
            project_id="sovereign-core",
            artifact_type="COMPLIANCE_CERT",
            artifact_sha256=hashlib.sha256(f"cert-{idx}".encode("utf-8")).hexdigest(),
        )

    exporter = AirGapDiodeTransferEngine(tmp_path / "diode_export_state.json")
    ingestor = AirGapDiodeTransferEngine(tmp_path / "diode_ingest_state.json")

    cap1 = exporter.export_diode_capsule(
        project_id="sovereign-core",
        transparency_log_path=low_side_tlog.log_path,
        origin="low-side.diode.local",
        signer=wk_signer,
    )
    ing1 = ingestor.ingest_diode_capsule(capsule_envelope=cap1, trusted_public_keys=wk_keys)
    assert ing1["ingested"] is True
    assert ing1["new_tree_size"] == 2

    # Replay of capsule 1 must fail closed on monotonic sequence check
    replay1 = ingestor.ingest_diode_capsule(capsule_envelope=cap1, trusted_public_keys=wk_keys)
    assert replay1["ingested"] is False

    # Append 2 more entries on low side, export capsule 2 with RFC 6962 consistency proof, and ingest
    for idx in range(2, 4):
        low_side_tlog.append_artifact(
            project_id="sovereign-core",
            artifact_type="COMPLIANCE_CERT",
            artifact_sha256=hashlib.sha256(f"cert-{idx}".encode("utf-8")).hexdigest(),
        )
    cap2 = exporter.export_diode_capsule(
        project_id="sovereign-core",
        transparency_log_path=low_side_tlog.log_path,
        origin="low-side.diode.local",
        signer=wk_signer,
    )
    assert len(cap2["capsule"]["consistency_path"]) >= 1
    ing2 = ingestor.ingest_diode_capsule(capsule_envelope=cap2, trusted_public_keys=wk_keys)
    assert ing2["ingested"] is True
    assert ing2["new_tree_size"] == 4

    # 4. CLI verify-enclave-quote, diode-export, and diode-ingest
    quote_file = tmp_path / "quote.json"
    quote_file.write_text(json.dumps(quote_env), encoding="utf-8")
    pcrs_file = tmp_path / "golden_pcrs.json"
    pcrs_file.write_text(json.dumps(golden_pcrs), encoding="utf-8")

    assert cli_main([
        "verify-enclave-quote",
        "--quote-file", str(quote_file),
        "--trusted-keys", str(plat_trusted),
        "--expected-pcrs", str(pcrs_file),
    ]) == 0
    capsys.readouterr()

    cli_cap_out = tmp_path / "cli_capsule_1.json"
    assert cli_main([
        "diode-export",
        "--state-file", str(tmp_path / "cli_exp_state.json"),
        "--log-path", str(low_side_tlog.log_path),
        "--project-id", "sovereign-core",
        "--key-id", "enclave-ephemeral-01",
        "--private-key", str(wk_priv),
        "--out", str(cli_cap_out),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "diode-ingest",
        "--state-file", str(tmp_path / "cli_ing_state.json"),
        "--capsule-file", str(cli_cap_out),
        "--trusted-keys", str(wk_trusted),
    ]) == 0
    capsys.readouterr()

    # 5. FastAPI Phase 36 endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=combined_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        q_res = client.post(
            "/api/v1/enclave/verify-quote",
            json={
                "quote_envelope": quote_env,
                "expected_pcrs": golden_pcrs,
                "expected_enclave_type": "TPM2_QUOTE",
                "expected_nonce": "nonce-2026-12-14-xyz",
            },
        )
        assert q_res.status_code == 200
        assert q_res.json()["valid"] is True

        ex_res = client.post(
            "/api/v1/diode/export",
            json={
                "project_id": "sovereign-core",
                "key_id": "enclave-ephemeral-01",
                "private_key_path": str(wk_priv),
            },
        )
        assert ex_res.status_code == 200
        cap_payload = ex_res.json()

        in_res = client.post(
            "/api/v1/diode/ingest",
            json={"capsule_envelope": cap_payload},
        )
        assert in_res.status_code == 200
        assert in_res.json()["ingested"] is True, in_res.json()

        st_res = client.get("/api/v1/diode/status")
        assert st_res.status_code == 200
        assert st_res.json()["ingestor"]["last_ingested_seq"] == 1
        