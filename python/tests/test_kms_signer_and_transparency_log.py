from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.crypto.kms_signer import (
    AwsKmsSignerBackend,
    AzureKeyVaultSignerBackend,
    GcpKmsSignerBackend,
    Pkcs11HsmSignerBackend,
    create_signer_backend,
)
from crs_forge.crypto.transparency_log import (
    TransparencyLog,
    verify_signed_checkpoint_and_proof,
)


def _der_to_p1363_64(der_sig: bytes) -> bytes:
    r, s = utils.decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_phase30_kms_hsm_signers_and_rfc6962_transparency_log(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p30_authority.pem"
    trusted_json = tmp_path / "p30_trusted.json"
    audit_log = tmp_path / "p30_audit.jsonl"
    ops_log = tmp_path / "p30_ops.jsonl"
    db_path = tmp_path / "p30.sqlite3"
    tlog_path = tmp_path / "transparency_log.jsonl"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "d" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "kms-root-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))

    # Load generated ECDSA P-256 private key to simulate AWS KMS, GCP KMS, Azure Key Vault, and PKCS#11 HSM
    priv_obj = serialization.load_pem_private_key(priv_pem.read_bytes(), password=None)
    assert isinstance(priv_obj, ec.EllipticCurvePrivateKey)
    pub_der = priv_obj.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_pem_str = trusted_keys["kms-root-01"]

    class FakeAwsKmsClient:
        def sign(self, **kwargs):
            digest = kwargs["Message"]
            sig_der = priv_obj.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return {"Signature": sig_der}

        def get_public_key(self, **kwargs):
            return {"PublicKey": pub_der}

    class FakeGcpKmsClient:
        def asymmetric_sign(self, *, request):
            digest = request["digest"]["sha256"]
            sig_der = priv_obj.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return SimpleNamespace(signature=sig_der)

        def get_public_key(self, *, request):
            return SimpleNamespace(pem=pub_pem_str)

    class FakeAzureCryptoClient:
        def sign(self, alg: str, digest: bytes):
            assert alg == "ES256"
            sig_der = priv_obj.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            # Azure Key Vault returns 64-byte IEEE P1363 (r || s)
            return SimpleNamespace(signature=_der_to_p1363_64(sig_der))

    def fake_pkcs11_sign(digest: bytes) -> bytes:
        sig_der = priv_obj.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return _der_to_p1363_64(sig_der)

    backends = [
        create_signer_backend(provider="local_pem", key_id="kms-root-01", private_key_path=priv_pem),
        AwsKmsSignerBackend(
            key_id="kms-root-01",
            kms_key_arn="arn:aws:kms:ap-south-1:123456789012:key/demo-p256",
            kms_client=FakeAwsKmsClient(),
        ),
        GcpKmsSignerBackend(
            key_id="kms-root-01",
            crypto_key_version_name="projects/demo/locations/asia-south1/keyRings/kr/cryptoKeys/k/cryptoKeyVersions/1",
            kms_client=FakeGcpKmsClient(),
        ),
        AzureKeyVaultSignerBackend(
            key_id="kms-root-01",
            key_vault_key_url="https://finscale-kv.vault.azure.net/keys/crs-p256/1",
            crypto_client=FakeAzureCryptoClient(),
            public_key_pem=pub_pem_str,
        ),
        Pkcs11HsmSignerBackend(
            key_id="kms-root-01",
            slot_label="softhsm-slot0",
            key_label="crs-forge-root",
            sign_digest_fn=fake_pkcs11_sign,
            public_key_pem=pub_pem_str,
        ),
    ]

    # 1. Anchor 5 artifacts into RFC 6962 Transparency Log and sign checkpoints with all 5 signer backends
    tlog = TransparencyLog(tlog_path)
    anchored_records = []
    for idx, signer in enumerate(backends):
        art_digest = hashlib.sha256(f"artifact-blob-{idx}".encode("utf-8")).hexdigest()
        anc = tlog.append_artifact(
            project_id="finscale-core",
            artifact_type="COMPLIANCE_CERTIFICATE",
            artifact_sha256=art_digest,
            artifact_id=f"cert_{idx}",
        )
        anchored_records.append(anc)
        cp_env = tlog.sign_checkpoint(origin="transparency.finscale.in", signer=signer)
        assert cp_env["checkpoint"]["signer_provider"] == signer.descriptor.provider

        ver = verify_signed_checkpoint_and_proof(
            checkpoint_envelope=cp_env,
            trusted_public_keys=trusted_keys,
            inclusion_proof=anc["inclusion_proof"],
            entry=anc["entry"],
        )
        assert ver.valid is True, ver.reason

    # 2. Verify historical leaf (index 1) against the latest 5-leaf Signed Tree Head checkpoint
    latest_cp = tlog.sign_checkpoint(origin="transparency.finscale.in", signer=backends[1])
    leaf1_proof = tlog.get_inclusion_proof(1)
    ver_hist = verify_signed_checkpoint_and_proof(
        checkpoint_envelope=latest_cp,
        trusted_public_keys=trusted_keys,
        inclusion_proof=leaf1_proof["inclusion_proof"],
        entry=leaf1_proof["entry"],
    )
    assert ver_hist.valid is True
    assert ver_hist.tree_size == 5
    assert ver_hist.leaf_index == 1

    # Tampering with either the anchored entry or an audit_path sibling hash must fail closed
    tampered_entry = dict(leaf1_proof["entry"], artifact_sha256="f" * 64)
    ver_tampered_entry = verify_signed_checkpoint_and_proof(
        checkpoint_envelope=latest_cp,
        trusted_public_keys=trusted_keys,
        inclusion_proof=leaf1_proof["inclusion_proof"],
        entry=tampered_entry,
    )
    assert ver_tampered_entry.valid is False

    bad_path = list(leaf1_proof["inclusion_proof"]["audit_path"])
    bad_path[0] = "0" * 64
    tampered_proof = dict(leaf1_proof["inclusion_proof"], audit_path=bad_path)
    ver_tampered_path = verify_signed_checkpoint_and_proof(
        checkpoint_envelope=latest_cp,
        trusted_public_keys=trusted_keys,
        inclusion_proof=tampered_proof,
        entry=leaf1_proof["entry"],
    )
    assert ver_tampered_path.valid is False

    # 3. CLI sign-checkpoint & verify-transparency-proof
    sample_artifact = tmp_path / "vault_snapshot.json"
    sample_artifact.write_text('{"vault_id":"vault_demo_01"}\n', encoding="utf-8")
    proof_bundle = tmp_path / "checkpoint_bundle.json"

    assert cli_main([
        "sign-checkpoint",
        "--log-path", str(tlog_path),
        "--project-id", "finscale-core",
        "--artifact-file", str(sample_artifact),
        "--artifact-type", "EVIDENCE_VAULT",
        "--key-id", "kms-root-01",
        "--private-key", str(priv_pem),
        "--out", str(proof_bundle),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-transparency-proof",
        "--proof-file", str(proof_bundle),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 4. FastAPI Phase 30 endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        a_res = client.post(
            "/api/v1/transparency/anchor",
            json={
                "project_id": "finscale-core",
                "artifact_type": "CERTIN_INCIDENT_DOSSIER",
                "artifact_sha256": hashlib.sha256(b"certin-dossier-payload").hexdigest(),
                "artifact_id": "certin_demo_01",
                "key_id": "kms-root-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert a_res.status_code == 200
        a_body = a_res.json()

        v_res = client.post(
            "/api/v1/transparency/verify",
            json={
                "checkpoint_envelope": a_body["checkpoint_envelope"],
                "inclusion_proof": a_body["anchored"]["inclusion_proof"],
                "entry": a_body["anchored"]["entry"],
            },
        )
        assert v_res.status_code == 200
        assert v_res.json()["valid"] is True

        h_res = client.get("/api/v1/transparency/tree-head")
        assert h_res.status_code == 200
        assert h_res.json()["tree_size"] == 7