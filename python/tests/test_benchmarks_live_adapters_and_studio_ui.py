from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.integrations.live_adapters import (
    CloudKmsEnvelopeAdapter,
    GitHubAppLiveAdapter,
    OidcJwksVerifierAdapter,
)
from crs_forge.runtime.benchmark_fuzzer import run_cpp_guard_fuzz_and_benchmark


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_b64url(val: int) -> str:
    length = max(1, (val.bit_length() + 7) // 8)
    return _b64url(val.to_bytes(length, "big"))


def test_phase38_39_benchmarks_live_adapters_and_studio_ui(
    tmp_path: Path, capsys
) -> None:
    # 1. Phase 38: C++17 Guard deterministic fuzzing & microsecond benchmark
    bench = run_cpp_guard_fuzz_and_benchmark(iterations=40, fuzz_cases=24, seed=42)
    assert bench["iterations"] == 40
    assert bench["allow_verdicts"] == 30
    assert bench["deny_verdicts"] == 10
    assert bench["latency_microseconds"]["p50_us"] > 0
    assert bench["fuzzing"]["zero_escapes"] is True

    assert cli_main(["benchmark-guard", "--iterations", "20", "--fuzz-cases", "16"]) == 0
    capsys.readouterr()

    # 2. Phase 39: Live GitHub App Webhook HMAC-SHA256 & RS256 App JWT
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    app_jwt = GitHubAppLiveAdapter.mint_app_jwt(app_id="987654", private_key_pem=rsa_pem)
    assert len(app_jwt.split(".")) == 3

    gh_adapter = GitHubAppLiveAdapter("gh-webhook-secret-2026")
    raw_event = json.dumps({"action": "opened", "repository": {"full_name": "helloAi0/CRS-Forge"}}).encode("utf-8")
    good_sig = gh_adapter.compute_signature_header(raw_event)
    assert gh_adapter.verify_webhook_event(
        raw_body=raw_event,
        signature_header=good_sig,
        event_name="pull_request",
        delivery_id="deliv-001",
    )["verified"] is True
    assert gh_adapter.verify_webhook_event(
        raw_body=raw_event,
        signature_header="sha256=" + ("0" * 64),
        event_name="pull_request",
    )["verified"] is False

    # 3. Phase 39: OIDC JWKS RSA256 Verification
    pub_nums = rsa_priv.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "oidc-rsa-key-1",
                "alg": "RS256",
                "n": _int_b64url(pub_nums.n),
                "e": _int_b64url(pub_nums.e),
            }
        ]
    }
    now = int(time.time())
    hdr = _b64url(json.dumps({"alg": "RS256", "kid": "oidc-rsa-key-1"}).encode("utf-8"))
    clm = _b64url(
        json.dumps({
            "iss": "https://accounts.google.com",
            "aud": "crs-forge-client",
            "sub": "sec-lead-01",
            "email": "lead@crs-forge.io",
            "groups": ["security-approvers"],
            "exp": now + 600,
        }).encode("utf-8")
    )
    sig = rsa_priv.sign(f"{hdr}.{clm}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    id_token = f"{hdr}.{clm}.{_b64url(sig)}"

    oidc_ver = OidcJwksVerifierAdapter(jwks).verify_jwt(
        token=id_token,
        expected_issuer="https://accounts.google.com",
        expected_audience="crs-forge-client",
        now_epoch=now,
    )
    assert oidc_ver["valid"] is True
    assert oidc_ver["subject"] == "sec-lead-01"

    # 4. Phase 39: Cloud KMS ECDSA_SHA_256 Envelope Signing & Verification
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pem = ec_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    kms = CloudKmsEnvelopeAdapter(
        provider="AWS_KMS",
        key_arn_or_resource="arn:aws:kms:ap-south-1:123456789012:key/crs-forge-root",
        private_key_pem=ec_pem,
    )
    digest_hex = hashlib.sha256(b"release-bundle-v1").hexdigest()
    env_doc = kms.sign_digest_envelope(payload_sha256_hex=digest_hex, context={"env": "prod"})
    assert CloudKmsEnvelopeAdapter.verify_digest_envelope(env_doc, env_doc["public_key_pem"])["valid"] is True

    # 5. FastAPI Phase 38, Phase 39 & Wix Studio-inspired /studio Frontend
    audit_log = tmp_path / "audit.jsonl"
    ops_log = tmp_path / "ops.jsonl"
    db_path = tmp_path / "p39.sqlite3"
    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "e" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={},
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        ui = client.get("/studio")
        assert ui.status_code == 200
        assert "CRS-Forge Studio" in ui.text or "CRS &amp; Forge" in ui.text
        assert "Run Native C++17 Benchmark" in ui.text or "Execute Native Benchmark" in ui.text

        b_res = client.post("/api/v1/benchmarks/guard-suite", json={"iterations": 20, "fuzz_cases": 16})
        assert b_res.status_code == 200
        assert b_res.json()["fuzzing"]["zero_escapes"] is True

        w_res = client.post(
            "/api/v1/integrations/github/webhook",
            json={
                "webhook_secret": "gh-webhook-secret-2026",
                "signature_header": good_sig,
                "event_name": "pull_request",
                "delivery_id": "deliv-api-1",
                "raw_payload": raw_event.decode("utf-8"),
            },
        )
        assert w_res.status_code == 200
        assert w_res.json()["verified"] is True

        o_res = client.post(
            "/api/v1/integrations/oidc/verify-jwks",
            json={
                "token": id_token,
                "jwks": jwks,
                "expected_issuer": "https://accounts.google.com",
                "expected_audience": "crs-forge-client",
                "now_epoch": now,
            },
        )
        assert o_res.status_code == 200
        assert o_res.json()["valid"] is True

        k_res = client.post(
            "/api/v1/integrations/kms/sign-envelope",
            json={
                "provider": "AWS_KMS",
                "key_resource": "arn:aws:kms:ap-south-1:123456789012:key/crs-forge-root",
                "private_key_pem": ec_pem,
                "payload_sha256": digest_hex,
                "context": {"env": "prod"},
            },
        )
        assert k_res.status_code == 200
        assert k_res.json()["kms_envelope"]["payload_sha256"] == digest_hex