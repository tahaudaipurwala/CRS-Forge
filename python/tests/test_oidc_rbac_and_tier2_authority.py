from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.auth.sso_rbac import (
    Tier2ApprovalAuthority,
    compute_patched_files_digest,
    evaluate_rbac_permission,
    verify_oidc_id_token,
)
from crs_forge.cli.main import main as cli_main
from crs_forge.vcs.pr_bot import AutonomousPrBot


def _mint_test_oidc_jwt(
    *,
    rsa_priv: rsa.RSAPrivateKey,
    kid: str,
    claims: dict[str, object],
) -> str:
    def _b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = (
        f"{_b64u(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64u(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")
    sig = rsa_priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input.decode('ascii')}.{_b64u(sig)}"


def test_phase32_oidc_sso_rbac_and_tier2_approval_authority(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p32_authority.pem"
    trusted_json = tmp_path / "p32_trusted.json"
    replay_db = tmp_path / "p32_replay.sqlite3"
    audit_log = tmp_path / "p32_audit.jsonl"
    ops_log = tmp_path / "p32_ops.jsonl"
    db_path = tmp_path / "p32.sqlite3"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "e" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "t2-auth-root-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))

    # 1. Verify OIDC RS256 ID token & RBAC group -> role resolution
    idp_rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp_pub_pem = idp_rsa_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    jwks_keys = {"okta-kid-2026": idp_pub_pem}

    now = int(time.time())
    approver_jwt = _mint_test_oidc_jwt(
        rsa_priv=idp_rsa_priv,
        kid="okta-kid-2026",
        claims={
            "iss": "https://idp.finscale.in",
            "aud": "crs-forge-enterprise",
            "sub": "okta|sec-lead-09",
            "email": "sec.lead@finscale.in",
            "email_verified": True,
            "groups": ["crs-operators", "crs-security-approvers"],
            "iat": now - 10,
            "exp": now + 600,
        },
    )
    principal = verify_oidc_id_token(
        id_token=approver_jwt,
        jwks_public_keys=jwks_keys,
        expected_issuer="https://idp.finscale.in",
        expected_audience="crs-forge-enterprise",
        now_epoch=now,
    )
    assert principal.valid is True
    assert principal.resolved_role == "security_approver"
    assert evaluate_rbac_permission(role=principal.resolved_role, required_permission="tier2:approve") is True
    assert evaluate_rbac_permission(role="auditor", required_permission="tier2:approve") is False

    # Wrong audience must fail closed
    wrong_aud = verify_oidc_id_token(
        id_token=approver_jwt,
        jwks_public_keys=jwks_keys,
        expected_issuer="https://idp.finscale.in",
        expected_audience="wrong-client-id",
        now_epoch=now,
    )
    assert wrong_aud.valid is False

    # 2. Mint ECDSA P-256 signed Tier-2 Approval Token bound to exact patched files
    authority = Tier2ApprovalAuthority(
        trusted_public_keys=trusted_keys,
        key_id="t2-auth-root-01",
        private_key_path=priv_pem,
        replay_db_path=replay_db,
    )
    patched = {"src/config.py": "import yaml\ndata = yaml.safe_load(raw)\n"}
    digest = compute_patched_files_digest(patched)

    minted = authority.mint_tier2_token(
        project_id="finscale/core",
        approver_sub=principal.subject,
        approver_email=principal.email,
        approver_role=principal.resolved_role,
        action_scope="pr:open",
        target_digest=digest,
        ttl_seconds=600,
        single_use=True,
    )
    t2_token = minted["tier2_approval_token"]
    assert t2_token.startswith("crs_t2.")

    # 3. End-to-end integration with Phase 31 AutonomousPrBot
    bot = AutonomousPrBot(provider="github", dry_run=True)

    # Tampered file diff must be rejected by target_digest binding
    tampered_verifier = authority.build_pr_bot_verifier(
        expected_project_id="finscale/core",
        patched_files={"src/config.py": "import yaml\ndata = yaml.load(raw)\n"},
        consume=True,
    )
    blocked_pr = bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="Tampered patch attempt",
        summary="Should fail digest match",
        patched_files={"src/config.py": "import yaml\ndata = yaml.load(raw)\n"},
        tier2_approval_token=t2_token,
        tier2_verifier=tampered_verifier,
        key_id="t2-auth-root-01",
        private_key_path=priv_pem,
    )
    assert blocked_pr.created is False
    assert blocked_pr.http_status == 403

    # Exact matching diff succeeds and consumes the single-use token
    valid_verifier = authority.build_pr_bot_verifier(
        expected_project_id="finscale/core",
        patched_files=patched,
        consume=True,
    )
    created_pr = bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="fix(security): replace yaml.load with yaml.safe_load",
        summary="Approved by security lead via OIDC SSO.",
        patched_files=patched,
        tier2_approval_token=t2_token,
        tier2_verifier=valid_verifier,
        key_id="t2-auth-root-01",
        private_key_path=priv_pem,
    )
    assert created_pr.created is True

    # Replaying the same single-use Tier-2 token a second time must fail closed
    replay_pr = bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="Replay PR attempt",
        summary="Must fail replay check",
        patched_files=patched,
        tier2_approval_token=t2_token,
        tier2_verifier=valid_verifier,
        key_id="t2-auth-root-01",
        private_key_path=priv_pem,
    )
    assert replay_pr.created is False
    assert replay_pr.http_status == 403

    # 4. CLI mint-tier2-token & verify-tier2-token
    patches_json = tmp_path / "cli_patches.json"
    patches_json.write_text(json.dumps(patched), encoding="utf-8")

    assert cli_main([
        "mint-tier2-token",
        "--project-id", "finscale/core",
        "--approver-sub", "okta|sec-lead-09",
        "--approver-email", "sec.lead@finscale.in",
        "--patches-file", str(patches_json),
        "--key-id", "t2-auth-root-01",
        "--private-key", str(priv_pem),
    ]) == 0
    cli_minted = json.loads(capsys.readouterr().out)

    assert cli_main([
        "verify-tier2-token",
        "--token", cli_minted["tier2_approval_token"],
        "--project-id", "finscale/core",
        "--patches-file", str(patches_json),
        "--trusted-keys", str(trusted_json),
        "--replay-db", str(replay_db),
        "--consume",
    ]) == 0
    capsys.readouterr()

    # 5. FastAPI Phase 32 endpoints
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        intro_res = client.post(
            "/api/v1/auth/oidc/introspect",
            json={
                "id_token": approver_jwt,
                "jwks_public_keys": jwks_keys,
                "expected_issuer": "https://idp.finscale.in",
                "expected_audience": "crs-forge-enterprise",
            },
        )
        assert intro_res.status_code == 200
        assert intro_res.json()["resolved_role"] == "security_approver"

        # Viewer role must receive HTTP 403 on mint
        denied_mint = client.post(
            "/api/v1/auth/tier2/mint",
            json={
                "project_id": "finscale/core",
                "approver_sub": "okta|viewer-01",
                "approver_email": "viewer@finscale.in",
                "approver_role": "viewer",
                "key_id": "t2-auth-root-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert denied_mint.status_code == 403

        ok_mint = client.post(
            "/api/v1/auth/tier2/mint",
            json={
                "project_id": "finscale/core",
                "approver_sub": "okta|sec-lead-09",
                "approver_email": "sec.lead@finscale.in",
                "approver_role": "security_approver",
                "patched_files": patched,
                "key_id": "t2-auth-root-01",
                "private_key_path": str(priv_pem),
            },
        )
        assert ok_mint.status_code == 200
        api_token = ok_mint.json()["tier2_approval_token"]

        ok_verify = client.post(
            "/api/v1/auth/tier2/verify",
            json={
                "token": api_token,
                "expected_project_id": "finscale/core",
                "patched_files": patched,
                "consume": True,
            },
        )
        assert ok_verify.status_code == 200
        assert ok_verify.json()["valid"] is True
        assert ok_verify.json()["consumed"] is True

        replay_verify = client.post(
            "/api/v1/auth/tier2/verify",
            json={
                "token": api_token,
                "expected_project_id": "finscale/core",
                "patched_files": patched,
                "consume": True,
            },
        )
        assert replay_verify.status_code == 200
        assert replay_verify.json()["valid"] is False