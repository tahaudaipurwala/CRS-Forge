from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.vcs.pr_bot import (
    AutonomousPrBot,
    InlineReviewAnnotation,
    generate_github_app_jwt,
)


def test_phase31_autonomous_pr_bot_check_runs_and_tier2_signed_prs(
    tmp_path: Path, capsys
) -> None:
    priv_pem = tmp_path / "p31_authority.pem"
    trusted_json = tmp_path / "p31_trusted.json"
    audit_log = tmp_path / "p31_audit.jsonl"
    ops_log = tmp_path / "p31_ops.jsonl"
    db_path = tmp_path / "p31.sqlite3"

    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "f" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    assert cli_main([
        "keygen",
        "--key-id", "pr-bot-signer-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))

    # 1. Generate an ephemeral RSA keypair for GitHub App RS256 JWT minting
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    app_jwt = generate_github_app_jwt(app_id="994120", private_key_pem=rsa_pem)
    parts = app_jwt.split(".")
    assert len(parts) == 3
    claims_json = json.loads(base64.urlsafe_b64decode(parts[1] + "===").decode("utf-8"))
    assert claims_json["iss"] == "994120"

    # 2. Mock GitHub App transport: installation token exchange, Check Run, branch/commit/PR
    gh_calls: list[tuple[str, str, dict[str, Any]]] = []

    def fake_github_transport(
        method: str,
        url: str,
        body: bytes | None,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]:
        parsed = json.loads(body.decode("utf-8")) if body else {}
        gh_calls.append((method, url, parsed))
        if url.endswith("/access_tokens"):
            assert headers["Authorization"].startswith("Bearer ")
            return 201, json.dumps({"token": "ghs_live_inst_token_987654"})
        if url.endswith("/check-runs"):
            return 201, json.dumps({"id": 77123, "html_url": "https://github.com/finscale/core/runs/77123"})
        if "/git/ref/heads/" in url:
            return 200, json.dumps({"object": {"sha": "abc123base456"}})
        if url.endswith("/git/refs"):
            return 201, json.dumps({"ref": parsed["ref"]})
        if "/contents/" in url:
            return 201, json.dumps({"content": {"path": url.split("/contents/")[-1]}})
        if url.endswith("/pulls"):
            return 201, json.dumps({"number": 42, "html_url": "https://github.com/finscale/core/pull/42"})
        return 404, '{"message":"not found"}'

    gh_bot = AutonomousPrBot(
        provider="github",
        github_app_id="994120",
        github_app_private_key_pem=rsa_pem,
        github_installation_id="551002",
        transport=fake_github_transport,
    )

    cr_res = gh_bot.publish_guard_check_run(
        repository="finscale/core",
        head_sha="deadbeef1234567890",
        conclusion="failure",
        title="Unsafe yaml.load() blocked by CRS-Forge Guard",
        summary="Detected CWE-502 unsafe deserialization in `src/config.py`.",
        annotations=[
            InlineReviewAnnotation(
                path="src/config.py",
                start_line=18,
                end_line=18,
                annotation_level="failure",
                title="CWE-502 Unsafe YAML Deserialization",
                message="Replace yaml.load(raw) with yaml.safe_load(raw).",
            )
        ],
        trust_center_url="https://trust.finscale.in/api/v1/trust-center/finscale-core.html",
        transparency_checkpoint_id="sth_demo9876543210",
    )
    assert cr_res.published is True
    assert cr_res.check_run_id == "77123"
    assert cr_res.annotations_count == 1

    # 3. Fail-closed checks: missing Tier-2 token and blocked .env secret path
    denied_no_token = gh_bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="Fix unsafe YAML load",
        summary="Automated fix",
        patched_files={"src/config.py": "import yaml\ndata = yaml.safe_load(raw)\n"},
        tier2_approval_token="",
        key_id="pr-bot-signer-01",
        private_key_path=priv_pem,
    )
    assert denied_no_token.created is False
    assert denied_no_token.http_status == 403

    denied_secret_path = gh_bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="Mutate env",
        summary="Blocked",
        patched_files={".env.production": "SECRET=leaked\n"},
        tier2_approval_token="tier2_approved_token_abcdef123456",
        key_id="pr-bot-signer-01",
        private_key_path=priv_pem,
    )
    assert denied_secret_path.created is False
    assert denied_secret_path.http_status == 403

    # 4. Authorized Tier-2 signed GitHub PR creation & ECDSA P-256 attestation verification
    pr_res = gh_bot.open_signed_remediation_pr(
        repository="finscale/core",
        base_branch="main",
        head_branch="crs-forge/fix-cwe-502",
        title="fix(security): replace yaml.load with yaml.safe_load",
        summary="Sandbox-verified remediation for CWE-502 in `src/config.py`.",
        patched_files={"src/config.py": "import yaml\ndata = yaml.safe_load(raw)\n"},
        tier2_approval_token="tier2_approved_token_abcdef123456",
        key_id="pr-bot-signer-01",
        private_key_path=priv_pem,
        trust_center_url="https://trust.finscale.in/api/v1/trust-center/finscale-core.html",
        transparency_checkpoint_id="sth_demo9876543210",
    )
    assert pr_res.created is True
    assert pr_res.pr_number == 42
    assert pr_res.files_patched == ["src/config.py"]

    att_body = pr_res.attestation_envelope["attestation"]
    sig_block = pr_res.attestation_envelope["signature"]
    canonical_att = json.dumps(att_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    raw_pub = trusted_keys["pr-bot-signer-01"].strip()
    pub_key = (
        serialization.load_pem_public_key(raw_pub.encode("utf-8"))
        if raw_pub.startswith("-----BEGIN ")
        else serialization.load_der_public_key(base64.b64decode(raw_pub))
    )
    assert isinstance(pub_key, ec.EllipticCurvePublicKey)
    pub_key.verify(base64.b64decode(sig_block["signature_b64"]), canonical_att, ec.ECDSA(hashes.SHA256()))

    # 5. GitLab Merge Request & Commit Status flow
    def fake_gitlab_transport(
        method: str,
        url: str,
        body: bytes | None,
        headers: dict[str, str],
        timeout: float,
    ) -> tuple[int, str]:
        assert headers["PRIVATE-TOKEN"] == "glpat-demo-token"
        if "/statuses/" in url:
            return 201, json.dumps({"id": 901, "target_url": "https://trust.finscale.in"})
        if url.endswith("/repository/commits"):
            return 201, json.dumps({"id": "c0mm1t123"})
        if url.endswith("/merge_requests"):
            return 201, json.dumps({"iid": 19, "web_url": "https://gitlab.com/finscale/core/-/merge_requests/19"})
        return 200, "{}"

    gl_bot = AutonomousPrBot(
        provider="gitlab",
        access_token="glpat-demo-token",
        transport=fake_gitlab_transport,
    )
    mr_res = gl_bot.open_signed_remediation_pr(
        repository="finscale/core",
        title="fix(security): harden config parser",
        summary="GitLab MR remediation with Tier-2 approval.",
        patched_files={"src/config.py": "import yaml\ndata = yaml.safe_load(raw)\n"},
        tier2_approval_token="tier2_approved_token_gitlab_999",
        key_id="pr-bot-signer-01",
        private_key_path=priv_pem,
    )
    assert mr_res.created is True
    assert mr_res.pr_number == 19

    # 6. CLI dry-run & FastAPI Phase 31 endpoints
    patches_json = tmp_path / "patches.json"
    patches_json.write_text(json.dumps({"src/app.py": "print('safe')\n"}), encoding="utf-8")

    assert cli_main([
        "publish-check-run",
        "--repository", "finscale/core",
        "--head-sha", "cafebabe1234",
        "--conclusion", "success",
        "--title", "CRS-Forge Guard Gate Passed",
        "--summary", "Zero policy or vulnerability violations.",
        "--dry-run",
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "open-remediation-pr",
        "--repository", "finscale/core",
        "--title", "fix(security): CLI dry-run PR",
        "--summary", "Attested remediation.",
        "--patches-file", str(patches_json),
        "--tier2-token", "tier2_cli_approval_token_123456",
        "--key-id", "pr-bot-signer-01",
        "--private-key", str(priv_pem),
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
        api_cr = client.post(
            "/api/v1/vcs/check-runs/publish",
            json={
                "repository": "finscale/core",
                "head_sha": "112233445566",
                "conclusion": "success",
                "title": "CRS-Forge Gate Passed",
                "summary": "All checks green.",
                "dry_run": True,
            },
        )
        assert api_cr.status_code == 200
        assert api_cr.json()["published"] is True

        api_pr = client.post(
            "/api/v1/vcs/remediation-prs/open",
            json={
                "repository": "finscale/core",
                "title": "fix(security): API dry-run PR",
                "summary": "Verified fix.",
                "patched_files": {"src/app.py": "print('hardened')\n"},
                "tier2_approval_token": "tier2_api_token_9876543210",
                "key_id": "pr-bot-signer-01",
                "private_key_path": str(priv_pem),
                "dry_run": True,
            },
        )
        assert api_pr.status_code == 200
        assert api_pr.json()["created"] is True