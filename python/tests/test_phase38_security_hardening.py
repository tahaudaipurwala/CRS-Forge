from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from crs_forge.cli.scope_signer import build_and_sign_scope, generate_ecdsa_p256_keypair
from crs_forge.mcp.guard_proxy import MCPGuardProxy
from crs_forge.models.guard_contracts import OperationCategory, TrustZone
from crs_forge.pipeline.patch_applier import (
    ControlledPatchApplier,
    rollback_attested_manifest_entry,
    sha256_bytes,
)
from crs_forge.pipeline.workspace_scanner import discover_workspace_targets
from crs_forge.runtime.production_hardening import (
    ProductionHardeningConfig,
    SlidingWindowRateLimiter,
    install_production_hardening,
)
from crs_forge.saas.control_plane import SaaSControlPlane
from crs_forge.saas.github_webhook import TenantAuthError, handle_github_webhook


def test_workspace_scanner_blocks_relative_exclusions_and_sensitive_files(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (ws / "private").mkdir()
    (ws / "private" / "vault.py").write_text("SECRET = '1'\n", encoding="utf-8")
    (ws / ".env.local").write_text("TOKEN=abc\n", encoding="utf-8")
    (ws / "tls.key").write_text("PRIVATE\n", encoding="utf-8")

    res = discover_workspace_targets(ws, excluded_targets=["private"])
    assert len(res.source_files) == 1
    assert res.source_files[0].endswith("/main.py")
    assert res.skipped_excluded_count >= 1
    assert res.skipped_sensitive_count == 2


def test_patch_applier_blocks_campaign_id_traversal(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    target = ws / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"

    applier = ControlledPatchApplier(tmp_path / "backups")
    with pytest.raises(ValueError, match="campaign_id"):
        applier.apply_patch(
            target_file=target,
            unified_diff=diff,
            require_regression_pass=False,
            campaign_id="../../escaped_dir",
        )


def test_rollback_enforces_workspace_and_backup_root_containment(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    backups = tmp_path / "backups"
    ws.mkdir()
    outside.mkdir()
    backups.mkdir()

    ext_target = outside / "victim.py"
    ext_target.write_text("v = 2\n", encoding="utf-8")
    bak = backups / "victim.py.bak"
    bak.write_text("v = 1\n", encoding="utf-8")

    with pytest.raises(ValueError, match="escapes authorized root"):
        rollback_attested_manifest_entry(
            target_file=ext_target,
            backup_file=bak,
            expected_patched_sha256=sha256_bytes(b"v = 2\n"),
            expected_base_sha256=sha256_bytes(b"v = 1\n"),
            workspace_root=ws,
            backup_root=backups,
        )


def test_production_hardening_enforces_api_key_on_get_and_fail_closed_misconfig() -> None:
    app = FastAPI()
    install_production_hardening(
        app,
        config=ProductionHardeningConfig(
            enable_rate_limit=True,
            rate_limit_max_requests=5,
            require_api_key=True,
            api_key_secret="super-secret-key-2026",
        ),
    )
    client = TestClient(app)

    r_unauth = client.get("/api/v1/system/diagnostics")
    assert r_unauth.status_code == 401

    r_auth = client.get("/api/v1/system/diagnostics", headers={"X-API-Key": "super-secret-key-2026"})
    assert r_auth.status_code == 200
    assert r_auth.headers["X-Frame-Options"] == "DENY"
    assert r_auth.headers["Content-Security-Policy"] == "default-src 'none'; frame-ancestors 'none'"

    app_misconf = FastAPI()
    install_production_hardening(
        app_misconf,
        config=ProductionHardeningConfig(require_api_key=True, api_key_secret=""),
    )
    r_503 = TestClient(app_misconf).get("/api/v1/system/diagnostics")
    assert r_503.status_code == 503


def test_rate_limiter_bounds_client_memory() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60, max_tracked_clients=64)
    for i in range(200):
        allowed, _, _ = limiter.allow(f"10.0.0.{i}", now_mono=100.0)
        assert allowed
    assert len(limiter._events) <= 64


def test_github_webhook_rejects_oversized_and_prevents_repo_enumeration(tmp_path: Path) -> None:
    cp = SaaSControlPlane(tmp_path / "saas.db")
    oversized = b"{" + (b" " * 1_100_000) + b"}"
    with pytest.raises(ValueError, match="maximum allowed size"):
        handle_github_webhook(
            control_plane=cp,
            event_type="push",
            raw_body=oversized,
            signature_header="sha256=deadbeef",
            default_webhook_secret="secret",
            workspace_dir=tmp_path,
        )

    body = json.dumps({"repository": {"full_name": "nonexistent/repo"}}).encode("utf-8")
    with pytest.raises(TenantAuthError, match="Webhook authentication failed"):
        handle_github_webhook(
            control_plane=cp,
            event_type="push",
            raw_body=body,
            signature_header="sha256=deadbeef",
            default_webhook_secret="secret",
            workspace_dir=tmp_path,
        )


def test_mcp_guard_proxy_blocks_traversal_nested_secrets_and_oversized_frames(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "main.py").write_text("print(1)\n", encoding="utf-8")

    priv_path = tmp_path / "k1.pem"
    keys_path = tmp_path / "trusted_keys.json"
    key_res = generate_ecdsa_p256_keypair(
        key_id="k1",
        private_key_path=priv_path,
        trusted_keys_path=keys_path,
    )

    signed_scope = build_and_sign_scope(
        scope_id="scope-mcp-hardening-01",
        owner_identity="secops@crs-forge.local",
        authorized_project="crs-forge",
        trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
        allowed_targets=[ws.as_posix()],
        excluded_targets=[],
        allowed_operations=[OperationCategory.CODE_REVIEW, OperationCategory.STATIC_ANALYSIS],
        approved_by="lead-secops@crs-forge.local",
        approval_reference="CAB-2026-38",
        max_approved_tier=1,
        approval_token=None,
        key_id="k1",
        private_key_path=priv_path,
    )

    proxy = MCPGuardProxy(
        raw_scope_json=json.dumps(signed_scope),
        trusted_public_keys={"k1": key_res.public_key_spki_b64},
        audit_log_path=tmp_path / "audit.jsonl",
        workspace_root=ws,
    )

    dec_trav, _ = proxy.evaluate_rpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "../../outside.py"}}
    )
    assert not dec_trav.allowed
    assert "escapes workspace root" in dec_trav.reason

    dec_nested, _ = proxy.evaluate_rpc_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "inspect_files", "arguments": {"nested": {"paths": ["config/.env.prod"]}}},
        }
    )
    assert not dec_nested.allowed

    dec_cmd, _ = proxy.evaluate_rpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "run_cmd", "arguments": {"payload": {"cmd": "echo $(cat /etc/passwd)"}}},
        }
    )
    assert not dec_cmd.allowed

    in_buf = io.StringIO("x" * 1_100_000 + "\n")
    out_buf = io.StringIO()
    proxy.process_stdio_stream(in_buf, out_buf)
    resp = json.loads(out_buf.getvalue().strip())
    assert resp["error"]["code"] == -32600


def test_frontend_ui_renders_research_metrics_and_eliminates_innerhtml_xss() -> None:
    from crs_forge.api.console_ui import render_operator_console_html
    from crs_forge.web.studio_ui import render_studio_command_center_html

    studio_html = render_studio_command_center_html()
    console_html = render_operator_console_html()

    # Research paper metrics & 6-layer security matrix rendered on landing page
    assert "92.9%" in studio_html
    assert "0.900" in studio_html
    assert "N = 450" in studio_html
    assert "6-Layer Deterministic Anti-AI" in studio_html

    # Zero unsafe innerHTML assignment in either frontend UI
    assert "tbody.innerHTML" not in studio_html
    assert "tbody.innerHTML" not in console_html


def test_cli_init_and_scan_quickstart_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from crs_forge.cli.main import main as cli_main

    ws = tmp_path / "quickstart_repo"
    ws.mkdir()
    (ws / "app.py").write_text(
        "import subprocess\ndef run(cmd: str) -> None:\n    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (ws / ".env").write_text("API_KEY=secret123\n", encoding="utf-8")

    rc_init = cli_main(["init", "--workspace", str(ws), "--deny", ".env,secrets/**,*.pem"])
    assert rc_init == 0
    init_out = json.loads(capsys.readouterr().out)
    assert init_out["status"] == "INITIALIZED"
    assert (ws / ".crs-forge" / "scope.json").is_file()

    sarif_path = ws / ".crs-forge" / "report.sarif"
    rc_scan = cli_main(["scan", "--workspace", str(ws), "--out", str(sarif_path)])
    assert rc_scan == 0
    scan_out = json.loads(capsys.readouterr().out)
    assert scan_out["status"] == "COMPLETED"
    assert sarif_path.is_file()
