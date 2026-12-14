from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase24_cursor_vscode_vibe_coder_shield_extension_and_autofix(
    tmp_path: Path, capsys
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    ext_dir = repo_root / "extensions" / "vscode-crs-forge"

    # 1. Verify native Cursor / VS Code extension manifest & TypeScript sources exist
    pkg_json = ext_dir / "package.json"
    assert pkg_json.is_file(), f"Missing extension manifest at {pkg_json}"
    manifest = json.loads(pkg_json.read_text(encoding="utf-8"))
    commands = {c["command"] for c in manifest["contributes"]["commands"]}
    assert {
        "crsForge.scanCurrentFile",
        "crsForge.fixAllInFile",
        "crsForge.configureMcpFirewall",
        "crsForge.toggleAutoShield",
    }.issubset(commands)

    for rel_ts in (
        "src/extension.ts",
        "src/scanner.ts",
        "src/quickFixProvider.ts",
        "src/statusBar.ts",
        "src/mcpConfig.ts",
    ):
        assert (ext_dir / rel_ts).is_file(), f"Missing TypeScript extension module: {rel_ts}"

    # 2. Test 1-second Vibe-Coder Shield CLI scan + verified auto-patch in-place
    vuln_py = tmp_path / "vibe_app.py"
    vuln_py.write_text(
        'import yaml\n\nAPI_KEY = "sk-live-secret-token-987654321"\n\n'
        "def load_cfg(raw: str):\n    return yaml.load(raw)\n",
        encoding="utf-8",
    )

    rc_scan = cli_main(["vibe-shield", "--file", str(vuln_py)])
    assert rc_scan == 1
    scan_doc = json.loads(capsys.readouterr().out)
    assert scan_doc["safe_to_launch"] is False
    assert scan_doc["badge_state"] == "ISSUES_DETECTED"
    assert scan_doc["findings_count"] == 2

    rc_fix = cli_main(["vibe-shield", "--file", str(vuln_py), "--auto-fix", "--apply"])
    assert rc_fix == 0
    fix_doc = json.loads(capsys.readouterr().out)
    assert fix_doc["safe_to_launch"] is True
    assert fix_doc["badge_state"] == "SAFE_TO_LAUNCH"
    assert fix_doc["badge_label"] == "Safe to Launch"
    assert fix_doc["fixes_applied_count"] == 2
    assert "yaml.safe_load(" in vuln_py.read_text(encoding="utf-8")
    assert "sk-live-secret-token-987654321" not in vuln_py.read_text(encoding="utf-8")

    # 3. Test FastAPI /api/v1/editor/vibe-shield endpoint for C++ and Python files
    audit_log = tmp_path / "p24_audit.jsonl"
    ops_log = tmp_path / "p24_ops.jsonl"
    db_path = tmp_path / "p24.sqlite3"

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={},
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        cpp_res = client.post(
            "/api/v1/editor/vibe-shield",
            json={
                "file_path": "firmware/input.cpp",
                "content": "#include <cstdio>\nvoid read_line() { char buf[64]; gets(buf); }\n",
                "auto_fix": True,
            },
        )
        assert cpp_res.status_code == 200
        cpp_body = cpp_res.json()
        assert cpp_body["safe_to_launch"] is True
        assert cpp_body["badge_label"] == "Safe to Launch"
        assert "fgets(buf, sizeof(buf), stdin)" in cpp_body["patched_content"]