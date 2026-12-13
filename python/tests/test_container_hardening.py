from __future__ import annotations

from pathlib import Path

from crs_forge.pipeline.polyglot_scanners import scan_single_polyglot_file


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def test_phase20_container_hardening_and_operator_runbook() -> None:
    root = _repo_root()
    dockerfile = root / "Dockerfile"
    dockerignore = root / ".dockerignore"
    compose_file = root / "docker-compose.yml"
    readme_file = root / "README.md"

    assert dockerfile.is_file(), "Missing root Dockerfile"
    assert dockerignore.is_file(), "Missing root .dockerignore"
    assert compose_file.is_file(), "Missing root docker-compose.yml"
    assert readme_file.is_file(), "Missing root README.md"

    # 1. Self-scan Dockerfile using CRS-Forge Phase 19 Dockerfile security scanner
    lang, findings = scan_single_polyglot_file(dockerfile)
    assert lang == "dockerfile"
    assert findings == [], f"Dockerfile triggered security findings: {findings}"

    df_text = dockerfile.read_text(encoding="utf-8")
    assert "AS builder" in df_text
    assert "AS runtime" in df_text
    assert "libcrs_guard_ffi.so" in df_text
    assert "USER 10001:10001" in df_text
    assert "HEALTHCHECK" in df_text

    # 2. Verify .dockerignore excludes sensitive and build artifacts
    di_lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines() if ln.strip()}
    for required_ignore in {".git", ".venv", "cpp/build", "*.pem", "*.sqlite3"}:
        assert required_ignore in di_lines

    # 3. Verify docker-compose.yml runtime hardening directives
    compose_text = compose_file.read_text(encoding="utf-8")
    assert 'user: "10001:10001"' in compose_text
    assert "read_only: true" in compose_text
    assert "ALL" in compose_text and "cap_drop:" in compose_text
    assert "no-new-privileges:true" in compose_text
    assert "/app/config:ro" in compose_text
    assert "127.0.0.1:8000:8000" in compose_text

    # 4. Verify README.md operator runbook covers architecture, quickstart, and threat model
    readme_text = readme_file.read_text(encoding="utf-8")
    assert "CRS-Forge v1.0" in readme_text
    assert "crs_guard_ffi" in readme_text
    assert "Threat-Model Mitigation Matrix" in readme_text
