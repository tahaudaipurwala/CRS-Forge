from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.runtime.production_hardening import (
    ProductionHardeningConfig,
    SlidingWindowRateLimiter,
    install_production_hardening,
)


def test_phase37_hardening_health_probes_rate_limit_and_deploy_files(
    tmp_path: Path,
) -> None:
    audit_log = tmp_path / "audit.jsonl"
    ops_log = tmp_path / "ops.jsonl"
    db_path = tmp_path / "p37.sqlite3"
    audit_log.write_text(
        json.dumps({"seq": 1, "prev_hash": "0" * 64, "entry_hash": "d" * 64, "decision": "ALLOW"}) + "\n",
        encoding="utf-8",
    )

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={},
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        live = client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "ALIVE"
        assert live.headers["X-Content-Type-Options"] == "nosniff"
        assert live.headers["X-Frame-Options"] == "DENY"
        assert "X-Request-ID" in live.headers

        ready = client.get("/health/ready")
        assert ready.status_code in (200, 503)
        assert ready.json()["checks"]["sqlite_wal_store"]["ready"] is True

        diag = client.get("/api/v1/system/diagnostics")
        assert diag.status_code == 200
        assert diag.json()["architecture_phase"] == "37"

    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("10.0.0.1", now_mono=100.0)[0] is True
    assert limiter.allow("10.0.0.1", now_mono=101.0)[0] is True
    assert limiter.allow("10.0.0.1", now_mono=102.0)[0] is False

    strict_app = FastAPI()

    @strict_app.post("/api/v1/protected")
    def protected() -> dict[str, bool]:
        return {"ok": True}

    install_production_hardening(
        strict_app,
        config=ProductionHardeningConfig(
            enable_rate_limit=True,
            rate_limit_max_requests=1,
            rate_limit_window_seconds=60,
            require_api_key=True,
            api_key_secret="secret-key-2026",
        ),
        audit_log_path=audit_log,
        campaign_db_path=db_path,
    )
    with TestClient(strict_app) as sc:
        assert sc.post("/api/v1/protected").status_code == 401
        assert sc.post("/api/v1/protected", headers={"X-API-Key": "secret-key-2026"}).status_code == 200
        assert sc.post("/api/v1/protected", headers={"X-API-Key": "secret-key-2026"}).status_code == 429
        assert sc.get("/health/live").status_code == 200

    root = Path(__file__).resolve().parents[2]
    assert (root / "Dockerfile").is_file()
    assert (root / "docker-compose.yml").is_file()
    assert (root / "render.yaml").is_file()
    assert (root / "deploy" / "k8s" / "crs-forge.yaml").is_file()
    assert (root / ".github" / "workflows" / "ci.yml").is_file()