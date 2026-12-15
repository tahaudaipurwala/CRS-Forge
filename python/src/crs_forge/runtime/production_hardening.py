from __future__ import annotations

import hmac
import os
import sqlite3
import threading
import time
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


@dataclass(frozen=True)
class ProductionHardeningConfig:
    enable_rate_limit: bool = True
    rate_limit_max_requests: int = 180
    rate_limit_window_seconds: int = 60
    rate_limit_max_tracked_clients: int = 10_000
    require_api_key: bool = False
    api_key_secret: str = ""
    cors_origins: tuple[str, ...] = ("*",)

    @classmethod
    def from_env(cls) -> "ProductionHardeningConfig":
        rl_enabled = os.getenv("CRS_RATE_LIMIT_ENABLED", "1").strip().lower() in ("1", "true", "yes")
        rl_max = max(1, int(os.getenv("CRS_RATE_LIMIT_MAX_REQUESTS", "180")))
        rl_win = max(1, int(os.getenv("CRS_RATE_LIMIT_WINDOW_SECONDS", "60")))
        rl_cap = max(64, int(os.getenv("CRS_RATE_LIMIT_MAX_CLIENTS", "10000")))
        secret = os.getenv("CRS_API_KEY", "").strip()
        req_key = bool(secret) or (os.getenv("CRS_REQUIRE_API_KEY", "0").strip().lower() in ("1", "true", "yes"))
        raw_cors = os.getenv("CRS_CORS_ORIGINS", "*").strip()
        origins = tuple(o.strip() for o in raw_cors.split(",") if o.strip()) or ("*",)
        return cls(
            enable_rate_limit=rl_enabled,
            rate_limit_max_requests=rl_max,
            rate_limit_window_seconds=rl_win,
            rate_limit_max_tracked_clients=rl_cap,
            require_api_key=req_key,
            api_key_secret=secret,
            cors_origins=origins,
        )


class SlidingWindowRateLimiter:
    """Thread-safe, bounded-memory sliding-window token limiter keyed by client IP."""

    def __init__(
        self,
        max_requests: int = 180,
        window_seconds: int = 60,
        max_tracked_clients: int = 10_000,
    ) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.max_tracked_clients = max(64, int(max_tracked_clients))
        self._lock = threading.Lock()
        self._events: OrderedDict[str, deque[float]] = OrderedDict()

    def allow(self, client_key: str, now_mono: float | None = None) -> tuple[bool, int, int]:
        now = time.monotonic() if now_mono is None else float(now_mono)
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._events.get(client_key)
            if q is None:
                while len(self._events) >= self.max_tracked_clients:
                    self._events.popitem(last=False)
                q = deque()
                self._events[client_key] = q
            else:
                self._events.move_to_end(client_key)

            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, 0, retry_after
            q.append(now)
            return True, max(0, self.max_requests - len(q)), 0


def _constant_time_secret_match(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def evaluate_system_readiness(
    *,
    audit_log_path: str | Path | None = None,
    campaign_db_path: str | Path | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    redact_paths: bool = False,
) -> dict[str, Any]:
    """Runs bounded dependency checks across C++17 Guard, SQLite WAL store, and audit log storage."""
    checks: dict[str, dict[str, Any]] = {}
    all_ready = True

    cpp_ready = False
    cpp_detail = "C++17 Guard shared library not loaded"
    try:
        from crs_forge.guard.bridge import CppGuardBridge

        bridge = CppGuardBridge()
        cpp_ready = True
        if redact_paths:
            cpp_detail = "C++17 Guard kernel active"
        else:
            cpp_detail = f"Loaded C++17 Guard kernel: {getattr(bridge, 'lib_path', 'active')}"
    except Exception as exc:
        cpp_ready = False
        cpp_detail = "C++17 Guard unavailable" if redact_paths else f"C++17 Guard unavailable: {exc}"
    checks["cpp17_guard_kernel"] = {"ready": cpp_ready, "detail": cpp_detail}
    if not cpp_ready:
        all_ready = False

    db_ready = True
    db_detail = "Default SQLite WAL store"
    if campaign_db_path is not None:
        try:
            db_p = Path(campaign_db_path)
            db_p.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(str(db_p), timeout=2.0) as conn:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("SELECT 1;").fetchone()
            db_ready = True
            db_detail = "SQLite WAL healthy" if redact_paths else f"SQLite WAL healthy at {db_p}"
        except Exception as exc:
            db_ready = False
            db_detail = "SQLite WAL error" if redact_paths else f"SQLite WAL error: {exc}"
    checks["sqlite_wal_store"] = {"ready": db_ready, "detail": db_detail}
    if not db_ready:
        all_ready = False

    audit_ready = True
    audit_detail = "Default audit directory"
    if audit_log_path is not None:
        try:
            a_p = Path(audit_log_path)
            a_p.parent.mkdir(parents=True, exist_ok=True)
            audit_ready = os.access(str(a_p.parent), os.W_OK)
            audit_detail = "Audit directory writable" if redact_paths else f"Audit directory writable: {a_p.parent}"
        except Exception as exc:
            audit_ready = False
            audit_detail = "Audit directory error" if redact_paths else f"Audit directory error: {exc}"
    checks["audit_log_storage"] = {"ready": audit_ready, "detail": audit_detail}
    if not audit_ready:
        all_ready = False

    keys = trusted_public_keys or {}
    checks["trusted_keyring"] = {
        "ready": True,
        "key_count": len(keys),
        "key_ids": [] if redact_paths else sorted(keys.keys()),
    }

    return {
        "ready": all_ready,
        "status": "READY" if all_ready else "DEGRADED",
        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checks": checks,
    }


def install_production_hardening(
    app: FastAPI,
    *,
    config: ProductionHardeningConfig | None = None,
    audit_log_path: str | Path | None = None,
    campaign_db_path: str | Path | None = None,
    trusted_public_keys: dict[str, str] | None = None,
) -> None:
    """Installs CORS, strict security headers, constant-time API-key auth, rate-limiting, and health probes."""
    cfg = config or ProductionHardeningConfig.from_env()
    limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_max_requests,
        window_seconds=cfg.rate_limit_window_seconds,
        max_tracked_clients=cfg.rate_limit_max_tracked_clients,
    )
    started_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    started_mono = time.monotonic()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
    )

    @app.middleware("http")
    async def crs_security_and_rate_limit_middleware(request: Request, call_next):
        raw_req_id = request.headers.get("X-Request-ID", "").strip()
        req_id = raw_req_id[:64] if raw_req_id and raw_req_id.isascii() else f"req_{uuid.uuid4().hex[:12]}"
        path = request.url.path
        is_probe = path.startswith("/health/")

        if cfg.require_api_key and path.startswith("/api/v1/") and request.method != "OPTIONS":
            if not cfg.api_key_secret:
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Service misconfigured: API key enforcement enabled without secret.", "request_id": req_id},
                    headers={"X-Request-ID": req_id},
                )
            provided = request.headers.get("X-API-Key", "").strip()
            auth_hdr = request.headers.get("Authorization", "").strip()
            if not provided and auth_hdr.lower().startswith("bearer "):
                provided = auth_hdr[7:].strip()
            if not _constant_time_secret_match(provided, cfg.api_key_secret):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Unauthorized: invalid or missing API key.", "request_id": req_id},
                    headers={"X-Request-ID": req_id},
                )

        remaining = cfg.rate_limit_max_requests
        if cfg.enable_rate_limit and not is_probe:
            client_ip = request.client.host if request.client else "unknown"
            allowed, remaining, retry_after = limiter.allow(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded.", "request_id": req_id},
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(cfg.rate_limit_max_requests),
                        "X-RateLimit-Remaining": "0",
                        "X-Request-ID": req_id,
                    },
                )

        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        if path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if cfg.enable_rate_limit and not is_probe:
            response.headers["X-RateLimit-Limit"] = str(cfg.rate_limit_max_requests)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    @app.get("/health/live")
    def health_liveness_probe() -> dict[str, Any]:
        return {
            "status": "ALIVE",
            "service": "crs-forge-control-plane",
            "started_at_utc": started_at_utc,
            "uptime_seconds": round(time.monotonic() - started_mono, 3),
        }

    @app.get("/health/ready")
    def health_readiness_probe() -> JSONResponse:
        report = evaluate_system_readiness(
            audit_log_path=audit_log_path,
            campaign_db_path=campaign_db_path,
            trusted_public_keys=trusted_public_keys,
            redact_paths=True,
        )
        return JSONResponse(status_code=200 if report["ready"] else 503, content=report)

    @app.get("/api/v1/system/diagnostics")
    def system_diagnostics_endpoint() -> dict[str, Any]:
        readiness = evaluate_system_readiness(
            audit_log_path=audit_log_path,
            campaign_db_path=campaign_db_path,
            trusted_public_keys=trusted_public_keys,
            redact_paths=not cfg.require_api_key,
        )
        return {
            "service": "CRS-Forge Zero-Trust AI Security & Governance Control Plane",
            "architecture_phase": "37",
            "started_at_utc": started_at_utc,
            "uptime_seconds": round(time.monotonic() - started_mono, 3),
            "route_count": len(app.routes),
            "hardening": {
                "rate_limit_enabled": cfg.enable_rate_limit,
                "rate_limit_max_requests": cfg.rate_limit_max_requests,
                "api_key_enforced": cfg.require_api_key,
            },
            "readiness": readiness,
        }

