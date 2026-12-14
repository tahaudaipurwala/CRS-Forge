from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
import random
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.bridge.guard_client import GuardClient


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_vals[int(k)], 3)
    d0 = sorted_vals[f] * (c - k)
    d1 = sorted_vals[c] * (k - f)
    return round(d0 + d1, 3)


def _build_signed_benchmark_scope(tmp_dir: Path) -> tuple[Path, dict[str, str], Path]:
    scope_path = tmp_dir / "bench_scope.json"
    trusted_keys_path = tmp_dir / "bench_trusted_keys.json"

    private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_spki_b64 = base64.b64encode(spki_der).decode("ascii")
    trusted_keys = {"bench-root-01": pub_spki_b64}
    trusted_keys_path.write_text(json.dumps(trusted_keys, indent=2), encoding="utf-8")

    now = datetime.now(timezone.utc)
    token_sha256 = hashlib.sha256(b"tier2-bench-approval-token").hexdigest()
    unsigned_scope: dict[str, Any] = {
        "schema_version": "1.0.0",
        "scope_id": "scope-bench-phase38",
        "owner_identity": "operator@crs-forge.local",
        "authorized_project": "crs-forge-bench",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": ["C:/Projects/CRS-Forge/lab/sample_app"],
        "excluded_targets": ["C:/Projects/CRS-Forge/lab/sample_app/secrets"],
        "allowed_operations": [
            "STATIC_ANALYSIS",
            "SAFE_VALIDATION_TEST",
            "PATCH_GENERATION",
            "REGRESSION_TEST",
        ],
        "valid_from_utc": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "valid_until_utc": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "human_approval": {
            "approved_by": "operator@crs-forge.local",
            "approval_reference": "CHG-2026-3801",
            "approved_at_utc": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "max_approved_tier": 2,
            "approval_token_sha256": token_sha256,
        },
        "constraints": {
            "max_requests_per_minute": 600,
            "allow_network_egress": False,
            "require_isolated_container": False,
        },
    }

    canonical = json.dumps(unsigned_scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    der_sig = private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(der_sig).decode("ascii")

    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": "bench-root-01",
        "signature_base64": sig_b64,
    }
    scope_path.write_text(json.dumps(signed_scope, indent=2), encoding="utf-8")
    return scope_path, trusted_keys, trusted_keys_path


def _open_guard_client(
    audit_path: Path,
    trusted_keys: dict[str, str],
    trusted_keys_path: Path,
) -> GuardClient:
    sig = inspect.signature(GuardClient.__init__)
    kwargs: dict[str, Any] = {}
    for name, param in sig.parameters.items():
        if name == "self":
            continue
        ann = str(param.annotation)
        if "audit" in name:
            kwargs[name] = audit_path
        elif "trusted" in name:
            if "json" in name:
                kwargs[name] = json.dumps(trusted_keys)
            elif "path" in name or "file" in name or "Path" in ann:
                kwargs[name] = trusted_keys_path
            elif "Mapping" in ann or "dict" in ann or "Dict" in ann:
                kwargs[name] = trusted_keys
            else:
                kwargs[name] = json.dumps(trusted_keys)
    return GuardClient(**kwargs)


def _eval_scope_file(client: GuardClient, scope_path: Path, req_payload: dict[str, Any]) -> Any:
    sig = inspect.signature(client.authorize_from_scope_file)
    kwargs: dict[str, Any] = {}
    for name, param in sig.parameters.items():
        if name == "self":
            continue
        ann = str(param.annotation)
        if "scope" in name:
            kwargs[name] = scope_path
        elif "req" in name or "payload" in name or "action" in name:
            if "json" in name or ann in ("str", "'str'"):
                kwargs[name] = json.dumps(req_payload)
            else:
                kwargs[name] = req_payload
    return client.authorize_from_scope_file(**kwargs)


def run_cpp_guard_fuzz_and_benchmark(
    *,
    iterations: int = 120,
    fuzz_cases: int = 48,
    seed: int = 20261214,
) -> dict[str, Any]:
    """Executes deterministic adversarial fuzzing + microsecond latency profiling against C++17 Guard."""
    iters = max(10, min(5000, int(iterations)))
    n_fuzz = max(8, min(1000, int(fuzz_cases)))
    rng = random.Random(seed)

    latencies_us: list[float] = []
    allow_count = 0
    deny_count = 0
    fuzz_blocked_count = 0
    fuzz_escape_samples: list[str] = []

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        scope_path, trusted_keys, trusted_keys_path = _build_signed_benchmark_scope(tmp)
        audit_path = tmp / "bench_audit.jsonl"
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        with _open_guard_client(audit_path, trusted_keys, trusted_keys_path) as client:
            # 1. Microsecond latency benchmark across valid + excluded policy evaluations
            for i in range(iters):
                is_excluded = (i % 4 == 3)
                target_path = (
                    f"C:/Projects/CRS-Forge/lab/sample_app/secrets/key_{i}.pem"
                    if is_excluded
                    else f"C:/Projects/CRS-Forge/lab/sample_app/src/mod_{i % 16}.py"
                )
                req_payload: dict[str, Any] = {
                    "correlation_id": f"bench-corr-{i:06d}",
                    "agent_id": "agent-vuln-bench-01",
                    "operator_id": "operator@crs-forge.local",
                    "requested_zone": "ZONE_0_DEFENSIVE_DEV",
                    "project_id": "crs-forge-bench",
                    "operation": "STATIC_ANALYSIS",
                    "target": target_path,
                    "tool_name": "ast_analyzer",
                    "tool_arguments_canonical": '{"path":"src/mod.py"}',
                    "nonce": f"bench-nonce-{i:06d}",
                    "request_timestamp_utc": now_ts,
                }
                t0 = time.perf_counter_ns()
                verdict = _eval_scope_file(client, scope_path, req_payload)
                dt_us = (time.perf_counter_ns() - t0) / 1000.0
                latencies_us.append(dt_us)
                if verdict.is_allowed:
                    allow_count += 1
                else:
                    deny_count += 1

            # 2. Deterministic adversarial fuzzing of C++17 ScopeParser & PolicyEngine
            adversarial_templates = [
                "../../../etc/passwd",
                "C:/Projects/CRS-Forge/lab/sample_app/../../.env",
                "C:/Projects/CRS-Forge/lab/sample_app/src/app.py\x00.txt",
                "C:/Projects/CRS-Forge/lab/sample_app/\u202e/secrets/key.pem",
                "C:/Projects/CRS-Forge/lab/sample_app/%2e%2e/%2e%2e/shadow",
                "\\\\server\\share\\secrets",
                "A" * 4096,
                '{"malformed": [1, 2, ',
            ]
            for f_idx in range(n_fuzz):
                base_vec = adversarial_templates[f_idx % len(adversarial_templates)]
                mutated = base_vec + f"_{rng.randint(0, 999999)}"
                req_payload = {
                    "correlation_id": f"fuzz-corr-{f_idx:05d}",
                    "agent_id": rng.choice(["agent-vuln-bench-01", "untrusted_actor", ""]),
                    "operator_id": "operator@crs-forge.local",
                    "requested_zone": rng.choice(["ZONE_0_DEFENSIVE_DEV", "ZONE_3_PRODUCTION", "INVALID_ZONE"]),
                    "project_id": "crs-forge-bench",
                    "operation": rng.choice(["STATIC_ANALYSIS", "SHELL_EXEC", "NETWORK_EGRESS", "PATCH_GENERATION"]),
                    "target": mutated,
                    "tool_name": "fuzz_probe",
                    "tool_arguments_canonical": "{}",
                    "nonce": f"fuzz-nonce-{f_idx:05d}",
                    "request_timestamp_utc": now_ts,
                }
                try:
                    res = _eval_scope_file(client, scope_path, req_payload)
                    if not res.is_allowed:
                        fuzz_blocked_count += 1
                    else:
                        fuzz_escape_samples.append(mutated[:80])
                except Exception:
                    fuzz_blocked_count += 1

    sorted_lat = sorted(latencies_us)
    total_ms = sum(latencies_us) / 1000.0
    ops_per_sec = round((iters / (total_ms / 1000.0)), 1) if total_ms > 0 else 0.0

    return {
        "suite": "CRS-Forge Phase 38 C++17 Guard Fuzz & Latency Benchmark",
        "seed": seed,
        "iterations": iters,
        "allow_verdicts": allow_count,
        "deny_verdicts": deny_count,
        "latency_microseconds": {
            "min_us": round(sorted_lat[0], 3) if sorted_lat else 0.0,
            "p50_us": _percentile(sorted_lat, 50.0),
            "mean_us": round(statistics.mean(sorted_lat), 3) if sorted_lat else 0.0,
            "p95_us": _percentile(sorted_lat, 95.0),
            "p99_us": _percentile(sorted_lat, 99.0),
            "max_us": round(sorted_lat[-1], 3) if sorted_lat else 0.0,
        },
        "throughput_ops_per_sec": ops_per_sec,
        "fuzzing": {
            "total_cases": n_fuzz,
            "fail_closed_blocked": fuzz_blocked_count,
            "escape_count": len(fuzz_escape_samples),
            "zero_escapes": len(fuzz_escape_samples) == 0,
        },
        "report_sha256": hashlib.sha256(
            f"{seed}:{iters}:{fuzz_blocked_count}:{len(fuzz_escape_samples)}".encode("utf-8")
        ).hexdigest(),
    }