from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class PlanTier(str, Enum):
    FREE = "FREE"
    STARTUP_SHIELD = "STARTUP_SHIELD"
    ENTERPRISE_BYOC = "ENTERPRISE_BYOC"


_PLAN_REPO_LIMITS: dict[PlanTier, int | None] = {
    PlanTier.FREE: 3,
    PlanTier.STARTUP_SHIELD: None,
    PlanTier.ENTERPRISE_BYOC: None,
}

_DEFAULT_UNIT_PRICE_INR: dict[PlanTier, int] = {
    PlanTier.FREE: 0,
    PlanTier.STARTUP_SHIELD: 199,
    PlanTier.ENTERPRISE_BYOC: 149,
}


class TenantAuthError(PermissionError):
    """Raised when a tenant API key is missing, invalid, or accesses another tenant's resource."""


class TenantQuotaError(ValueError):
    """Raised when a tenant exceeds its plan tier repository quota."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class SaaSControlPlane:
    """Multi-tenant SQLite WAL control plane, async job queue, and Pay-Only-When-Fixed ledger."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    org_name TEXT NOT NULL,
                    owner_email TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    api_key_hash TEXT NOT NULL UNIQUE,
                    api_key_prefix TEXT NOT NULL,
                    max_repos INTEGER,
                    unit_price_inr INTEGER NOT NULL DEFAULT 199,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tenant_repos (
                    repo_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    repo_full_name TEXT NOT NULL UNIQUE,
                    default_branch TEXT NOT NULL DEFAULT 'main',
                    webhook_secret TEXT,
                    registered_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS async_jobs (
                    job_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    repo_full_name TEXT NOT NULL,
                    pr_number INTEGER,
                    head_sha TEXT,
                    workspace_dir TEXT NOT NULL,
                    auto_fix INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    verified_fixes_count INTEGER NOT NULL DEFAULT 0,
                    billable_units INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT,
                    error_message TEXT,
                    created_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_async_jobs_status_created
                    ON async_jobs(status, created_at_utc);

                CREATE TABLE IF NOT EXISTS billing_ledger (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    job_id TEXT NOT NULL REFERENCES async_jobs(job_id) ON DELETE CASCADE,
                    repo_full_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    verified_fixes_count INTEGER NOT NULL DEFAULT 0,
                    unit_price_inr INTEGER NOT NULL DEFAULT 0,
                    amount_inr INTEGER NOT NULL DEFAULT 0,
                    currency TEXT NOT NULL DEFAULT 'INR',
                    recorded_at_utc TEXT NOT NULL
                );
                """
            )

    def create_tenant(
        self,
        *,
        org_name: str,
        owner_email: str,
        plan_tier: PlanTier = PlanTier.FREE,
        unit_price_inr: int | None = None,
    ) -> dict[str, Any]:
        """Provisions a new tenant and returns a one-time plaintext crsf_live_ API key."""
        tenant_id = f"ten_{uuid.uuid4().hex[:16]}"
        raw_api_key = f"crsf_live_{secrets.token_hex(24)}"
        key_hash = _hash_api_key(raw_api_key)
        key_prefix = raw_api_key[:16]
        max_repos = _PLAN_REPO_LIMITS[plan_tier]
        price = _DEFAULT_UNIT_PRICE_INR[plan_tier] if unit_price_inr is None else int(unit_price_inr)
        created_at = _utc_now_iso()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tenants (
                    tenant_id, org_name, owner_email, plan_tier,
                    api_key_hash, api_key_prefix, max_repos, unit_price_inr, status, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                """,
                (
                    tenant_id,
                    org_name.strip(),
                    owner_email.strip(),
                    plan_tier.value,
                    key_hash,
                    key_prefix,
                    max_repos,
                    price,
                    created_at,
                ),
            )

        return {
            "tenant_id": tenant_id,
            "org_name": org_name.strip(),
            "owner_email": owner_email.strip(),
            "plan_tier": plan_tier.value,
            "max_repos": max_repos,
            "unit_price_inr": price,
            "api_key": raw_api_key,
            "api_key_prefix": key_prefix,
            "created_at_utc": created_at,
        }

    def authenticate_tenant(self, raw_api_key: str) -> dict[str, Any]:
        """Resolves an active tenant from a raw API key using constant-time hash comparison."""
        if not raw_api_key or not raw_api_key.startswith("crsf_live_"):
            raise TenantAuthError("Missing or malformed tenant API key.")
        candidate_hash = _hash_api_key(raw_api_key.strip())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE api_key_hash = ? AND status = 'ACTIVE'",
                (candidate_hash,),
            ).fetchone()
        if row is None or not hmac.compare_digest(row["api_key_hash"], candidate_hash):
            raise TenantAuthError("Invalid or revoked tenant API key.")
        return dict(row)

    def get_tenant(self, tenant_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        if row is None:
            raise TenantAuthError(f"Unknown tenant_id: {tenant_id}")
        return dict(row)

    def register_repository(
        self,
        *,
        tenant_id: str,
        repo_full_name: str,
        default_branch: str = "main",
        webhook_secret: str | None = None,
    ) -> dict[str, Any]:
        """Registers a GitHub repository under a tenant while enforcing plan repository caps."""
        tenant = self.get_tenant(tenant_id)
        normalized_repo = repo_full_name.strip()
        if "/" not in normalized_repo:
            raise ValueError("repo_full_name must be in 'owner/repo' format.")

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM tenant_repos WHERE repo_full_name = ?",
                (normalized_repo,),
            ).fetchone()
            if existing is not None:
                if existing["tenant_id"] != tenant_id:
                    raise TenantAuthError(
                        f"Repository {normalized_repo!r} is already bound to another tenant."
                    )
                return dict(existing)

            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM tenant_repos WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            current_count = int(count_row["cnt"]) if count_row else 0
            max_repos = tenant["max_repos"]
            if max_repos is not None and current_count >= int(max_repos):
                raise TenantQuotaError(
                    f"Plan {tenant['plan_tier']} allows at most {max_repos} repositories. "
                    "Upgrade to STARTUP_SHIELD for unlimited repositories."
                )

            repo_id = f"repo_{uuid.uuid4().hex[:16]}"
            reg_at = _utc_now_iso()
            conn.execute(
                """
                INSERT INTO tenant_repos (
                    repo_id, tenant_id, repo_full_name, default_branch, webhook_secret, registered_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    repo_id,
                    tenant_id,
                    normalized_repo,
                    default_branch.strip() or "main",
                    webhook_secret,
                    reg_at,
                ),
            )

        return {
            "repo_id": repo_id,
            "tenant_id": tenant_id,
            "repo_full_name": normalized_repo,
            "default_branch": default_branch.strip() or "main",
            "registered_at_utc": reg_at,
        }

    def lookup_repo(self, repo_full_name: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenant_repos WHERE repo_full_name = ?",
                (repo_full_name.strip(),),
            ).fetchone()
        return dict(row) if row is not None else None

    def enqueue_job(
        self,
        *,
        tenant_id: str,
        repo_full_name: str,
        workspace_dir: str | Path,
        pr_number: int | None = None,
        head_sha: str | None = None,
        auto_fix: bool = True,
    ) -> dict[str, Any]:
        """Enqueues an async scan/remediation job and returns immediately."""
        repo = self.lookup_repo(repo_full_name)
        if repo is None or repo["tenant_id"] != tenant_id:
            raise TenantAuthError(
                f"Repository {repo_full_name!r} is not registered to tenant {tenant_id}."
            )

        job_id = f"job_{uuid.uuid4().hex[:16]}"
        created_at = _utc_now_iso()
        ws_posix = Path(workspace_dir).as_posix()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO async_jobs (
                    job_id, tenant_id, repo_full_name, pr_number, head_sha,
                    workspace_dir, auto_fix, status, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?)
                """,
                (
                    job_id,
                    tenant_id,
                    repo_full_name.strip(),
                    pr_number,
                    head_sha,
                    ws_posix,
                    1 if auto_fix else 0,
                    created_at,
                ),
            )

        return {
            "job_id": job_id,
            "tenant_id": tenant_id,
            "repo_full_name": repo_full_name.strip(),
            "pr_number": pr_number,
            "head_sha": head_sha,
            "status": "QUEUED",
            "created_at_utc": created_at,
        }

    def claim_next_queued_job(self) -> dict[str, Any] | None:
        """Atomically claims the oldest QUEUED job and transitions it to RUNNING."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT * FROM async_jobs WHERE status = 'QUEUED' ORDER BY created_at_utc ASC LIMIT 1"
            ).fetchone()
            if row is None:
                conn.commit()
                return None
            conn.execute(
                "UPDATE async_jobs SET status = 'RUNNING' WHERE job_id = ?",
                (row["job_id"],),
            )
            conn.commit()
            claimed = dict(row)
            claimed["status"] = "RUNNING"
            return claimed

    def complete_job_and_record_billing(
        self,
        *,
        job_id: str,
        findings_count: int,
        verified_fixes_count: int,
        result_payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Marks job COMPLETED and records Pay-Only-When-Fixed billing ledger entries."""
        completed_at = _utc_now_iso()
        with self._connect() as conn:
            job_row = conn.execute(
                "SELECT * FROM async_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
            if job_row is None:
                raise ValueError(f"Unknown job_id: {job_id}")

            tenant_row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?",
                (job_row["tenant_id"],),
            ).fetchone()
            unit_price = int(tenant_row["unit_price_inr"]) if tenant_row else 0
            billable_units = max(0, int(verified_fixes_count))
            amount_inr = billable_units * unit_price
            event_type = "VERIFIED_FIX_BILLABLE" if billable_units > 0 else "SCAN_FREE"

            conn.execute(
                """
                UPDATE async_jobs
                SET status = 'COMPLETED',
                    findings_count = ?,
                    verified_fixes_count = ?,
                    billable_units = ?,
                    result_json = ?,
                    completed_at_utc = ?
                WHERE job_id = ?
                """,
                (
                    int(findings_count),
                    billable_units,
                    billable_units,
                    json.dumps(result_payload, sort_keys=True),
                    completed_at,
                    job_id,
                ),
            )

            event_id = f"bill_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO billing_ledger (
                    event_id, tenant_id, job_id, repo_full_name, event_type,
                    verified_fixes_count, unit_price_inr, amount_inr, currency, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?)
                """,
                (
                    event_id,
                    job_row["tenant_id"],
                    job_id,
                    job_row["repo_full_name"],
                    event_type,
                    billable_units,
                    unit_price,
                    amount_inr,
                    completed_at,
                ),
            )

        return self.get_job(tenant_id=job_row["tenant_id"], job_id=job_id)

    def fail_job(self, *, job_id: str, error_message: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE async_jobs
                SET status = 'FAILED', error_message = ?, completed_at_utc = ?
                WHERE job_id = ?
                """,
                (error_message[:1000], _utc_now_iso(), job_id),
            )

    def get_job(self, *, tenant_id: str, job_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM async_jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if row is None or row["tenant_id"] != tenant_id:
            raise TenantAuthError(f"Job {job_id!r} not found for tenant {tenant_id}.")
        out = dict(row)
        if out.get("result_json"):
            out["result"] = json.loads(out["result_json"])
        else:
            out["result"] = None
        return out

    def get_billing_summary(self, *, tenant_id: str) -> dict[str, Any]:
        """Returns Pay-Only-When-Fixed billing summary for a tenant."""
        tenant = self.get_tenant(tenant_id)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM billing_ledger WHERE tenant_id = ? ORDER BY recorded_at_utc ASC",
                (tenant_id,),
            ).fetchall()
        events = [dict(r) for r in rows]
        free_scans = sum(1 for e in events if e["event_type"] == "SCAN_FREE")
        total_verified_fixes = sum(int(e["verified_fixes_count"]) for e in events)
        total_amount_inr = sum(int(e["amount_inr"]) for e in events)
        return {
            "tenant_id": tenant_id,
            "org_name": tenant["org_name"],
            "plan_tier": tenant["plan_tier"],
            "billing_model": "PAY_ONLY_WHEN_FIXED",
            "unit_price_inr": int(tenant["unit_price_inr"]),
            "free_scans_count": free_scans,
            "total_verified_fixes": total_verified_fixes,
            "total_amount_inr": total_amount_inr,
            "currency": "INR",
            "events": events,
        }