from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from crs_forge.saas.control_plane import SaaSControlPlane, TenantAuthError


def compute_github_signature(raw_body: bytes, webhook_secret: str) -> str:
    """Computes GitHub X-Hub-Signature-256 header value."""
    digest = hmac.new(
        webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_github_signature(
    raw_body: bytes,
    signature_header: str | None,
    webhook_secret: str,
) -> bool:
    """Validates GitHub HMAC-SHA256 webhook signature in constant time (fail-closed)."""
    if not signature_header or not signature_header.startswith("sha256=") or not webhook_secret:
        return False
    expected = compute_github_signature(raw_body, webhook_secret)
    return hmac.compare_digest(expected, signature_header.strip())


MAX_WEBHOOK_PAYLOAD_BYTES = 1_048_576  # 1 MiB strict cap


def handle_github_webhook(
    *,
    control_plane: SaaSControlPlane,
    event_type: str,
    raw_body: bytes,
    signature_header: str | None,
    default_webhook_secret: str,
    workspace_dir: str | Path,
    auto_fix: bool = True,
) -> dict[str, Any]:
    """Authenticates GitHub webhook payload (fail-closed, anti-enumeration) and enqueues a PR security job."""
    if len(raw_body) > MAX_WEBHOOK_PAYLOAD_BYTES:
        raise ValueError("GitHub webhook payload exceeds maximum allowed size (1 MiB).")
    if not signature_header or not signature_header.startswith("sha256="):
        raise TenantAuthError("Webhook authentication failed.")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid UTF-8 JSON webhook payload.") from exc

    if not isinstance(payload, dict):
        raise ValueError("Webhook JSON root must be an object.")

    repo_obj = payload.get("repository") or {}
    repo_full_name = str(repo_obj.get("full_name", "")).strip()
    if not repo_full_name:
        raise ValueError("GitHub webhook payload missing repository.full_name.")

    repo_record = control_plane.lookup_repo(repo_full_name)
    secret = (repo_record or {}).get("webhook_secret") or default_webhook_secret
    sig_valid = verify_github_signature(raw_body, signature_header, secret)
    if repo_record is None or not sig_valid:
        raise TenantAuthError("Webhook authentication failed.")

    pr_number: int | None = None
    head_sha: str | None = None

    if event_type == "pull_request":
        action = str(payload.get("action", ""))
        if action not in {"opened", "synchronize", "reopened"}:
            return {
                "accepted": False,
                "reason": f"Ignored pull_request action: {action!r}",
                "repo_full_name": repo_full_name,
            }
        pr_obj = payload.get("pull_request") or {}
        pr_number = int(pr_obj.get("number", 0)) or None
        head_sha = str((pr_obj.get("head") or {}).get("sha", "")) or None
    elif event_type == "push":
        head_sha = str(payload.get("after", "")) or None
    else:
        return {
            "accepted": False,
            "reason": f"Ignored GitHub event: {event_type!r}",
            "repo_full_name": repo_full_name,
        }

    job = control_plane.enqueue_job(
        tenant_id=repo_record["tenant_id"],
        repo_full_name=repo_full_name,
        workspace_dir=workspace_dir,
        pr_number=pr_number,
        head_sha=head_sha,
        auto_fix=auto_fix,
    )

    pr_comment_preview = (
        f"### CRS-Forge Security Gate (`{job['job_id']}`)\n"
        f"- **Repository:** `{repo_full_name}`\n"
        f"- **Status:** `QUEUED` (Incremental SHA-256 Diff Cache + C++17 Guard FFI)\n"
        f"- **Billing:** Free scan; metered only when verified fixes pass sandbox checks."
    )

    return {
        "accepted": True,
        "event_type": event_type,
        "job": job,
        "pr_comment_preview": pr_comment_preview,
    }
