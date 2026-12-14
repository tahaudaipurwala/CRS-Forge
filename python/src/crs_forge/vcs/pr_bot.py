from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend

VcsTransportFn = Callable[[str, str, bytes | None, dict[str, str], float], tuple[int, str]]

_BLOCKED_SECRET_SEGMENTS = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "secrets.yaml",
    "secrets.yml",
})


@dataclass(frozen=True)
class InlineReviewAnnotation:
    path: str
    start_line: int
    end_line: int
    annotation_level: str  # failure | warning | notice
    title: str
    message: str
    raw_details: str = ""

    def to_github_dict(self) -> dict[str, Any]:
        item: dict[str, Any] = {
            "path": self.path.lstrip("/"),
            "start_line": max(1, int(self.start_line)),
            "end_line": max(max(1, int(self.start_line)), int(self.end_line)),
            "annotation_level": self.annotation_level.lower(),
            "title": self.title[:255],
            "message": self.message[:65535],
        }
        if self.raw_details:
            item["raw_details"] = self.raw_details[:65535]
        return item


@dataclass(frozen=True)
class CheckRunPublishResult:
    published: bool
    provider: str
    repository: str
    head_sha: str
    conclusion: str
    annotations_count: int
    http_status: int
    check_run_id: str
    html_url: str
    payload: dict[str, Any]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RemediationPrResult:
    created: bool
    provider: str
    repository: str
    base_branch: str
    head_branch: str
    pr_number: int
    pr_url: str
    files_patched: list[str]
    attestation_envelope: dict[str, Any]
    http_status: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_safe_repo_relpath(rel_path: str) -> bool:
    cleaned = rel_path.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or ":" in cleaned:
        return False
    parts = [p for p in cleaned.split("/") if p]
    if not parts or ".." in parts or "." in parts:
        return False
    lower_parts = {p.lower() for p in parts}
    if lower_parts & _BLOCKED_SECRET_SEGMENTS:
        return False
    return not any(p.lower().endswith(".pem") or p.lower().endswith(".key") for p in parts)


def generate_github_app_jwt(
    *,
    app_id: str,
    private_key_pem: str | bytes,
    now_epoch: int | None = None,
    ttl_seconds: int = 540,
) -> str:
    """Mints an RS256 GitHub App JWT (max 10 minutes validity) using cryptography."""
    iat = int(now_epoch if now_epoch is not None else time.time()) - 30
    exp = iat + min(600, max(60, int(ttl_seconds)))
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iat": iat,
        "exp": exp,
        "iss": str(app_id).strip(),
    }
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    ).encode("ascii")

    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else private_key_pem
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, rsa.RSAPrivateKey):
        raise ValueError("GitHub App private key must be an RSA PEM private key.")

    sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input.decode('ascii')}.{_b64url_encode(sig)}"


def _default_vcs_transport(
    method: str,
    url: str,
    body: bytes | None,
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, str]:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            return status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return int(exc.code), err_text


class AutonomousPrBot:
    """Autonomous GitHub App & GitLab MR bot for CRS-Forge Guard Check Runs and Tier-2 signed PRs."""

    def __init__(
        self,
        *,
        provider: str = "github",
        api_base_url: str | None = None,
        access_token: str | None = None,
        github_app_id: str | None = None,
        github_app_private_key_pem: str | None = None,
        github_installation_id: str | None = None,
        transport: VcsTransportFn | None = None,
        timeout_seconds: float = 15.0,
        dry_run: bool = False,
    ) -> None:
        self.provider = provider.strip().lower()
        if self.provider not in ("github", "gitlab"):
            raise ValueError(f"Unsupported VCS provider: {provider!r} (expected 'github' or 'gitlab').")
        if api_base_url:
            self.api_base_url = api_base_url.rstrip("/")
        elif self.provider == "github":
            self.api_base_url = "https://api.github.com"
        else:
            self.api_base_url = "https://gitlab.com/api/v4"

        self._access_token = (access_token or "").strip()
        self._github_app_id = (github_app_id or "").strip()
        self._github_app_private_key_pem = github_app_private_key_pem or ""
        self._github_installation_id = (github_installation_id or "").strip()
        self.transport = transport or _default_vcs_transport
        self.timeout_seconds = float(timeout_seconds)
        self.dry_run = dry_run

    def resolve_auth_headers(self) -> dict[str, str]:
        if self.provider == "github":
            token = self._access_token
            if not token and self._github_app_id and self._github_app_private_key_pem and self._github_installation_id:
                app_jwt = generate_github_app_jwt(
                    app_id=self._github_app_id,
                    private_key_pem=self._github_app_private_key_pem,
                )
                if self.dry_run:
                    token = "ghs_dry_run_installation_token"
                else:
                    url = f"{self.api_base_url}/app/installations/{self._github_installation_id}/access_tokens"
                    status, resp_txt = self.transport(
                        "POST",
                        url,
                        b"{}",
                        {
                            "Authorization": f"Bearer {app_jwt}",
                            "Accept": "application/vnd.github+json",
                            "User-Agent": "CRS-Forge-PR-Bot/1.0",
                        },
                        self.timeout_seconds,
                    )
                    if status not in (200, 201):
                        raise RuntimeError(f"GitHub App installation token exchange failed (HTTP {status}): {resp_txt}")
                    parsed = json.loads(resp_txt)
                    token = str(parsed.get("token", ""))
                    self._access_token = token
            headers = {
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json; charset=utf-8",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "CRS-Forge-PR-Bot/1.0",
            }
            if token:
                headers["Authorization"] = f"Bearer {token}"
            return headers

        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "CRS-Forge-PR-Bot/1.0",
        }
        if self._access_token:
            headers["PRIVATE-TOKEN"] = self._access_token
        return headers

    def publish_guard_check_run(
        self,
        *,
        repository: str,
        head_sha: str,
        conclusion: str,
        title: str,
        summary: str,
        annotations: list[InlineReviewAnnotation] | None = None,
        trust_center_url: str = "",
        transparency_checkpoint_id: str = "",
        mr_iid: int | None = None,
    ) -> CheckRunPublishResult:
        """Publishes a live crs-forge/guard-gate Check Run (GitHub) or Commit Status + MR Note (GitLab)."""
        norm_conclusion = conclusion.strip().lower()
        if norm_conclusion not in ("success", "failure", "action_required", "neutral"):
            raise ValueError(f"Invalid check-run conclusion: {conclusion!r}")

        ann_list = annotations or []
        proof_lines = [summary.strip()]
        if trust_center_url.strip():
            proof_lines.append(f"- **Cryptographic Trust Center:** {trust_center_url.strip()}")
        if transparency_checkpoint_id.strip():
            proof_lines.append(f"- **RFC 6962 Transparency Checkpoint:** `{transparency_checkpoint_id.strip()}`")
        full_summary = "\n".join(proof_lines)

        if self.provider == "github":
            endpoint = f"{self.api_base_url}/repos/{repository.strip()}/check-runs"
            payload: dict[str, Any] = {
                "name": "crs-forge/guard-gate",
                "head_sha": head_sha.strip(),
                "status": "completed",
                "conclusion": norm_conclusion,
                "output": {
                    "title": title.strip()[:255],
                    "summary": full_summary,
                    "annotations": [a.to_github_dict() for a in ann_list[:50]],
                },
            }
            if trust_center_url.strip():
                payload["details_url"] = trust_center_url.strip()

            if self.dry_run:
                return CheckRunPublishResult(
                    published=True,
                    provider="github",
                    repository=repository.strip(),
                    head_sha=head_sha.strip(),
                    conclusion=norm_conclusion,
                    annotations_count=len(ann_list),
                    http_status=201,
                    check_run_id=f"cr_dry_{uuid.uuid4().hex[:12]}",
                    html_url=f"https://github.com/{repository.strip()}/runs/dry",
                    payload=payload,
                    reason="Check Run staged in dry-run mode.",
                )

            headers = self.resolve_auth_headers()
            raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            status, resp_txt = self.transport("POST", endpoint, raw_body, headers, self.timeout_seconds)
            if status in (200, 201):
                data = json.loads(resp_txt) if resp_txt.strip() else {}
                return CheckRunPublishResult(
                    published=True,
                    provider="github",
                    repository=repository.strip(),
                    head_sha=head_sha.strip(),
                    conclusion=norm_conclusion,
                    annotations_count=len(ann_list),
                    http_status=status,
                    check_run_id=str(data.get("id", "")),
                    html_url=str(data.get("html_url", "")),
                    payload=payload,
                    reason="GitHub Check Run published.",
                )
            return CheckRunPublishResult(
                published=False,
                provider="github",
                repository=repository.strip(),
                head_sha=head_sha.strip(),
                conclusion=norm_conclusion,
                annotations_count=len(ann_list),
                http_status=status,
                check_run_id="",
                html_url="",
                payload=payload,
                reason=f"GitHub Check Run failed (HTTP {status}): {resp_txt}",
            )

        # GitLab Commit Status (+ optional MR summary note)
        encoded_proj = urllib.parse.quote(repository.strip(), safe="")
        gl_state = "success" if norm_conclusion == "success" else ("canceled" if norm_conclusion == "neutral" else "failed")
        endpoint = f"{self.api_base_url}/projects/{encoded_proj}/statuses/{head_sha.strip()}"
        payload = {
            "state": gl_state,
            "name": "crs-forge/guard-gate",
            "description": title.strip()[:255],
            "target_url": trust_center_url.strip() or None,
            "annotations_count": len(ann_list),
            "summary": full_summary,
        }
        if self.dry_run:
            return CheckRunPublishResult(
                published=True,
                provider="gitlab",
                repository=repository.strip(),
                head_sha=head_sha.strip(),
                conclusion=norm_conclusion,
                annotations_count=len(ann_list),
                http_status=201,
                check_run_id=f"gl_status_{uuid.uuid4().hex[:12]}",
                html_url=f"https://gitlab.com/{repository.strip()}/-/commit/{head_sha.strip()}",
                payload=payload,
                reason="GitLab Commit Status staged in dry-run mode.",
            )

        headers = self.resolve_auth_headers()
        raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        status, resp_txt = self.transport("POST", endpoint, raw_body, headers, self.timeout_seconds)
        if status in (200, 201):
            data = json.loads(resp_txt) if resp_txt.strip() else {}
            if mr_iid is not None:
                note_url = f"{self.api_base_url}/projects/{encoded_proj}/merge_requests/{int(mr_iid)}/notes"
                note_body = json.dumps({"body": f"### CRS-Forge Guard Gate: `{norm_conclusion.upper()}`\n\n{full_summary}"}).encode("utf-8")
                self.transport("POST", note_url, note_body, headers, self.timeout_seconds)
            return CheckRunPublishResult(
                published=True,
                provider="gitlab",
                repository=repository.strip(),
                head_sha=head_sha.strip(),
                conclusion=norm_conclusion,
                annotations_count=len(ann_list),
                http_status=status,
                check_run_id=str(data.get("id", "")),
                html_url=str(data.get("target_url", "")),
                payload=payload,
                reason="GitLab Commit Status published.",
            )
        return CheckRunPublishResult(
            published=False,
            provider="gitlab",
            repository=repository.strip(),
            head_sha=head_sha.strip(),
            conclusion=norm_conclusion,
            annotations_count=len(ann_list),
            http_status=status,
            check_run_id="",
            html_url="",
            payload=payload,
            reason=f"GitLab Commit Status failed (HTTP {status}): {resp_txt}",
        )

    def open_signed_remediation_pr(
        self,
        *,
        repository: str,
        base_branch: str = "main",
        head_branch: str = "",
        title: str,
        summary: str,
        patched_files: dict[str, str],
        tier2_approval_token: str,
        tier2_verifier: Callable[[str], bool] | None = None,
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        trust_center_url: str = "",
        transparency_checkpoint_id: str = "",
        now_utc: datetime | None = None,
    ) -> RemediationPrResult:
        """Opens an ECDSA P-256 attested remediation PR/MR after verifying Tier-2 human approval fail-closed."""
        branch_name = head_branch.strip() or f"crs-forge/remediate-{uuid.uuid4().hex[:10]}"
        clean_token = (tier2_approval_token or "").strip()

        # 1. Fail-closed Tier-2 human approval token check
        if len(clean_token) < 12:
            return RemediationPrResult(
                created=False,
                provider=self.provider,
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=0,
                pr_url="",
                files_patched=[],
                attestation_envelope={},
                http_status=403,
                reason="FAIL-CLOSED: Missing or malformed Tier-2 human approval token.",
            )
        if tier2_verifier is not None and not tier2_verifier(clean_token):
            return RemediationPrResult(
                created=False,
                provider=self.provider,
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=0,
                pr_url="",
                files_patched=[],
                attestation_envelope={},
                http_status=403,
                reason="FAIL-CLOSED: Tier-2 human approval token rejected by verifier.",
            )

        # 2. Fail-closed path boundary check across all patched files
        if not patched_files:
            return RemediationPrResult(
                created=False,
                provider=self.provider,
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=0,
                pr_url="",
                files_patched=[],
                attestation_envelope={},
                http_status=400,
                reason="FAIL-CLOSED: No patched files provided for remediation PR.",
            )

        normalized_files: dict[str, str] = {}
        for raw_path, content in patched_files.items():
            if not _is_safe_repo_relpath(raw_path):
                return RemediationPrResult(
                    created=False,
                    provider=self.provider,
                    repository=repository.strip(),
                    base_branch=base_branch.strip(),
                    head_branch=branch_name,
                    pr_number=0,
                    pr_url="",
                    files_patched=[],
                    attestation_envelope={},
                    http_status=403,
                    reason=f"FAIL-CLOSED: Path {raw_path!r} blocked by secret/traversal boundary.",
                )
            normalized_files[raw_path.strip().replace("\\", "/")] = content

        # 3. Sign ECDSA P-256 PR Remediation Attestation
        active_signer = signer
        if active_signer is None:
            if not key_id or not private_key_path:
                raise ValueError("Provide either signer or both key_id and private_key_path.")
            active_signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        file_digests = {
            fp: hashlib.sha256(normalized_files[fp].encode("utf-8")).hexdigest()
            for fp in sorted(normalized_files.keys())
        }
        token_sha256 = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
        attestation_payload: dict[str, Any] = {
            "schema_version": "1.0",
            "attestation_id": f"pratt_{uuid.uuid4().hex[:16]}",
            "provider": self.provider,
            "repository": repository.strip(),
            "base_branch": base_branch.strip(),
            "head_branch": branch_name,
            "tier2_approval_token_sha256": token_sha256,
            "file_sha256_map": file_digests,
            "transparency_checkpoint_id": transparency_checkpoint_id.strip(),
            "created_at_utc": ts,
        }
        canonical = _canonical_json_bytes(attestation_payload)
        att_sha256 = hashlib.sha256(canonical).hexdigest()
        sig_b64 = active_signer.sign_base64(canonical)
        desc = active_signer.descriptor

        attestation_envelope: dict[str, Any] = {
            "attestation": attestation_payload,
            "signature": {
                "algorithm": desc.algorithm,
                "provider": desc.provider,
                "key_id": desc.key_id,
                "attestation_sha256": att_sha256,
                "signature_b64": sig_b64,
            },
        }

        pr_body = (
            f"## CRS-Forge Autonomous Security Remediation\n\n"
            f"{summary.strip()}\n\n"
            f"### Cryptographic Provenance\n"
            f"- **Attestation ID:** `{attestation_payload['attestation_id']}`\n"
            f"- **Signing Key ID:** `{desc.key_id}` (`{desc.algorithm}`)\n"
            f"- **Tier-2 Approval Token SHA-256:** `{token_sha256}`\n"
            f"- **Attestation SHA-256:** `{att_sha256}`\n"
            + (f"- **Trust Center Proof:** {trust_center_url.strip()}\n" if trust_center_url.strip() else "")
            + (f"- **RFC 6962 Checkpoint:** `{transparency_checkpoint_id.strip()}`\n" if transparency_checkpoint_id.strip() else "")
        )

        if self.dry_run:
            return RemediationPrResult(
                created=True,
                provider=self.provider,
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=101,
                pr_url=f"https://{'github.com' if self.provider == 'github' else 'gitlab.com'}/{repository.strip()}/pull/101",
                files_patched=sorted(normalized_files.keys()),
                attestation_envelope=attestation_envelope,
                http_status=201,
                reason="Signed remediation PR staged in dry-run mode.",
            )

        headers = self.resolve_auth_headers()
        if self.provider == "github":
            repo_clean = repository.strip()
            # Resolve base ref SHA, create branch ref, commit patched files, and open Pull Request
            ref_url = f"{self.api_base_url}/repos/{repo_clean}/git/ref/heads/{base_branch.strip()}"
            st_ref, ref_txt = self.transport("GET", ref_url, None, headers, self.timeout_seconds)
            if st_ref != 200:
                return RemediationPrResult(
                    created=False,
                    provider="github",
                    repository=repo_clean,
                    base_branch=base_branch.strip(),
                    head_branch=branch_name,
                    pr_number=0,
                    pr_url="",
                    files_patched=[],
                    attestation_envelope=attestation_envelope,
                    http_status=st_ref,
                    reason=f"Failed to resolve base branch ref (HTTP {st_ref}): {ref_txt}",
                )
            base_sha = str(json.loads(ref_txt)["object"]["sha"])

            create_ref_url = f"{self.api_base_url}/repos/{repo_clean}/git/refs"
            st_br, br_txt = self.transport(
                "POST",
                create_ref_url,
                json.dumps({"ref": f"refs/heads/{branch_name}", "sha": base_sha}).encode("utf-8"),
                headers,
                self.timeout_seconds,
            )
            if st_br not in (200, 201):
                return RemediationPrResult(
                    created=False,
                    provider="github",
                    repository=repo_clean,
                    base_branch=base_branch.strip(),
                    head_branch=branch_name,
                    pr_number=0,
                    pr_url="",
                    files_patched=[],
                    attestation_envelope=attestation_envelope,
                    http_status=st_br,
                    reason=f"Failed to create remediation branch (HTTP {st_br}): {br_txt}",
                )

            for fp in sorted(normalized_files.keys()):
                contents_url = f"{self.api_base_url}/repos/{repo_clean}/contents/{fp}"
                put_payload = {
                    "message": f"fix(security): CRS-Forge attested patch for {fp}",
                    "content": base64.b64encode(normalized_files[fp].encode("utf-8")).decode("ascii"),
                    "branch": branch_name,
                }
                st_put, put_txt = self.transport(
                    "PUT",
                    contents_url,
                    json.dumps(put_payload).encode("utf-8"),
                    headers,
                    self.timeout_seconds,
                )
                if st_put not in (200, 201):
                    return RemediationPrResult(
                        created=False,
                        provider="github",
                        repository=repo_clean,
                        base_branch=base_branch.strip(),
                        head_branch=branch_name,
                        pr_number=0,
                        pr_url="",
                        files_patched=[],
                        attestation_envelope=attestation_envelope,
                        http_status=st_put,
                        reason=f"Failed to commit patched file {fp} (HTTP {st_put}): {put_txt}",
                    )

            pulls_url = f"{self.api_base_url}/repos/{repo_clean}/pulls"
            pr_payload = {
                "title": title.strip(),
                "head": branch_name,
                "base": base_branch.strip(),
                "body": pr_body,
            }
            st_pr, pr_txt = self.transport(
                "POST",
                pulls_url,
                json.dumps(pr_payload, ensure_ascii=False).encode("utf-8"),
                headers,
                self.timeout_seconds,
            )
            if st_pr in (200, 201):
                pr_data = json.loads(pr_txt) if pr_txt.strip() else {}
                return RemediationPrResult(
                    created=True,
                    provider="github",
                    repository=repo_clean,
                    base_branch=base_branch.strip(),
                    head_branch=branch_name,
                    pr_number=int(pr_data.get("number", 0)),
                    pr_url=str(pr_data.get("html_url", "")),
                    files_patched=sorted(normalized_files.keys()),
                    attestation_envelope=attestation_envelope,
                    http_status=st_pr,
                    reason="Signed GitHub Pull Request created.",
                )
            return RemediationPrResult(
                created=False,
                provider="github",
                repository=repo_clean,
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=0,
                pr_url="",
                files_patched=[],
                attestation_envelope=attestation_envelope,
                http_status=st_pr,
                reason=f"Failed to open GitHub Pull Request (HTTP {st_pr}): {pr_txt}",
            )

        # GitLab Branch + Commit + Merge Request
        encoded_proj = urllib.parse.quote(repository.strip(), safe="")
        commit_url = f"{self.api_base_url}/projects/{encoded_proj}/repository/commits"
        commit_payload = {
            "branch": branch_name,
            "start_branch": base_branch.strip(),
            "commit_message": f"fix(security): {title.strip()}",
            "actions": [
                {
                    "action": "update",
                    "file_path": fp,
                    "content": normalized_files[fp],
                }
                for fp in sorted(normalized_files.keys())
            ],
        }
        st_cm, cm_txt = self.transport(
            "POST",
            commit_url,
            json.dumps(commit_payload, ensure_ascii=False).encode("utf-8"),
            headers,
            self.timeout_seconds,
        )
        if st_cm not in (200, 201):
            return RemediationPrResult(
                created=False,
                provider="gitlab",
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=0,
                pr_url="",
                files_patched=[],
                attestation_envelope=attestation_envelope,
                http_status=st_cm,
                reason=f"GitLab multi-file commit failed (HTTP {st_cm}): {cm_txt}",
            )

        mr_url = f"{self.api_base_url}/projects/{encoded_proj}/merge_requests"
        mr_payload = {
            "source_branch": branch_name,
            "target_branch": base_branch.strip(),
            "title": title.strip(),
            "description": pr_body,
        }
        st_mr, mr_txt = self.transport(
            "POST",
            mr_url,
            json.dumps(mr_payload, ensure_ascii=False).encode("utf-8"),
            headers,
            self.timeout_seconds,
        )
        if st_mr in (200, 201):
            mr_data = json.loads(mr_txt) if mr_txt.strip() else {}
            return RemediationPrResult(
                created=True,
                provider="gitlab",
                repository=repository.strip(),
                base_branch=base_branch.strip(),
                head_branch=branch_name,
                pr_number=int(mr_data.get("iid", 0)),
                pr_url=str(mr_data.get("web_url", "")),
                files_patched=sorted(normalized_files.keys()),
                attestation_envelope=attestation_envelope,
                http_status=st_mr,
                reason="Signed GitLab Merge Request created.",
            )
        return RemediationPrResult(
            created=False,
            provider="gitlab",
            repository=repository.strip(),
            base_branch=base_branch.strip(),
            head_branch=branch_name,
            pr_number=0,
            pr_url="",
            files_patched=[],
            attestation_envelope=attestation_envelope,
            http_status=st_mr,
            reason=f"GitLab Merge Request failed (HTTP {st_mr}): {mr_txt}",
        )