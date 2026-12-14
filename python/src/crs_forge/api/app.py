"""FastAPI REST boundary wiring validated Python requests to the C++ Guard Layer."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, AsyncIterator, Mapping, Optional

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from crs_forge import __version__
from crs_forge.agents import CampaignRequest, MultiAgentOrchestrator
from crs_forge.api.console_ui import render_operator_console_html
from crs_forge.bridge.guard_client import GuardClient, GuardClientError, GuardDecisionResult
from crs_forge.llm import (
    LlmProviderError,
    LlmValidationError,
    PromptInjectionFence,
    build_reasoning_backend_from_mode,
)
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import (
    AuditChainResponseModel,
    AuthorizeFileRequestModel,
    AuthorizeJsonRequestModel,
    CampaignResponseModel,
    CampaignSummaryModel,
    DecisionStatus,
    FenceCheckRequestModel,
    FenceCheckResponseModel,
    GuardDecisionResponseModel,
    HealthResponseModel,
    PatchBundleResponseModel,
    RunCampaignRequestModel,
    TrustZone,
)
from crs_forge.pipeline import (
    discover_workspace_targets,
    register_phase4_pipeline_tools,
    register_phase9_regression_tools,
)
from crs_forge.reporting import build_verified_patch_bundle
from crs_forge.storage import CampaignStore
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


# ---------------------------------------------------------------------------
# Phase 10 — HITL patch application & release attestation request models
# ---------------------------------------------------------------------------


class PatchApplyRequest(BaseModel):
    """Request body for POST /api/v1/patches/apply (human-confirmed)."""

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: str
    approval_reference: str = "API-HITL-APPROVAL"
    human_confirmed: bool = False
    campaign_id: str
    patches: list[dict[str, Any]] = Field(default_factory=list)
    signing_key_id: str
    signing_private_key_pem: str


class AttestationVerifyRequest(BaseModel):
    """Request body for POST /api/v1/attestations/verify."""

    attestation: dict[str, Any]
    verify_disk_hashes: bool = True
    trusted_keys: Optional[dict[str, str]] = None


# ---------------------------------------------------------------------------
# Phase 11 — Release verification & Guard-mediated rollback request models
# ---------------------------------------------------------------------------


class ReleaseVerifyRequest(BaseModel):
    """Request body for POST /api/v1/releases/verify.

    ``attestation_or_bundle`` may be either a raw signed release-attestation.json
    or a full Phase 11 release bundle containing an ``attestation`` key.
    """

    attestation_or_bundle: dict[str, Any]
    verify_disk_hashes: bool = True
    verify_backups: bool = True
    trusted_keys: Optional[dict[str, str]] = None


class PatchRollbackRequest(BaseModel):
    """Request body for POST /api/v1/patches/rollback (human-confirmed)."""

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: str
    approval_reference: str = "API-ROLLBACK-APPROVAL"
    human_confirmed: bool = False
    force: bool = False
    attestation: dict[str, Any]
    signing_key_id: str
    signing_private_key_pem: str


# ---------------------------------------------------------------------------
# Phase 12/13 — Scope governance & CI/CD security gate request models
# ---------------------------------------------------------------------------


class ScopeInspectRequest(BaseModel):
    """Request body for POST /api/v1/governance/inspect-scope."""

    raw_scope_json: str
    operator_id: str = "governance-auditor@crs-forge.local"
    approval_token: Optional[str] = None
    eval_epoch_seconds: Optional[int] = None
    warn_within_hours: int = 72


class CiGateRequest(BaseModel):
    """Request body for POST /api/v1/ci/gate.

    Runs a scoped campaign end-to-end and evaluates the CI security gate
    against its outcome in a single call. Persists the campaign into the
    SQLite ledger so it is queryable via /api/v1/campaigns.
    """

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    target_files: list[str]
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: Optional[str] = None
    fail_on_severity: str = "HIGH"
    require_verified_patches: bool = True


# ---------------------------------------------------------------------------
# Phase 15 — Evidence verification & GitLab CI emitter request models
# ---------------------------------------------------------------------------


class VerifyEvidenceRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-evidence."""

    evidence_pack: dict[str, Any]


class GitLabWorkflowRequest(BaseModel):
    """Request body for POST /api/v1/ci/gitlab-workflow."""

    project_id: str
    workspace_dir: str = "."
    fail_on_severity: str = "HIGH"


# ---------------------------------------------------------------------------
# Phase 16 — Policy-as-code, integrity watchdog & dashboard request models
# ---------------------------------------------------------------------------


class PolicyCheckRequest(BaseModel):
    """Request body for POST /api/v1/governance/policy-check."""

    policy_doc: dict[str, Any]
    raw_scope_json: Optional[str] = None


class VerifyIntegrityRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-integrity."""

    baseline_doc: dict[str, Any]
    allow_audit_log_growth: bool = True


# ---------------------------------------------------------------------------
# Phase 17 — SIEM export, airgap verification & scope renewal request models
# ---------------------------------------------------------------------------


class VerifyAirgapRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-airgap."""

    bundle_zip_path: str


class ProposeScopeRenewalRequest(BaseModel):
    """Request body for POST /api/v1/governance/propose-renewal."""

    raw_scope_json: str
    new_scope_id: Optional[str] = None
    ttl_days: int = 30
    eval_epoch_seconds: Optional[int] = None


# ---------------------------------------------------------------------------
# Phase 18 — LLM connector readiness request model
# ---------------------------------------------------------------------------


class LLMConnectorCheckRequest(BaseModel):
    """Request body for POST /api/v1/llm/connector-check."""

    provider: str
    model: str
    base_url: str
    api_key_env: Optional[str] = None
    max_total_tokens_budget: int = 16000
    raw_scope_json: Optional[str] = None


# ---------------------------------------------------------------------------
# Phase 19 — Polyglot scanner request model
# ---------------------------------------------------------------------------


class PolyglotScanRequest(BaseModel):
    """Request body for POST /api/v1/scan/polyglot."""

    workspace_dir: Optional[str] = None
    target_files: list[str] = Field(default_factory=list)
    raw_scope_json: Optional[str] = None
    operator_id: str = "api-polyglot-scanner@crs-forge.local"
    fail_on_severity: str = "HIGH"


# ---------------------------------------------------------------------------
# Phase 21 — MCP intercept & supply-chain audit request models
# ---------------------------------------------------------------------------


class MCPInterceptRequest(BaseModel):
    """Request body for POST /api/v1/mcp/intercept."""

    raw_scope_json: str
    rpc_message: dict[str, Any]
    workspace_dir: str = "."
    operator_id: str = "api-mcp-client@crs-forge.local"
    approval_token: Optional[str] = None


class SupplyChainAuditRequest(BaseModel):
    """Request body for POST /api/v1/supply-chain/audit."""

    requirements_text: Optional[str] = None
    package_json_text: Optional[str] = None
    offline_catalog: Optional[dict[str, dict[str, Any]]] = None
    min_package_age_days: int = 30
    require_pinned_versions: bool = True


# ---------------------------------------------------------------------------
# Phase 22 — Multi-tenant SaaS control plane request models
# ---------------------------------------------------------------------------


class SaaSCreateTenantRequest(BaseModel):
    """Request body for POST /api/v1/saas/tenants."""

    org_name: str
    owner_email: str
    plan_tier: str = "FREE"


class SaaSRegisterRepoRequest(BaseModel):
    """Request body for POST /api/v1/saas/repos."""

    repo_full_name: str
    default_branch: str = "main"
    webhook_secret: Optional[str] = None


class SaaSEnqueueJobRequest(BaseModel):
    """Request body for POST /api/v1/saas/jobs."""

    repo_full_name: str
    workspace_dir: str
    pr_number: Optional[int] = None
    head_sha: Optional[str] = None
    auto_fix: bool = True
    drain_worker: bool = False


# ---------------------------------------------------------------------------
# Phase 23 — Compliance certificate & trust badge request models
# ---------------------------------------------------------------------------


class IssueCertificateRequest(BaseModel):
    """Request body for POST /api/v1/compliance/certificates/issue."""

    org_name: str
    project_id: str
    key_id: str
    private_key_path: str
    open_critical: int = 0
    open_high: int = 0
    open_medium: int = 0
    verified_fixes_count: int = 0
    valid_days: int = 90


class VerifyCertificateRequest(BaseModel):
    """Request body for POST /api/v1/compliance/certificates/verify."""

    certificate: dict[str, Any]


# === PHASE 24: Cursor & VS Code Vibe-Coder Shield Engine ===
class VibeShieldRequest(BaseModel):
    """Request body for POST /api/v1/editor/vibe-shield."""

    file_path: str
    content: str
    auto_fix: bool = False
    raw_scope_json: Optional[str] = None
    approval_token: Optional[str] = None
# === END PHASE 24 ===


# === PHASE 25: Autonomous PR Provenance (in-toto / OpenVEX) & Executive Portal ===
class PRPatchAttestationRequest(BaseModel):
    """Request body for POST /api/v1/remediation/pr-attestation."""

    repo_full_name: str
    pr_number: int
    head_sha: str
    file_path: str
    original_content: str
    patched_content: str
    fixed_rules: list[dict[str, Any]] = Field(default_factory=list)
    key_id: str
    private_key_path: str
    guard_audit_hash: str = ""


class VerifyPRAttestationRequest(BaseModel):
    """Request body for POST /api/v1/remediation/pr-attestation/verify.

    ``provenance_envelope`` may be the raw in-toto envelope or the full
    bundle emitted by ``attest-pr-fix`` (in which case the caller should
    pass the ``provenance_envelope`` sub-document).
    """

    provenance_envelope: dict[str, Any]
# === END PHASE 25 ===


# === PHASE 26: CycloneDX 1.5 Signed SBOM, Zero-Day CVE Radar & Watchtower ===
class GenerateSbomRequest(BaseModel):
    """Request body for POST /api/v1/sbom/generate."""

    workspace_dir: str
    project_id: str
    repo_full_name: str
    key_id: str
    private_key_path: str


class VerifySbomRequest(BaseModel):
    """Request body for POST /api/v1/sbom/verify."""

    sbom_envelope: dict[str, Any]


class CveRadarRequest(BaseModel):
    """Request body for POST /api/v1/sbom/cve-radar."""

    sbom_envelopes: list[dict[str, Any]]
    cve_id: str
    ecosystem: str
    package_name: str
    fixed_version: Optional[str] = None
    severity: str = "CRITICAL"
    summary: str = ""
    openvex_docs: list[dict[str, Any]] = Field(default_factory=list)


class WatchtowerEvaluateRequest(BaseModel):
    """Request body for POST /api/v1/watchtower/evaluate."""

    radar_reports: list[dict[str, Any]] = Field(default_factory=list)
    expiry_warning_days: int = 14
# === END PHASE 26 ===


def _load_trusted_keys_from_env() -> dict[str, str]:
    raw = os.environ.get("CRS_GUARD_TRUSTED_KEYS_JSON", "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("CRS_GUARD_TRUSTED_KEYS_JSON must be a JSON object mapping key_id -> spki_b64.")
    return {str(k): str(v) for k, v in parsed.items()}


def _extract_scope_exclusions(
    *,
    scope_file_path: Optional[str],
    raw_scope_json: Optional[str],
) -> list[str]:
    try:
        if raw_scope_json:
            parsed = json.loads(raw_scope_json)
        elif scope_file_path and Path(scope_file_path).is_file():
            parsed = json.loads(Path(scope_file_path).read_text(encoding="utf-8"))
        else:
            return []
        raw_ex = parsed.get("excluded_targets", [])
        return [str(x) for x in raw_ex] if isinstance(raw_ex, list) else []
    except Exception:
        return []


def _decision_to_response(result: GuardDecisionResult) -> JSONResponse:
    payload = GuardDecisionResponseModel(
        decision=DecisionStatus.ALLOW if result.is_allowed else DecisionStatus.DENY,
        is_allowed=result.is_allowed,
        deny_reason=result.deny_reason,
        policy_rule_id=result.policy_rule_id,
        required_approval_tier=result.required_approval_tier,
        effective_zone=result.effective_zone,
        scope_id=result.scope_id,
        audit_event_id=result.audit_event_id,
        audit_entry_hash=result.audit_entry_hash,
        explanation=result.explanation,
    )
    http_code = status.HTTP_200_OK if result.is_allowed else status.HTTP_403_FORBIDDEN
    return JSONResponse(status_code=http_code, content=payload.model_dump())


def _campaign_record_to_dict(record: Any) -> dict[str, Any]:
    """Normalizes a CampaignRecord object (or raw dict) into a plain dict for gate logic."""
    if isinstance(record, dict):
        return dict(record)
    return {
        "status": getattr(record, "status", "UNKNOWN"),
        "safety_audit_passed": getattr(record, "safety_audit_passed", False),
        "audit_chain_valid": getattr(record, "audit_chain_valid", False),
        "findings": getattr(record, "findings", []) or [],
        "staged_patches_count": getattr(record, "staged_patches_count", 0),
        "verified_patches_count": getattr(record, "verified_patches_count", 0),
    }


class SealEvidenceVaultRequest(BaseModel):
    org_name: str
    project_id: str
    artifact_paths: list[str]
    key_id: str
    private_key_path: str
    base_dir: Optional[str] = None


class VerifyEvidenceVaultRequest(BaseModel):
    vault_envelope: dict[str, Any]
    base_dir: Optional[str] = None
    verify_files_on_disk: bool = True


class CertInDossierRequest(BaseModel):
    org_name: str
    project_id: str
    incident_title: str
    incident_category: str = "VULNERABILITY_EXPLOITATION_ATTEMPT"
    severity: str = "HIGH"
    detected_at_utc: str
    contained_at_utc: str
    remediated_at_utc: str
    affected_assets: list[str]
    guard_audit_head_hash: str = ""
    remediation_attestation_id: str = ""
    openvex_status: str = "fixed"
    summary: str = ""
    key_id: str
    private_key_path: str


class QuestionnaireAnswerRequest(BaseModel):
    org_name: str
    project_id: str
    questions: Optional[list[dict[str, str]]] = None
    vault_envelope: Optional[dict[str, Any]] = None
    certificate_envelope: Optional[dict[str, Any]] = None
    certin_dossier_envelope: Optional[dict[str, Any]] = None
    key_id: str
    private_key_path: str


class AuditRoomExportRequest(BaseModel):
    org_name: str
    project_id: str
    auditor_name: str = "External Compliance Auditor"
    out_zip_path: str
    vault_envelope: Optional[dict[str, Any]] = None
    certificate_envelope: Optional[dict[str, Any]] = None
    questionnaire_envelope: Optional[dict[str, Any]] = None
    certin_dossier_envelope: Optional[dict[str, Any]] = None
    extra_artifact_paths: Optional[list[str]] = None
    base_dir: Optional[str] = None
    key_id: str
    private_key_path: str


class AuditRoomVerifyRequest(BaseModel):
    zip_path: str


class TrustSlaCheckRequest(BaseModel):
    project_id: str
    certificate_envelope: Optional[dict[str, Any]] = None
    vault_envelope: Optional[dict[str, Any]] = None
    certin_dossiers: Optional[list[dict[str, Any]]] = None
    min_days_remaining: int = 14
    base_dir: Optional[str] = None


class DispatchAlertRequest(BaseModel):
    project_id: str
    code: str = "SECURITY_ALERT"
    severity: str = "HIGH"
    title: str
    summary: str
    dedup_key: Optional[str] = None
    webhook_url: str = "dry-run://local"
    channel: str = "webhook"
    routing_key: str = ""
    hmac_secret: Optional[str] = None
    key_id: Optional[str] = None
    private_key_path: Optional[str] = None
    state_file: Optional[str] = None
    cooldown_seconds: int = 3600
    force: bool = False
    dry_run: bool = False


class SchedulerTickRequest(BaseModel):
    project_id: str
    certificate_envelope: Optional[dict[str, Any]] = None
    vault_envelope: Optional[dict[str, Any]] = None
    certin_dossiers: Optional[list[dict[str, Any]]] = None
    min_days_remaining: int = 14
    base_dir: Optional[str] = None
    webhook_url: str = "dry-run://local"
    channel: str = "webhook"
    routing_key: str = ""
    hmac_secret: Optional[str] = None
    key_id: Optional[str] = None
    private_key_path: Optional[str] = None
    state_file: Optional[str] = None
    cooldown_seconds: int = 3600
    dry_run: bool = False


class TransparencyAnchorRequest(BaseModel):
    project_id: str
    artifact_type: str
    artifact_sha256: str
    artifact_id: str = ""
    metadata: Optional[dict[str, Any]] = None
    origin: str = "crs-forge.transparency.local"
    key_id: str
    private_key_path: str


class TransparencyVerifyRequest(BaseModel):
    checkpoint_envelope: dict[str, Any]
    inclusion_proof: Optional[dict[str, Any]] = None
    entry: Optional[dict[str, Any]] = None


class PublishCheckRunRequest(BaseModel):
    provider: str = "github"
    repository: str
    head_sha: str
    conclusion: str
    title: str
    summary: str
    annotations: Optional[list[dict[str, Any]]] = None
    trust_center_url: str = ""
    transparency_checkpoint_id: str = ""
    api_base_url: Optional[str] = None
    access_token: Optional[str] = None
    dry_run: bool = False


class OpenRemediationPrRequest(BaseModel):
    provider: str = "github"
    repository: str
    base_branch: str = "main"
    head_branch: str = ""
    title: str
    summary: str
    patched_files: dict[str, str]
    tier2_approval_token: str
    key_id: str
    private_key_path: str
    trust_center_url: str = ""
    transparency_checkpoint_id: str = ""
    api_base_url: Optional[str] = None
    access_token: Optional[str] = None
    dry_run: bool = False


class OidcIntrospectRequest(BaseModel):
    id_token: str
    jwks_public_keys: dict[str, str]
    expected_issuer: str
    expected_audience: str
    group_role_map: Optional[dict[str, str]] = None


class MintTier2TokenRequest(BaseModel):
    project_id: str
    approver_sub: str
    approver_email: str
    approver_role: str = "security_approver"
    action_scope: str = "pr:open"
    patched_files: Optional[dict[str, str]] = None
    ttl_seconds: int = 900
    single_use: bool = True
    key_id: str
    private_key_path: str


class VerifyTier2TokenRequest(BaseModel):
    token: str
    expected_project_id: str
    expected_action_scope: str = "pr:open"
    patched_files: Optional[dict[str, str]] = None
    consume: bool = True


class AdmissionEvaluateRequest(BaseModel):
    project_id: str
    environment: str = "production"
    workload_name: str
    artifact_sha256: str
    release_attestation: Optional[dict[str, Any]] = None
    checkpoint_envelope: Optional[dict[str, Any]] = None
    inclusion_proof: Optional[dict[str, Any]] = None
    transparency_entry: Optional[dict[str, Any]] = None
    manifest: Optional[dict[str, Any]] = None
    critical_cve_count: int = 0
    high_cve_count: int = 0
    max_critical_cves: int = 0
    max_high_cves: int = 0
    compliance_sla_compliant: bool = True
    require_transparency_proof: bool = True
    tier2_break_glass_token: str = ""


class RuntimeQuarantineRequest(BaseModel):
    project_id: str
    workload_id: str
    expected_artifact_sha256: str
    observed_artifact_sha256: str
    expected_audit_head_hash: str = ""
    observed_audit_head_hash: str = ""
    unauthorized_capabilities: Optional[list[str]] = None
    unexpected_egress_hosts: Optional[list[str]] = None
    key_id: str
    private_key_path: str


class QuorumCosignRequest(BaseModel):
    envelope: Optional[dict[str, Any]] = None
    project_id: str = "default-project"
    action_type: str = "KEY_ROTATION"
    target_digest: str = ""
    required_quorum: int = 2
    allowed_key_ids: Optional[list[str]] = None
    payload: Optional[dict[str, Any]] = None
    approver_sub: str
    approver_role: str = "security_approver"
    key_id: str
    private_key_path: str


class QuorumVerifyRequest(BaseModel):
    envelope: dict[str, Any]
    expected_action_type: str = ""
    expected_target_digest: str = ""


class RegisterPeerRequest(BaseModel):
    region_id: str
    origin: str
    trusted_public_keys: dict[str, str]
    endpoint_url: str = ""


class IngestPeerCheckpointRequest(BaseModel):
    region_id: str
    checkpoint_envelope: dict[str, Any]


class ReplicateQuarantineRequest(BaseModel):
    source_region_id: str
    quarantine_envelope: dict[str, Any]


class ExportAuditorKitRequest(BaseModel):
    project_id: str
    origin: str = "crs-forge.transparency.local"
    key_id: str
    private_key_path: str
    quorum_proposals: Optional[list[dict[str, Any]]] = None
    include_standalone_verifier: bool = True


class VerifyAuditorKitRequest(BaseModel):
    kit: dict[str, Any]


class VerifyEnclaveQuoteRequest(BaseModel):
    quote_envelope: dict[str, Any]
    expected_pcrs: dict[str, str]
    expected_enclave_type: str = ""
    expected_nonce: str = ""


class DiodeExportRequest(BaseModel):
    project_id: str
    origin: str = "crs-forge.diode.local"
    key_id: str
    private_key_path: str


class DiodeIngestRequest(BaseModel):
    capsule_envelope: dict[str, Any]


class GuardBenchmarkRequest(BaseModel):
    iterations: int = 120
    fuzz_cases: int = 48
    seed: int = 20261214


class GitHubWebhookVerifyRequest(BaseModel):
    webhook_secret: str
    signature_header: str
    event_name: str = "pull_request"
    delivery_id: str = ""
    raw_payload: str


class OidcJwksVerifyRequest(BaseModel):
    token: str
    jwks: dict[str, Any]
    expected_issuer: str
    expected_audience: str
    now_epoch: int | None = None


class KmsEnvelopeSignRequest(BaseModel):
    provider: str = "AWS_KMS"
    key_resource: str
    private_key_pem: str
    payload_sha256: str
    context: dict[str, str] = {}


def create_app(
    audit_log_path: Optional[str | Path] = None,
    operational_log_path: Optional[str | Path] = None,
    trusted_public_keys: Optional[Mapping[str, str]] = None,
    dll_path: Optional[str | Path] = None,
    campaign_db_path: Optional[str | Path] = None,
) -> FastAPI:
    """Constructs the FastAPI application backed by a native C++ GuardClient instance."""
    resolved_audit_path = Path(
        audit_log_path or os.environ.get("CRS_GUARD_AUDIT_LOG", "logs/api_guard_audit.jsonl")
    )
    resolved_ops_path = Path(
        operational_log_path or os.environ.get("CRS_OPERATIONAL_LOG_PATH", "logs/python_ops.jsonl")
    )
    resolved_db_path = Path(
        campaign_db_path
        or os.environ.get("CRS_CAMPAIGN_DB_PATH")
        or (resolved_audit_path.parent / "campaigns.sqlite3")
    )
    resolved_backup_dir = resolved_audit_path.parent / "patch_backups"
    resolved_keys = (
        dict(trusted_public_keys)
        if trusted_public_keys is not None
        else _load_trusted_keys_from_env()
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger = StructuredLogger(resolved_ops_path)
        store = CampaignStore(resolved_db_path)
        client: Optional[GuardClient] = None
        init_error = ""
        try:
            client = GuardClient(
                audit_log_path=resolved_audit_path,
                trusted_public_keys=resolved_keys,
                dll_path=dll_path,
            )
            logger.log_event(
                event_type="guard_bridge_initialized",
                details={"audit_log_path": str(resolved_audit_path)},
            )
        except GuardClientError as exc:
            init_error = str(exc)
            logger.log_event(
                event_type="guard_bridge_init_failed",
                level="ERROR",
                details={"error": init_error},
            )

        application.state.guard_client = client
        application.state.guard_init_error = init_error
        application.state.structured_logger = logger
        application.state.campaign_store = store
        application.state.trusted_public_keys = dict(resolved_keys)
        application.state.patch_backup_dir = resolved_backup_dir
        try:
            yield
        finally:
            if client is not None:
                client.close()

    application = FastAPI(
        title="CRS-Forge Safety & Authorization API",
        version=__version__,
        lifespan=lifespan,
    )

    def _get_guard_client(req: Request) -> GuardClient:
        client: Optional[GuardClient] = getattr(req.app.state, "guard_client", None)
        if client is None:
            detail = getattr(req.app.state, "guard_init_error", "GuardClient not initialized.")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Fail-closed: C++ Guard Layer unavailable ({detail})",
            )
        return client

    def _get_saas_control_plane() -> Any:
        from crs_forge.saas.control_plane import SaaSControlPlane

        saas_db = resolved_db_path.with_name("saas_control_plane.sqlite3")
        return SaaSControlPlane(saas_db)

    def _cert_store_dir() -> Path:
        cdir = resolved_audit_path.parent / "issued_certificates"
        cdir.mkdir(parents=True, exist_ok=True)
        return cdir

    @application.get("/", response_class=HTMLResponse)
    def root_studio_console() -> HTMLResponse:
        from crs_forge.web.studio_ui import render_studio_command_center_html

        return HTMLResponse(content=render_studio_command_center_html(), status_code=status.HTTP_200_OK)

    @application.get("/console", response_class=HTMLResponse)
    def operator_console() -> HTMLResponse:
        return HTMLResponse(content=render_operator_console_html(), status_code=status.HTTP_200_OK)

    @application.get("/favicon.ico")
    def favicon_svg():
        from fastapi.responses import Response

        svg = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
            "<rect width='32' height='32' rx='8' fill='#050508'/>"
            "<path d='M16 4L26 8v8c0 6.2-4.3 11.6-10 13-5.7-1.4-10-6.8-10-13V8l10-4z' fill='#00f0ff'/>"
            "</svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    @application.post("/api/v1/quickstart/bootstrap")
    def quickstart_bootstrap_endpoint(req: Request) -> dict[str, Any]:
        import base64
        import hashlib
        import json
        from datetime import datetime, timedelta, timezone
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        demo_root = Path.cwd() / ".crs-forge-demo"
        repo_dir = demo_root / "sample_repo"
        secrets_dir = repo_dir / "secrets"
        repo_dir.mkdir(parents=True, exist_ok=True)
        secrets_dir.mkdir(parents=True, exist_ok=True)

        sample_code = "\n".join(
            [
                "import sqlite3",
                "import subprocess",
                "",
                "def run_lookup(user_id: str, host: str) -> None:",
                "    conn = sqlite3.connect(':memory:')",
                "    conn.execute(f'SELECT * FROM users WHERE id = {user_id}')",
                "    subprocess.run(f'ping -c 1 {host}', shell=True)",
                "",
            ]
        )
        (repo_dir / "vulnerable_service.py").write_text(sample_code, encoding="utf-8")
        (secrets_dir / "prod.env").write_text("DB_PASSWORD=super_secret_demo_value\n", encoding="utf-8")

        priv = ec.generate_private_key(ec.SECP256R1())
        spki_b64 = base64.b64encode(
            priv.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode("ascii")

        key_id = "studio-demo-root-01"
        keys_map = getattr(req.app.state, "trusted_public_keys", None)
        if isinstance(keys_map, dict):
            keys_map[key_id] = spki_b64
        else:
            req.app.state.trusted_public_keys = {key_id: spki_b64}

        trusted_path = demo_root / "trusted_keys.json"
        trusted_path.write_text(json.dumps(req.app.state.trusted_public_keys, indent=2), encoding="utf-8")

        tier2_token = "tier2-studio-demo-token-2026"
        token_sha256 = hashlib.sha256(tier2_token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)

        unsigned_scope = {
            "schema_version": "1.0.0",
            "scope_id": "scope-studio-demo-001",
            "owner_identity": "taha.udaipurwala@crs-forge.local",
            "authorized_project": "crs-forge-demo",
            "trust_zone": "ZONE_1_ISOLATED_LAB",
            "allowed_targets": [repo_dir.as_posix()],
            "excluded_targets": [secrets_dir.as_posix()],
            "allowed_operations": [
                "STATIC_ANALYSIS",
                "SAFE_VALIDATION_TEST",
                "PATCH_GENERATION",
                "REGRESSION_TEST",
            ],
            "valid_from_utc": (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "valid_until_utc": (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "human_approval": {
                "approved_by": "taha.udaipurwala@crs-forge.local",
                "approval_reference": "CHG-2026-STUDIO",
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
        sig_b64 = base64.b64encode(priv.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode("ascii")
        signed_scope = {
            **unsigned_scope,
            "signature": {
                "algorithm": "ECDSA_P256_SHA256",
                "key_id": key_id,
                "signature_base64": sig_b64,
            },
        }
        scope_path = demo_root / "scope.json"
        scope_path.write_text(json.dumps(signed_scope, indent=2), encoding="utf-8")

        return {
            "status": "BOOTSTRAPPED",
            "project_id": "crs-forge-demo",
            "key_id": key_id,
            "scope_path": scope_path.as_posix(),
            "workspace_dir": repo_dir.as_posix(),
            "excluded_dir": secrets_dir.as_posix(),
            "tier2_approval_token": tier2_token,
            "signed_scope_json": json.dumps(signed_scope),
            "current_epoch_seconds": int(now.timestamp()),
            "message": "Signed ECDSA P-256 scope, trusted key registration, and sample repository ready.",
        }

    @application.get("/health", response_model=HealthResponseModel)
    def health_check(req: Request) -> JSONResponse:
        client: Optional[GuardClient] = getattr(req.app.state, "guard_client", None)
        if client is None:
            body = HealthResponseModel(
                status="degraded",
                service="crs-forge-api",
                version=__version__,
                guard_bridge_ready=False,
                audit_chain_valid=False,
            )
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body.model_dump())

        chain = client.verify_audit_chain()
        healthy = chain.valid
        body = HealthResponseModel(
            status="ok" if healthy else "tampered",
            service="crs-forge-api",
            version=__version__,
            guard_bridge_ready=True,
            audit_chain_valid=chain.valid,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
            content=body.model_dump(),
        )

    @application.post("/api/v1/authorize/file", response_model=GuardDecisionResponseModel)
    def authorize_file(payload: AuthorizeFileRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        ffi_req = payload.request.to_ffi_dict()
        decision = client.authorize_from_scope_file(
            scope_file_path=payload.scope_file_path,
            request=ffi_req,
        )

        logger.log_event(
            event_type="guard_authorize_file",
            level="INFO" if decision.is_allowed else "WARNING",
            correlation_id=payload.request.correlation_id,
            details={
                "scope_file_path": payload.scope_file_path,
                "request": ffi_req,
                "decision": asdict(decision),
            },
        )
        return _decision_to_response(decision)

    @application.post("/api/v1/authorize/json", response_model=GuardDecisionResponseModel)
    def authorize_json(payload: AuthorizeJsonRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        ffi_req = payload.request.to_ffi_dict()
        decision = client.authorize_from_scope_json(
            raw_scope_json=payload.raw_scope_json,
            request=ffi_req,
            current_epoch_seconds=payload.current_epoch_seconds,
        )

        logger.log_event(
            event_type="guard_authorize_json",
            level="INFO" if decision.is_allowed else "WARNING",
            correlation_id=payload.request.correlation_id,
            details={
                "request": ffi_req,
                "decision": asdict(decision),
            },
        )
        return _decision_to_response(decision)

    @application.get("/api/v1/audit/verify", response_model=AuditChainResponseModel)
    def verify_audit_chain(req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        chain = client.verify_audit_chain()
        body = AuditChainResponseModel(valid=chain.valid, error_detail=chain.error_detail)
        return JSONResponse(
            status_code=status.HTTP_200_OK if chain.valid else status.HTTP_409_CONFLICT,
            content=body.model_dump(),
        )

    @application.post("/api/v1/llm/fence-check", response_model=FenceCheckResponseModel)
    def check_prompt_fence(payload: FenceCheckRequestModel) -> JSONResponse:
        fence = PromptInjectionFence()
        fenced = fence.build_analysis_prompt(
            file_path=payload.file_path,
            numbered_snippet=payload.numbered_snippet,
        )
        body = FenceCheckResponseModel(
            nonce=fenced.nonce,
            has_injection_signals=fenced.has_injection_signals,
            sanitized_escapes_count=fenced.sanitized_escapes_count,
            detected_patterns=[s.pattern_name for s in fenced.injection_signals],
            fenced_user_prompt=fenced.user_prompt,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=body.model_dump())

    @application.post("/api/v1/campaigns/run", response_model=CampaignResponseModel)
    def run_defensive_campaign(payload: RunCampaignRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        store: CampaignStore = req.app.state.campaign_store

        resolved_targets = list(payload.target_files)
        resolved_deps = list(payload.dependency_files)

        if payload.workspace_dir:
            exclusions = _extract_scope_exclusions(
                scope_file_path=payload.scope_file_path,
                raw_scope_json=payload.raw_scope_json,
            )
            try:
                discovered = discover_workspace_targets(
                    payload.workspace_dir,
                    excluded_targets=exclusions,
                )
            except FileNotFoundError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=str(exc),
                ) from exc
            for sf in discovered.source_files:
                if sf not in resolved_targets:
                    resolved_targets.append(sf)
            for df in discovered.dependency_files:
                if df not in resolved_deps:
                    resolved_deps.append(df)

        if not resolved_targets:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No eligible source files discovered in target_files or workspace_dir.",
            )

        scope = ScopeBinding(
            scope_file_path=payload.scope_file_path,
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)

        ast_findings: list[dict[str, Any]] = []
        dep_findings: list[dict[str, Any]] = []
        extra_rejections = 0

        for target in resolved_targets:
            scan_res = registry.invoke(
                tool_name="scan_ast_and_static",
                agent_id="agent-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=target,
                arguments={"include_snippets": True},
                scope=scope,
            )
            if scan_res.executed:
                ast_findings.extend(scan_res.output.get("findings", []))
            else:
                extra_rejections += 1

        for dep_target in resolved_deps:
            dep_res = registry.invoke(
                tool_name="audit_dependencies",
                agent_id="agent-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=dep_target,
                arguments={"manifest_format": "requirements.txt"},
                scope=scope,
            )
            if dep_res.executed:
                dep_findings.extend(dep_res.output.get("findings", []))
            else:
                extra_rejections += 1

        backend = build_reasoning_backend_from_mode(payload.reasoning_mode.value, logger=logger)
        orchestrator = MultiAgentOrchestrator(registry, logger, reasoning_backend=backend)
        try:
            orch_res = orchestrator.run_campaign(
                CampaignRequest(
                    correlation_id=payload.correlation_id,
                    operator_id=payload.operator_id,
                    trust_zone=payload.trust_zone,
                    project_id=payload.project_id,
                    target_files=resolved_targets,
                    scope=scope,
                    approval_token=payload.approval_token,
                )
            )
        except (LlmProviderError, LlmValidationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Fail-closed LLM reasoning failure: {exc}",
            ) from exc

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        regression_results: list[dict[str, Any]] = []
        regression_passed: Optional[bool] = None

        if payload.regression_test_paths and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="agent-patch-verifier-01",
                    agent_role=AgentRole.REGRESSION_VERIFIER,
                    operator_id=payload.operator_id,
                    correlation_id=payload.correlation_id,
                    trust_zone=payload.trust_zone,
                    project_id=payload.project_id,
                    target=str(sp["target_file"]),
                    arguments={
                        "runner_kind": "pytest",
                        "unified_diff": str(sp["unified_diff"]),
                        "test_paths": list(payload.regression_test_paths),
                    },
                    scope=scope,
                    approval_token=payload.approval_token,
                )
                _executed = bool(getattr(reg_res, "executed", False))
                _passed = _executed and bool((reg_res.output or {}).get("passed", False))
                if _executed and reg_res.output is not None:
                    regression_results.append(reg_res.output)
                else:
                    extra_rejections += 1
                sp["verified"] = _passed
                if not _passed:
                    all_passed = False
            regression_passed = all_passed if regression_results else False

        verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))
        combined_findings = ast_findings + dep_findings
        total_rejections = len(orch_res.guard_rejections) + extra_rejections
        chain_ok = client.verify_audit_chain().valid

        store.save_campaign(
            correlation_id=payload.correlation_id,
            operator_id=payload.operator_id,
            project_id=payload.project_id,
            trust_zone=payload.trust_zone.value,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            ast_findings_count=len(ast_findings),
            dependency_findings_count=len(dep_findings),
            orchestrator_findings_count=len(orch_res.findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=total_rejections,
            findings=combined_findings,
            staged_patches=serialized_patches,
        )

        response_body = CampaignResponseModel(
            correlation_id=payload.correlation_id,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            ast_findings_count=len(ast_findings),
            dependency_findings_count=len(dep_findings),
            orchestrator_findings_count=len(orch_res.findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=total_rejections,
            regression_passed=regression_passed,
            regression_results=regression_results,
            findings=combined_findings,
            staged_patches=serialized_patches,
        )
        http_code = (
            status.HTTP_403_FORBIDDEN
            if orch_res.status == "DENIED_BY_GUARD"
            else status.HTTP_200_OK
        )
        return JSONResponse(status_code=http_code, content=response_body.model_dump())

    @application.get("/api/v1/campaigns", response_model=list[CampaignSummaryModel])
    def list_campaigns(req: Request, limit: int = 50) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        records = store.list_campaigns(limit=limit)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=[r.to_summary_dict() for r in records],
        )

    @application.get("/api/v1/campaigns/{correlation_id}", response_model=CampaignResponseModel)
    def get_campaign_detail(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        body = CampaignResponseModel(
            correlation_id=rec.correlation_id,
            status=rec.status,
            safety_audit_passed=rec.safety_audit_passed,
            ast_findings_count=rec.ast_findings_count,
            dependency_findings_count=rec.dependency_findings_count,
            orchestrator_findings_count=rec.orchestrator_findings_count,
            validated_findings_count=rec.validated_findings_count,
            staged_patches_count=rec.staged_patches_count,
            verified_patches_count=rec.verified_patches_count,
            guard_rejections_count=rec.guard_rejections_count,
            findings=rec.findings,
            staged_patches=rec.staged_patches,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=body.model_dump())

    @application.get("/api/v1/campaigns/{correlation_id}/sarif")
    def get_campaign_sarif(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        return JSONResponse(status_code=status.HTTP_200_OK, content=rec.to_sarif())

    @application.get("/api/v1/campaigns/{correlation_id}/patches", response_model=PatchBundleResponseModel)
    def get_campaign_patches(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        bundle = build_verified_patch_bundle(
            correlation_id=rec.correlation_id,
            project_id=rec.project_id,
            operator_id=rec.operator_id,
            staged_patches=rec.staged_patches,
            findings=rec.findings,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=bundle.to_dict())

    # ------------------------------------------------------------------
    # Phase 10 — Human-in-the-loop patch application & attestation verify
    # ------------------------------------------------------------------

    @application.post("/api/v1/patches/apply")
    def apply_verified_patches_endpoint(payload: PatchApplyRequest, req: Request) -> JSONResponse:
        """Apply a bundle of Guard-verified patches after explicit HITL confirmation."""
        from crs_forge.pipeline.patch_applier import (
            PatchApplyResult,
            register_phase10_apply_tools,
            sign_release_attestation,
        )

        if not payload.human_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="human_confirmed=True is required to apply patches.",
            )
        if not payload.patches:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="patches[] must contain at least one patch entry.",
            )

        try:
            scope_obj = json.loads(payload.raw_scope_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"raw_scope_json is not valid JSON: {exc}",
            ) from exc

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        backup_root: Path = getattr(req.app.state, "patch_backup_dir", resolved_backup_dir)
        backup_root.mkdir(parents=True, exist_ok=True)

        registry = PermissionAwareToolRegistry(client, logger)
        register_phase10_apply_tools(registry, backup_root=backup_root)

        applied_results: list[PatchApplyResult] = []
        for idx, entry in enumerate(payload.patches):
            target = entry.get("target_file")
            unified_diff = entry.get("unified_diff")
            if not target or not unified_diff:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"patches[{idx}] is missing required 'target_file' and/or 'unified_diff'.",
                )

            inv = registry.invoke(
                tool_name="apply_verified_patch",
                agent_id="api-patch-applier-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=str(target),
                arguments={
                    "human_confirmed": True,
                    "unified_diff": str(unified_diff),
                    "base_file_sha256": entry.get("base_file_sha256"),
                    "require_regression_pass": True,
                    "regression_passed": bool(
                        entry.get("regression_passed", entry.get("verified", False))
                    ),
                    "campaign_id": payload.campaign_id,
                },
                scope=ScopeBinding(
                    raw_scope_json=payload.raw_scope_json,
                    current_epoch_seconds=payload.current_epoch_seconds,
                ),
            )
            if not inv.allowed or inv.output is None:
                logger.log_event(
                    event_type="patch_apply_denied",
                    level="WARNING",
                    correlation_id=payload.correlation_id,
                    details={
                        "target_file": str(target),
                        "deny_reason": inv.deny_reason,
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Guard denied patch application for '{target}': {inv.deny_reason}",
                )
            applied_results.append(PatchApplyResult(**inv.output))

        try:
            attestation = sign_release_attestation(
                campaign_id=payload.campaign_id,
                correlation_id=payload.correlation_id,
                scope_id=str(scope_obj["scope_id"]),
                project_id=payload.project_id,
                trust_zone=payload.trust_zone.value,
                operator_id=payload.operator_id,
                approval_reference=payload.approval_reference,
                approval_token=payload.approval_token,
                applied_patches=applied_results,
                audit_log_path=resolved_audit_path,
                key_id=payload.signing_key_id,
                private_key_pem=payload.signing_private_key_pem.encode("utf-8"),
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"raw_scope_json missing required field: {exc}",
            ) from exc

        # Phase 12: persist lifecycle transition in the attestation ledger.
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        AttestationStore(resolved_db_path).record_release_attestation(attestation)

        logger.log_event(
            event_type="patch_apply_attested",
            level="INFO",
            correlation_id=payload.correlation_id,
            details={
                "applied_count": len(applied_results),
                "attestation_id": attestation.get("attestation_id"),
                "campaign_id": payload.campaign_id,
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "APPLIED_AND_ATTESTED",
                "applied_count": len(applied_results),
                "attestation_id": attestation.get("attestation_id"),
                "attestation": attestation,
            },
        )

    @application.post("/api/v1/attestations/verify")
    def verify_attestation_endpoint(payload: AttestationVerifyRequest, req: Request) -> JSONResponse:
        """Verify an ECDSA-signed release attestation (optionally against on-disk hashes)."""
        from crs_forge.pipeline.patch_applier import verify_release_attestation

        trusted_keys = (
            payload.trusted_keys
            if payload.trusted_keys is not None
            else getattr(req.app.state, "trusted_public_keys", resolved_keys)
        )
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured and none supplied in the request body.",
            )

        ok, detail = verify_release_attestation(
            payload.attestation,
            trusted_keys,
            verify_disk_hashes=payload.verify_disk_hashes,
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_409_CONFLICT,
            content={
                "valid": ok,
                "detail": detail,
                "attestation_id": payload.attestation.get("attestation_id"),
            },
        )

    # ------------------------------------------------------------------
    # Phase 11 — Release bundle verification & Guard-mediated rollback
    # ------------------------------------------------------------------

    @application.post("/api/v1/releases/verify")
    def verify_release_endpoint(payload: ReleaseVerifyRequest, req: Request) -> JSONResponse:
        """Full Phase 11 verification: signature, disk hashes, backup pre-images, audit anchor."""
        from crs_forge.pipeline.patch_applier import verify_release_bundle_and_audit

        doc = payload.attestation_or_bundle
        attestation = (
            doc["attestation"]
            if "attestation" in doc and "signature" not in doc
            else doc
        )

        trusted_keys = (
            payload.trusted_keys
            if payload.trusted_keys is not None
            else getattr(req.app.state, "trusted_public_keys", resolved_keys)
        )
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured and none supplied in the request body.",
            )

        ok, checks = verify_release_bundle_and_audit(
            attestation,
            trusted_keys,
            audit_log_path=resolved_audit_path,
            verify_disk_hashes=payload.verify_disk_hashes,
            verify_backups=payload.verify_backups,
        )

        logger: StructuredLogger = req.app.state.structured_logger
        logger.log_event(
            event_type="release_verify",
            level="INFO" if ok else "WARNING",
            details={
                "attestation_id": attestation.get("attestation_id"),
                "valid": ok,
                "checks": checks,
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_409_CONFLICT,
            content={
                "valid": ok,
                "attestation_id": attestation.get("attestation_id"),
                "checks": checks,
            },
        )

    @application.post("/api/v1/patches/rollback")
    def rollback_patches_endpoint(payload: PatchRollbackRequest, req: Request) -> JSONResponse:
        """Roll back attested patches to verified pre-image backups under Guard PATCH_APPLY policy."""
        from crs_forge.pipeline.patch_applier import (
            PatchRollbackResult,
            register_phase11_rollback_tools,
            sign_rollback_attestation,
            verify_release_attestation,
        )

        if not payload.human_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="human_confirmed=True is required for rollback.",
            )

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        trusted_keys = getattr(req.app.state, "trusted_public_keys", resolved_keys)
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured; cannot verify attestation before rollback.",
            )

        sig_ok, sig_msg = verify_release_attestation(
            payload.attestation,
            trusted_keys,
            verify_disk_hashes=False,
        )
        if not sig_ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sig_msg)

        scope = ScopeBinding(
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase11_rollback_tools(registry)

        results: list[PatchRollbackResult] = []
        for entry in payload.attestation.get("patch_manifest", []):
            inv = registry.invoke(
                tool_name="rollback_attested_patch",
                agent_id="api-patch-rollback-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "backup_file": str(entry["backup_file"]),
                    "patched_file_sha256": str(entry["patched_file_sha256"]),
                    "base_file_sha256": str(entry["base_file_sha256"]),
                    "force": payload.force,
                },
                scope=scope,
                approval_token=payload.approval_token,
            )
            if not getattr(inv, "executed", False) or inv.output is None:
                logger.log_event(
                    event_type="patch_rollback_denied",
                    level="WARNING",
                    correlation_id=payload.correlation_id,
                    details={
                        "target_file": str(entry["target_file"]),
                        "deny_reason": getattr(inv, "deny_reason", "denied"),
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Guard denied rollback for '{entry['target_file']}': "
                        f"{getattr(inv, 'deny_reason', 'denied')}"
                    ),
                )
            results.append(PatchRollbackResult(**inv.output))

        rollback_att = sign_rollback_attestation(
            original_attestation=payload.attestation,
            rollback_results=results,
            operator_id=payload.operator_id,
            approval_reference=payload.approval_reference,
            approval_token=payload.approval_token,
            audit_log_path=resolved_audit_path,
            key_id=payload.signing_key_id,
            private_key_pem=payload.signing_private_key_pem.encode("utf-8"),
        )

        # Phase 12: persist lifecycle transition in the attestation ledger.
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        AttestationStore(resolved_db_path).mark_attestation_rolled_back(
            attestation_id=str(payload.attestation["attestation_id"]),
            rollback_attestation=rollback_att,
        )

        logger.log_event(
            event_type="patch_rollback_attested",
            level="INFO",
            correlation_id=payload.correlation_id,
            details={
                "rolled_back_count": len(results),
                "rollback_id": rollback_att.get("rollback_id"),
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "ROLLED_BACK_AND_ATTESTED",
                "rolled_back_count": len(results),
                "rollback_id": rollback_att.get("rollback_id"),
                "rollback_attestation": rollback_att,
            },
        )

    # ------------------------------------------------------------------
    # Phase 12 — Release lifecycle ledger
    # ------------------------------------------------------------------

    @application.get("/api/v1/releases")
    def list_releases_endpoint(
        project_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> JSONResponse:
        """List attested releases and rollback status from the SQLite lifecycle ledger."""
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        ledger = AttestationStore(resolved_db_path)
        releases = ledger.list_attestations(
            project_id=project_id,
            status=status,
            limit=limit,
        )
        return JSONResponse(
            status_code=200,
            content={"count": len(releases), "releases": releases},
        )

    @application.get("/api/v1/releases/{attestation_id}")
    def get_release_endpoint(attestation_id: str) -> JSONResponse:
        """Fetch a single attested release record (including rollback status) by ID."""
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        ledger = AttestationStore(resolved_db_path)
        record = ledger.get_attestation(attestation_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attestation {attestation_id!r} not found.",
            )
        return JSONResponse(status_code=200, content=record)

    # ------------------------------------------------------------------
    # Phase 13 — Scope governance audit & CI/CD security gate
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/inspect-scope")
    def inspect_scope_endpoint(payload: ScopeInspectRequest) -> dict[str, Any]:
        """Audit a signed scope via the C++ Guard for signature, TTL, and exclusions."""
        from crs_forge.pipeline.governance import inspect_signed_scope

        report = inspect_signed_scope(
            raw_scope_json=payload.raw_scope_json,
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            operator_id=payload.operator_id,
            approval_token=payload.approval_token,
            eval_epoch_seconds=payload.eval_epoch_seconds,
            warn_within_hours=payload.warn_within_hours,
        )
        return report.to_dict()

    @application.post("/api/v1/ci/gate")
    def ci_gate_endpoint(payload: CiGateRequest, req: Request) -> dict[str, Any]:
        """Run a scoped campaign and enforce the CI security gate on the outcome."""
        from crs_forge.pipeline.attestation_ledger import evaluate_ci_gate

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        store: CampaignStore = req.app.state.campaign_store

        scope = ScopeBinding(
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)

        orchestrator = MultiAgentOrchestrator(registry, logger)
        orch_res = orchestrator.run_campaign(
            CampaignRequest(
                correlation_id=payload.correlation_id,
                operator_id=payload.operator_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target_files=payload.target_files,
                scope=scope,
                approval_token=payload.approval_token,
            )
        )
        chain_ok = client.verify_audit_chain().valid

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        serialized_findings = [f.model_dump(mode="json") for f in orch_res.findings]
        verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))

        store.save_campaign(
            correlation_id=payload.correlation_id,
            operator_id=payload.operator_id,
            project_id=payload.project_id,
            trust_zone=payload.trust_zone.value,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            ast_findings_count=0,
            dependency_findings_count=0,
            orchestrator_findings_count=len(serialized_findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=len(orch_res.guard_rejections),
            findings=serialized_findings,
            staged_patches=serialized_patches,
        )

        verdict = evaluate_ci_gate(
            correlation_id=payload.correlation_id,
            campaign_status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            findings=serialized_findings,
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            regression_passed=None,
            fail_on_severity=payload.fail_on_severity,
            require_verified_patches=payload.require_verified_patches,
        )
        return verdict.to_dict()

    # ------------------------------------------------------------------
    # Phase 14 — Keyring & compliance posture
    # ------------------------------------------------------------------

    @application.get("/api/v1/governance/keyring")
    def get_governance_keyring() -> JSONResponse:
        """Return the set of currently trusted signing key ids."""
        keys = resolved_keys
        return JSONResponse(
            status_code=200,
            content={
                "active_key_count": len(keys),
                "active_key_ids": sorted(keys.keys()),
            },
        )

    @application.get("/api/v1/governance/posture")
    def get_governance_posture() -> JSONResponse:
        """Generate a compliance posture report across Guard, scopes, keyring, and releases."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report

        report = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            policy_path=None,
        )
        return JSONResponse(status_code=200, content=report.to_dict())

    # ------------------------------------------------------------------
    # Phase 15 — Evidence verification & GitLab CI emitter
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/verify-evidence")
    def verify_evidence_endpoint(payload: VerifyEvidenceRequest) -> dict[str, Any]:
        """Verify the ECDSA P-256 signature of a signed compliance evidence bundle."""
        from crs_forge.pipeline.evidence_and_batch import verify_signed_evidence_pack

        res = verify_signed_evidence_pack(
            evidence_doc=payload.evidence_pack,
            trusted_public_keys=resolved_keys,
        )
        return res.to_dict()

    @application.post("/api/v1/ci/gitlab-workflow")
    def gitlab_workflow_endpoint(payload: GitLabWorkflowRequest) -> dict[str, Any]:
        """Render a hardened .gitlab-ci.yml pipeline wired to the crs-forge ci-gate subcommand."""
        from crs_forge.pipeline.evidence_and_batch import render_gitlab_ci_workflow

        yml = render_gitlab_ci_workflow(
            project_id=payload.project_id,
            workspace_dir=payload.workspace_dir,
            fail_on_severity=payload.fail_on_severity,
        )
        return {
            "project_id": payload.project_id,
            "gitlab_ci_yaml": yml,
        }

    # ------------------------------------------------------------------
    # Phase 16 — Policy-as-code, integrity watchdog & HTML dashboard
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/policy-check")
    def policy_check_endpoint(payload: PolicyCheckRequest) -> dict[str, Any]:
        """Evaluate a declarative JSON compliance policy against Guard posture."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
        from crs_forge.pipeline.policy_and_watchdog import evaluate_policy_as_code

        posture = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            raw_scope_json=payload.raw_scope_json,
            policy_path=None,
        )
        verdict = evaluate_policy_as_code(
            policy_doc=payload.policy_doc,
            posture=posture,
            raw_scope_json=payload.raw_scope_json,
        )
        return verdict.to_dict()

    @application.post("/api/v1/governance/verify-integrity")
    def verify_integrity_endpoint(payload: VerifyIntegrityRequest) -> dict[str, Any]:
        """Verify live file digests and Guard audit chain integrity against a baseline manifest."""
        from crs_forge.pipeline.policy_and_watchdog import verify_integrity_baseline

        res = verify_integrity_baseline(
            baseline_doc=payload.baseline_doc,
            allow_audit_log_growth=payload.allow_audit_log_growth,
        )
        return res.to_dict()

    @application.get("/api/v1/governance/dashboard", response_class=HTMLResponse)
    def get_governance_dashboard() -> HTMLResponse:
        """Render the executive security posture and governance HTML dashboard."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
        from crs_forge.pipeline.policy_and_watchdog import render_executive_dashboard_html

        posture = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            policy_path=None,
        )
        return HTMLResponse(content=render_executive_dashboard_html(posture))

    # ------------------------------------------------------------------
    # Phase 17 — SIEM export, airgap verification & scope renewal
    # ------------------------------------------------------------------

    @application.get("/api/v1/audit/siem")
    def export_audit_siem_endpoint(
        format: str = "cef",
        since_index: int = 0,
    ) -> dict[str, Any]:
        """Verify the C++ Guard audit chain and export entries in CEF or ECS NDJSON format."""
        from crs_forge.pipeline.airgap_and_siem import export_audit_to_siem

        try:
            return export_audit_to_siem(
                audit_log_path=resolved_audit_path,
                trusted_public_keys=resolved_keys,
                output_format=format,
                since_index=since_index,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/v1/governance/verify-airgap")
    def verify_airgap_endpoint(payload: VerifyAirgapRequest) -> dict[str, Any]:
        """Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures."""
        from crs_forge.pipeline.airgap_and_siem import verify_airgap_bundle

        res = verify_airgap_bundle(bundle_zip_path=payload.bundle_zip_path)
        return res.to_dict()

    @application.post("/api/v1/governance/propose-renewal")
    def propose_scope_renewal_endpoint(payload: ProposeScopeRenewalRequest) -> dict[str, Any]:
        """Validate an active signed scope and generate a hardened least-privilege renewal proposal."""
        from crs_forge.pipeline.airgap_and_siem import build_scope_renewal_proposal

        try:
            return build_scope_renewal_proposal(
                raw_scope_json=payload.raw_scope_json,
                trusted_public_keys=resolved_keys,
                audit_log_path=resolved_audit_path,
                new_scope_id=payload.new_scope_id,
                ttl_days=payload.ttl_days,
                eval_epoch_seconds=payload.eval_epoch_seconds,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Phase 18 — LLM connector readiness & egress audit
    # ------------------------------------------------------------------

    @application.post("/api/v1/llm/connector-check")
    def check_llm_connector_endpoint(payload: LLMConnectorCheckRequest) -> dict[str, Any]:
        """Verify LLM endpoint egress policy, scope authorization, and credential readiness."""
        from crs_forge.llm.connectors import (
            FencedLLMConnector,
            LLMConnectorConfig,
            LLMProviderKind,
        )

        try:
            cfg = LLMConnectorConfig(
                provider=LLMProviderKind(payload.provider),
                model=payload.model,
                base_url=payload.base_url,
                api_key_env=payload.api_key_env,
                max_total_tokens_budget=payload.max_total_tokens_budget,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        connector = FencedLLMConnector(cfg)
        report = connector.audit_readiness(
            raw_scope_json=payload.raw_scope_json,
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path if resolved_keys else None,
        )
        return report.to_dict()

    # ------------------------------------------------------------------
    # Phase 19 — Polyglot C/C++, JS/TS, Dockerfile & Terraform scanners
    # ------------------------------------------------------------------

    @application.post("/api/v1/scan/polyglot")
    def scan_polyglot_endpoint(payload: PolyglotScanRequest) -> dict[str, Any]:
        """Scan C/C++, JS/TS, Dockerfile, and Terraform targets with optional C++ Guard scope enforcement."""
        from crs_forge.pipeline.polyglot_scanners import (
            run_guard_mediated_polyglot_scan,
            scan_polyglot_targets,
        )

        if not payload.workspace_dir and not payload.target_files:
            raise HTTPException(
                status_code=400,
                detail="Either workspace_dir or target_files must be provided.",
            )

        try:
            if payload.raw_scope_json:
                report = run_guard_mediated_polyglot_scan(
                    raw_scope_json=payload.raw_scope_json,
                    trusted_public_keys=resolved_keys,
                    audit_log_path=resolved_audit_path,
                    operator_id=payload.operator_id,
                    workspace_dir=payload.workspace_dir,
                    target_files=payload.target_files,
                )
            else:
                report = scan_polyglot_targets(
                    workspace_dir=payload.workspace_dir,
                    target_files=payload.target_files,
                )
            exceeded = report.exceeds_threshold(payload.fail_on_severity)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        body = report.to_dict()
        body["threshold_exceeded"] = exceeded
        return body

    # ------------------------------------------------------------------
    # Phase 21 — MCP AI-Editor Firewall Proxy & Slopsquatting Supply-Chain Gate
    # ------------------------------------------------------------------

    @application.post("/api/v1/mcp/intercept")
    def mcp_intercept_endpoint(payload: MCPInterceptRequest) -> dict[str, Any]:
        """Intercept and Guard-evaluate a JSON-RPC 2.0 MCP message from an AI editor."""
        from crs_forge.mcp.guard_proxy import MCPGuardProxy

        proxy = MCPGuardProxy(
            raw_scope_json=payload.raw_scope_json,
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            workspace_root=payload.workspace_dir,
            operator_id=payload.operator_id,
        )
        decision, rpc_resp = proxy.evaluate_rpc_message(
            payload.rpc_message,
            approval_token=payload.approval_token,
        )
        return {
            "decision": decision.to_dict(),
            "jsonrpc_response": rpc_resp,
        }

    @application.post("/api/v1/supply-chain/audit")
    def supply_chain_audit_endpoint(payload: SupplyChainAuditRequest) -> dict[str, Any]:
        """Detect AI-hallucinated (slopsquatted) and typosquatted PyPI/npm packages."""
        from crs_forge.pipeline.supply_chain_guard import (
            audit_dependencies_for_slopsquatting,
            parse_package_json,
            parse_requirements_lines,
        )

        deps: list[tuple[str, str, str]] = []
        if payload.requirements_text:
            for pkg, ver in parse_requirements_lines(payload.requirements_text):
                deps.append(("pypi", pkg, ver))
        if payload.package_json_text:
            for pkg, ver in parse_package_json(payload.package_json_text):
                deps.append(("npm", pkg, ver))

        catalog = payload.offline_catalog or {}

        def _fetcher(eco: str, pkg: str) -> dict[str, Any] | None:
            return catalog.get(f"{eco}:{pkg}")

        report = audit_dependencies_for_slopsquatting(
            dependencies=deps,
            metadata_fetcher=_fetcher if payload.offline_catalog is not None else None,
            min_package_age_days=payload.min_package_age_days,
            require_pinned_versions=payload.require_pinned_versions,
        )
        return report.to_dict()

    # ------------------------------------------------------------------
    # Phase 22 — Multi-tenant SaaS control plane, async queue & Pay-Only-When-Fixed
    # ------------------------------------------------------------------

    @application.post("/api/v1/saas/tenants")
    def saas_create_tenant_endpoint(payload: SaaSCreateTenantRequest) -> dict[str, Any]:
        """Provision a multi-tenant SaaS organization."""
        from crs_forge.saas.control_plane import PlanTier

        cp = _get_saas_control_plane()
        return cp.create_tenant(
            org_name=payload.org_name,
            owner_email=payload.owner_email,
            plan_tier=PlanTier(payload.plan_tier),
        )

    @application.post("/api/v1/saas/repos")
    def saas_register_repo_endpoint(
        payload: SaaSRegisterRepoRequest,
        x_crs_tenant_key: str = Header(default=""),
    ) -> dict[str, Any]:
        """Bind a GitHub repository to a SaaS tenant."""
        from crs_forge.saas.control_plane import TenantAuthError, TenantQuotaError

        cp = _get_saas_control_plane()
        try:
            tenant = cp.authenticate_tenant(x_crs_tenant_key)
            return cp.register_repository(
                tenant_id=tenant["tenant_id"],
                repo_full_name=payload.repo_full_name,
                default_branch=payload.default_branch,
                webhook_secret=payload.webhook_secret,
            )
        except TenantAuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except TenantQuotaError as exc:
            raise HTTPException(status_code=402, detail=str(exc)) from exc

    @application.post("/api/v1/saas/jobs")
    def saas_enqueue_job_endpoint(
        payload: SaaSEnqueueJobRequest,
        x_crs_tenant_key: str = Header(default=""),
    ) -> dict[str, Any]:
        """Enqueue an async PR scan/fix job (optionally drain the worker synchronously)."""
        from crs_forge.saas.control_plane import TenantAuthError
        from crs_forge.saas.job_worker import AsyncScanWorker

        cp = _get_saas_control_plane()
        try:
            tenant = cp.authenticate_tenant(x_crs_tenant_key)
            job = cp.enqueue_job(
                tenant_id=tenant["tenant_id"],
                repo_full_name=payload.repo_full_name,
                workspace_dir=payload.workspace_dir,
                pr_number=payload.pr_number,
                head_sha=payload.head_sha,
                auto_fix=payload.auto_fix,
            )
            if payload.drain_worker:
                cache_dir = Path(cp.db_path).with_name("saas_diff_cache")
                worker = AsyncScanWorker(cp, cache_dir=cache_dir)
                worker.drain_all()
                job = cp.get_job(tenant_id=tenant["tenant_id"], job_id=job["job_id"])
            return job
        except TenantAuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @application.get("/api/v1/saas/jobs/{job_id}")
    def saas_get_job_endpoint(
        job_id: str,
        x_crs_tenant_key: str = Header(default=""),
    ) -> dict[str, Any]:
        """Fetch a single scan/fix job record for the authenticated tenant."""
        from crs_forge.saas.control_plane import TenantAuthError

        cp = _get_saas_control_plane()
        try:
            tenant = cp.authenticate_tenant(x_crs_tenant_key)
            return cp.get_job(tenant_id=tenant["tenant_id"], job_id=job_id)
        except TenantAuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @application.get("/api/v1/saas/billing")
    def saas_billing_endpoint(
        x_crs_tenant_key: str = Header(default=""),
    ) -> dict[str, Any]:
        """Inspect the Pay-Only-When-Fixed billing ledger for the authenticated tenant."""
        from crs_forge.saas.control_plane import TenantAuthError

        cp = _get_saas_control_plane()
        try:
            tenant = cp.authenticate_tenant(x_crs_tenant_key)
            return cp.get_billing_summary(tenant_id=tenant["tenant_id"])
        except TenantAuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @application.post("/api/v1/webhooks/github")
    async def github_webhook_endpoint(
        request: Request,
        x_github_event: str = Header(default="pull_request"),
        x_hub_signature_256: Optional[str] = Header(default=None),
        x_crs_workspace_dir: str = Header(default="./workspace"),
    ) -> dict[str, Any]:
        """Receive a GitHub webhook, verify signature, and enqueue a scan/fix job."""
        from crs_forge.saas.control_plane import TenantAuthError
        from crs_forge.saas.github_webhook import handle_github_webhook

        raw_body = await request.body()
        cp = _get_saas_control_plane()
        try:
            return handle_github_webhook(
                control_plane=cp,
                event_type=x_github_event,
                raw_body=raw_body,
                signature_header=x_hub_signature_256,
                default_webhook_secret="crs-forge-default-webhook-secret",
                workspace_dir=x_crs_workspace_dir,
                auto_fix=True,
            )
        except TenantAuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    # ------------------------------------------------------------------
    # Phase 23 — Deal-Closer Compliance Certificates & Trust Badges
    # ------------------------------------------------------------------

    @application.post("/api/v1/compliance/certificates/issue")
    def issue_compliance_certificate_endpoint(payload: IssueCertificateRequest) -> dict[str, Any]:
        """Issue an ECDSA P-256 signed DPDP / SOC 2 / ISO 27001 compliance certificate."""
        from crs_forge.compliance.certificate_issuer import issue_compliance_certificate

        cert = issue_compliance_certificate(
            org_name=payload.org_name,
            project_id=payload.project_id,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            audit_log_path=resolved_audit_path,
            open_critical=payload.open_critical,
            open_high=payload.open_high,
            open_medium=payload.open_medium,
            verified_fixes_count=payload.verified_fixes_count,
            valid_days=payload.valid_days,
        )
        cert_id = cert["payload"]["certificate_id"]
        (_cert_store_dir() / f"{cert_id}.json").write_text(
            json.dumps(cert, indent=2),
            encoding="utf-8",
        )
        return {
            "certificate": cert,
            "report_html_url": f"/api/v1/compliance/certificates/{cert_id}/report.html",
            "badge_svg_url": f"/api/v1/compliance/badges/{cert_id}.svg",
        }

    @application.post("/api/v1/compliance/certificates/verify")
    def verify_compliance_certificate_endpoint(payload: VerifyCertificateRequest) -> dict[str, Any]:
        """Cryptographically verify a signed compliance certificate against trusted keys."""
        from crs_forge.compliance.certificate_issuer import verify_compliance_certificate

        res = verify_compliance_certificate(payload.certificate, resolved_keys)
        return res.to_dict()

    @application.get("/api/v1/compliance/certificates/{cert_id}")
    def get_compliance_certificate_endpoint(cert_id: str) -> dict[str, Any]:
        """Fetch a previously-issued compliance certificate JSON record by ID."""
        safe_id = Path(cert_id).name
        cpath = _cert_store_dir() / f"{safe_id}.json"
        if not cpath.is_file():
            raise HTTPException(status_code=404, detail=f"Unknown certificate_id: {cert_id}")
        return json.loads(cpath.read_text(encoding="utf-8"))

    @application.get("/api/v1/compliance/certificates/{cert_id}/report.html")
    def get_compliance_certificate_html_endpoint(cert_id: str) -> Response:
        """Render the printable HTML report for a previously-issued compliance certificate."""
        from crs_forge.compliance.certificate_issuer import render_certificate_html

        safe_id = Path(cert_id).name
        cpath = _cert_store_dir() / f"{safe_id}.json"
        if not cpath.is_file():
            raise HTTPException(status_code=404, detail=f"Unknown certificate_id: {cert_id}")
        cert_doc = json.loads(cpath.read_text(encoding="utf-8"))
        return HTMLResponse(content=render_certificate_html(cert_doc))

    @application.get("/api/v1/compliance/badges/{cert_id}.svg")
    def get_compliance_trust_badge_endpoint(cert_id: str) -> Response:
        """Render an embeddable SVG trust badge for a previously-issued compliance certificate."""
        from crs_forge.compliance.certificate_issuer import verify_compliance_certificate
        from crs_forge.compliance.trust_badge import render_trust_badge_svg

        safe_id = Path(cert_id).name
        cpath = _cert_store_dir() / f"{safe_id}.json"
        if not cpath.is_file():
            raise HTTPException(status_code=404, detail=f"Unknown certificate_id: {cert_id}")
        cert_doc = json.loads(cpath.read_text(encoding="utf-8"))
        verified = verify_compliance_certificate(cert_doc, resolved_keys).valid
        svg = render_trust_badge_svg(cert_doc, verified=verified)
        return Response(content=svg, media_type="image/svg+xml")

    # ------------------------------------------------------------------
    # Phase 24 — Cursor & VS Code Vibe-Coder Shield Engine
    # ------------------------------------------------------------------

    @application.post("/api/v1/editor/vibe-shield")
    def editor_vibe_shield_endpoint(payload: VibeShieldRequest) -> dict[str, Any]:
        """Run 1-second Vibe-Coder Shield analysis (and optional verified auto-fix) on in-memory editor content."""
        from crs_forge.editor.vibe_shield import run_vibe_shield_on_content

        report = run_vibe_shield_on_content(
            file_path=payload.file_path,
            content=payload.content,
            auto_fix=payload.auto_fix,
            raw_scope_json=payload.raw_scope_json,
            trusted_public_keys=resolved_keys if payload.raw_scope_json else None,
            audit_log_path=resolved_audit_path if payload.raw_scope_json else None,
            approval_token=payload.approval_token,
        )
        return report.to_dict()

    # ------------------------------------------------------------------
    # Phase 25 — Autonomous PR Provenance (in-toto / OpenVEX) & Executive Portal
    # ------------------------------------------------------------------

    @application.post("/api/v1/remediation/pr-attestation")
    def create_pr_attestation_endpoint(payload: PRPatchAttestationRequest) -> dict[str, Any]:
        """Generate an ECDSA P-256 signed in-toto v1 patch provenance attestation + OpenVEX advisory."""
        from crs_forge.remediation.pr_bot import issue_pr_patch_attestation

        return issue_pr_patch_attestation(
            repo_full_name=payload.repo_full_name,
            pr_number=payload.pr_number,
            head_sha=payload.head_sha,
            file_path=payload.file_path,
            original_content=payload.original_content,
            patched_content=payload.patched_content,
            fixed_rules=payload.fixed_rules,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            guard_audit_hash=payload.guard_audit_hash,
        )

    @application.post("/api/v1/remediation/pr-attestation/verify")
    def verify_pr_attestation_endpoint(payload: VerifyPRAttestationRequest) -> dict[str, Any]:
        """Verify an ECDSA P-256 signed in-toto v1 PR patch provenance attestation."""
        from crs_forge.remediation.pr_bot import verify_pr_patch_attestation

        res = verify_pr_patch_attestation(payload.provenance_envelope, resolved_keys)
        return res.to_dict()

    @application.get("/api/v1/executive/summary")
    def executive_summary_endpoint() -> dict[str, Any]:
        """Return the JSON executive fleet security posture, ROI, and compliance summary."""
        from crs_forge.remediation.executive_portal import compute_executive_posture_summary

        saas_db = resolved_db_path.with_name("saas_control_plane.sqlite3")
        cert_dir = resolved_audit_path.parent / "issued_certificates"
        return compute_executive_posture_summary(
            saas_db_path=saas_db,
            certificates_dir=cert_dir,
            audit_log_path=resolved_audit_path,
        )

    @application.get("/api/v1/executive/portal.html", response_class=HTMLResponse)
    def executive_portal_html_endpoint() -> HTMLResponse:
        """Render the printable executive security posture and compliance HTML portal."""
        from crs_forge.remediation.executive_portal import (
            compute_executive_posture_summary,
            render_executive_portal_html,
        )

        saas_db = resolved_db_path.with_name("saas_control_plane.sqlite3")
        cert_dir = resolved_audit_path.parent / "issued_certificates"
        summary = compute_executive_posture_summary(
            saas_db_path=saas_db,
            certificates_dir=cert_dir,
            audit_log_path=resolved_audit_path,
        )
        return HTMLResponse(content=render_executive_portal_html(summary))

    # ------------------------------------------------------------------
    # Phase 26 — CycloneDX 1.5 Signed SBOM, Zero-Day CVE Radar & Watchtower
    # ------------------------------------------------------------------

    @application.post("/api/v1/sbom/generate")
    def generate_sbom_endpoint(payload: GenerateSbomRequest) -> dict[str, Any]:
        """Generate an ECDSA P-256 signed CycloneDX v1.5 SBOM for a workspace."""
        from crs_forge.sbom.cyclonedx_sbom import generate_signed_cyclonedx_sbom

        return generate_signed_cyclonedx_sbom(
            workspace_dir=payload.workspace_dir,
            project_id=payload.project_id,
            repo_full_name=payload.repo_full_name,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )

    @application.post("/api/v1/sbom/verify")
    def verify_sbom_endpoint(payload: VerifySbomRequest) -> dict[str, Any]:
        """Cryptographically verify an ECDSA P-256 signed CycloneDX v1.5 SBOM."""
        from crs_forge.sbom.cyclonedx_sbom import verify_signed_cyclonedx_sbom

        res = verify_signed_cyclonedx_sbom(payload.sbom_envelope, resolved_keys)
        return res.to_dict()

    @application.post("/api/v1/sbom/cve-radar")
    def cve_radar_endpoint(payload: CveRadarRequest) -> dict[str, Any]:
        """Evaluate zero-day CVE blast radius across signed SBOMs and OpenVEX advisories."""
        from crs_forge.sbom.cve_radar import evaluate_zero_day_blast_radius

        return evaluate_zero_day_blast_radius(
            sbom_envelopes=payload.sbom_envelopes,
            cve_id=payload.cve_id,
            ecosystem=payload.ecosystem,
            package_name=payload.package_name,
            fixed_version=payload.fixed_version,
            severity=payload.severity,
            summary=payload.summary,
            trusted_public_keys=resolved_keys if resolved_keys else None,
            openvex_docs=payload.openvex_docs,
        )

    @application.post("/api/v1/watchtower/evaluate")
    def watchtower_evaluate_endpoint(payload: WatchtowerEvaluateRequest) -> dict[str, Any]:
        """Run Continuous Compliance Watchtower across certificates, audit ledger, and CVE radar."""
        from crs_forge.sbom.cve_radar import run_continuous_compliance_watchtower

        cert_dir = _cert_store_dir()
        return run_continuous_compliance_watchtower(
            certificates_dir=cert_dir,
            audit_log_path=resolved_audit_path,
            radar_reports=payload.radar_reports,
            expiry_warning_days=payload.expiry_warning_days,
        )
    
    @application.post("/api/v1/trust-center/evidence-vault/seal")
    def seal_evidence_vault_endpoint(payload: SealEvidenceVaultRequest) -> dict[str, Any]:
        from crs_forge.trust_center.evidence_vault import seal_evidence_vault

        return seal_evidence_vault(
            org_name=payload.org_name,
            project_id=payload.project_id,
            artifact_paths=payload.artifact_paths,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            base_dir=payload.base_dir,
        )

    @application.post("/api/v1/trust-center/evidence-vault/verify")
    def verify_evidence_vault_endpoint(payload: VerifyEvidenceVaultRequest) -> dict[str, Any]:
        from crs_forge.trust_center.evidence_vault import verify_evidence_vault

        res = verify_evidence_vault(
            payload.vault_envelope,
            trusted_public_keys or {},
            base_dir=payload.base_dir,
            verify_files_on_disk=payload.verify_files_on_disk,
        )
        return res.to_dict()

    @application.post("/api/v1/trust-center/cert-in-dossier")
    def generate_certin_dossier_endpoint(payload: CertInDossierRequest) -> dict[str, Any]:
        from crs_forge.trust_center.cert_in_dossier import generate_certin_incident_dossier

        return generate_certin_incident_dossier(
            org_name=payload.org_name,
            project_id=payload.project_id,
            incident_title=payload.incident_title,
            incident_category=payload.incident_category,
            severity=payload.severity,
            detected_at_utc=payload.detected_at_utc,
            contained_at_utc=payload.contained_at_utc,
            remediated_at_utc=payload.remediated_at_utc,
            affected_assets=payload.affected_assets,
            guard_audit_head_hash=payload.guard_audit_head_hash,
            remediation_attestation_id=payload.remediation_attestation_id,
            openvex_status=payload.openvex_status,
            summary=payload.summary,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )

    @application.get("/api/v1/trust-center/{project_id}.html")
    def get_trust_center_html_endpoint(project_id: str) -> Any:
        from fastapi.responses import HTMLResponse
        from crs_forge.trust_center.portal import (
            build_trust_center_snapshot,
            render_trust_center_html,
        )

        cert_dir = (
            Path(audit_log_path).parent / "issued_certificates"
            if audit_log_path
            else Path("logs/issued_certificates")
        )
        snap = build_trust_center_snapshot(
            project_id=project_id,
            certificates_dir=cert_dir,
            audit_log_path=audit_log_path,
            trusted_public_keys=trusted_public_keys,
        )
        return HTMLResponse(content=render_trust_center_html(snap))

    @application.get("/api/v1/trust-center/{project_id}")
    def get_trust_center_snapshot_endpoint(project_id: str) -> dict[str, Any]:
        from crs_forge.trust_center.portal import build_trust_center_snapshot

        cert_dir = (
            Path(audit_log_path).parent / "issued_certificates"
            if audit_log_path
            else Path("logs/issued_certificates")
        )
        return build_trust_center_snapshot(
            project_id=project_id,
            certificates_dir=cert_dir,
            audit_log_path=audit_log_path,
            trusted_public_keys=trusted_public_keys,
        )

    @application.post("/api/v1/trust-center/questionnaire/answer")
    def answer_questionnaire_endpoint(payload: QuestionnaireAnswerRequest) -> dict[str, Any]:
        from crs_forge.trust_center.questionnaire_responder import generate_security_questionnaire_response

        return generate_security_questionnaire_response(
            org_name=payload.org_name,
            project_id=payload.project_id,
            questions=payload.questions,
            vault_envelope=payload.vault_envelope,
            certificate_envelope=payload.certificate_envelope,
            certin_dossier_envelope=payload.certin_dossier_envelope,
            audit_log_path=audit_log_path,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )

    @application.post("/api/v1/trust-center/audit-room/export")
    def export_audit_room_endpoint(payload: AuditRoomExportRequest) -> dict[str, Any]:
        from crs_forge.trust_center.audit_room import export_auditor_data_room

        return export_auditor_data_room(
            org_name=payload.org_name,
            project_id=payload.project_id,
            auditor_name=payload.auditor_name,
            out_zip_path=payload.out_zip_path,
            vault_envelope=payload.vault_envelope,
            certificate_envelope=payload.certificate_envelope,
            questionnaire_envelope=payload.questionnaire_envelope,
            certin_dossier_envelope=payload.certin_dossier_envelope,
            extra_artifact_paths=payload.extra_artifact_paths,
            base_dir=payload.base_dir,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )

    @application.post("/api/v1/trust-center/audit-room/verify")
    def verify_audit_room_endpoint(payload: AuditRoomVerifyRequest) -> dict[str, Any]:
        from crs_forge.trust_center.audit_room import verify_auditor_data_room

        res = verify_auditor_data_room(payload.zip_path, trusted_public_keys or {})
        return res.to_dict()

    @application.post("/api/v1/trust-center/sla/check")
    def check_trust_sla_endpoint(payload: TrustSlaCheckRequest) -> dict[str, Any]:
        from crs_forge.trust_center.sla_monitor import evaluate_trust_sla

        return evaluate_trust_sla(
            project_id=payload.project_id,
            certificate_envelope=payload.certificate_envelope,
            vault_envelope=payload.vault_envelope,
            audit_log_path=audit_log_path,
            certin_dossiers=payload.certin_dossiers,
            trusted_public_keys=trusted_public_keys,
            min_days_remaining=payload.min_days_remaining,
            base_dir=payload.base_dir,
        )

    @application.post("/api/v1/automation/alerts/dispatch")
    def dispatch_alert_endpoint(payload: DispatchAlertRequest) -> dict[str, Any]:
        from crs_forge.automation.alert_dispatcher import (
            AlertEvent,
            AlertStateStore,
            SignedAlertDispatcher,
        )

        dispatcher = SignedAlertDispatcher(
            state_store=AlertStateStore(payload.state_file),
            cooldown_seconds=payload.cooldown_seconds,
        )
        event = AlertEvent(
            project_id=payload.project_id,
            code=payload.code,
            severity=payload.severity,
            title=payload.title,
            summary=payload.summary,
            dedup_key=payload.dedup_key or "",
        )
        res = dispatcher.dispatch(
            event,
            webhook_url=payload.webhook_url,
            channel=payload.channel,
            routing_key=payload.routing_key,
            hmac_secret=payload.hmac_secret,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            force=payload.force,
            dry_run=payload.dry_run,
        )
        return res.to_dict()

    @application.post("/api/v1/automation/scheduler/tick")
    def scheduler_tick_endpoint(payload: SchedulerTickRequest) -> dict[str, Any]:
        from crs_forge.automation.alert_dispatcher import AlertStateStore, SignedAlertDispatcher
        from crs_forge.automation.scheduler import ContinuousTrustScheduler

        run_log = (
            Path(audit_log_path).parent / "scheduler_runs.jsonl"
            if audit_log_path
            else Path("logs/scheduler_runs.jsonl")
        )
        dispatcher = SignedAlertDispatcher(
            state_store=AlertStateStore(payload.state_file),
            cooldown_seconds=payload.cooldown_seconds,
        )
        sched = ContinuousTrustScheduler(
            project_id=payload.project_id,
            certificate_envelope=payload.certificate_envelope,
            vault_envelope=payload.vault_envelope,
            audit_log_path=audit_log_path,
            certin_dossiers=payload.certin_dossiers,
            trusted_public_keys=trusted_public_keys,
            min_days_remaining=payload.min_days_remaining,
            base_dir=payload.base_dir,
            dispatcher=dispatcher,
            webhook_url=payload.webhook_url,
            channel=payload.channel,
            routing_key=payload.routing_key,
            hmac_secret=payload.hmac_secret,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            dry_run=payload.dry_run,
            run_log_path=run_log,
        )
        return sched.run_once()

    @application.get("/api/v1/automation/scheduler/history")
    def scheduler_history_endpoint(limit: int = 25) -> dict[str, Any]:
        from crs_forge.automation.scheduler import read_scheduler_history

        run_log = (
            Path(audit_log_path).parent / "scheduler_runs.jsonl"
            if audit_log_path
            else Path("logs/scheduler_runs.jsonl")
        )
        runs = read_scheduler_history(run_log, limit=limit)
        return {"count": len(runs), "runs": runs}

    @application.post("/api/v1/transparency/anchor")
    def transparency_anchor_endpoint(payload: TransparencyAnchorRequest) -> dict[str, Any]:
        from crs_forge.crypto.transparency_log import TransparencyLog

        tlog_path = (
            Path(audit_log_path).parent / "transparency_log.jsonl"
            if audit_log_path
            else Path("logs/transparency_log.jsonl")
        )
        tlog = TransparencyLog(tlog_path)
        anchored = tlog.append_artifact(
            project_id=payload.project_id,
            artifact_type=payload.artifact_type,
            artifact_sha256=payload.artifact_sha256,
            artifact_id=payload.artifact_id,
            metadata=payload.metadata,
        )
        checkpoint_env = tlog.sign_checkpoint(
            origin=payload.origin,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )
        return {
            "checkpoint_envelope": checkpoint_env,
            "anchored": anchored,
        }

    @application.post("/api/v1/transparency/verify")
    def transparency_verify_endpoint(payload: TransparencyVerifyRequest) -> dict[str, Any]:
        from crs_forge.crypto.transparency_log import verify_signed_checkpoint_and_proof

        res = verify_signed_checkpoint_and_proof(
            checkpoint_envelope=payload.checkpoint_envelope,
            trusted_public_keys=trusted_public_keys or {},
            inclusion_proof=payload.inclusion_proof,
            entry=payload.entry,
        )
        return res.to_dict()

    @application.get("/api/v1/transparency/tree-head")
    def transparency_tree_head_endpoint() -> dict[str, Any]:
        from crs_forge.crypto.transparency_log import TransparencyLog

        tlog_path = (
            Path(audit_log_path).parent / "transparency_log.jsonl"
            if audit_log_path
            else Path("logs/transparency_log.jsonl")
        )
        return TransparencyLog(tlog_path).get_tree_head()

    @application.post("/api/v1/vcs/check-runs/publish")
    def publish_check_run_endpoint(payload: PublishCheckRunRequest) -> dict[str, Any]:
        from crs_forge.vcs.pr_bot import AutonomousPrBot, InlineReviewAnnotation

        ann_objs = [
            InlineReviewAnnotation(
                path=str(a["path"]),
                start_line=int(a.get("start_line", 1)),
                end_line=int(a.get("end_line", a.get("start_line", 1))),
                annotation_level=str(a.get("annotation_level", "failure")),
                title=str(a.get("title", "CRS-Forge Finding")),
                message=str(a.get("message", "")),
                raw_details=str(a.get("raw_details", "")),
            )
            for a in (payload.annotations or [])
        ]
        bot = AutonomousPrBot(
            provider=payload.provider,
            api_base_url=payload.api_base_url,
            access_token=payload.access_token,
            dry_run=payload.dry_run,
        )
        res = bot.publish_guard_check_run(
            repository=payload.repository,
            head_sha=payload.head_sha,
            conclusion=payload.conclusion,
            title=payload.title,
            summary=payload.summary,
            annotations=ann_objs,
            trust_center_url=payload.trust_center_url,
            transparency_checkpoint_id=payload.transparency_checkpoint_id,
        )
        return res.to_dict()

    @application.post("/api/v1/vcs/remediation-prs/open")
    def open_remediation_pr_endpoint(payload: OpenRemediationPrRequest) -> dict[str, Any]:
        from crs_forge.vcs.pr_bot import AutonomousPrBot

        bot = AutonomousPrBot(
            provider=payload.provider,
            api_base_url=payload.api_base_url,
            access_token=payload.access_token,
            dry_run=payload.dry_run,
        )
        res = bot.open_signed_remediation_pr(
            repository=payload.repository,
            base_branch=payload.base_branch,
            head_branch=payload.head_branch,
            title=payload.title,
            summary=payload.summary,
            patched_files=payload.patched_files,
            tier2_approval_token=payload.tier2_approval_token,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
            trust_center_url=payload.trust_center_url,
            transparency_checkpoint_id=payload.transparency_checkpoint_id,
        )
        return res.to_dict()

    @application.post("/api/v1/auth/oidc/introspect")
    def oidc_introspect_endpoint(payload: OidcIntrospectRequest) -> dict[str, Any]:
        from crs_forge.auth.sso_rbac import verify_oidc_id_token

        principal = verify_oidc_id_token(
            id_token=payload.id_token,
            jwks_public_keys=payload.jwks_public_keys,
            expected_issuer=payload.expected_issuer,
            expected_audience=payload.expected_audience,
            group_role_map=payload.group_role_map,
        )
        return principal.to_dict()

    @application.post("/api/v1/auth/tier2/mint")
    def mint_tier2_token_endpoint(payload: MintTier2TokenRequest) -> dict[str, Any]:
        from fastapi import HTTPException
        from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority, compute_patched_files_digest

        target_digest = compute_patched_files_digest(payload.patched_files) if payload.patched_files else ""
        auth = Tier2ApprovalAuthority(
            trusted_public_keys=trusted_public_keys or {},
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )
        try:
            return auth.mint_tier2_token(
                project_id=payload.project_id,
                approver_sub=payload.approver_sub,
                approver_email=payload.approver_email,
                approver_role=payload.approver_role,
                action_scope=payload.action_scope,
                target_digest=target_digest,
                ttl_seconds=payload.ttl_seconds,
                single_use=payload.single_use,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    @application.post("/api/v1/auth/tier2/verify")
    def verify_tier2_token_endpoint(payload: VerifyTier2TokenRequest) -> dict[str, Any]:
        from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority, compute_patched_files_digest

        replay_db = (
            Path(audit_log_path).parent / "tier2_replay.sqlite3"
            if audit_log_path
            else Path("logs/tier2_replay.sqlite3")
        )
        target_digest = compute_patched_files_digest(payload.patched_files) if payload.patched_files else ""
        auth = Tier2ApprovalAuthority(
            trusted_public_keys=trusted_public_keys or {},
            replay_db_path=replay_db,
        )
        outcome = auth.verify_and_consume_tier2_token(
            token=payload.token,
            expected_project_id=payload.expected_project_id,
            expected_action_scope=payload.expected_action_scope,
            expected_target_digest=target_digest,
            consume=payload.consume,
        )
        return outcome.to_dict()

    @application.post("/api/v1/admission/evaluate")
    def admission_evaluate_endpoint(payload: AdmissionEvaluateRequest) -> dict[str, Any]:
        from crs_forge.admission.gatekeeper import DeploymentAdmissionGatekeeper
        from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority

        decision_log = (
            Path(audit_log_path).parent / "admission_decisions.jsonl"
            if audit_log_path
            else Path("logs/admission_decisions.jsonl")
        )
        replay_db = (
            Path(audit_log_path).parent / "tier2_replay.sqlite3"
            if audit_log_path
            else Path("logs/tier2_replay.sqlite3")
        )
        t2_auth = Tier2ApprovalAuthority(
            trusted_public_keys=trusted_public_keys or {},
            replay_db_path=replay_db,
        )
        gate = DeploymentAdmissionGatekeeper(
            trusted_public_keys=trusted_public_keys or {},
            require_transparency_proof=payload.require_transparency_proof,
            max_critical_cves=payload.max_critical_cves,
            max_high_cves=payload.max_high_cves,
            tier2_authority=t2_auth,
            decision_log_path=decision_log,
        )
        decision = gate.evaluate_deployment(
            project_id=payload.project_id,
            environment=payload.environment,
            workload_name=payload.workload_name,
            artifact_sha256=payload.artifact_sha256,
            release_attestation=payload.release_attestation,
            checkpoint_envelope=payload.checkpoint_envelope,
            inclusion_proof=payload.inclusion_proof,
            transparency_entry=payload.transparency_entry,
            manifest=payload.manifest,
            critical_cve_count=payload.critical_cve_count,
            high_cve_count=payload.high_cve_count,
            compliance_sla_compliant=payload.compliance_sla_compliant,
            tier2_break_glass_token=payload.tier2_break_glass_token,
        )
        return decision.to_dict()

    @application.post("/api/v1/admission/kubernetes-webhook")
    def kubernetes_admission_webhook_endpoint(review: dict[str, Any]) -> dict[str, Any]:
        from crs_forge.admission.gatekeeper import DeploymentAdmissionGatekeeper

        req_obj = review.get("request") if isinstance(review.get("request"), dict) else {}
        uid = str(req_obj.get("uid", ""))
        k8s_obj = req_obj.get("object") if isinstance(req_obj.get("object"), dict) else {}
        metadata = k8s_obj.get("metadata") if isinstance(k8s_obj.get("metadata"), dict) else {}
        annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), dict) else {}

        project_id = str(annotations.get("crs-forge.io/project-id", metadata.get("namespace", "default")))
        workload_name = str(metadata.get("name", "k8s-workload"))
        artifact_sha256 = str(annotations.get("crs-forge.io/artifact-sha256", ""))
        raw_att = annotations.get("crs-forge.io/release-attestation")
        release_att = json.loads(raw_att) if isinstance(raw_att, str) and raw_att.strip() else None

        decision_log = (
            Path(audit_log_path).parent / "admission_decisions.jsonl"
            if audit_log_path
            else Path("logs/admission_decisions.jsonl")
        )
        gate = DeploymentAdmissionGatekeeper(
            trusted_public_keys=trusted_public_keys or {},
            require_transparency_proof=False,
            decision_log_path=decision_log,
        )
        decision = gate.evaluate_deployment(
            project_id=project_id,
            environment="production",
            workload_name=workload_name,
            artifact_sha256=artifact_sha256,
            release_attestation=release_att,
            manifest=k8s_obj,
        )
        return decision.to_kubernetes_admission_review(uid=uid)

    @application.post("/api/v1/admission/quarantine")
    def runtime_quarantine_endpoint(payload: RuntimeQuarantineRequest) -> dict[str, Any]:
        from crs_forge.admission.gatekeeper import RuntimeQuarantineEngine

        engine = RuntimeQuarantineEngine(
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )
        return engine.evaluate_and_quarantine(
            project_id=payload.project_id,
            workload_id=payload.workload_id,
            expected_artifact_sha256=payload.expected_artifact_sha256,
            observed_artifact_sha256=payload.observed_artifact_sha256,
            expected_audit_head_hash=payload.expected_audit_head_hash,
            observed_audit_head_hash=payload.observed_audit_head_hash,
            unauthorized_capabilities=payload.unauthorized_capabilities,
            unexpected_egress_hosts=payload.unexpected_egress_hosts,
        )

    @application.get("/api/v1/admission/decisions")
    def admission_decisions_endpoint(limit: int = 25) -> dict[str, Any]:
        from crs_forge.admission.gatekeeper import read_admission_decisions

        decision_log = (
            Path(audit_log_path).parent / "admission_decisions.jsonl"
            if audit_log_path
            else Path("logs/admission_decisions.jsonl")
        )
        items = read_admission_decisions(decision_log, limit=limit)
        return {"count": len(items), "decisions": items}

    @application.post("/api/v1/federation/quorum/cosign")
    def federation_quorum_cosign_endpoint(payload: QuorumCosignRequest) -> dict[str, Any]:
        from fastapi import HTTPException
        from crs_forge.federation.trust_mesh import MultiPartyQuorumEngine

        engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_public_keys or {})
        try:
            env = payload.envelope or engine.create_proposal(
                project_id=payload.project_id,
                action_type=payload.action_type,
                target_digest=payload.target_digest,
                required_quorum=payload.required_quorum,
                allowed_key_ids=payload.allowed_key_ids,
                payload=payload.payload,
            )
            updated = engine.cosign_proposal(
                envelope=env,
                approver_sub=payload.approver_sub,
                approver_role=payload.approver_role,
                key_id=payload.key_id,
                private_key_path=payload.private_key_path,
            )
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=403, detail=str(exc))

        ver = engine.verify_quorum(envelope=updated)
        return {"envelope": updated, "verification": ver.to_dict()}

    @application.post("/api/v1/federation/quorum/verify")
    def federation_quorum_verify_endpoint(payload: QuorumVerifyRequest) -> dict[str, Any]:
        from crs_forge.federation.trust_mesh import MultiPartyQuorumEngine

        engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_public_keys or {})
        ver = engine.verify_quorum(
            envelope=payload.envelope,
            expected_action_type=payload.expected_action_type,
            expected_target_digest=payload.expected_target_digest,
        )
        return ver.to_dict()

    @application.post("/api/v1/federation/peers/register")
    def federation_register_peer_endpoint(payload: RegisterPeerRequest) -> dict[str, Any]:
        from crs_forge.federation.trust_mesh import FederatedTrustMesh

        mesh_path = (
            Path(audit_log_path).parent / "federated_mesh_state.json"
            if audit_log_path
            else Path("logs/federated_mesh_state.json")
        )
        mesh = FederatedTrustMesh(mesh_path)
        return mesh.register_peer(
            region_id=payload.region_id,
            origin=payload.origin,
            trusted_public_keys=payload.trusted_public_keys,
            endpoint_url=payload.endpoint_url,
        )

    @application.post("/api/v1/federation/checkpoints/ingest")
    def federation_ingest_checkpoint_endpoint(payload: IngestPeerCheckpointRequest) -> dict[str, Any]:
        from crs_forge.federation.trust_mesh import FederatedTrustMesh

        mesh_path = (
            Path(audit_log_path).parent / "federated_mesh_state.json"
            if audit_log_path
            else Path("logs/federated_mesh_state.json")
        )
        mesh = FederatedTrustMesh(mesh_path)
        res = mesh.ingest_peer_checkpoint(
            region_id=payload.region_id,
            checkpoint_envelope=payload.checkpoint_envelope,
        )
        return res.to_dict()

    @application.post("/api/v1/federation/quarantine/replicate")
    def federation_replicate_quarantine_endpoint(payload: ReplicateQuarantineRequest) -> dict[str, Any]:
        from crs_forge.federation.trust_mesh import FederatedTrustMesh

        mesh_path = (
            Path(audit_log_path).parent / "federated_mesh_state.json"
            if audit_log_path
            else Path("logs/federated_mesh_state.json")
        )
        mesh = FederatedTrustMesh(mesh_path)
        return mesh.replicate_quarantine_order(
            source_region_id=payload.source_region_id,
            quarantine_envelope=payload.quarantine_envelope,
        )

    @application.get("/api/v1/federation/status")
    def federation_status_endpoint() -> dict[str, Any]:
        from crs_forge.federation.trust_mesh import FederatedTrustMesh

        mesh_path = (
            Path(audit_log_path).parent / "federated_mesh_state.json"
            if audit_log_path
            else Path("logs/federated_mesh_state.json")
        )
        return FederatedTrustMesh(mesh_path).get_mesh_status()

    @application.get("/api/v1/command-center/summary")
    def command_center_summary_endpoint(project_id: str = "default-project") -> dict[str, Any]:
        from crs_forge.governance.command_center import aggregate_command_center_posture

        return aggregate_command_center_posture(
            project_id=project_id,
            audit_log_path=audit_log_path,
            trusted_public_keys=trusted_public_keys or {},
        )

    @application.get("/api/v1/command-center")
    def command_center_html_endpoint(project_id: str = "default-project"):
        from fastapi.responses import HTMLResponse
        from crs_forge.governance.command_center import (
            aggregate_command_center_posture,
            render_command_center_html,
        )

        summary = aggregate_command_center_posture(
            project_id=project_id,
            audit_log_path=audit_log_path,
            trusted_public_keys=trusted_public_keys or {},
        )
        return HTMLResponse(content=render_command_center_html(summary))

    @application.post("/api/v1/command-center/auditor-kit/export")
    def command_center_export_kit_endpoint(payload: ExportAuditorKitRequest) -> dict[str, Any]:
        from crs_forge.governance.command_center import (
            export_auditor_verification_kit,
            generate_standalone_verifier_script,
        )

        kit = export_auditor_verification_kit(
            project_id=payload.project_id,
            trusted_public_keys=trusted_public_keys or {},
            audit_log_path=audit_log_path,
            quorum_proposals=payload.quorum_proposals,
            origin=payload.origin,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )
        out: dict[str, Any] = {"kit": kit}
        if payload.include_standalone_verifier:
            out["standalone_verifier_py"] = generate_standalone_verifier_script()
        return out

    @application.post("/api/v1/command-center/auditor-kit/verify")
    def command_center_verify_kit_endpoint(payload: VerifyAuditorKitRequest) -> dict[str, Any]:
        from crs_forge.governance.command_center import verify_offline_auditor_kit

        return verify_offline_auditor_kit(payload.kit).to_dict()

    @application.post("/api/v1/enclave/verify-quote")
    def verify_enclave_quote_endpoint(payload: VerifyEnclaveQuoteRequest) -> dict[str, Any]:
        from crs_forge.enclave.attestation import verify_enclave_quote_envelope

        res = verify_enclave_quote_envelope(
            quote_envelope=payload.quote_envelope,
            trusted_platform_keys=trusted_public_keys or {},
            expected_pcrs=payload.expected_pcrs,
            expected_enclave_type=payload.expected_enclave_type,
            expected_nonce=payload.expected_nonce,
        )
        return res.to_dict()

    def _diode_dir() -> Path:
        if audit_log_path is not None:
            return Path(audit_log_path).resolve().parent
        if campaign_db_path is not None:
            return Path(campaign_db_path).resolve().parent
        return Path("logs").resolve()

    @application.post("/api/v1/diode/export")
    def diode_export_endpoint(payload: DiodeExportRequest) -> dict[str, Any]:
        from crs_forge.enclave.attestation import AirGapDiodeTransferEngine

        base_dir = _diode_dir()
        engine = AirGapDiodeTransferEngine(base_dir / "diode_api_export_state.json")
        return engine.export_diode_capsule(
            project_id=payload.project_id,
            transparency_log_path=base_dir / "transparency_log.jsonl",
            origin=payload.origin,
            key_id=payload.key_id,
            private_key_path=payload.private_key_path,
        )

    @application.post("/api/v1/diode/ingest")
    def diode_ingest_endpoint(payload: DiodeIngestRequest) -> dict[str, Any]:
        from crs_forge.enclave.attestation import AirGapDiodeTransferEngine

        base_dir = _diode_dir()
        engine = AirGapDiodeTransferEngine(base_dir / "diode_api_ingest_state.json")
        keys = dict(trusted_public_keys or {})
        return engine.ingest_diode_capsule(
            capsule_envelope=payload.capsule_envelope,
            trusted_public_keys=keys,
        )

    @application.get("/api/v1/diode/status")
    def diode_status_endpoint() -> dict[str, Any]:
        from crs_forge.enclave.attestation import AirGapDiodeTransferEngine

        base_dir = Path(audit_log_path).parent if audit_log_path else Path("logs")
        return {
            "exporter": AirGapDiodeTransferEngine(base_dir / "diode_api_export_state.json").get_status(),
            "ingestor": AirGapDiodeTransferEngine(base_dir / "diode_api_ingest_state.json").get_status(),
        }

    from crs_forge.runtime.production_hardening import install_production_hardening

    install_production_hardening(
        application,
        audit_log_path=audit_log_path,
        campaign_db_path=campaign_db_path,
        trusted_public_keys=trusted_public_keys,
    )

    @application.get("/studio", response_class=HTMLResponse)
    def studio_command_center_ui() -> HTMLResponse:
        from crs_forge.web.studio_ui import render_studio_command_center_html

        return HTMLResponse(content=render_studio_command_center_html(), status_code=200)

    @application.post("/api/v1/benchmarks/guard-suite")
    def guard_benchmark_suite_endpoint(payload: GuardBenchmarkRequest) -> dict[str, Any]:
        from crs_forge.runtime.benchmark_fuzzer import run_cpp_guard_fuzz_and_benchmark

        return run_cpp_guard_fuzz_and_benchmark(
            iterations=payload.iterations,
            fuzz_cases=payload.fuzz_cases,
            seed=payload.seed,
        )

    @application.post("/api/v1/integrations/github/webhook")
    def github_live_webhook_endpoint(payload: GitHubWebhookVerifyRequest) -> dict[str, Any]:
        from crs_forge.integrations.live_adapters import GitHubAppLiveAdapter

        adapter = GitHubAppLiveAdapter(payload.webhook_secret)
        return adapter.verify_webhook_event(
            raw_body=payload.raw_payload.encode("utf-8"),
            signature_header=payload.signature_header,
            event_name=payload.event_name,
            delivery_id=payload.delivery_id,
        )

    @application.post("/api/v1/integrations/oidc/verify-jwks")
    def oidc_jwks_verify_endpoint(payload: OidcJwksVerifyRequest) -> dict[str, Any]:
        from crs_forge.integrations.live_adapters import OidcJwksVerifierAdapter

        verifier = OidcJwksVerifierAdapter(payload.jwks)
        return verifier.verify_jwt(
            token=payload.token,
            expected_issuer=payload.expected_issuer,
            expected_audience=payload.expected_audience,
            now_epoch=payload.now_epoch,
        )

    @application.post("/api/v1/integrations/kms/sign-envelope")
    def kms_sign_envelope_endpoint(payload: KmsEnvelopeSignRequest) -> dict[str, Any]:
        from crs_forge.integrations.live_adapters import CloudKmsEnvelopeAdapter

        adapter = CloudKmsEnvelopeAdapter(
            provider=payload.provider,
            key_arn_or_resource=payload.key_resource,
            private_key_pem=payload.private_key_pem,
        )
        return adapter.sign_digest_envelope(
            payload_sha256_hex=payload.payload_sha256,
            context=payload.context,
        )

    return application


app = create_app()