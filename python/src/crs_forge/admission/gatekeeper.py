from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority
from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend
from crs_forge.crypto.transparency_log import verify_signed_checkpoint_and_proof


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_ecdsa_public_key(key_material: str) -> ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        pub = serialization.load_der_public_key(base64.b64decode(raw))
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("Trusted key is not an ECDSA P-256 elliptic curve public key.")
    return pub


def _scan_pod_security(pod_spec: dict[str, Any]) -> list[str]:
    """Inspects a PodSpec or deployment manifest for privileged or host-escape settings."""
    violations: list[str] = []
    if bool(pod_spec.get("hostNetwork")):
        violations.append("Manifest enables hostNetwork=true.")
    if bool(pod_spec.get("hostPID")):
        violations.append("Manifest enables hostPID=true.")
    if bool(pod_spec.get("hostIPC")):
        violations.append("Manifest enables hostIPC=true.")

    pod_sc = pod_spec.get("securityContext")
    if isinstance(pod_sc, dict):
        if pod_sc.get("runAsNonRoot") is False:
            violations.append("Pod securityContext sets runAsNonRoot=false.")
        if pod_sc.get("runAsUser") == 0:
            violations.append("Pod securityContext runs as UID 0 (root).")

    containers: list[Any] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        val = pod_spec.get(key)
        if isinstance(val, list):
            containers.extend(val)

    # Also support flat single-container descriptor dictionaries
    if not containers and any(
        k in pod_spec for k in ("privileged", "allowPrivilegeEscalation", "runAsNonRoot", "runAsUser")
    ):
        containers = [{"name": str(pod_spec.get("name", "workload")), "securityContext": pod_spec}]

    for idx, c in enumerate(containers):
        if not isinstance(c, dict):
            continue
        c_name = str(c.get("name") or f"container[{idx}]")
        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else c
        if bool(sc.get("privileged")):
            violations.append(f"Container {c_name!r} sets privileged=true.")
        if bool(sc.get("allowPrivilegeEscalation")):
            violations.append(f"Container {c_name!r} sets allowPrivilegeEscalation=true.")
        if sc.get("runAsNonRoot") is False:
            violations.append(f"Container {c_name!r} sets runAsNonRoot=false.")
        if sc.get("runAsUser") == 0:
            violations.append(f"Container {c_name!r} runs as UID 0 (root).")

    return violations


def inspect_deployment_manifest_security(
    manifest: dict[str, Any] | None,
    environment: str = "production",
) -> list[str]:
    """Extracts PodSpec layers from raw descriptors or Kubernetes objects and enforces hardening rules."""
    if not manifest or environment.strip().lower() not in ("production", "prod", "staging"):
        return []

    violations = _scan_pod_security(manifest)
    spec = manifest.get("spec")
    if isinstance(spec, dict):
        violations.extend(_scan_pod_security(spec))
        template = spec.get("template")
        if isinstance(template, dict) and isinstance(template.get("spec"), dict):
            violations.extend(_scan_pod_security(template["spec"]))

    # Deduplicate while preserving deterministic order
    seen: set[str] = set()
    ordered: list[str] = []
    for v in violations:
        if v not in seen:
            seen.add(v)
            ordered.append(v)
    return ordered


def verify_release_attestation_envelope(
    *,
    release_attestation: dict[str, Any] | None,
    trusted_public_keys: dict[str, str],
    expected_project_id: str,
    expected_artifact_sha256: str,
) -> tuple[bool, str, str]:
    """Verifies an ECDSA P-256 signed release attestation and binds it to project_id + artifact_sha256."""
    if not isinstance(release_attestation, dict):
        return False, "", "Missing release_attestation envelope."
    att = release_attestation.get("attestation")
    sig_block = release_attestation.get("signature")
    if not isinstance(att, dict) or not isinstance(sig_block, dict):
        return False, "", "Malformed release_attestation: missing attestation or signature block."

    key_id = str(sig_block.get("key_id", "")).strip()
    sig_b64 = str(sig_block.get("signature_b64", "")).strip()
    if key_id not in trusted_public_keys:
        return False, key_id, f"Untrusted release attestation signing key_id: {key_id!r}."

    canonical = _canonical_json_bytes(att)
    try:
        pub = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return False, key_id, f"Release attestation ECDSA P-256 signature verification failed: {exc}"

    att_project = str(att.get("project_id", "")).strip()
    att_digest = str(att.get("artifact_sha256", "")).strip().lower()
    if att_project != expected_project_id.strip():
        return (
            False,
            key_id,
            f"Release attestation project_id mismatch: expected {expected_project_id!r}, got {att_project!r}.",
        )
    if att_digest != expected_artifact_sha256.strip().lower():
        return (
            False,
            key_id,
            "Release attestation artifact_sha256 does not match candidate deployment digest.",
        )

    return True, key_id, "Release attestation signature and digest binding verified."


@dataclass(frozen=True)
class AdmissionDecision:
    decision_id: str
    allowed: bool
    break_glass_used: bool
    project_id: str
    environment: str
    workload_name: str
    artifact_sha256: str
    attestation_key_id: str
    transparency_checkpoint_id: str
    crypto_violations: list[str] = field(default_factory=list)
    policy_violations: list[str] = field(default_factory=list)
    evaluated_at_utc: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_kubernetes_admission_review(self, uid: str = "") -> dict[str, Any]:
        review_uid = uid.strip() or self.decision_id
        return {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "response": {
                "uid": review_uid,
                "allowed": self.allowed,
                "status": {
                    "code": 200 if self.allowed else 403,
                    "message": self.reason,
                },
            },
        }


class DeploymentAdmissionGatekeeper:
    """Zero-Trust deployment admission controller enforcing signed provenance, RFC 6962 proofs, and posture."""

    def __init__(
        self,
        *,
        trusted_public_keys: dict[str, str],
        require_transparency_proof: bool = True,
        max_critical_cves: int = 0,
        max_high_cves: int = 0,
        tier2_authority: Tier2ApprovalAuthority | None = None,
        decision_log_path: str | Path | None = None,
    ) -> None:
        self.trusted_public_keys = dict(trusted_public_keys)
        self.require_transparency_proof = bool(require_transparency_proof)
        self.max_critical_cves = int(max_critical_cves)
        self.max_high_cves = int(max_high_cves)
        self.tier2_authority = tier2_authority
        self.decision_log_path = Path(decision_log_path) if decision_log_path else None

    def _record_decision(self, decision: AdmissionDecision) -> None:
        if self.decision_log_path is None:
            return
        self.decision_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.decision_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(decision.to_dict(), separators=(",", ":"), ensure_ascii=False) + "\n")

    def evaluate_deployment(
        self,
        *,
        project_id: str,
        environment: str = "production",
        workload_name: str,
        artifact_sha256: str,
        release_attestation: dict[str, Any] | None,
        checkpoint_envelope: dict[str, Any] | None = None,
        inclusion_proof: dict[str, Any] | None = None,
        transparency_entry: dict[str, Any] | None = None,
        manifest: dict[str, Any] | None = None,
        critical_cve_count: int = 0,
        high_cve_count: int = 0,
        compliance_sla_compliant: bool = True,
        tier2_break_glass_token: str = "",
        now_utc: datetime | None = None,
    ) -> AdmissionDecision:
        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        decision_id = f"adm_{uuid.uuid4().hex[:16]}"
        clean_digest = artifact_sha256.strip().lower()
        clean_proj = project_id.strip()

        crypto_violations: list[str] = []
        policy_violations: list[str] = []
        cp_id = ""

        # 1. Verify ECDSA P-256 release attestation (non-bypassable)
        att_ok, key_id, att_reason = verify_release_attestation_envelope(
            release_attestation=release_attestation,
            trusted_public_keys=self.trusted_public_keys,
            expected_project_id=clean_proj,
            expected_artifact_sha256=clean_digest,
        )
        if not att_ok:
            crypto_violations.append(att_reason)

        # 2. Verify RFC 6962 Merkle Transparency Log inclusion proof + entry binding (non-bypassable)
        if self.require_transparency_proof:
            if not isinstance(checkpoint_envelope, dict) or not isinstance(inclusion_proof, dict):
                crypto_violations.append("Missing RFC 6962 transparency checkpoint_envelope or inclusion_proof.")
            else:
                t_res = verify_signed_checkpoint_and_proof(
                    checkpoint_envelope=checkpoint_envelope,
                    trusted_public_keys=self.trusted_public_keys,
                    inclusion_proof=inclusion_proof,
                    entry=transparency_entry,
                )
                cp_id = t_res.checkpoint_id
                if not t_res.valid:
                    crypto_violations.append(t_res.reason)
                elif transparency_entry is None:
                    crypto_violations.append("Missing anchored transparency_entry to bind artifact_sha256.")
                else:
                    entry_digest = str(transparency_entry.get("artifact_sha256", "")).strip().lower()
                    entry_proj = str(transparency_entry.get("project_id", "")).strip()
                    if entry_digest != clean_digest or entry_proj != clean_proj:
                        crypto_violations.append(
                            "Transparency log entry does not match deployment project_id or artifact_sha256."
                        )

        # 3. Evaluate security posture, CVE thresholds, and manifest hardening (overridable via Tier-2 break-glass)
        if int(critical_cve_count) > self.max_critical_cves:
            policy_violations.append(
                f"Critical CVE count ({critical_cve_count}) exceeds threshold ({self.max_critical_cves})."
            )
        if int(high_cve_count) > self.max_high_cves:
            policy_violations.append(
                f"High CVE count ({high_cve_count}) exceeds threshold ({self.max_high_cves})."
            )
        if not compliance_sla_compliant:
            policy_violations.append("Continuous Trust SLA compliance check is failing.")

        policy_violations.extend(inspect_deployment_manifest_security(manifest, environment=environment))

        # 4. Decision logic: crypto_violations NEVER allow; policy_violations require valid Tier-2 break-glass
        break_glass_used = False
        if crypto_violations:
            decision = AdmissionDecision(
                decision_id=decision_id,
                allowed=False,
                break_glass_used=False,
                project_id=clean_proj,
                environment=environment.strip(),
                workload_name=workload_name.strip(),
                artifact_sha256=clean_digest,
                attestation_key_id=key_id,
                transparency_checkpoint_id=cp_id,
                crypto_violations=crypto_violations,
                policy_violations=policy_violations,
                evaluated_at_utc=ts,
                reason=f"DENIED (Cryptographic Integrity): {crypto_violations[0]}",
            )
            self._record_decision(decision)
            return decision

        if policy_violations:
            clean_bg = (tier2_break_glass_token or "").strip()
            if clean_bg and self.tier2_authority is not None:
                t2_res = self.tier2_authority.verify_and_consume_tier2_token(
                    token=clean_bg,
                    expected_project_id=clean_proj,
                    expected_action_scope="deploy:override",
                    expected_target_digest=clean_digest,
                    consume=True,
                )
                if t2_res.valid:
                    break_glass_used = True
                else:
                    policy_violations.append(f"Tier-2 break-glass rejected: {t2_res.reason}")

            if not break_glass_used:
                decision = AdmissionDecision(
                    decision_id=decision_id,
                    allowed=False,
                    break_glass_used=False,
                    project_id=clean_proj,
                    environment=environment.strip(),
                    workload_name=workload_name.strip(),
                    artifact_sha256=clean_digest,
                    attestation_key_id=key_id,
                    transparency_checkpoint_id=cp_id,
                    crypto_violations=[],
                    policy_violations=policy_violations,
                    evaluated_at_utc=ts,
                    reason=f"DENIED (Policy Gate): {policy_violations[0]}",
                )
                self._record_decision(decision)
                return decision

        decision = AdmissionDecision(
            decision_id=decision_id,
            allowed=True,
            break_glass_used=break_glass_used,
            project_id=clean_proj,
            environment=environment.strip(),
            workload_name=workload_name.strip(),
            artifact_sha256=clean_digest,
            attestation_key_id=key_id,
            transparency_checkpoint_id=cp_id,
            crypto_violations=[],
            policy_violations=policy_violations,
            evaluated_at_utc=ts,
            reason=(
                "ALLOWED via single-use Tier-2 break-glass override."
                if break_glass_used
                else "ALLOWED: Signed provenance, RFC 6962 transparency proof, and posture verified."
            ),
        )
        self._record_decision(decision)
        return decision


def read_admission_decisions(log_path: str | Path, limit: int = 25) -> list[dict[str, Any]]:
    path = Path(log_path)
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw.strip()
        if ln:
            rows.append(json.loads(ln))
    return rows[-max(1, int(limit)) :]


class RuntimeQuarantineEngine:
    """Evaluates live runtime workload telemetry and issues ECDSA P-256 signed Quarantine Orders on drift."""

    def __init__(
        self,
        *,
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
    ) -> None:
        self._signer = signer
        if self._signer is None and key_id and private_key_path:
            self._signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

    def evaluate_and_quarantine(
        self,
        *,
        project_id: str,
        workload_id: str,
        expected_artifact_sha256: str,
        observed_artifact_sha256: str,
        expected_audit_head_hash: str = "",
        observed_audit_head_hash: str = "",
        unauthorized_capabilities: list[str] | None = None,
        unexpected_egress_hosts: list[str] | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        reasons: list[str] = []
        if expected_artifact_sha256.strip().lower() != observed_artifact_sha256.strip().lower():
            reasons.append(
                f"Runtime artifact SHA-256 drift: expected {expected_artifact_sha256.strip().lower()}, "
                f"observed {observed_artifact_sha256.strip().lower()}."
            )
        if expected_audit_head_hash and (
            expected_audit_head_hash.strip().lower() != observed_audit_head_hash.strip().lower()
        ):
            reasons.append("C++17 Guard hash-chained audit head divergence detected at runtime.")
        for cap in unauthorized_capabilities or []:
            if str(cap).strip():
                reasons.append(f"Unauthorized runtime capability observed: {str(cap).strip()}.")
        for host in unexpected_egress_hosts or []:
            if str(host).strip():
                reasons.append(f"Unapproved runtime egress destination observed: {str(host).strip()}.")

        if not reasons:
            return {
                "drifted": False,
                "quarantined": False,
                "project_id": project_id.strip(),
                "workload_id": workload_id.strip(),
                "reasons": [],
                "quarantine_envelope": None,
            }

        if self._signer is None:
            raise ValueError("SignerBackend or key_id + private_key_path is required to sign QuarantineOrder.")

        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        desc = self._signer.descriptor
        order: dict[str, Any] = {
            "schema_version": "1.0",
            "quarantine_id": f"quar_{uuid.uuid4().hex[:16]}",
            "project_id": project_id.strip(),
            "workload_id": workload_id.strip(),
            "severity": "CRITICAL",
            "drift_reasons": reasons,
            "directives": [
                "REVOKE_WORKLOAD_SERVICE_TOKEN",
                "ISOLATE_NETWORK_EGRESS",
                "HALT_AUTONOMOUS_AGENT_EXECUTION",
            ],
            "issued_at_utc": ts,
        }
        canonical = _canonical_json_bytes(order)
        order_sha256 = hashlib.sha256(canonical).hexdigest()
        sig_b64 = self._signer.sign_base64(canonical)

        return {
            "drifted": True,
            "quarantined": True,
            "project_id": project_id.strip(),
            "workload_id": workload_id.strip(),
            "reasons": reasons,
            "quarantine_envelope": {
                "quarantine_order": order,
                "signature": {
                    "algorithm": desc.algorithm,
                    "provider": desc.provider,
                    "key_id": desc.key_id,
                    "order_sha256": order_sha256,
                    "signature_b64": sig_b64,
                },
            },
        }