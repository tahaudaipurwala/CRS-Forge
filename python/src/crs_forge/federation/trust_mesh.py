from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.auth.sso_rbac import evaluate_rbac_permission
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


@dataclass(frozen=True)
class QuorumVerificationResult:
    valid: bool
    quorum_met: bool
    proposal_id: str
    action_type: str
    required_quorum: int
    valid_signatures_count: int
    verified_signers: list[str]
    rejected_signatures: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class MultiPartyQuorumEngine:
    """M-of-N threshold ECDSA P-256 co-signing engine for high-impact governance operations."""

    def __init__(self, *, trusted_public_keys: dict[str, str]) -> None:
        self.trusted_public_keys = dict(trusted_public_keys)

    def create_proposal(
        self,
        *,
        project_id: str,
        action_type: str,
        target_digest: str,
        required_quorum: int = 2,
        allowed_key_ids: list[str] | None = None,
        payload: dict[str, Any] | None = None,
        ttl_seconds: int = 3600,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        req_m = int(required_quorum)
        if req_m < 1:
            raise ValueError("required_quorum must be >= 1.")
        allowed = sorted({k.strip() for k in (allowed_key_ids or []) if k.strip()})
        if allowed and len(allowed) < req_m:
            raise ValueError(
                f"allowed_key_ids count ({len(allowed)}) cannot be less than required_quorum ({req_m})."
            )

        now = int(now_epoch if now_epoch is not None else time.time())
        proposal: dict[str, Any] = {
            "schema_version": "1.0",
            "proposal_id": f"qprop_{uuid.uuid4().hex[:16]}",
            "project_id": project_id.strip(),
            "action_type": action_type.strip(),
            "target_digest": target_digest.strip().lower(),
            "required_quorum": req_m,
            "allowed_key_ids": allowed,
            "payload": payload or {},
            "created_at_epoch": now,
            "expires_at_epoch": now + max(60, int(ttl_seconds)),
        }
        return {
            "proposal": proposal,
            "proposal_sha256": hashlib.sha256(_canonical_json_bytes(proposal)).hexdigest(),
            "cosignatures": [],
        }

    def cosign_proposal(
        self,
        *,
        envelope: dict[str, Any],
        approver_sub: str,
        approver_role: str = "security_approver",
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Appends a distinct ECDSA P-256 co-signature to a quorum proposal envelope."""
        proposal = envelope.get("proposal")
        if not isinstance(proposal, dict):
            raise ValueError("Malformed quorum envelope: missing 'proposal' object.")

        if not (
            evaluate_rbac_permission(role=approver_role, required_permission="tier2:approve")
            or evaluate_rbac_permission(role=approver_role, required_permission="keys:rotate")
        ):
            raise PermissionError(f"RBAC role {approver_role!r} is not authorized to co-sign quorum proposals.")

        active_signer = signer
        if active_signer is None:
            if not key_id or not private_key_path:
                raise ValueError("Provide either signer or both key_id and private_key_path.")
            active_signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

        desc = active_signer.descriptor
        allowed_keys = proposal.get("allowed_key_ids") or []
        if allowed_keys and desc.key_id not in allowed_keys:
            raise PermissionError(f"Signing key_id {desc.key_id!r} is not in proposal allowed_key_ids.")

        existing = list(envelope.get("cosignatures") or [])
        clean_sub = approver_sub.strip()
        for entry in existing:
            if str(entry.get("key_id", "")).strip() == desc.key_id:
                raise ValueError(f"Duplicate co-signature rejected for key_id={desc.key_id!r}.")
            if clean_sub and str(entry.get("approver_sub", "")).strip() == clean_sub:
                raise ValueError(f"Duplicate co-signature rejected for approver_sub={clean_sub!r}.")

        now = int(now_epoch if now_epoch is not None else time.time())
        if int(proposal.get("expires_at_epoch", 0)) <= now:
            raise ValueError("Cannot co-sign an expired quorum proposal.")

        canonical = _canonical_json_bytes(proposal)
        prop_sha256 = hashlib.sha256(canonical).hexdigest()
        sig_b64 = active_signer.sign_base64(canonical)

        existing.append(
            {
                "approver_sub": clean_sub,
                "approver_role": approver_role.strip().lower(),
                "algorithm": desc.algorithm,
                "provider": desc.provider,
                "key_id": desc.key_id,
                "signed_at_epoch": now,
                "signature_b64": sig_b64,
            }
        )
        return {
            "proposal": proposal,
            "proposal_sha256": prop_sha256,
            "cosignatures": existing,
        }

    def verify_quorum(
        self,
        *,
        envelope: dict[str, Any],
        expected_action_type: str = "",
        expected_target_digest: str = "",
        now_epoch: int | None = None,
    ) -> QuorumVerificationResult:
        proposal = envelope.get("proposal")
        if not isinstance(proposal, dict):
            return QuorumVerificationResult(
                valid=False,
                quorum_met=False,
                proposal_id="",
                action_type="",
                required_quorum=0,
                valid_signatures_count=0,
                verified_signers=[],
                rejected_signatures=["Missing proposal object."],
                reason="Malformed quorum envelope: missing proposal.",
            )

        prop_id = str(proposal.get("proposal_id", ""))
        action_type = str(proposal.get("action_type", ""))
        target_digest = str(proposal.get("target_digest", "")).lower()
        req_m = int(proposal.get("required_quorum", 1))
        allowed_keys = set(proposal.get("allowed_key_ids") or [])
        exp_epoch = int(proposal.get("expires_at_epoch", 0))

        canonical = _canonical_json_bytes(proposal)
        actual_sha = hashlib.sha256(canonical).hexdigest()
        claimed_sha = str(envelope.get("proposal_sha256", "")).strip().lower()
        if claimed_sha and claimed_sha != actual_sha:
            return QuorumVerificationResult(
                valid=False,
                quorum_met=False,
                proposal_id=prop_id,
                action_type=action_type,
                required_quorum=req_m,
                valid_signatures_count=0,
                verified_signers=[],
                rejected_signatures=["Proposal SHA-256 digest mismatch."],
                reason="Quorum proposal tampered: proposal_sha256 mismatch.",
            )

        now = int(now_epoch if now_epoch is not None else time.time())
        if exp_epoch <= now:
            return QuorumVerificationResult(
                valid=False,
                quorum_met=False,
                proposal_id=prop_id,
                action_type=action_type,
                required_quorum=req_m,
                valid_signatures_count=0,
                verified_signers=[],
                rejected_signatures=["Proposal expired."],
                reason="Quorum proposal has expired.",
            )

        if expected_action_type and action_type != expected_action_type.strip():
            return QuorumVerificationResult(
                valid=False,
                quorum_met=False,
                proposal_id=prop_id,
                action_type=action_type,
                required_quorum=req_m,
                valid_signatures_count=0,
                verified_signers=[],
                rejected_signatures=["Action type mismatch."],
                reason=f"Quorum action_type mismatch: expected {expected_action_type!r}, got {action_type!r}.",
            )

        if expected_target_digest and target_digest != expected_target_digest.strip().lower():
            return QuorumVerificationResult(
                valid=False,
                quorum_met=False,
                proposal_id=prop_id,
                action_type=action_type,
                required_quorum=req_m,
                valid_signatures_count=0,
                verified_signers=[],
                rejected_signatures=["Target digest mismatch."],
                reason="Quorum target_digest does not match requested operation.",
            )

        seen_keys: set[str] = set()
        seen_subs: set[str] = set()
        verified_signers: list[str] = []
        rejected: list[str] = []

        for idx, item in enumerate(envelope.get("cosignatures") or []):
            if not isinstance(item, dict):
                rejected.append(f"entry[{idx}]: malformed object")
                continue
            k_id = str(item.get("key_id", "")).strip()
            sub = str(item.get("approver_sub", "")).strip()
            role = str(item.get("approver_role", "")).strip()
            sig_b64 = str(item.get("signature_b64", "")).strip()

            if k_id in seen_keys or (sub and sub in seen_subs):
                rejected.append(f"{k_id or sub}: duplicate signer")
                continue
            if allowed_keys and k_id not in allowed_keys:
                rejected.append(f"{k_id}: not in allowed_key_ids")
                continue
            if k_id not in self.trusted_public_keys:
                rejected.append(f"{k_id}: untrusted key_id")
                continue
            if not (
                evaluate_rbac_permission(role=role, required_permission="tier2:approve")
                or evaluate_rbac_permission(role=role, required_permission="keys:rotate")
            ):
                rejected.append(f"{k_id}: unauthorized role {role!r}")
                continue

            try:
                pub = _load_ecdsa_public_key(self.trusted_public_keys[k_id])
                pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError, Exception) as exc:
                rejected.append(f"{k_id}: signature verification failed ({exc})")
                continue

            seen_keys.add(k_id)
            if sub:
                seen_subs.add(sub)
            verified_signers.append(f"{sub}@{k_id}" if sub else k_id)

        quorum_met = len(verified_signers) >= req_m
        return QuorumVerificationResult(
            valid=quorum_met,
            quorum_met=quorum_met,
            proposal_id=prop_id,
            action_type=action_type,
            required_quorum=req_m,
            valid_signatures_count=len(verified_signers),
            verified_signers=verified_signers,
            rejected_signatures=rejected,
            reason=(
                f"M-of-N quorum satisfied ({len(verified_signers)}/{req_m} valid distinct signatures)."
                if quorum_met
                else f"Insufficient quorum ({len(verified_signers)}/{req_m} valid distinct signatures)."
            ),
        )


@dataclass(frozen=True)
class CheckpointFederationResult:
    accepted: bool
    equivocation_detected: bool
    region_id: str
    origin: str
    checkpoint_id: str
    tree_size: int
    root_hash: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class FederatedTrustMesh:
    """Cross-region federated transparency checkpoint verifier and signed quarantine replicator."""

    def __init__(self, state_path: str | Path) -> None:
        self.state_path = Path(state_path)

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {
                "peers": {},
                "equivocation_alerts": [],
                "replicated_quarantines": {},
            }
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        raw.setdefault("peers", {})
        raw.setdefault("equivocation_alerts", [])
        raw.setdefault("replicated_quarantines", {})
        return raw

    def _save_state(self, state: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")

    def register_peer(
        self,
        *,
        region_id: str,
        origin: str,
        trusted_public_keys: dict[str, str],
        endpoint_url: str = "",
    ) -> dict[str, Any]:
        state = self._load_state()
        r_id = region_id.strip()
        existing = state["peers"].get(r_id) or {}
        merged_keys = dict(existing.get("trusted_public_keys") or {})
        merged_keys.update(trusted_public_keys)
        peer_rec = {
            "region_id": r_id,
            "origin": origin.strip(),
            "endpoint_url": endpoint_url.strip(),
            "trusted_public_keys": merged_keys,
            "latest_tree_size": int(existing.get("latest_tree_size", -1)),
            "latest_root_hash": str(existing.get("latest_root_hash", "")),
            "checkpoints_by_size": dict(existing.get("checkpoints_by_size") or {}),
        }
        state["peers"][r_id] = peer_rec
        self._save_state(state)
        return peer_rec

    def ingest_peer_checkpoint(
        self,
        *,
        region_id: str,
        checkpoint_envelope: dict[str, Any],
    ) -> CheckpointFederationResult:
        """Verifies a peer region's SignedTreeHead and enforces RFC 6962 split-view equivocation detection."""
        state = self._load_state()
        r_id = region_id.strip()
        peer = state["peers"].get(r_id)
        if not isinstance(peer, dict):
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=False,
                region_id=r_id,
                origin="",
                checkpoint_id="",
                tree_size=0,
                root_hash="",
                reason=f"Unknown federated peer region: {r_id!r}.",
            )

        cp = checkpoint_envelope.get("checkpoint") if isinstance(checkpoint_envelope, dict) else None
        if not isinstance(cp, dict):
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=False,
                region_id=r_id,
                origin=str(peer.get("origin", "")),
                checkpoint_id="",
                tree_size=0,
                root_hash="",
                reason="Malformed checkpoint_envelope.",
            )

        expected_origin = str(peer.get("origin", "")).strip()
        cp_origin = str(cp.get("origin", "")).strip()
        if expected_origin and cp_origin != expected_origin:
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=False,
                region_id=r_id,
                origin=cp_origin,
                checkpoint_id=str(cp.get("checkpoint_id", "")),
                tree_size=int(cp.get("tree_size", 0)),
                root_hash=str(cp.get("root_hash", "")),
                reason=f"Peer origin mismatch: expected {expected_origin!r}, got {cp_origin!r}.",
            )

        ver = verify_signed_checkpoint_and_proof(
            checkpoint_envelope=checkpoint_envelope,
            trusted_public_keys=peer.get("trusted_public_keys") or {},
        )
        if not ver.valid:
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=False,
                region_id=r_id,
                origin=cp_origin,
                checkpoint_id=ver.checkpoint_id,
                tree_size=ver.tree_size,
                root_hash=ver.root_hash,
                reason=ver.reason,
            )

        by_size: dict[str, str] = peer.setdefault("checkpoints_by_size", {})
        size_key = str(ver.tree_size)
        norm_root = ver.root_hash.lower()
        latest_size = int(peer.get("latest_tree_size", -1))

        # Split-view equivocation check: same tree_size with a different root_hash
        if size_key in by_size and by_size[size_key].lower() != norm_root:
            alert = {
                "detected_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "region_id": r_id,
                "origin": cp_origin,
                "tree_size": ver.tree_size,
                "existing_root_hash": by_size[size_key],
                "conflicting_root_hash": norm_root,
                "checkpoint_id": ver.checkpoint_id,
            }
            state["equivocation_alerts"].append(alert)
            self._save_state(state)
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=True,
                region_id=r_id,
                origin=cp_origin,
                checkpoint_id=ver.checkpoint_id,
                tree_size=ver.tree_size,
                root_hash=norm_root,
                reason=(
                    f"RFC 6962 EQUIVOCATION DETECTED: peer {r_id!r} signed conflicting root_hash "
                    f"for tree_size={ver.tree_size}."
                ),
            )

        # Rollback check: tree_size cannot shrink below latest_tree_size
        if latest_size >= 0 and ver.tree_size < latest_size:
            return CheckpointFederationResult(
                accepted=False,
                equivocation_detected=True,
                region_id=r_id,
                origin=cp_origin,
                checkpoint_id=ver.checkpoint_id,
                tree_size=ver.tree_size,
                root_hash=norm_root,
                reason=(
                    f"Transparency log rollback rejected: tree_size {ver.tree_size} < "
                    f"previously verified {latest_size}."
                ),
            )

        by_size[size_key] = norm_root
        if ver.tree_size >= latest_size:
            peer["latest_tree_size"] = ver.tree_size
            peer["latest_root_hash"] = norm_root
        self._save_state(state)

        return CheckpointFederationResult(
            accepted=True,
            equivocation_detected=False,
            region_id=r_id,
            origin=cp_origin,
            checkpoint_id=ver.checkpoint_id,
            tree_size=ver.tree_size,
            root_hash=norm_root,
            reason="Federated peer checkpoint verified and anchored into regional trust mesh.",
        )

    def replicate_quarantine_order(
        self,
        *,
        source_region_id: str,
        quarantine_envelope: dict[str, Any],
    ) -> dict[str, Any]:
        """Verifies a signed QuarantineOrder from a peer region and propagates its block globally."""
        state = self._load_state()
        r_id = source_region_id.strip()
        peer = state["peers"].get(r_id)
        if not isinstance(peer, dict):
            return {
                "replicated": False,
                "reason": f"Unknown source peer region: {r_id!r}.",
            }

        order = quarantine_envelope.get("quarantine_order") if isinstance(quarantine_envelope, dict) else None
        sig_block = quarantine_envelope.get("signature") if isinstance(quarantine_envelope, dict) else None
        if not isinstance(order, dict) or not isinstance(sig_block, dict):
            return {
                "replicated": False,
                "reason": "Malformed quarantine_envelope.",
            }

        q_id = str(order.get("quarantine_id", "")).strip()
        key_id = str(sig_block.get("key_id", "")).strip()
        sig_b64 = str(sig_block.get("signature_b64", "")).strip()
        peer_keys = peer.get("trusted_public_keys") or {}
        if key_id not in peer_keys:
            return {
                "replicated": False,
                "quarantine_id": q_id,
                "reason": f"Untrusted quarantine signing key_id {key_id!r} for peer {r_id!r}.",
            }

        canonical = _canonical_json_bytes(order)
        try:
            pub = _load_ecdsa_public_key(peer_keys[key_id])
            pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, Exception) as exc:
            return {
                "replicated": False,
                "quarantine_id": q_id,
                "reason": f"QuarantineOrder ECDSA P-256 signature verification failed: {exc}",
            }

        replicated_map = state.setdefault("replicated_quarantines", {})
        if q_id in replicated_map:
            return {
                "replicated": False,
                "duplicate": True,
                "quarantine_id": q_id,
                "reason": f"QuarantineOrder {q_id!r} was already replicated.",
            }

        record = {
            "quarantine_id": q_id,
            "source_region_id": r_id,
            "project_id": str(order.get("project_id", "")),
            "workload_id": str(order.get("workload_id", "")),
            "drift_reasons": list(order.get("drift_reasons") or []),
            "directives": list(order.get("directives") or []),
            "replicated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verified_key_id": key_id,
        }
        replicated_map[q_id] = record
        self._save_state(state)

        return {
            "replicated": True,
            "quarantine_id": q_id,
            "source_region_id": r_id,
            "record": record,
            "reason": "Signed QuarantineOrder verified and replicated across federated mesh.",
        }

    def get_mesh_status(self) -> dict[str, Any]:
        state = self._load_state()
        return {
            "peer_count": len(state["peers"]),
            "peers": {
                k: {
                    "origin": v.get("origin", ""),
                    "latest_tree_size": v.get("latest_tree_size", -1),
                    "latest_root_hash": v.get("latest_root_hash", ""),
                }
                for k, v in state["peers"].items()
            },
            "equivocation_alerts_count": len(state["equivocation_alerts"]),
            "equivocation_alerts": state["equivocation_alerts"],
            "replicated_quarantines_count": len(state["replicated_quarantines"]),
            "replicated_quarantines": list(state["replicated_quarantines"].values()),
        }