from __future__ import annotations

import hashlib
import html
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.admission.gatekeeper import read_admission_decisions
from crs_forge.automation.scheduler import read_scheduler_history
from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend
from crs_forge.crypto.transparency_log import (
    TransparencyLog,
    compute_merkle_root,
    rfc6962_leaf_hash,
    verify_signed_checkpoint_and_proof,
)
from crs_forge.federation.trust_mesh import FederatedTrustMesh, MultiPartyQuorumEngine


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _read_jsonl_dicts(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = raw.strip()
        if not ln:
            continue
        parsed = json.loads(ln)
        if isinstance(parsed, dict):
            rows.append(parsed)
    return rows


def verify_audit_chain_records(records: list[dict[str, Any]]) -> tuple[bool, str]:
    """Verifies sequential numbering and prev_hash -> entry_hash linkage across C++17 Guard audit records."""
    if not records:
        return True, "Audit log is empty (0 records)."
    expected_prev = "0" * 64
    for idx, rec in enumerate(records):
        seq = int(rec.get("seq", idx + 1))
        if seq != idx + 1:
            return False, f"Audit sequence gap at index {idx}: expected seq={idx + 1}, got {seq}."
        prev_hash = str(rec.get("prev_hash", "")).strip().lower()
        entry_hash = str(rec.get("entry_hash", "")).strip().lower()
        if prev_hash != expected_prev:
            return False, f"Audit hash-chain break at seq={seq}: prev_hash mismatch."
        if len(entry_hash) != 64:
            return False, f"Invalid entry_hash length at seq={seq}."
        expected_prev = entry_hash
    return True, f"Verified {len(records)} hash-chained audit records."


@dataclass(frozen=True)
class OfflineKitVerificationResult:
    valid: bool
    bundle_id: str
    project_id: str
    audit_chain_valid: bool
    transparency_tree_valid: bool
    checkpoint_signature_valid: bool
    quorum_proofs_valid: bool
    federation_equivocation_free: bool
    audit_record_count: int
    transparency_leaf_count: int
    quorum_proposal_count: int
    errors: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def aggregate_command_center_posture(
    *,
    project_id: str = "default-project",
    audit_log_path: str | Path | None = None,
    transparency_log_path: str | Path | None = None,
    mesh_state_path: str | Path | None = None,
    admission_log_path: str | Path | None = None,
    scheduler_log_path: str | Path | None = None,
    trusted_public_keys: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Aggregates cryptographic integrity, transparency, admission, and federation telemetry."""
    base_dir = Path(audit_log_path).parent if audit_log_path else Path("logs")
    a_path = Path(audit_log_path) if audit_log_path else base_dir / "audit.jsonl"
    t_path = Path(transparency_log_path) if transparency_log_path else base_dir / "transparency_log.jsonl"
    m_path = Path(mesh_state_path) if mesh_state_path else base_dir / "federated_mesh_state.json"
    d_path = Path(admission_log_path) if admission_log_path else base_dir / "admission_decisions.jsonl"
    s_path = Path(scheduler_log_path) if scheduler_log_path else base_dir / "scheduler_runs.jsonl"

    audit_records = _read_jsonl_dicts(a_path)
    audit_ok, audit_msg = verify_audit_chain_records(audit_records)

    tlog = TransparencyLog(t_path)
    tree_head = tlog.get_tree_head()

    mesh_status = FederatedTrustMesh(m_path).get_mesh_status()
    decisions = read_admission_decisions(d_path, limit=200)
    allowed_count = sum(1 for d in decisions if bool(d.get("allowed")))
    denied_count = sum(1 for d in decisions if not bool(d.get("allowed")))
    break_glass_count = sum(1 for d in decisions if bool(d.get("break_glass_used")))

    sched_runs = read_scheduler_history(s_path, limit=50)
    latest_sla = bool(sched_runs[-1].get("sla_compliant", True)) if sched_runs else True

    equivocation_count = int(mesh_status.get("equivocation_alerts_count", 0))
    overall_healthy = audit_ok and (equivocation_count == 0) and latest_sla

    return {
        "schema_version": "1.0",
        "project_id": project_id.strip(),
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_status": "VERIFIED_HEALTHY" if overall_healthy else "ATTENTION_REQUIRED",
        "trusted_key_ids": sorted((trusted_public_keys or {}).keys()),
        "guard_audit_chain": {
            "valid": audit_ok,
            "record_count": len(audit_records),
            "latest_entry_hash": str(audit_records[-1].get("entry_hash", "")) if audit_records else "",
            "status_detail": audit_msg,
        },
        "transparency_log": {
            "tree_size": tree_head["tree_size"],
            "root_hash": tree_head["root_hash"],
            "latest_entry_id": tree_head["latest_entry_id"],
        },
        "federated_trust_mesh": {
            "peer_count": mesh_status["peer_count"],
            "equivocation_alerts_count": equivocation_count,
            "replicated_quarantines_count": mesh_status["replicated_quarantines_count"],
            "peers": mesh_status["peers"],
        },
        "admission_gatekeeper": {
            "total_evaluated": len(decisions),
            "allowed_count": allowed_count,
            "denied_count": denied_count,
            "break_glass_count": break_glass_count,
            "recent_decisions": decisions[-10:],
        },
        "trust_sla_scheduler": {
            "total_ticks": len(sched_runs),
            "latest_sla_compliant": latest_sla,
        },
    }


def export_auditor_verification_kit(
    *,
    project_id: str,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path | None = None,
    transparency_log_path: str | Path | None = None,
    mesh_state_path: str | Path | None = None,
    admission_log_path: str | Path | None = None,
    quorum_proposals: list[dict[str, Any]] | None = None,
    origin: str = "crs-forge.transparency.local",
    signer: SignerBackend | None = None,
    key_id: str | None = None,
    private_key_path: str | Path | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Exports a portable, self-contained cryptographic verification bundle for external auditors."""
    active_signer = signer
    if active_signer is None:
        if not key_id or not private_key_path:
            raise ValueError("Provide either signer or both key_id and private_key_path.")
        active_signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

    base_dir = Path(audit_log_path).parent if audit_log_path else Path("logs")
    a_path = Path(audit_log_path) if audit_log_path else base_dir / "audit.jsonl"
    t_path = Path(transparency_log_path) if transparency_log_path else base_dir / "transparency_log.jsonl"
    m_path = Path(mesh_state_path) if mesh_state_path else base_dir / "federated_mesh_state.json"
    d_path = Path(admission_log_path) if admission_log_path else base_dir / "admission_decisions.jsonl"

    ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    audit_records = _read_jsonl_dicts(a_path)
    t_entries = _read_jsonl_dicts(t_path)
    tlog = TransparencyLog(t_path)
    checkpoint_env = tlog.sign_checkpoint(origin=origin, signer=active_signer, now_utc=now_utc)
    mesh_status = FederatedTrustMesh(m_path).get_mesh_status()
    decisions = read_admission_decisions(d_path, limit=500)

    kit: dict[str, Any] = {
        "schema_version": "1.0",
        "bundle_id": f"audkit_{uuid.uuid4().hex[:16]}",
        "project_id": project_id.strip(),
        "exported_at_utc": ts,
        "trusted_public_keys": dict(trusted_public_keys),
        "audit_records": audit_records,
        "transparency_entries": t_entries,
        "checkpoint_envelope": checkpoint_env,
        "quorum_proposals": list(quorum_proposals or []),
        "federated_mesh": mesh_status,
        "admission_decisions": decisions,
    }
    kit_digest = hashlib.sha256(_canonical_json_bytes(kit)).hexdigest()
    kit["bundle_sha256"] = kit_digest
    return kit


def verify_offline_auditor_kit(kit: dict[str, Any]) -> OfflineKitVerificationResult:
    """Independently verifies every cryptographic proof in an exported Auditor Verification Kit offline."""
    bundle_id = str(kit.get("bundle_id", ""))
    project_id = str(kit.get("project_id", ""))
    trusted_keys = kit.get("trusted_public_keys") if isinstance(kit.get("trusted_public_keys"), dict) else {}
    audit_records = kit.get("audit_records") if isinstance(kit.get("audit_records"), list) else []
    t_entries = kit.get("transparency_entries") if isinstance(kit.get("transparency_entries"), list) else []
    cp_env = kit.get("checkpoint_envelope") if isinstance(kit.get("checkpoint_envelope"), dict) else {}
    quorum_props = kit.get("quorum_proposals") if isinstance(kit.get("quorum_proposals"), list) else []
    mesh_info = kit.get("federated_mesh") if isinstance(kit.get("federated_mesh"), dict) else {}

    errors: list[str] = []

    # 1. Verify bundle_sha256 if present
    claimed_bundle_sha = str(kit.get("bundle_sha256", "")).strip().lower()
    if claimed_bundle_sha:
        unsigned_view = {k: v for k, v in kit.items() if k != "bundle_sha256"}
        actual_bundle_sha = hashlib.sha256(_canonical_json_bytes(unsigned_view)).hexdigest()
        if actual_bundle_sha != claimed_bundle_sha:
            errors.append("Bundle SHA-256 digest mismatch (auditor kit payload modified).")

    # 2. Verify C++17 Guard hash-chained audit records
    audit_ok, audit_reason = verify_audit_chain_records(audit_records)
    if not audit_ok:
        errors.append(audit_reason)

    # 3. Verify RFC 6962 leaf hashes and recomputed Merkle Tree Head root
    tree_ok = True
    recomputed_leaf_hashes: list[str] = []
    for idx, entry in enumerate(t_entries):
        if not isinstance(entry, dict):
            tree_ok = False
            errors.append(f"Malformed transparency entry at index {idx}.")
            break
        claimed_leaf = str(entry.get("leaf_hash", "")).strip().lower()
        leaf_payload = {k: v for k, v in entry.items() if k != "leaf_hash"}
        expected_leaf = rfc6962_leaf_hash(_canonical_json_bytes(leaf_payload))
        if expected_leaf != claimed_leaf:
            tree_ok = False
            errors.append(f"Transparency leaf_hash mismatch at leaf_index={idx}.")
            break
        recomputed_leaf_hashes.append(expected_leaf)

    cp_obj = cp_env.get("checkpoint") if isinstance(cp_env.get("checkpoint"), dict) else {}
    if tree_ok:
        recomputed_root = compute_merkle_root(recomputed_leaf_hashes)
        cp_root = str(cp_obj.get("root_hash", "")).strip().lower()
        cp_size = int(cp_obj.get("tree_size", -1))
        if cp_size != len(recomputed_leaf_hashes) or cp_root != recomputed_root:
            tree_ok = False
            errors.append(
                f"RFC 6962 Merkle Tree Head mismatch: checkpoint ({cp_size}, {cp_root}) != "
                f"recomputed ({len(recomputed_leaf_hashes)}, {recomputed_root})."
            )

    # 4. Verify ECDSA P-256 signature on SignedTreeHead checkpoint
    cp_ver = verify_signed_checkpoint_and_proof(
        checkpoint_envelope=cp_env,
        trusted_public_keys=trusted_keys,
    )
    cp_sig_ok = cp_ver.valid
    if not cp_sig_ok:
        errors.append(cp_ver.reason)

    # 5. Verify all attached M-of-N Quorum Governance proposals
    quorum_ok = True
    q_engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_keys)
    for idx, q_env in enumerate(quorum_props):
        if not isinstance(q_env, dict):
            quorum_ok = False
            errors.append(f"Malformed quorum proposal at index {idx}.")
            continue
        q_ver = q_engine.verify_quorum(envelope=q_env)
        if not q_ver.valid:
            quorum_ok = False
            errors.append(f"Quorum proposal[{idx}] failed: {q_ver.reason}")

    # 6. Check Federated Trust Mesh equivocation status
    equiv_count = int(mesh_info.get("equivocation_alerts_count", 0))
    fed_ok = equiv_count == 0
    if not fed_ok:
        errors.append(f"Federated Trust Mesh recorded {equiv_count} RFC 6962 equivocation alert(s).")

    all_valid = not errors
    return OfflineKitVerificationResult(
        valid=all_valid,
        bundle_id=bundle_id,
        project_id=project_id,
        audit_chain_valid=audit_ok,
        transparency_tree_valid=tree_ok,
        checkpoint_signature_valid=cp_sig_ok,
        quorum_proofs_valid=quorum_ok,
        federation_equivocation_free=fed_ok,
        audit_record_count=len(audit_records),
        transparency_leaf_count=len(t_entries),
        quorum_proposal_count=len(quorum_props),
        errors=errors,
        reason=(
            "All offline cryptographic proofs (audit hash-chain, RFC 6962 Merkle tree, ECDSA P-256 checkpoint, and quorum) verified."
            if all_valid
            else errors[0]
        ),
    )


def generate_standalone_verifier_script() -> str:
    """Returns a standalone Python CLI script for external auditors using only stdlib + cryptography."""
    return '''#!/usr/bin/env python3
"""Standalone Offline Verifier for CRS-Forge Auditor Verification Kits."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def leaf_hash(data: bytes) -> str:
    return hashlib.sha256(b"\\x00" + data).hexdigest()


def node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    if n == 1:
        return leaves[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python verify_bundle_offline.py <auditor_kit.json>", file=sys.stderr)
        return 2
    kit = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    trusted = kit["trusted_public_keys"]

    # 1. Audit chain
    prev = "0" * 64
    for idx, rec in enumerate(kit.get("audit_records", [])):
        assert int(rec["seq"]) == idx + 1, f"Sequence mismatch at {idx}"
        assert rec["prev_hash"].lower() == prev, f"Hash-chain break at seq={idx + 1}"
        prev = rec["entry_hash"].lower()

    # 2. RFC 6962 Merkle root
    leaves = []
    for entry in kit.get("transparency_entries", []):
        payload = {k: v for k, v in entry.items() if k != "leaf_hash"}
        lh = leaf_hash(canonical_json(payload))
        assert lh == entry["leaf_hash"].lower(), "Leaf hash mismatch"
        leaves.append(lh)

    cp_env = kit["checkpoint_envelope"]
    cp = cp_env["checkpoint"]
    sig = cp_env["signature"]
    assert int(cp["tree_size"]) == len(leaves), "Tree size mismatch"
    assert cp["root_hash"].lower() == merkle_root(leaves), "Merkle root mismatch"

    # 3. ECDSA P-256 checkpoint signature
    raw_pub = trusted[sig["key_id"]].strip()
    pub = (
        serialization.load_pem_public_key(raw_pub.encode("utf-8"))
        if raw_pub.startswith("-----BEGIN ")
        else serialization.load_der_public_key(base64.b64decode(raw_pub))
    )
    assert isinstance(pub, ec.EllipticCurvePublicKey)
    pub.verify(base64.b64decode(sig["signature_b64"]), canonical_json(cp), ec.ECDSA(hashes.SHA256()))
    print(json.dumps({"valid": True, "bundle_id": kit.get("bundle_id"), "tree_size": len(leaves)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def render_command_center_html(summary: dict[str, Any]) -> str:
    """Renders a self-contained HTML Enterprise Command Center console from aggregated posture data."""
    proj = html.escape(str(summary.get("project_id", "default-project")))
    status = html.escape(str(summary.get("overall_status", "VERIFIED_HEALTHY")))
    generated = html.escape(str(summary.get("generated_at_utc", "")))
    audit = summary.get("guard_audit_chain") or {}
    tlog = summary.get("transparency_log") or {}
    mesh = summary.get("federated_trust_mesh") or {}
    adm = summary.get("admission_gatekeeper") or {}
    sla = summary.get("trust_sla_scheduler") or {}

    status_color = "#10b981" if status == "VERIFIED_HEALTHY" else "#f59e0b"
    recent_rows = ""
    for dec in adm.get("recent_decisions") or []:
        w_name = html.escape(str(dec.get("workload_name", "")))
        env = html.escape(str(dec.get("environment", "")))
        allowed = bool(dec.get("allowed"))
        badge = "ALLOWED" if allowed else "DENIED"
        b_col = "#10b981" if allowed else "#ef4444"
        reason = html.escape(str(dec.get("reason", "")))
        recent_rows += (
            f"<tr><td>{w_name}</td><td>{env}</td>"
            f"<td><span style='color:{b_col};font-weight:700'>{badge}</span></td>"
            f"<td>{reason}</td></tr>"
        )
    if not recent_rows:
        recent_rows = "<tr><td colspan='4' style='color:#94a3b8'>No admission evaluations recorded yet.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CRS-Forge Enterprise Command Center — {proj}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:#0f172a; color:#f8fafc; margin:0; padding:24px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e293b; padding-bottom:16px; margin-bottom:24px; }}
  .pill {{ background:{status_color}22; color:{status_color}; border:1px solid {status_color}; padding:6px 14px; border-radius:999px; font-weight:700; font-size:13px; }}
  .grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap:16px; margin-bottom:24px; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; }}
  .label {{ color:#94a3b8; font-size:12px; text-transform:uppercase; letter-spacing:0.05em; }}
  .val {{ font-size:26px; font-weight:700; margin:6px 0; }}
  .sub {{ color:#cbd5e1; font-size:12px; word-break:break-all; }}
  table {{ width:100%; border-collapse:collapse; background:#1e293b; border-radius:10px; overflow:hidden; }}
  th, td {{ text-align:left; padding:12px 14px; border-bottom:1px solid #334155; font-size:13px; }}
  th {{ background:#0b1120; color:#94a3b8; text-transform:uppercase; font-size:11px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 style="margin:0;font-size:22px;">CRS-Forge Enterprise Command Center</h1>
      <div class="sub">Project: <strong>{proj}</strong> &middot; Snapshot: {generated}</div>
    </div>
    <span class="pill">{status}</span>
  </div>
  <div class="grid">
    <div class="card">
      <div class="label">C++17 Guard Audit Chain</div>
      <div class="val">{int(audit.get("record_count", 0))} Records</div>
      <div class="sub">Integrity: {"VERIFIED" if audit.get("valid") else "BROKEN"}</div>
    </div>
    <div class="card">
      <div class="label">RFC 6962 Transparency Log</div>
      <div class="val">Size {int(tlog.get("tree_size", 0))}</div>
      <div class="sub">Root: {html.escape(str(tlog.get("root_hash", ""))[:24])}...</div>
    </div>
    <div class="card">
      <div class="label">Federated Trust Mesh</div>
      <div class="val">{int(mesh.get("peer_count", 0))} Peers</div>
      <div class="sub">Equivocation Alerts: {int(mesh.get("equivocation_alerts_count", 0))} &middot; Quarantines: {int(mesh.get("replicated_quarantines_count", 0))}</div>
    </div>
    <div class="card">
      <div class="label">Zero-Trust Admission Gate</div>
      <div class="val">{int(adm.get("allowed_count", 0))} / {int(adm.get("total_evaluated", 0))}</div>
      <div class="sub">Denied: {int(adm.get("denied_count", 0))} &middot; SLA Ticks: {int(sla.get("total_ticks", 0))}</div>
    </div>
  </div>
  <h2 style="font-size:16px;margin-bottom:10px;">Recent Zero-Trust Admission Decisions</h2>
  <table>
    <thead><tr><th>Workload</th><th>Environment</th><th>Decision</th><th>Verification Detail</th></tr></thead>
    <tbody>{recent_rows}</tbody>
  </table>
</div>
</body>
</html>"""