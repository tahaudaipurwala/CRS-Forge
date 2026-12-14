from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_ecdsa_public_key(key_material: str) -> ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        pub = serialization.load_der_public_key(base64.b64decode(raw))
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("Trusted key is not an ECDSA elliptic curve public key.")
    return pub


def rfc6962_leaf_hash(leaf_bytes: bytes) -> str:
    """RFC 6962 Section 2.1 domain-separated leaf hash: SHA-256(0x00 || leaf_bytes)."""
    return hashlib.sha256(b"\x00" + leaf_bytes).hexdigest()


def rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    """RFC 6962 Section 2.1 domain-separated interior node hash: SHA-256(0x01 || left || right)."""
    left_bytes = bytes.fromhex(left_hex)
    right_bytes = bytes.fromhex(right_hex)
    return hashlib.sha256(b"\x01" + left_bytes + right_bytes).hexdigest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Computes the RFC 6962 Merkle Tree Head (MTH) root hash over ordered leaf hashes."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").hexdigest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    left = compute_merkle_root(leaf_hashes[:k])
    right = compute_merkle_root(leaf_hashes[k:])
    return rfc6962_node_hash(left, right)


def compute_inclusion_path(leaf_index: int, leaf_hashes: list[str]) -> list[str]:
    """Computes the RFC 6962 Section 2.1.1 Merkle inclusion audit path for leaf_index in [0, n)."""
    n = len(leaf_hashes)
    if leaf_index < 0 or leaf_index >= n:
        raise IndexError(f"leaf_index {leaf_index} out of range for tree_size={n}")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if leaf_index < k:
        sub_path = compute_inclusion_path(leaf_index, leaf_hashes[:k])
        right_root = compute_merkle_root(leaf_hashes[k:])
        return sub_path + [right_root]
    sub_path = compute_inclusion_path(leaf_index - k, leaf_hashes[k:])
    left_root = compute_merkle_root(leaf_hashes[:k])
    return sub_path + [left_root]


def verify_merkle_inclusion_path(
    *,
    leaf_hash: str,
    leaf_index: int,
    tree_size: int,
    audit_path: list[str],
    expected_root_hash: str,
) -> bool:
    """Verifies an RFC 6962 Merkle inclusion audit path against expected_root_hash."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash.lower()
    for p_hex in audit_path:
        if sn == 0:
            return False
        p_norm = p_hex.lower()
        if (fn & 1) == 1 or fn == sn:
            r = rfc6962_node_hash(p_norm, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = rfc6962_node_hash(r, p_norm)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root_hash.lower()


@dataclass(frozen=True)
class TransparencyVerificationResult:
    valid: bool
    checkpoint_id: str
    tree_size: int
    root_hash: str
    leaf_index: int | None
    key_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TransparencyLog:
    """Append-only, JSONL-backed RFC 6962 Merkle Transparency Log with signed Tree Head checkpoints."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)

    def _read_entries(self) -> list[dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        for raw_line in self.log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            ln = raw_line.strip()
            if not ln:
                continue
            rec = json.loads(ln)
            if isinstance(rec, dict):
                entries.append(rec)
        return entries

    @property
    def tree_size(self) -> int:
        return len(self._read_entries())

    def get_tree_head(self) -> dict[str, Any]:
        entries = self._read_entries()
        leaf_hashes = [str(e["leaf_hash"]) for e in entries]
        return {
            "tree_size": len(entries),
            "root_hash": compute_merkle_root(leaf_hashes),
            "latest_entry_id": str(entries[-1]["entry_id"]) if entries else "",
        }

    def append_artifact(
        self,
        *,
        project_id: str,
        artifact_type: str,
        artifact_sha256: str,
        artifact_id: str = "",
        metadata: dict[str, Any] | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Appends a canonical artifact record to the transparency log and returns its inclusion proof."""
        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries = self._read_entries()
        leaf_index = len(entries)
        entry_id = f"tlog_{uuid.uuid4().hex[:16]}"

        leaf_payload: dict[str, Any] = {
            "schema_version": "1.0",
            "entry_id": entry_id,
            "leaf_index": leaf_index,
            "project_id": project_id.strip(),
            "artifact_type": artifact_type.strip(),
            "artifact_id": artifact_id.strip(),
            "artifact_sha256": artifact_sha256.strip().lower(),
            "anchored_at_utc": ts,
            "metadata": metadata or {},
        }
        canonical_leaf = _canonical_json_bytes(leaf_payload)
        l_hash = rfc6962_leaf_hash(canonical_leaf)
        record = {
            **leaf_payload,
            "leaf_hash": l_hash,
        }

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

        all_leaf_hashes = [str(e["leaf_hash"]) for e in entries] + [l_hash]
        tree_size = len(all_leaf_hashes)
        root_hash = compute_merkle_root(all_leaf_hashes)
        audit_path = compute_inclusion_path(leaf_index, all_leaf_hashes)

        return {
            "entry": record,
            "inclusion_proof": {
                "leaf_index": leaf_index,
                "leaf_hash": l_hash,
                "tree_size": tree_size,
                "root_hash": root_hash,
                "audit_path": audit_path,
            },
        }

    def get_inclusion_proof(self, leaf_index: int) -> dict[str, Any]:
        entries = self._read_entries()
        all_leaf_hashes = [str(e["leaf_hash"]) for e in entries]
        tree_size = len(all_leaf_hashes)
        if leaf_index < 0 or leaf_index >= tree_size:
            raise IndexError(f"leaf_index {leaf_index} out of range for tree_size={tree_size}")
        return {
            "entry": entries[leaf_index],
            "inclusion_proof": {
                "leaf_index": leaf_index,
                "leaf_hash": all_leaf_hashes[leaf_index],
                "tree_size": tree_size,
                "root_hash": compute_merkle_root(all_leaf_hashes),
                "audit_path": compute_inclusion_path(leaf_index, all_leaf_hashes),
            },
        }

    def sign_checkpoint(
        self,
        *,
        origin: str = "crs-forge.transparency.local",
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Signs the current Merkle Tree Head (SignedTreeHead checkpoint) via SignerBackend or PEM."""
        active_signer = signer
        if active_signer is None:
            if not key_id or not private_key_path:
                raise ValueError("Provide either signer or both key_id and private_key_path.")
            active_signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

        head = self.get_tree_head()
        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        desc = active_signer.descriptor

        checkpoint: dict[str, Any] = {
            "schema_version": "1.0",
            "checkpoint_id": f"sth_{uuid.uuid4().hex[:16]}",
            "origin": origin.strip(),
            "tree_size": head["tree_size"],
            "root_hash": head["root_hash"],
            "latest_entry_id": head["latest_entry_id"],
            "signed_at_utc": ts,
            "signer_provider": desc.provider,
        }
        canonical = _canonical_json_bytes(checkpoint)
        cp_sha256 = hashlib.sha256(canonical).hexdigest()
        sig_b64 = active_signer.sign_base64(canonical)

        return {
            "checkpoint": checkpoint,
            "signature": {
                "algorithm": desc.algorithm,
                "provider": desc.provider,
                "key_id": desc.key_id,
                "checkpoint_sha256": cp_sha256,
                "signature_b64": sig_b64,
            },
        }


def verify_signed_checkpoint_and_proof(
    *,
    checkpoint_envelope: dict[str, Any],
    trusted_public_keys: dict[str, str],
    inclusion_proof: dict[str, Any] | None = None,
    entry: dict[str, Any] | None = None,
) -> TransparencyVerificationResult:
    """Verifies a SignedTreeHead checkpoint and, optionally, an RFC 6962 inclusion proof + entry hash."""
    cp = checkpoint_envelope.get("checkpoint")
    sig_block = checkpoint_envelope.get("signature")
    if not isinstance(cp, dict) or not isinstance(sig_block, dict):
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id="",
            tree_size=0,
            root_hash="",
            leaf_index=None,
            key_id="",
            reason="Malformed checkpoint envelope: missing checkpoint or signature.",
        )

    cp_id = str(cp.get("checkpoint_id", ""))
    tree_size = int(cp.get("tree_size", 0))
    root_hash = str(cp.get("root_hash", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("checkpoint_sha256", ""))

    if key_id not in trusted_public_keys:
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=None,
            key_id=key_id,
            reason=f"Untrusted checkpoint signing key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(cp)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=None,
            key_id=key_id,
            reason="Checkpoint SHA-256 digest mismatch.",
        )

    try:
        pub = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=None,
            key_id=key_id,
            reason=f"Checkpoint ECDSA P-256 signature verification failed: {exc}",
        )

    if inclusion_proof is None:
        return TransparencyVerificationResult(
            valid=True,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=None,
            key_id=key_id,
            reason="Signed Merkle Tree Head checkpoint verified.",
        )

    leaf_index = int(inclusion_proof.get("leaf_index", -1))
    leaf_hash = str(inclusion_proof.get("leaf_hash", ""))
    proof_tree_size = int(inclusion_proof.get("tree_size", -1))
    proof_root = str(inclusion_proof.get("root_hash", ""))
    audit_path = inclusion_proof.get("audit_path")
    if not isinstance(audit_path, list):
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=leaf_index,
            key_id=key_id,
            reason="Inclusion proof missing audit_path list.",
        )

    if proof_tree_size != tree_size or proof_root.lower() != root_hash.lower():
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=leaf_index,
            key_id=key_id,
            reason="Inclusion proof tree_size or root_hash does not match signed checkpoint.",
        )

    if entry is not None:
        reconstructed_leaf_payload = {k: v for k, v in entry.items() if k != "leaf_hash"}
        expected_leaf_hash = rfc6962_leaf_hash(_canonical_json_bytes(reconstructed_leaf_payload))
        if expected_leaf_hash != leaf_hash.lower():
            return TransparencyVerificationResult(
                valid=False,
                checkpoint_id=cp_id,
                tree_size=tree_size,
                root_hash=root_hash,
                leaf_index=leaf_index,
                key_id=key_id,
                reason="Entry leaf_hash mismatch (anchored entry tampered).",
            )

    path_ok = verify_merkle_inclusion_path(
        leaf_hash=leaf_hash,
        leaf_index=leaf_index,
        tree_size=tree_size,
        audit_path=[str(p) for p in audit_path],
        expected_root_hash=root_hash,
    )
    if not path_ok:
        return TransparencyVerificationResult(
            valid=False,
            checkpoint_id=cp_id,
            tree_size=tree_size,
            root_hash=root_hash,
            leaf_index=leaf_index,
            key_id=key_id,
            reason="RFC 6962 Merkle inclusion proof failed cryptographic path verification.",
        )

    return TransparencyVerificationResult(
        valid=True,
        checkpoint_id=cp_id,
        tree_size=tree_size,
        root_hash=root_hash,
        leaf_index=leaf_index,
        key_id=key_id,
        reason="Signed Merkle Tree Head checkpoint and RFC 6962 inclusion proof verified.",
    )