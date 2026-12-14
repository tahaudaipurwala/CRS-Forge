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

from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend
from crs_forge.crypto.transparency_log import (
    TransparencyLog,
    compute_merkle_root,
    rfc6962_leaf_hash,
    rfc6962_node_hash,
    verify_signed_checkpoint_and_proof,
)

SUPPORTED_ENCLAVE_TYPES = frozenset({
    "TPM2_QUOTE",
    "AWS_NITRO",
    "INTEL_TDX",
    "AMD_SEV_SNP",
})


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


def compute_pcr_extend_digest(initial_hex: str, measurements_hex: list[str]) -> str:
    """Computes sequential TPM 2.0 / TEE PCR extension: SHA-256(current_pcr || measurement_bytes)."""
    acc = bytes.fromhex(initial_hex.strip())
    for m in measurements_hex:
        m_bytes = bytes.fromhex(m.strip())
        acc = hashlib.sha256(acc + m_bytes).digest()
    return acc.hex()


def compute_public_key_binding_digest(public_key_pem_or_der_b64: str, nonce: str = "") -> str:
    """Computes report_data / user_data SHA-256 binding an ephemeral enclave key + challenge nonce."""
    pub = _load_ecdsa_public_key(public_key_pem_or_der_b64)
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    h = hashlib.sha256()
    h.update(spki_der)
    if nonce.strip():
        h.update(b":")
        h.update(nonce.strip().encode("utf-8"))
    return h.hexdigest()


@dataclass(frozen=True)
class EnclaveAttestationResult:
    valid: bool
    quote_id: str
    enclave_type: str
    platform_key_id: str
    bound_public_key_sha256: str
    verified_pcrs: dict[str, str]
    mismatched_pcrs: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def generate_enclave_quote_envelope(
    *,
    enclave_type: str = "TPM2_QUOTE",
    platform_signer: SignerBackend,
    pcr_extend_log: dict[str, list[str]],
    bound_public_key: str,
    challenge_nonce: str = "",
    initial_pcr_hex: str = "00" * 32,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Generates a signed hardware platform quote envelope binding PCR measurements to a workload key."""
    etype = enclave_type.strip().upper()
    if etype not in SUPPORTED_ENCLAVE_TYPES:
        raise ValueError(f"Unsupported enclave_type: {enclave_type!r}")

    computed_pcrs = {
        str(pcr_idx): compute_pcr_extend_digest(initial_pcr_hex, [str(x) for x in events])
        for pcr_idx, events in sorted(pcr_extend_log.items(), key=lambda kv: str(kv[0]))
    }
    report_data_sha256 = compute_public_key_binding_digest(bound_public_key, nonce=challenge_nonce)
    ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    desc = platform_signer.descriptor

    quote_body: dict[str, Any] = {
        "schema_version": "1.0",
        "quote_id": f"quote_{uuid.uuid4().hex[:16]}",
        "enclave_type": etype,
        "initial_pcr_hex": initial_pcr_hex.lower(),
        "pcr_extend_log": {str(k): [str(x).lower() for x in v] for k, v in sorted(pcr_extend_log.items())},
        "pcr_digests": computed_pcrs,
        "bound_public_key": bound_public_key.strip(),
        "challenge_nonce": challenge_nonce.strip(),
        "report_data_sha256": report_data_sha256,
        "attested_at_utc": ts,
    }
    canonical = _canonical_json_bytes(quote_body)
    sig_b64 = platform_signer.sign_base64(canonical)

    return {
        "quote": quote_body,
        "signature": {
            "algorithm": desc.algorithm,
            "provider": desc.provider,
            "key_id": desc.key_id,
            "quote_sha256": hashlib.sha256(canonical).hexdigest(),
            "signature_b64": sig_b64,
        },
    }


def verify_enclave_quote_envelope(
    *,
    quote_envelope: dict[str, Any],
    trusted_platform_keys: dict[str, str],
    expected_pcrs: dict[str, str],
    expected_enclave_type: str = "",
    expected_nonce: str = "",
) -> EnclaveAttestationResult:
    """Verifies an ECDSA P-256 hardware quote, replays PCR extensions, and checks golden measurements."""
    quote = quote_envelope.get("quote") if isinstance(quote_envelope, dict) else None
    sig_block = quote_envelope.get("signature") if isinstance(quote_envelope, dict) else None
    if not isinstance(quote, dict) or not isinstance(sig_block, dict):
        return EnclaveAttestationResult(
            valid=False,
            quote_id="",
            enclave_type="",
            platform_key_id="",
            bound_public_key_sha256="",
            verified_pcrs={},
            reason="Malformed enclave quote envelope: missing 'quote' or 'signature'.",
        )

    quote_id = str(quote.get("quote_id", ""))
    etype = str(quote.get("enclave_type", "")).strip().upper()
    key_id = str(sig_block.get("key_id", "")).strip()
    sig_b64 = str(sig_block.get("signature_b64", "")).strip()

    if etype not in SUPPORTED_ENCLAVE_TYPES:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs={},
            reason=f"Unsupported enclave_type in quote: {etype!r}.",
        )
    if expected_enclave_type and etype != expected_enclave_type.strip().upper():
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs={},
            reason=f"Enclave type mismatch: expected {expected_enclave_type!r}, got {etype!r}.",
        )
    if key_id not in trusted_platform_keys:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs={},
            reason=f"Untrusted hardware platform endorsement key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(quote)
    try:
        pub = _load_ecdsa_public_key(trusted_platform_keys[key_id])
        pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs={},
            reason=f"Hardware quote ECDSA P-256 signature verification failed: {exc}",
        )

    # Replay PCR extend log and verify against claimed pcr_digests
    initial_pcr = str(quote.get("initial_pcr_hex", "00" * 32))
    extend_log = quote.get("pcr_extend_log") if isinstance(quote.get("pcr_extend_log"), dict) else {}
    claimed_pcrs = quote.get("pcr_digests") if isinstance(quote.get("pcr_digests"), dict) else {}
    replayed_pcrs: dict[str, str] = {}
    for pcr_idx, events in extend_log.items():
        if not isinstance(events, list):
            return EnclaveAttestationResult(
                valid=False,
                quote_id=quote_id,
                enclave_type=etype,
                platform_key_id=key_id,
                bound_public_key_sha256="",
                verified_pcrs={},
                reason=f"Malformed PCR extend list for register {pcr_idx!r}.",
            )
        replayed_pcrs[str(pcr_idx)] = compute_pcr_extend_digest(initial_pcr, [str(x) for x in events])

    for pcr_idx, digest_val in claimed_pcrs.items():
        if replayed_pcrs.get(str(pcr_idx), "").lower() != str(digest_val).strip().lower():
            return EnclaveAttestationResult(
                valid=False,
                quote_id=quote_id,
                enclave_type=etype,
                platform_key_id=key_id,
                bound_public_key_sha256="",
                verified_pcrs=replayed_pcrs,
                reason=f"PCR[{pcr_idx}] extend replay mismatch against claimed quote digest.",
            )

    # Verify nonce and public key report_data binding
    quote_nonce = str(quote.get("challenge_nonce", "")).strip()
    if expected_nonce and quote_nonce != expected_nonce.strip():
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs=replayed_pcrs,
            reason="Challenge nonce mismatch (stale or replayed hardware quote).",
        )

    bound_pub = str(quote.get("bound_public_key", "")).strip()
    claimed_report = str(quote.get("report_data_sha256", "")).strip().lower()
    try:
        expected_report = compute_public_key_binding_digest(bound_pub, nonce=quote_nonce)
    except Exception as exc:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256="",
            verified_pcrs=replayed_pcrs,
            reason=f"Invalid bound_public_key in hardware quote: {exc}",
        )

    if expected_report != claimed_report:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256=expected_report,
            verified_pcrs=replayed_pcrs,
            reason="Quote report_data_sha256 does not bind bound_public_key + challenge_nonce.",
        )

    # Compare replayed PCRs against golden reference measurements
    mismatched: list[str] = []
    for req_pcr, golden_hex in expected_pcrs.items():
        actual_hex = replayed_pcrs.get(str(req_pcr), "").lower()
        if actual_hex != golden_hex.strip().lower():
            mismatched.append(f"PCR[{req_pcr}]: expected {golden_hex.strip().lower()}, got {actual_hex or 'MISSING'}")

    if mismatched:
        return EnclaveAttestationResult(
            valid=False,
            quote_id=quote_id,
            enclave_type=etype,
            platform_key_id=key_id,
            bound_public_key_sha256=expected_report,
            verified_pcrs=replayed_pcrs,
            mismatched_pcrs=mismatched,
            reason=f"Golden enclave measurement mismatch: {mismatched[0]}",
        )

    return EnclaveAttestationResult(
        valid=True,
        quote_id=quote_id,
        enclave_type=etype,
        platform_key_id=key_id,
        bound_public_key_sha256=expected_report,
        verified_pcrs=replayed_pcrs,
        mismatched_pcrs=[],
        reason="Hardware enclave quote, PCR extend chain, and bound signing key verified.",
    )


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _rfc6962_subproof(m: int, leaf_hashes: list[str], is_complete_subtree: bool) -> list[str]:
    n = len(leaf_hashes)
    if m == n:
        return [] if is_complete_subtree else [compute_merkle_root(leaf_hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _rfc6962_subproof(m, leaf_hashes[:k], is_complete_subtree) + [compute_merkle_root(leaf_hashes[k:])]
    return _rfc6962_subproof(m - k, leaf_hashes[k:], False) + [compute_merkle_root(leaf_hashes[:k])]


def compute_consistency_proof(first_size: int, leaf_hashes: list[str]) -> list[str]:
    """Computes RFC 6962 Section 2.1.2 Merkle consistency proof between first_size and len(leaf_hashes)."""
    second_size = len(leaf_hashes)
    if first_size <= 0 or first_size > second_size:
        raise ValueError(f"Invalid consistency proof range: first={first_size}, second={second_size}")
    return _rfc6962_subproof(first_size, leaf_hashes, True)


def verify_merkle_consistency_proof(
    *,
    first_size: int,
    second_size: int,
    first_root_hash: str,
    second_root_hash: str,
    consistency_path: list[str],
) -> bool:
    """Verifies an RFC 6962 Section 2.1.2 Merkle consistency proof between two Tree Heads."""
    if first_size <= 0 or second_size < first_size:
        return False
    f_norm = first_root_hash.strip().lower()
    s_norm = second_root_hash.strip().lower()
    if first_size == second_size:
        return len(consistency_path) == 0 and f_norm == s_norm
    if not consistency_path:
        return False

    if (first_size & (first_size - 1)) == 0:
        path = [f_norm] + [p.strip().lower() for p in consistency_path]
    else:
        path = [p.strip().lower() for p in consistency_path]

    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = rfc6962_node_hash(c, fr)
            sr = rfc6962_node_hash(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = rfc6962_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == f_norm and sr == s_norm


class AirGapDiodeTransferEngine:
    """Unidirectional air-gap data diode capsule exporter and append-only RFC 6962 ingestor."""

    def __init__(self, state_path: str | Path) -> None:
        self.state_path = Path(state_path)

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {
                "last_exported_seq": 0,
                "last_exported_tree_size": 0,
                "last_ingested_seq": 0,
                "last_ingested_tree_size": 0,
                "last_ingested_root_hash": hashlib.sha256(b"").hexdigest(),
                "ingested_entries": [],
            }
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def _save_state(self, state: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")

    def export_diode_capsule(
        self,
        *,
        project_id: str,
        transparency_log_path: str | Path,
        origin: str = "crs-forge.diode.local",
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Exports an incremental, ECDSA P-256 signed DiodeTransferCapsule with RFC 6962 consistency proof."""
        active_signer = signer
        if active_signer is None:
            if not key_id or not private_key_path:
                raise ValueError("Provide either signer or both key_id and private_key_path.")
            active_signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)

        state = self._load_state()
        tlog = TransparencyLog(transparency_log_path)
        all_entries = tlog._read_entries()
        all_leaves = [str(e["leaf_hash"]) for e in all_entries]

        prev_size = int(state.get("last_exported_tree_size", 0))
        new_size = len(all_entries)
        if new_size < prev_size:
            raise ValueError(f"Source transparency log shrank from {prev_size} to {new_size}.")

        new_entries = all_entries[prev_size:]
        consistency_path = compute_consistency_proof(prev_size, all_leaves) if prev_size > 0 else []
        checkpoint_env = tlog.sign_checkpoint(origin=origin, signer=active_signer, now_utc=now_utc)

        next_seq = int(state.get("last_exported_seq", 0)) + 1
        ts = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
        desc = active_signer.descriptor

        capsule_body: dict[str, Any] = {
            "schema_version": "1.0",
            "capsule_id": f"diode_{uuid.uuid4().hex[:16]}",
            "capsule_seq": next_seq,
            "project_id": project_id.strip(),
            "prev_tree_size": prev_size,
            "new_tree_size": new_size,
            "consistency_path": consistency_path,
            "incremental_entries": new_entries,
            "checkpoint_envelope": checkpoint_env,
            "exported_at_utc": ts,
        }
        canonical = _canonical_json_bytes(capsule_body)
        sig_b64 = active_signer.sign_base64(canonical)

        state["last_exported_seq"] = next_seq
        state["last_exported_tree_size"] = new_size
        self._save_state(state)

        return {
            "capsule": capsule_body,
            "signature": {
                "algorithm": desc.algorithm,
                "provider": desc.provider,
                "key_id": desc.key_id,
                "capsule_sha256": hashlib.sha256(canonical).hexdigest(),
                "signature_b64": sig_b64,
            },
        }

    def ingest_diode_capsule(
        self,
        *,
        capsule_envelope: dict[str, Any],
        trusted_public_keys: dict[str, str],
    ) -> dict[str, Any]:
        """Verifies and ingests an inbound DiodeTransferCapsule across an air-gap boundary fail-closed."""
        cap = capsule_envelope.get("capsule") if isinstance(capsule_envelope, dict) else None
        sig_block = capsule_envelope.get("signature") if isinstance(capsule_envelope, dict) else None
        if not isinstance(cap, dict) or not isinstance(sig_block, dict):
            return {"ingested": False, "reason": "Malformed diode capsule envelope."}

        key_id = str(sig_block.get("key_id", "")).strip()
        sig_b64 = str(sig_block.get("signature_b64", "")).strip()
        if key_id not in trusted_public_keys:
            return {"ingested": False, "reason": f"Untrusted diode capsule signing key_id: {key_id!r}."}

        canonical = _canonical_json_bytes(cap)
        try:
            pub = _load_ecdsa_public_key(trusted_public_keys[key_id])
            pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, Exception) as exc:
            return {"ingested": False, "reason": f"Diode capsule ECDSA P-256 signature verification failed: {exc}"}

        state = self._load_state()
        expected_seq = int(state.get("last_ingested_seq", 0)) + 1
        actual_seq = int(cap.get("capsule_seq", -1))
        if actual_seq != expected_seq:
            return {
                "ingested": False,
                "reason": f"Diode sequence violation: expected capsule_seq={expected_seq}, got {actual_seq}.",
            }

        prev_size = int(cap.get("prev_tree_size", -1))
        new_size = int(cap.get("new_tree_size", -1))
        local_size = int(state.get("last_ingested_tree_size", 0))
        local_root = str(state.get("last_ingested_root_hash", hashlib.sha256(b"").hexdigest())).lower()

        if prev_size != local_size:
            return {
                "ingested": False,
                "reason": f"Diode prev_tree_size ({prev_size}) does not match local air-gap state ({local_size}).",
            }

        inc_entries = cap.get("incremental_entries")
        if not isinstance(inc_entries, list) or (prev_size + len(inc_entries)) != new_size:
            return {"ingested": False, "reason": "Incremental entries count does not match tree_size delta."}

        # Verify each incremental entry's RFC 6962 leaf_hash
        existing_entries: list[dict[str, Any]] = list(state.get("ingested_entries") or [])
        all_leaves = [str(e["leaf_hash"]).lower() for e in existing_entries]
        for idx, entry in enumerate(inc_entries):
            if not isinstance(entry, dict):
                return {"ingested": False, "reason": f"Malformed incremental entry at offset {idx}."}
            claimed_leaf = str(entry.get("leaf_hash", "")).strip().lower()
            leaf_payload = {k: v for k, v in entry.items() if k != "leaf_hash"}
            computed_leaf = rfc6962_leaf_hash(_canonical_json_bytes(leaf_payload))
            if computed_leaf != claimed_leaf:
                return {"ingested": False, "reason": f"RFC 6962 leaf_hash mismatch in capsule entry {idx}."}
            all_leaves.append(computed_leaf)

        cp_env = cap.get("checkpoint_envelope") if isinstance(cap.get("checkpoint_envelope"), dict) else {}
        cp_ver = verify_signed_checkpoint_and_proof(
            checkpoint_envelope=cp_env,
            trusted_public_keys=trusted_public_keys,
        )
        if not cp_ver.valid:
            return {"ingested": False, "reason": f"Checkpoint verification failed: {cp_ver.reason}"}

        recomputed_new_root = compute_merkle_root(all_leaves)
        if cp_ver.tree_size != new_size or cp_ver.root_hash.lower() != recomputed_new_root:
            return {"ingested": False, "reason": "Recomputed Merkle root does not match signed checkpoint."}

        # Verify RFC 6962 append-only consistency proof from local_size -> new_size
        if local_size > 0:
            c_path = [str(p) for p in (cap.get("consistency_path") or [])]
            ok_cons = verify_merkle_consistency_proof(
                first_size=local_size,
                second_size=new_size,
                first_root_hash=local_root,
                second_root_hash=recomputed_new_root,
                consistency_path=c_path,
            )
            if not ok_cons:
                return {
                    "ingested": False,
                    "reason": "RFC 6962 Merkle consistency proof failed (non-append-only history rejected).",
                }

        existing_entries.extend(inc_entries)
        state["last_ingested_seq"] = actual_seq
        state["last_ingested_tree_size"] = new_size
        state["last_ingested_root_hash"] = recomputed_new_root
        state["ingested_entries"] = existing_entries
        self._save_state(state)

        return {
            "ingested": True,
            "capsule_id": str(cap.get("capsule_id", "")),
            "capsule_seq": actual_seq,
            "entries_added": len(inc_entries),
            "new_tree_size": new_size,
            "new_root_hash": recomputed_new_root,
            "reason": "Diode capsule signature, sequence, and RFC 6962 consistency proof verified.",
        }

    def get_status(self) -> dict[str, Any]:
        state = self._load_state()
        return {
            "last_exported_seq": int(state.get("last_exported_seq", 0)),
            "last_exported_tree_size": int(state.get("last_exported_tree_size", 0)),
            "last_ingested_seq": int(state.get("last_ingested_seq", 0)),
            "last_ingested_tree_size": int(state.get("last_ingested_tree_size", 0)),
            "last_ingested_root_hash": str(state.get("last_ingested_root_hash", "")),
        }