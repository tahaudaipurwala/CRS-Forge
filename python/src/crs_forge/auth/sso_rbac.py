from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from crs_forge.crypto.kms_signer import LocalPemSignerBackend, SignerBackend

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({
        "campaign:read",
        "trust_center:read",
    }),
    "auditor": frozenset({
        "campaign:read",
        "trust_center:read",
        "audit:read",
        "evidence:export",
        "transparency:verify",
    }),
    "operator": frozenset({
        "campaign:read",
        "campaign:run",
        "trust_center:read",
        "audit:read",
        "check_run:publish",
    }),
    "security_approver": frozenset({
        "campaign:read",
        "campaign:run",
        "trust_center:read",
        "audit:read",
        "evidence:export",
        "check_run:publish",
        "tier2:approve",
        "pr:open",
    }),
    "tenant_admin": frozenset({
        "campaign:read",
        "campaign:run",
        "trust_center:read",
        "audit:read",
        "evidence:export",
        "transparency:verify",
        "transparency:anchor",
        "check_run:publish",
        "tier2:approve",
        "pr:open",
        "keys:rotate",
        "policy:write",
    }),
}

DEFAULT_GROUP_TO_ROLE: dict[str, str] = {
    "crs-viewers": "viewer",
    "crs-auditors": "auditor",
    "crs-operators": "operator",
    "crs-security-approvers": "security_approver",
    "crs-admins": "tenant_admin",
}

_ROLE_PRECEDENCE: tuple[str, ...] = (
    "viewer",
    "auditor",
    "operator",
    "security_approver",
    "tenant_admin",
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padded = segment.strip() + "=" * ((4 - len(segment.strip()) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_public_key_any(key_material: str) -> rsa.RSAPublicKey | ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        pub = serialization.load_der_public_key(base64.b64decode(raw))
    if not isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise ValueError("Unsupported public key type (expected RSA or ECDSA P-256).")
    return pub


def compute_patched_files_digest(patched_files: dict[str, str]) -> str:
    """Computes a deterministic SHA-256 commitment over a repository path -> file content map."""
    normalized = {
        k.strip().replace("\\", "/"): hashlib.sha256(v.encode("utf-8")).hexdigest()
        for k, v in patched_files.items()
    }
    return hashlib.sha256(_canonical_json_bytes(normalized)).hexdigest()


@dataclass(frozen=True)
class OidcPrincipal:
    valid: bool
    subject: str
    email: str
    issuer: str
    audience: str
    groups: list[str]
    resolved_role: str
    permissions: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Tier2VerificationOutcome:
    valid: bool
    token_id: str
    project_id: str
    approver_sub: str
    approver_email: str
    approver_role: str
    action_scope: str
    target_digest: str
    key_id: str
    consumed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def resolve_rbac_role(
    groups: list[str],
    group_role_map: dict[str, str] | None = None,
) -> tuple[str, list[str]]:
    """Resolves the highest-privilege mapped role from an IdP principal's group list."""
    mapping = group_role_map or DEFAULT_GROUP_TO_ROLE
    matched_roles = {
        mapping[g].strip().lower()
        for g in groups
        if g in mapping and mapping[g].strip().lower() in ROLE_PERMISSIONS
    }
    if not matched_roles:
        return "none", []
    best_role = max(matched_roles, key=lambda r: _ROLE_PRECEDENCE.index(r) if r in _ROLE_PRECEDENCE else -1)
    return best_role, sorted(ROLE_PERMISSIONS[best_role])


def evaluate_rbac_permission(
    *,
    role: str,
    required_permission: str,
) -> bool:
    perms = ROLE_PERMISSIONS.get(role.strip().lower(), frozenset())
    return required_permission.strip() in perms


def verify_oidc_id_token(
    *,
    id_token: str,
    jwks_public_keys: dict[str, str],
    expected_issuer: str,
    expected_audience: str,
    group_role_map: dict[str, str] | None = None,
    require_verified_email: bool = True,
    now_epoch: int | None = None,
    clock_skew_seconds: int = 30,
) -> OidcPrincipal:
    """Verifies an RS256 or ES256 OIDC JWT ID token and resolves enterprise RBAC permissions."""
    parts = id_token.strip().split(".")
    if len(parts) != 3:
        return OidcPrincipal(
            valid=False,
            subject="",
            email="",
            issuer="",
            audience="",
            groups=[],
            resolved_role="none",
            permissions=[],
            reason="Malformed OIDC JWT: expected 3 dot-separated segments.",
        )

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig_bytes = _b64url_decode(parts[2])
    except Exception as exc:
        return OidcPrincipal(
            valid=False,
            subject="",
            email="",
            issuer="",
            audience="",
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"Failed to decode OIDC JWT segments: {exc}",
        )

    alg = str(header.get("alg", "")).upper()
    kid = str(header.get("kid", ""))
    if alg not in ("RS256", "ES256"):
        return OidcPrincipal(
            valid=False,
            subject=str(claims.get("sub", "")),
            email=str(claims.get("email", "")),
            issuer=str(claims.get("iss", "")),
            audience=str(claims.get("aud", "")),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"Unsupported OIDC JWT signing algorithm: {alg!r}.",
        )

    if kid not in jwks_public_keys:
        return OidcPrincipal(
            valid=False,
            subject=str(claims.get("sub", "")),
            email=str(claims.get("email", "")),
            issuer=str(claims.get("iss", "")),
            audience=str(claims.get("aud", "")),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"Unknown OIDC JWKS kid: {kid!r}.",
        )

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        pub = _load_public_key_any(jwks_public_keys[kid])
        if alg == "RS256":
            if not isinstance(pub, rsa.RSAPublicKey):
                raise ValueError("JWKS key for RS256 is not an RSA public key.")
            pub.verify(sig_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
        else:
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                raise ValueError("JWKS key for ES256 is not an ECDSA public key.")
            if len(sig_bytes) == 64:
                r = int.from_bytes(sig_bytes[:32], "big")
                s = int.from_bytes(sig_bytes[32:], "big")
                der_sig = utils.encode_dss_signature(r, s)
            else:
                der_sig = sig_bytes
            pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return OidcPrincipal(
            valid=False,
            subject=str(claims.get("sub", "")),
            email=str(claims.get("email", "")),
            issuer=str(claims.get("iss", "")),
            audience=str(claims.get("aud", "")),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"OIDC JWT signature verification failed: {exc}",
        )

    now = int(now_epoch if now_epoch is not None else time.time())
    iss = str(claims.get("iss", ""))
    raw_aud = claims.get("aud", "")
    aud_list = [str(a) for a in raw_aud] if isinstance(raw_aud, list) else [str(raw_aud)]
    sub = str(claims.get("sub", "")).strip()
    email = str(claims.get("email", "")).strip()
    exp = int(claims.get("exp", 0))
    nbf = int(claims.get("nbf", 0))

    if iss != expected_issuer.strip():
        return OidcPrincipal(
            valid=False,
            subject=sub,
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"OIDC issuer mismatch: expected {expected_issuer!r}, got {iss!r}.",
        )
    if expected_audience.strip() not in aud_list:
        return OidcPrincipal(
            valid=False,
            subject=sub,
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason=f"OIDC audience mismatch: expected {expected_audience!r} in {aud_list!r}.",
        )
    if not sub:
        return OidcPrincipal(
            valid=False,
            subject="",
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason="OIDC token missing required 'sub' claim.",
        )
    if exp <= (now - clock_skew_seconds):
        return OidcPrincipal(
            valid=False,
            subject=sub,
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason="OIDC ID token has expired.",
        )
    if nbf and nbf > (now + clock_skew_seconds):
        return OidcPrincipal(
            valid=False,
            subject=sub,
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason="OIDC ID token is not yet valid (nbf).",
        )
    if require_verified_email and claims.get("email_verified") is False:
        return OidcPrincipal(
            valid=False,
            subject=sub,
            email=email,
            issuer=iss,
            audience=",".join(aud_list),
            groups=[],
            resolved_role="none",
            permissions=[],
            reason="OIDC principal email_verified is false.",
        )

    raw_groups = claims.get("groups") or claims.get("roles") or []
    groups = [str(g).strip() for g in raw_groups if str(g).strip()]
    role, permissions = resolve_rbac_role(groups, group_role_map=group_role_map)

    return OidcPrincipal(
        valid=True,
        subject=sub,
        email=email,
        issuer=iss,
        audience=expected_audience.strip(),
        groups=groups,
        resolved_role=role,
        permissions=permissions,
        reason="OIDC ID token verified and RBAC role resolved.",
    )


class Tier2ReplayLedger:
    """SQLite-backed single-use replay prevention ledger for Tier-2 approval tokens."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_tier2_tokens (
                    token_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    approver_sub TEXT NOT NULL,
                    consumed_at_epoch INTEGER NOT NULL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def is_consumed(self, token_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM consumed_tier2_tokens WHERE token_id = ?",
                (token_id.strip(),),
            ).fetchone()
            return row is not None

    def mark_consumed(
        self,
        *,
        token_id: str,
        project_id: str,
        approver_sub: str,
        consumed_at_epoch: int,
    ) -> bool:
        """Atomically marks token_id as consumed. Returns False if already consumed (replay detected)."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO consumed_tier2_tokens (
                    token_id, project_id, approver_sub, consumed_at_epoch
                ) VALUES (?, ?, ?, ?)
                """,
                (token_id.strip(), project_id.strip(), approver_sub.strip(), int(consumed_at_epoch)),
            )
            return cur.rowcount == 1


class Tier2ApprovalAuthority:
    """Mints and verifies ECDSA P-256 signed, scope-bound, single-use Tier-2 Human Approval Tokens."""

    TOKEN_PREFIX = "crs_t2"

    def __init__(
        self,
        *,
        trusted_public_keys: dict[str, str],
        signer: SignerBackend | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        replay_db_path: str | Path | None = None,
    ) -> None:
        self.trusted_public_keys = dict(trusted_public_keys)
        self._signer = signer
        if self._signer is None and key_id and private_key_path:
            self._signer = LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)
        self.replay_ledger = Tier2ReplayLedger(replay_db_path) if replay_db_path else None

    def mint_tier2_token(
        self,
        *,
        project_id: str,
        approver_sub: str,
        approver_email: str,
        approver_role: str = "security_approver",
        action_scope: str = "pr:open",
        target_digest: str = "",
        ttl_seconds: int = 900,
        single_use: bool = True,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Mints a signed Tier-2 approval token after verifying the approver's RBAC permission."""
        if self._signer is None:
            raise ValueError("SignerBackend or key_id + private_key_path is required to mint Tier-2 tokens.")
        if not evaluate_rbac_permission(role=approver_role, required_permission="tier2:approve"):
            raise PermissionError(
                f"RBAC role {approver_role!r} lacks 'tier2:approve' permission."
            )

        now = int(now_epoch if now_epoch is not None else time.time())
        ttl = max(30, min(86400, int(ttl_seconds)))
        desc = self._signer.descriptor

        claims: dict[str, Any] = {
            "v": "1",
            "token_id": f"t2_{uuid.uuid4().hex[:16]}",
            "project_id": project_id.strip(),
            "approver_sub": approver_sub.strip(),
            "approver_email": approver_email.strip(),
            "approver_role": approver_role.strip().lower(),
            "action_scope": action_scope.strip(),
            "target_digest": target_digest.strip().lower(),
            "single_use": bool(single_use),
            "key_id": desc.key_id,
            "iat": now,
            "exp": now + ttl,
        }
        canonical = _canonical_json_bytes(claims)
        sig_der = self._signer.sign_bytes(canonical)
        token_str = f"{self.TOKEN_PREFIX}.{_b64url_encode(canonical)}.{_b64url_encode(sig_der)}"

        return {
            "tier2_approval_token": token_str,
            "claims": claims,
            "signer_provider": desc.provider,
        }

    def verify_and_consume_tier2_token(
        self,
        *,
        token: str,
        expected_project_id: str,
        expected_action_scope: str = "pr:open",
        expected_target_digest: str = "",
        consume: bool = True,
        now_epoch: int | None = None,
        clock_skew_seconds: int = 15,
    ) -> Tier2VerificationOutcome:
        """Verifies signature, TTL, project_id, action_scope, target_digest, RBAC, and replay status fail-closed."""
        parts = token.strip().split(".")
        if len(parts) != 3 or parts[0] != self.TOKEN_PREFIX:
            return Tier2VerificationOutcome(
                valid=False,
                token_id="",
                project_id="",
                approver_sub="",
                approver_email="",
                approver_role="",
                action_scope="",
                target_digest="",
                key_id="",
                consumed=False,
                reason="Malformed Tier-2 approval token format.",
            )

        try:
            canonical = _b64url_decode(parts[1])
            claims = json.loads(canonical.decode("utf-8"))
            sig_der = _b64url_decode(parts[2])
        except Exception as exc:
            return Tier2VerificationOutcome(
                valid=False,
                token_id="",
                project_id="",
                approver_sub="",
                approver_email="",
                approver_role="",
                action_scope="",
                target_digest="",
                key_id="",
                consumed=False,
                reason=f"Failed to decode Tier-2 approval token: {exc}",
            )

        token_id = str(claims.get("token_id", ""))
        project_id = str(claims.get("project_id", ""))
        approver_sub = str(claims.get("approver_sub", ""))
        approver_email = str(claims.get("approver_email", ""))
        approver_role = str(claims.get("approver_role", ""))
        action_scope = str(claims.get("action_scope", ""))
        target_digest = str(claims.get("target_digest", "")).lower()
        key_id = str(claims.get("key_id", ""))
        single_use = bool(claims.get("single_use", True))
        exp = int(claims.get("exp", 0))

        def _fail(msg: str) -> Tier2VerificationOutcome:
            return Tier2VerificationOutcome(
                valid=False,
                token_id=token_id,
                project_id=project_id,
                approver_sub=approver_sub,
                approver_email=approver_email,
                approver_role=approver_role,
                action_scope=action_scope,
                target_digest=target_digest,
                key_id=key_id,
                consumed=False,
                reason=msg,
            )

        if key_id not in self.trusted_public_keys:
            return _fail(f"Untrusted Tier-2 signing key_id: {key_id!r}.")

        try:
            pub = _load_public_key_any(self.trusted_public_keys[key_id])
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return _fail("Tier-2 trusted key is not an ECDSA P-256 public key.")
            pub.verify(sig_der, canonical, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, Exception) as exc:
            return _fail(f"Tier-2 ECDSA P-256 signature verification failed: {exc}")

        now = int(now_epoch if now_epoch is not None else time.time())
        if exp <= (now - clock_skew_seconds):
            return _fail("Tier-2 approval token has expired.")

        if not evaluate_rbac_permission(role=approver_role, required_permission="tier2:approve"):
            return _fail(f"Approver RBAC role {approver_role!r} is not authorized for 'tier2:approve'.")

        if project_id != expected_project_id.strip():
            return _fail(f"Tier-2 project_id mismatch: expected {expected_project_id!r}, got {project_id!r}.")

        if expected_action_scope and action_scope != expected_action_scope.strip():
            return _fail(f"Tier-2 action_scope mismatch: expected {expected_action_scope!r}, got {action_scope!r}.")

        if target_digest and expected_target_digest.strip().lower() != target_digest:
            return _fail("Tier-2 target_digest mismatch: patched files differ from approved diff commitment.")

        consumed_now = False
        if single_use and consume and self.replay_ledger is not None:
            ok = self.replay_ledger.mark_consumed(
                token_id=token_id,
                project_id=project_id,
                approver_sub=approver_sub,
                consumed_at_epoch=now,
            )
            if not ok:
                return _fail(f"REPLAY BLOCKED: single-use Tier-2 token {token_id!r} was already consumed.")
            consumed_now = True

        return Tier2VerificationOutcome(
            valid=True,
            token_id=token_id,
            project_id=project_id,
            approver_sub=approver_sub,
            approver_email=approver_email,
            approver_role=approver_role,
            action_scope=action_scope,
            target_digest=target_digest,
            key_id=key_id,
            consumed=consumed_now,
            reason="Tier-2 human approval token verified.",
        )

    def build_pr_bot_verifier(
        self,
        *,
        expected_project_id: str,
        patched_files: dict[str, str],
        consume: bool = True,
    ) -> Callable[[str], bool]:
        """Returns a drop-in verifier callback for Phase 31 AutonomousPrBot.open_signed_remediation_pr."""
        digest = compute_patched_files_digest(patched_files)

        def _verify(token_str: str) -> bool:
            outcome = self.verify_and_consume_tier2_token(
                token=token_str,
                expected_project_id=expected_project_id,
                expected_action_scope="pr:open",
                expected_target_digest=digest,
                consume=consume,
            )
            return outcome.valid

        return _verify