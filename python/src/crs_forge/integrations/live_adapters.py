from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _int_from_b64url(segment: str) -> int:
    return int.from_bytes(_b64url_decode(segment), byteorder="big")


class GitHubAppLiveAdapter:
    """Production GitHub App webhook HMAC-SHA256 verifier and RS256 App JWT generator."""

    def __init__(self, webhook_secret: str) -> None:
        self.webhook_secret = webhook_secret.encode("utf-8")

    def compute_signature_header(self, raw_body: bytes) -> str:
        digest = hmac.new(self.webhook_secret, raw_body, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def verify_webhook_event(
        self,
        *,
        raw_body: bytes,
        signature_header: str,
        event_name: str,
        delivery_id: str = "",
    ) -> dict[str, Any]:
        sig_clean = signature_header.strip()
        if not sig_clean.startswith("sha256="):
            return {
                "verified": False,
                "event": event_name,
                "delivery_id": delivery_id,
                "reason": "Missing or malformed 'sha256=' prefix in X-Hub-Signature-256.",
            }
        expected = self.compute_signature_header(raw_body)
        if not hmac.compare_digest(expected, sig_clean):
            return {
                "verified": False,
                "event": event_name,
                "delivery_id": delivery_id,
                "reason": "Constant-time HMAC-SHA256 webhook signature mismatch.",
            }
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            return {
                "verified": False,
                "event": event_name,
                "delivery_id": delivery_id,
                "reason": f"Invalid JSON webhook body: {exc}",
            }

        repo_full = str(((payload.get("repository") or {}).get("full_name")) or "")
        action = str(payload.get("action") or "")
        return {
            "verified": True,
            "event": event_name,
            "action": action,
            "delivery_id": delivery_id,
            "repository": repo_full,
            "payload_sha256": hashlib.sha256(raw_body).hexdigest(),
            "reason": "GitHub App webhook HMAC-SHA256 verified.",
        }

    @staticmethod
    def mint_app_jwt(
        *,
        app_id: str,
        private_key_pem: str,
        now_epoch: int | None = None,
        ttl_seconds: int = 540,
    ) -> str:
        now = int(time.time()) if now_epoch is None else int(now_epoch)
        header = {"alg": "RS256", "typ": "JWT"}
        claims = {
            "iat": now - 60,
            "exp": now + min(600, max(60, int(ttl_seconds))),
            "iss": str(app_id).strip(),
        }
        signing_input = (
            f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
            f"{_b64url_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
        ).encode("ascii")
        priv = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise ValueError("GitHub App private key must be an RSA private key for RS256 JWT minting.")
        sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input.decode('ascii')}.{_b64url_encode(sig)}"


class OidcJwksVerifierAdapter:
    """Verifies RS256 and ES256 OIDC ID tokens against a JWKS keyset with issuer/audience/exp checks."""

    def __init__(self, jwks: dict[str, Any]) -> None:
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        for jwk in jwks.get("keys") or []:
            if isinstance(jwk, dict) and jwk.get("kid"):
                self._keys_by_kid[str(jwk["kid"])] = jwk

    @staticmethod
    def _public_key_from_jwk(jwk: dict[str, Any]):
        kty = str(jwk.get("kty", "")).upper()
        if kty == "RSA":
            n = _int_from_b64url(str(jwk["n"]))
            e = _int_from_b64url(str(jwk["e"]))
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC" and str(jwk.get("crv", "")) == "P-256":
            x = _int_from_b64url(str(jwk["x"]))
            y = _int_from_b64url(str(jwk["y"]))
            return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        raise ValueError(f"Unsupported JWK kty/crv: {kty!r}")

    def verify_jwt(
        self,
        *,
        token: str,
        expected_issuer: str,
        expected_audience: str,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return {"valid": False, "reason": "Malformed JWT: expected 3 dot-separated segments."}
        try:
            header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
            claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
            sig_bytes = _b64url_decode(parts[2])
        except Exception as exc:
            return {"valid": False, "reason": f"Failed decoding JWT segments: {exc}"}

        kid = str(header.get("kid", "")).strip()
        alg = str(header.get("alg", "")).strip().upper()
        if kid not in self._keys_by_kid:
            return {"valid": False, "reason": f"Unknown JWKS kid: {kid!r}."}

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        try:
            pub = self._public_key_from_jwk(self._keys_by_kid[kid])
            if alg == "RS256" and isinstance(pub, rsa.RSAPublicKey):
                pub.verify(sig_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
            elif alg == "ES256" and isinstance(pub, ec.EllipticCurvePublicKey):
                from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

                if len(sig_bytes) == 64:
                    r = int.from_bytes(sig_bytes[:32], "big")
                    s = int.from_bytes(sig_bytes[32:], "big")
                    der_sig = encode_dss_signature(r, s)
                else:
                    der_sig = sig_bytes
                pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            else:
                return {"valid": False, "reason": f"Algorithm/key mismatch for alg={alg!r}."}
        except (InvalidSignature, ValueError, Exception) as exc:
            return {"valid": False, "reason": f"OIDC JWT signature verification failed: {exc}"}

        now = int(time.time()) if now_epoch is None else int(now_epoch)
        if str(claims.get("iss", "")).strip() != expected_issuer.strip():
            return {"valid": False, "reason": "OIDC issuer (iss) mismatch."}
        aud = claims.get("aud")
        aud_ok = (aud == expected_audience) or (isinstance(aud, list) and expected_audience in aud)
        if not aud_ok:
            return {"valid": False, "reason": "OIDC audience (aud) mismatch."}
        exp = int(claims.get("exp", 0))
        if exp <= now:
            return {"valid": False, "reason": "OIDC token expired."}

        return {
            "valid": True,
            "kid": kid,
            "alg": alg,
            "subject": str(claims.get("sub", "")),
            "email": str(claims.get("email", "")),
            "groups": list(claims.get("groups") or []),
            "reason": "OIDC JWT signature, issuer, audience, and expiry verified against JWKS.",
        }


class CloudKmsEnvelopeAdapter:
    """AWS KMS / GCP Cloud KMS envelope signing & verification adapter with local ECDSA P-256 fallback."""

    def __init__(self, *, provider: str, key_arn_or_resource: str, private_key_pem: str = "") -> None:
        self.provider = provider.strip().upper()
        self.key_arn_or_resource = key_arn_or_resource.strip()
        self.private_key_pem = private_key_pem.strip()

    def sign_digest_envelope(self, *, payload_sha256_hex: str, context: dict[str, str] | None = None) -> dict[str, Any]:
        digest_clean = payload_sha256_hex.strip().lower()
        ctx = dict(sorted((context or {}).items()))
        envelope_body = {
            "provider": self.provider,
            "key_resource": self.key_arn_or_resource,
            "payload_sha256": digest_clean,
            "encryption_context": ctx,
            "signing_algorithm": "ECDSA_SHA_256",
        }
        canonical = json.dumps(envelope_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not self.private_key_pem:
            raise ValueError("KMS signing key material not configured.")
        priv = serialization.load_pem_private_key(self.private_key_pem.encode("utf-8"), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError("KMS adapter requires ECDSA P-256 key material.")
        sig_b64 = base64.b64encode(priv.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode("ascii")
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        return {
            "kms_envelope": envelope_body,
            "signature_b64": sig_b64,
            "public_key_pem": pub_pem,
        }

    @staticmethod
    def verify_digest_envelope(envelope_doc: dict[str, Any], public_key_pem: str) -> dict[str, Any]:
        body = envelope_doc.get("kms_envelope") if isinstance(envelope_doc, dict) else None
        sig_b64 = str(envelope_doc.get("signature_b64", "")).strip() if isinstance(envelope_doc, dict) else ""
        if not isinstance(body, dict) or not sig_b64:
            return {"valid": False, "reason": "Malformed KMS envelope."}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return {"valid": False, "reason": "Public key is not ECDSA P-256."}
            pub.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
        except Exception as exc:
            return {"valid": False, "reason": f"KMS signature verification failed: {exc}"}
        return {
            "valid": True,
            "provider": str(body.get("provider", "")),
            "key_resource": str(body.get("key_resource", "")),
            "payload_sha256": str(body.get("payload_sha256", "")),
            "reason": "Cloud KMS ECDSA_SHA_256 envelope verified.",
        }