from __future__ import annotations

import base64
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def normalize_ecdsa_p256_signature_to_der(raw_sig: bytes) -> bytes:
    """Normalizes either ASN.1 DER or 64-byte IEEE P1363 (r || s) ECDSA P-256 signatures to ASN.1 DER."""
    if len(raw_sig) == 64:
        r = int.from_bytes(raw_sig[:32], byteorder="big", signed=False)
        s = int.from_bytes(raw_sig[32:], byteorder="big", signed=False)
        return utils.encode_dss_signature(r, s)
    # Validate that non-64-byte payloads parse as valid DSS ASN.1 DER
    utils.decode_dss_signature(raw_sig)
    return raw_sig


@dataclass(frozen=True)
class SignerDescriptor:
    provider: str  # local_pem | aws_kms | gcp_kms | azure_keyvault | pkcs11_hsm
    key_id: str
    key_ref: str
    algorithm: str = "ECDSA-P256-SHA256"


class SignerBackend(ABC):
    """Abstract ECDSA P-256 signing interface decoupling cryptographic material from local disk."""

    @property
    @abstractmethod
    def descriptor(self) -> SignerDescriptor:
        raise NotImplementedError

    @abstractmethod
    def sign_bytes(self, message: bytes) -> bytes:
        """Signs raw message bytes with SHA-256 + ECDSA P-256 and returns canonical ASN.1 DER bytes."""
        raise NotImplementedError

    def sign_base64(self, message: bytes) -> str:
        return base64.b64encode(self.sign_bytes(message)).decode("ascii")

    @abstractmethod
    def export_public_key_pem(self) -> str:
        """Returns the corresponding ECDSA P-256 SubjectPublicKeyInfo PEM string."""
        raise NotImplementedError


class LocalPemSignerBackend(SignerBackend):
    """Local filesystem PEM ECDSA P-256 signer backend."""

    def __init__(self, *, key_id: str, private_key_path: str | Path) -> None:
        self._key_id = key_id.strip()
        self._path = Path(private_key_path)
        pem_bytes = self._path.read_bytes()
        priv = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError("Private key must be an ECDSA P-256 PEM key.")
        self._priv = priv

    @property
    def descriptor(self) -> SignerDescriptor:
        return SignerDescriptor(
            provider="local_pem",
            key_id=self._key_id,
            key_ref=str(self._path),
        )

    def sign_bytes(self, message: bytes) -> bytes:
        sig_der = self._priv.sign(message, ec.ECDSA(hashes.SHA256()))
        return normalize_ecdsa_p256_signature_to_der(sig_der)

    def export_public_key_pem(self) -> str:
        return (
            self._priv.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )


class AwsKmsSignerBackend(SignerBackend):
    """AWS KMS asymmetric ECDSA_SHA_256 (ECC_NIST_P256) signer adapter."""

    def __init__(
        self,
        *,
        key_id: str,
        kms_key_arn: str,
        kms_client: Any = None,
        region_name: str | None = None,
    ) -> None:
        self._key_id = key_id.strip()
        self._kms_key_arn = kms_key_arn.strip()
        if kms_client is not None:
            self._client = kms_client
        else:
            import boto3  # type: ignore[import-untyped]

            self._client = boto3.client("kms", region_name=region_name)

    @property
    def descriptor(self) -> SignerDescriptor:
        return SignerDescriptor(
            provider="aws_kms",
            key_id=self._key_id,
            key_ref=self._kms_key_arn,
        )

    def sign_bytes(self, message: bytes) -> bytes:
        digest = hashlib.sha256(message).digest()
        resp = self._client.sign(
            KeyId=self._kms_key_arn,
            Message=digest,
            MessageType="DIGEST",
            SigningAlgorithm="ECDSA_SHA_256",
        )
        return normalize_ecdsa_p256_signature_to_der(bytes(resp["Signature"]))

    def export_public_key_pem(self) -> str:
        resp = self._client.get_public_key(KeyId=self._kms_key_arn)
        pub = serialization.load_der_public_key(bytes(resp["PublicKey"]))
        return pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")


class GcpKmsSignerBackend(SignerBackend):
    """Google Cloud KMS EC_SIGN_P256_SHA256 signer adapter."""

    def __init__(
        self,
        *,
        key_id: str,
        crypto_key_version_name: str,
        kms_client: Any = None,
    ) -> None:
        self._key_id = key_id.strip()
        self._version_name = crypto_key_version_name.strip()
        if kms_client is not None:
            self._client = kms_client
        else:
            from google.cloud import kms  # type: ignore[import-untyped]

            self._client = kms.KeyManagementServiceClient()

    @property
    def descriptor(self) -> SignerDescriptor:
        return SignerDescriptor(
            provider="gcp_kms",
            key_id=self._key_id,
            key_ref=self._version_name,
        )

    def sign_bytes(self, message: bytes) -> bytes:
        digest = hashlib.sha256(message).digest()
        resp = self._client.asymmetric_sign(
            request={
                "name": self._version_name,
                "digest": {"sha256": digest},
            }
        )
        return normalize_ecdsa_p256_signature_to_der(bytes(resp.signature))

    def export_public_key_pem(self) -> str:
        resp = self._client.get_public_key(request={"name": self._version_name})
        return str(resp.pem)


class AzureKeyVaultSignerBackend(SignerBackend):
    """Azure Key Vault CryptographyClient ES256 (P-256 + SHA-256) signer adapter."""

    def __init__(
        self,
        *,
        key_id: str,
        key_vault_key_url: str,
        crypto_client: Any,
        public_key_pem: str = "",
    ) -> None:
        self._key_id = key_id.strip()
        self._key_url = key_vault_key_url.strip()
        self._client = crypto_client
        self._public_key_pem = public_key_pem

    @property
    def descriptor(self) -> SignerDescriptor:
        return SignerDescriptor(
            provider="azure_keyvault",
            key_id=self._key_id,
            key_ref=self._key_url,
        )

    def sign_bytes(self, message: bytes) -> bytes:
        digest = hashlib.sha256(message).digest()
        resp = self._client.sign("ES256", digest)
        # Azure Key Vault returns 64-byte IEEE P1363 (r || s); normalize to ASN.1 DER
        return normalize_ecdsa_p256_signature_to_der(bytes(resp.signature))

    def export_public_key_pem(self) -> str:
        if not self._public_key_pem:
            raise ValueError("public_key_pem was not configured on AzureKeyVaultSignerBackend.")
        return self._public_key_pem


class Pkcs11HsmSignerBackend(SignerBackend):
    """PKCS#11 Hardware Security Module (SoftHSM2 / CloudHSM / YubiHSM) signer adapter."""

    def __init__(
        self,
        *,
        key_id: str,
        slot_label: str,
        key_label: str,
        sign_digest_fn: Callable[[bytes], bytes],
        public_key_pem: str,
    ) -> None:
        self._key_id = key_id.strip()
        self._slot_label = slot_label.strip()
        self._key_label = key_label.strip()
        self._sign_digest_fn = sign_digest_fn
        self._public_key_pem = public_key_pem

    @property
    def descriptor(self) -> SignerDescriptor:
        return SignerDescriptor(
            provider="pkcs11_hsm",
            key_id=self._key_id,
            key_ref=f"pkcs11:token={self._slot_label};object={self._key_label}",
        )

    def sign_bytes(self, message: bytes) -> bytes:
        digest = hashlib.sha256(message).digest()
        raw_sig = self._sign_digest_fn(digest)
        return normalize_ecdsa_p256_signature_to_der(raw_sig)

    def export_public_key_pem(self) -> str:
        return self._public_key_pem


def create_signer_backend(
    *,
    provider: str = "local_pem",
    key_id: str,
    private_key_path: str | Path | None = None,
    key_ref: str = "",
    client: Any = None,
    public_key_pem: str = "",
    sign_digest_fn: Callable[[bytes], bytes] | None = None,
) -> SignerBackend:
    """Factory resolving a concrete SignerBackend from configuration."""
    prov = provider.strip().lower()
    if prov == "local_pem":
        if not private_key_path:
            raise ValueError("private_key_path is required when provider='local_pem'.")
        return LocalPemSignerBackend(key_id=key_id, private_key_path=private_key_path)
    if prov == "aws_kms":
        return AwsKmsSignerBackend(key_id=key_id, kms_key_arn=key_ref, kms_client=client)
    if prov == "gcp_kms":
        return GcpKmsSignerBackend(key_id=key_id, crypto_key_version_name=key_ref, kms_client=client)
    if prov == "azure_keyvault":
        if client is None:
            raise ValueError("crypto_client is required when provider='azure_keyvault'.")
        return AzureKeyVaultSignerBackend(
            key_id=key_id,
            key_vault_key_url=key_ref,
            crypto_client=client,
            public_key_pem=public_key_pem,
        )
    if prov == "pkcs11_hsm":
        if sign_digest_fn is None:
            raise ValueError("sign_digest_fn is required when provider='pkcs11_hsm'.")
        return Pkcs11HsmSignerBackend(
            key_id=key_id,
            slot_label="default",
            key_label=key_ref or key_id,
            sign_digest_fn=sign_digest_fn,
            public_key_pem=public_key_pem,
        )
    raise ValueError(f"Unsupported SignerBackend provider: {provider!r}")