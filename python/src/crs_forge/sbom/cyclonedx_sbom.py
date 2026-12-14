from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    "target",
}

_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|>|<)\s*([A-Za-z0-9_.\-+*]+))?"
)


@dataclass(frozen=True)
class SbomVerificationResult:
    valid: bool
    serial_number: str
    key_id: str
    component_count: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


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


def _extract_requirements_txt(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_LINE_RE.match(line)
        if m:
            pkg = m.group(1).strip()
            ver = (m.group(3) or "*").strip()
            items.append(("pypi", pkg, ver))
    return items


def _extract_pyproject_toml(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    in_deps = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line.startswith("dependencies") and "[" in line:
            in_deps = True
            continue
        if in_deps:
            if "]" in line:
                in_deps = False
            cleaned = line.strip(" \t,\"'[]")
            if cleaned:
                m = _REQ_LINE_RE.match(cleaned)
                if m:
                    items.append(("pypi", m.group(1).strip(), (m.group(3) or "*").strip()))
    return items


def _extract_package_json(text: str) -> list[tuple[str, str, str]]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    items: list[tuple[str, str, str]] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        block = doc.get(section)
        if isinstance(block, dict):
            for pkg, ver_spec in sorted(block.items()):
                ver_clean = str(ver_spec).lstrip("^~>=< ").strip() or "*"
                items.append(("npm", str(pkg).strip(), ver_clean))
    return items


def _extract_cargo_toml(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    in_deps = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            in_deps = sec in {"dependencies", "dev-dependencies", "build-dependencies"}
            continue
        if in_deps and "=" in line:
            name, rhs = line.split("=", 1)
            pkg = name.strip()
            rhs = rhs.strip()
            ver = "*"
            if rhs.startswith('"') or rhs.startswith("'"):
                ver = rhs.strip("\"' ")
            else:
                vm = re.search(r'version\s*=\s*["\']([^"\']+)["\']', rhs)
                if vm:
                    ver = vm.group(1).strip()
            if pkg:
                items.append(("cargo", pkg, ver or "*"))
    return items


def _extract_go_mod(text: str) -> list[tuple[str, str, str]]:
    items: list[tuple[str, str, str]] = []
    in_require = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if line == "require (":
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        target = ""
        if line.startswith("require ") and "(" not in line:
            target = line[len("require "):].strip()
        elif in_require:
            target = line
        if target:
            parts = target.split()
            if len(parts) >= 2:
                items.append(("golang", parts[0].strip(), parts[1].strip()))
    return items


def _make_purl(ecosystem: str, name: str, version: str) -> str:
    norm_name = name.lower() if ecosystem == "pypi" else name
    if ecosystem == "npm" and norm_name.startswith("@"):
        norm_name = norm_name.replace("@", "%40", 1)
    ver_suffix = f"@{version}" if version and version != "*" else ""
    return f"pkg:{ecosystem}/{norm_name}{ver_suffix}"


def generate_signed_cyclonedx_sbom(
    *,
    workspace_dir: str | Path,
    project_id: str,
    repo_full_name: str,
    key_id: str,
    private_key_path: str | Path,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Scans a workspace for dependency manifests and issues a signed CycloneDX v1.5 SBOM."""
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {root}")

    ts_iso = (now_utc or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial_number = f"urn:uuid:{uuid.uuid4()}"

    manifest_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.lower() in {
                "requirements.txt",
                "pyproject.toml",
                "package.json",
                "cargo.toml",
                "go.mod",
            }:
                manifest_files.append(Path(dirpath) / fname)

    seen_keys: set[tuple[str, str, str, str]] = set()
    components: list[dict[str, Any]] = []
    manifests_summary: list[dict[str, Any]] = []

    for mpath in sorted(manifest_files):
        rel_path = mpath.relative_to(root).as_posix()
        raw_bytes = mpath.read_bytes()
        manifest_sha = hashlib.sha256(raw_bytes).hexdigest()
        text = raw_bytes.decode("utf-8", errors="replace")
        lname = mpath.name.lower()

        if lname == "requirements.txt":
            extracted = _extract_requirements_txt(text)
        elif lname == "pyproject.toml":
            extracted = _extract_pyproject_toml(text)
        elif lname == "package.json":
            extracted = _extract_package_json(text)
        elif lname == "cargo.toml":
            extracted = _extract_cargo_toml(text)
        elif lname == "go.mod":
            extracted = _extract_go_mod(text)
        else:
            extracted = []

        manifests_summary.append(
            {
                "path": rel_path,
                "sha256": manifest_sha,
                "dependency_count": len(extracted),
            }
        )

        for ecosystem, pkg_name, version in extracted:
            dedup_key = (ecosystem, pkg_name.lower(), version, rel_path)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            purl = _make_purl(ecosystem, pkg_name, version)
            components.append(
                {
                    "type": "library",
                    "bom-ref": f"{purl}#{rel_path}",
                    "name": pkg_name,
                    "version": version,
                    "purl": purl,
                    "properties": [
                        {"name": "crs-forge:ecosystem", "value": ecosystem},
                        {"name": "crs-forge:manifest_path", "value": rel_path},
                        {"name": "crs-forge:manifest_sha256", "value": manifest_sha},
                    ],
                }
            )

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": ts_iso,
            "tools": [
                {
                    "vendor": "CRS-Forge",
                    "name": "crs-forge-sbom-generator",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": project_id.strip(),
                "purl": f"pkg:github/{repo_full_name.strip()}",
            },
            "properties": [
                {"name": "crs-forge:repo_full_name", "value": repo_full_name.strip()},
                {"name": "crs-forge:manifests_scanned", "value": str(len(manifests_summary))},
            ],
        },
        "manifests": manifests_summary,
        "components": components,
    }

    pem_bytes = Path(private_key_path).read_bytes()
    priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 PEM key.")

    canonical = _canonical_json_bytes(bom)
    bom_sha256 = hashlib.sha256(canonical).hexdigest()
    sig_der = priv_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    return {
        "bom": bom,
        "signature": {
            "algorithm": "ECDSA-P256-SHA256",
            "key_id": key_id.strip(),
            "bom_sha256": bom_sha256,
            "signature_b64": sig_b64,
        },
    }


def verify_signed_cyclonedx_sbom(
    sbom_envelope: dict[str, Any],
    trusted_public_keys: dict[str, str],
) -> SbomVerificationResult:
    """Verifies an ECDSA P-256 signed CycloneDX v1.5 SBOM envelope (fail-closed)."""
    bom = sbom_envelope.get("bom")
    sig_block = sbom_envelope.get("signature")
    if not isinstance(bom, dict) or not isinstance(sig_block, dict):
        return SbomVerificationResult(
            valid=False,
            serial_number="",
            key_id="",
            component_count=0,
            reason="Malformed SBOM envelope: missing bom or signature block.",
        )

    serial = str(bom.get("serialNumber", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))
    claimed_sha = str(sig_block.get("bom_sha256", ""))
    components = bom.get("components") if isinstance(bom.get("components"), list) else []

    if bom.get("bomFormat") != "CycloneDX" or str(bom.get("specVersion")) != "1.5":
        return SbomVerificationResult(
            valid=False,
            serial_number=serial,
            key_id=key_id,
            component_count=len(components),
            reason="Unsupported SBOM format or specVersion (expected CycloneDX 1.5).",
        )

    if key_id not in trusted_public_keys:
        return SbomVerificationResult(
            valid=False,
            serial_number=serial,
            key_id=key_id,
            component_count=len(components),
            reason=f"Untrusted or unknown SBOM signing key_id: {key_id!r}.",
        )

    canonical = _canonical_json_bytes(bom)
    actual_sha = hashlib.sha256(canonical).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        return SbomVerificationResult(
            valid=False,
            serial_number=serial,
            key_id=key_id,
            component_count=len(components),
            reason="SBOM SHA-256 digest mismatch (tampering detected).",
        )

    try:
        pub_key = _load_ecdsa_public_key(trusted_public_keys[key_id])
        pub_key.verify(base64.b64decode(sig_b64), canonical, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, Exception) as exc:
        return SbomVerificationResult(
            valid=False,
            serial_number=serial,
            key_id=key_id,
            component_count=len(components),
            reason=f"ECDSA P-256 SBOM signature verification failed: {exc}",
        )

    return SbomVerificationResult(
        valid=True,
        serial_number=serial,
        key_id=key_id,
        component_count=len(components),
        reason="CycloneDX v1.5 SBOM ECDSA P-256 signature verified.",
    )