from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_POPULAR_PYPI_PACKAGES: set[str] = {
    "requests",
    "fastapi",
    "uvicorn",
    "pydantic",
    "numpy",
    "pandas",
    "scipy",
    "torch",
    "tensorflow",
    "transformers",
    "cryptography",
    "urllib3",
    "flask",
    "django",
    "boto3",
    "sqlalchemy",
    "pytest",
    "httpx",
    "aiohttp",
    "celery",
    "redis",
    "pillow",
    "pyyaml",
    "click",
    "rich",
}

_POPULAR_NPM_PACKAGES: set[str] = {
    "react",
    "react-dom",
    "next",
    "express",
    "axios",
    "lodash",
    "zod",
    "typescript",
    "tailwindcss",
    "jsonwebtoken",
    "dotenv",
    "mongoose",
    "prisma",
    "uuid",
    "chalk",
    "commander",
    "ws",
    "cors",
    "helmet",
    "bcrypt",
}


@dataclass(frozen=True)
class SupplyChainFinding:
    ecosystem: str
    package_name: str
    version_spec: str
    rule_id: str
    severity: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SupplyChainAuditReport:
    blocked: bool
    packages_inspected: int
    total_findings: int
    severity_counts: dict[str, int]
    findings: list[SupplyChainFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "packages_inspected": self.packages_inspected,
            "total_findings": self.total_findings,
            "severity_counts": dict(self.severity_counts),
            "findings": [f.to_dict() for f in self.findings],
        }


RegistryMetadataFetcher = Callable[[str, str], dict[str, Any] | None]


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def parse_requirements_lines(content: str) -> list[tuple[str, str]]:
    """Extracts (package_name, version_spec) tuples from requirements.txt text."""
    results: list[tuple[str, str]] = []
    req_re = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(.*)$")
    for raw_ln in content.splitlines():
        line = raw_ln.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()
        m = req_re.match(line)
        if m:
            results.append((m.group(1), m.group(2).strip()))
    return results


def parse_package_json(content: str) -> list[tuple[str, str]]:
    """Extracts (package_name, version_spec) tuples from package.json JSON."""
    doc = json.loads(content)
    results: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies"):
        deps = doc.get(section)
        if isinstance(deps, dict):
            for pkg, ver in deps.items():
                results.append((str(pkg), str(ver)))
    return results


def live_pypi_metadata_fetcher(ecosystem: str, package_name: str) -> dict[str, Any] | None:
    """Queries live PyPI JSON API when network egress is explicitly enabled."""
    if ecosystem != "pypi":
        return None
    url = f"https://pypi.org/pypi/{urllib.parse.quote(package_name)}/json"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"exists": False}
        raise
    releases = doc.get("releases") or {}
    earliest_dt: datetime | None = None
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for item in files:
            ts = item.get("upload_time_iso_8601")
            if isinstance(ts, str):
                parsed_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if earliest_dt is None or parsed_dt < earliest_dt:
                    earliest_dt = parsed_dt
    age_days = (
        max(0, (datetime.now(timezone.utc) - earliest_dt).days)
        if earliest_dt is not None
        else 365
    )
    return {
        "exists": True,
        "age_days": age_days,
        "vulnerabilities": doc.get("vulnerabilities") or [],
    }


def audit_dependencies_for_slopsquatting(
    *,
    dependencies: list[tuple[str, str, str]],  # (ecosystem, package_name, version_spec)
    metadata_fetcher: RegistryMetadataFetcher | None = None,
    min_package_age_days: int = 30,
    require_pinned_versions: bool = True,
) -> SupplyChainAuditReport:
    """Blocks AI-hallucinated packages, typosquats, newborn crates, and unpinned versions."""
    findings: list[SupplyChainFinding] = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for ecosystem, pkg_name, ver_spec in dependencies:
        eco = ecosystem.strip().lower()
        norm = _normalize_pkg_name(pkg_name)
        corpus = _POPULAR_PYPI_PACKAGES if eco == "pypi" else _POPULAR_NPM_PACKAGES

        # 1. Typosquat distance check against high-value packages
        if norm not in corpus and len(norm) >= 4:
            for known in sorted(corpus):
                dist = _levenshtein_distance(norm, known)
                if 1 <= dist <= 2 and abs(len(norm) - len(known)) <= 2:
                    findings.append(
                        SupplyChainFinding(
                            ecosystem=eco,
                            package_name=pkg_name,
                            version_spec=ver_spec,
                            rule_id="SC-SLOPSQUAT-TYPOSQUAT",
                            severity="CRITICAL",
                            message=(
                                f"Package {pkg_name!r} is within edit distance {dist} of popular "
                                f"{eco} package {known!r} (high typosquat/slopsquat risk)."
                            ),
                            remediation=f"Verify intent and replace with canonical package {known!r}.",
                        )
                    )
                    break

        # 2. Pinning check
        if require_pinned_versions:
            if eco == "pypi" and not ver_spec.startswith("=="):
                findings.append(
                    SupplyChainFinding(
                        ecosystem=eco,
                        package_name=pkg_name,
                        version_spec=ver_spec or "<unpinned>",
                        rule_id="SC-UNPINNED-VERSION",
                        severity="MEDIUM",
                        message=f"Dependency {pkg_name!r} lacks an exact '==' version lock.",
                        remediation=f"Pin {pkg_name} to an exact vetted version (e.g., {pkg_name}==1.0.0).",
                    )
                )
            elif eco == "npm" and (not ver_spec or ver_spec.startswith(("^", "~", "*", ">", "<"))):
                findings.append(
                    SupplyChainFinding(
                        ecosystem=eco,
                        package_name=pkg_name,
                        version_spec=ver_spec or "<unpinned>",
                        rule_id="SC-UNPINNED-VERSION",
                        severity="MEDIUM",
                        message=f"npm dependency {pkg_name!r} uses a floating range ({ver_spec!r}).",
                        remediation="Lock exact semver versions and commit package-lock.json.",
                    )
                )

        # 3. Registry existence, age, and vulnerability check
        if metadata_fetcher is not None:
            meta = metadata_fetcher(eco, pkg_name)
            if meta is not None:
                if meta.get("exists") is False:
                    findings.append(
                        SupplyChainFinding(
                            ecosystem=eco,
                            package_name=pkg_name,
                            version_spec=ver_spec,
                            rule_id="SC-HALLUCINATED-NONEXISTENT",
                            severity="CRITICAL",
                            message=(
                                f"Package {pkg_name!r} does not exist on {eco} registry "
                                "(AI hallucination / slopsquatting target)."
                            ),
                            remediation=f"Remove hallucinated dependency {pkg_name!r} immediately.",
                        )
                    )
                else:
                    age_days = int(meta.get("age_days", min_package_age_days))
                    if age_days < min_package_age_days:
                        findings.append(
                            SupplyChainFinding(
                                ecosystem=eco,
                                package_name=pkg_name,
                                version_spec=ver_spec,
                                rule_id="SC-NEWLY-REGISTERED-PACKAGE",
                                severity="HIGH",
                                message=(
                                    f"Package {pkg_name!r} is only {age_days} days old "
                                    f"(minimum policy threshold: {min_package_age_days} days)."
                                ),
                                remediation="Require security team review before adopting newly published packages.",
                            )
                        )
                    vulns = meta.get("vulnerabilities") or []
                    if vulns:
                        findings.append(
                            SupplyChainFinding(
                                ecosystem=eco,
                                package_name=pkg_name,
                                version_spec=ver_spec,
                                rule_id="SC-KNOWN-REGISTRY-CVE",
                                severity="HIGH",
                                message=f"Registry reports {len(vulns)} known vulnerability advisory(s) for {pkg_name!r}.",
                                remediation=f"Upgrade {pkg_name!r} to a patched release.",
                            )
                        )

    for item in findings:
        if item.severity in sev_counts:
            sev_counts[item.severity] += 1

    blocked = (sev_counts["CRITICAL"] + sev_counts["HIGH"]) > 0
    return SupplyChainAuditReport(
        blocked=blocked,
        packages_inspected=len(dependencies),
        total_findings=len(findings),
        severity_counts=sev_counts,
        findings=findings,
    )