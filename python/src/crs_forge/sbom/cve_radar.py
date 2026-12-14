from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from crs_forge.sbom.cyclonedx_sbom import verify_signed_cyclonedx_sbom


def _parse_ver_tuple(version_str: str) -> tuple[int, ...]:
    cleaned = version_str.strip().lstrip("vV=<>~^ ")
    if not cleaned or cleaned == "*":
        return ()
    parts: list[int] = []
    for token in re.split(r"[.\-+]", cleaned):
        digits = re.match(r"^(\d+)", token)
        if digits:
            parts.append(int(digits.group(1)))
        else:
            break
    return tuple(parts)


def _is_version_vulnerable(installed_version: str, fixed_version: str | None) -> bool:
    inst = _parse_ver_tuple(installed_version)
    if not inst:
        # Unpinned / wildcard dependency is treated conservatively as exposed
        return True
    if not fixed_version:
        return True
    fixed = _parse_ver_tuple(fixed_version)
    if not fixed:
        return True
    max_len = max(len(inst), len(fixed))
    inst_padded = inst + (0,) * (max_len - len(inst))
    fixed_padded = fixed + (0,) * (max_len - len(fixed))
    return inst_padded < fixed_padded


def _collect_fixed_vex_cves(openvex_docs: list[dict[str, Any]] | None) -> set[str]:
    fixed_ids: set[str] = set()
    for doc in openvex_docs or []:
        vex_body = doc.get("openvex", doc)
        statements = vex_body.get("statements") if isinstance(vex_body, dict) else None
        if not isinstance(statements, list):
            continue
        for st in statements:
            if not isinstance(st, dict):
                continue
            if str(st.get("status", "")).lower() == "fixed":
                vuln = st.get("vulnerability")
                if isinstance(vuln, dict) and vuln.get("@id"):
                    fixed_ids.add(str(vuln["@id"]).strip().upper())
    return fixed_ids


def evaluate_zero_day_blast_radius(
    *,
    sbom_envelopes: list[dict[str, Any]],
    cve_id: str,
    ecosystem: str,
    package_name: str,
    fixed_version: str | None = None,
    severity: str = "CRITICAL",
    summary: str = "",
    trusted_public_keys: dict[str, str] | None = None,
    openvex_docs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluates zero-day CVE exposure across signed CycloneDX SBOMs and OpenVEX advisories."""
    target_cve = cve_id.strip().upper()
    target_eco = ecosystem.strip().lower()
    target_pkg = package_name.strip().lower()
    vex_fixed_set = _collect_fixed_vex_cves(openvex_docs)
    vex_mitigates = target_cve in vex_fixed_set

    repo_results: list[dict[str, Any]] = []
    exposed_count = 0
    mitigated_count = 0
    unaffected_count = 0

    for env in sbom_envelopes:
        sig_valid = True
        sig_reason = "signature_check_skipped"
        if trusted_public_keys is not None:
            v_res = verify_signed_cyclonedx_sbom(env, trusted_public_keys)
            sig_valid = v_res.valid
            sig_reason = v_res.reason

        bom = env.get("bom") if isinstance(env, dict) else {}
        if not isinstance(bom, dict):
            bom = {}
        meta = bom.get("metadata") if isinstance(bom.get("metadata"), dict) else {}
        comp_meta = meta.get("component") if isinstance(meta.get("component"), dict) else {}
        project_name = str(comp_meta.get("name", "unknown-project"))
        serial_number = str(bom.get("serialNumber", ""))

        matched_instances: list[dict[str, Any]] = []
        components = bom.get("components") if isinstance(bom.get("components"), list) else []
        for comp in components:
            if not isinstance(comp, dict):
                continue
            cname = str(comp.get("name", "")).strip().lower()
            cver = str(comp.get("version", "*")).strip()
            props = comp.get("properties") if isinstance(comp.get("properties"), list) else []
            prop_map = {
                str(p.get("name", "")): str(p.get("value", ""))
                for p in props
                if isinstance(p, dict)
            }
            ceco = prop_map.get("crs-forge:ecosystem", "").lower()
            manifest_path = prop_map.get("crs-forge:manifest_path", "")

            if cname == target_pkg and (not target_eco or ceco == target_eco):
                if _is_version_vulnerable(cver, fixed_version):
                    matched_instances.append(
                        {
                            "package": comp.get("name"),
                            "installed_version": cver,
                            "fixed_version": fixed_version or "latest",
                            "manifest_path": manifest_path,
                            "purl": comp.get("purl", ""),
                        }
                    )

        if not sig_valid:
            status = "UNTRUSTED_SBOM"
            exposed_count += 1
        elif not matched_instances:
            status = "UNAFFECTED"
            unaffected_count += 1
        elif vex_mitigates:
            status = "MITIGATED_BY_OPENVEX"
            mitigated_count += 1
        else:
            status = "EXPOSED"
            exposed_count += 1

        repo_results.append(
            {
                "project_id": project_name,
                "sbom_serial_number": serial_number,
                "sbom_signature_valid": sig_valid,
                "signature_status": sig_reason,
                "status": status,
                "matched_dependencies": matched_instances,
            }
        )

    return {
        "evaluated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "advisory": {
            "cve_id": target_cve,
            "ecosystem": target_eco,
            "package_name": package_name.strip(),
            "fixed_version": fixed_version,
            "severity": severity.upper(),
            "summary": summary,
        },
        "fleet_blast_radius": {
            "total_sboms_scanned": len(sbom_envelopes),
            "exposed_repositories": exposed_count,
            "mitigated_by_openvex": mitigated_count,
            "unaffected_repositories": unaffected_count,
            "action_required": exposed_count > 0,
        },
        "repositories": repo_results,
    }


def run_continuous_compliance_watchtower(
    *,
    certificates_dir: str | Path | None = None,
    audit_log_path: str | Path | None = None,
    radar_reports: list[dict[str, Any]] | None = None,
    expiry_warning_days: int = 14,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Evaluates certificate expiration windows, audit chain linkage, and active zero-day exposure."""
    check_dt = now_utc or datetime.now(timezone.utc)
    warn_cutoff = check_dt + timedelta(days=max(1, int(expiry_warning_days)))

    alerts: list[dict[str, Any]] = []
    certs_checked = 0

    if certificates_dir is not None and Path(certificates_dir).is_dir():
        for cfile in sorted(Path(certificates_dir).glob("*.json")):
            try:
                doc = json.loads(cfile.read_text(encoding="utf-8"))
                payload = doc.get("payload") or {}
                cert_id = str(payload.get("certificate_id", cfile.stem))
                exp_str = str(payload.get("expires_at_utc", ""))
                exp_dt = datetime.strptime(exp_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                certs_checked += 1
                if check_dt >= exp_dt:
                    alerts.append(
                        {
                            "severity": "CRITICAL",
                            "code": "CERT_EXPIRED",
                            "resource_id": cert_id,
                            "message": f"Compliance certificate {cert_id} expired at {exp_str}.",
                        }
                    )
                elif warn_cutoff >= exp_dt:
                    alerts.append(
                        {
                            "severity": "WARNING",
                            "code": "CERT_EXPIRING_SOON",
                            "resource_id": cert_id,
                            "message": f"Compliance certificate {cert_id} expires within {expiry_warning_days} days ({exp_str}).",
                        }
                    )
            except Exception as exc:
                alerts.append(
                    {
                        "severity": "CRITICAL",
                        "code": "CERT_CORRUPTED",
                        "resource_id": cfile.name,
                        "message": f"Failed to parse compliance certificate {cfile.name}: {exc}",
                    }
                )

    audit_intact = True
    audit_entries = 0
    if audit_log_path is not None and Path(audit_log_path).is_file():
        lines = [
            ln.strip()
            for ln in Path(audit_log_path).read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        prev_hash: str | None = None
        for idx, line in enumerate(lines, start=1):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                audit_intact = False
                alerts.append(
                    {
                        "severity": "CRITICAL",
                        "code": "AUDIT_LEDGER_CORRUPTED",
                        "resource_id": f"line:{idx}",
                        "message": f"Malformed JSONL audit record at line {idx}.",
                    }
                )
                break
            audit_entries += 1
            rec_prev = rec.get("prev_hash")
            rec_hash = rec.get("entry_hash")
            if prev_hash is not None and isinstance(rec_prev, str) and rec_prev != prev_hash:
                audit_intact = False
                alerts.append(
                    {
                        "severity": "CRITICAL",
                        "code": "AUDIT_HASH_CHAIN_BROKEN",
                        "resource_id": f"line:{idx}",
                        "message": f"Hash-chain discontinuity detected at audit entry {idx}.",
                    }
                )
                break
            if isinstance(rec_hash, str) and rec_hash:
                prev_hash = rec_hash

    for rep in radar_reports or []:
        br = rep.get("fleet_blast_radius") or {}
        adv = rep.get("advisory") or {}
        exposed = int(br.get("exposed_repositories", 0))
        if exposed > 0:
            cve = str(adv.get("cve_id", "UNKNOWN-CVE"))
            alerts.append(
                {
                    "severity": "CRITICAL",
                    "code": "ZERO_DAY_FLEET_EXPOSURE",
                    "resource_id": cve,
                    "message": f"{cve} affects {exposed} repository/repositories without OpenVEX mitigation.",
                }
            )

    has_critical = any(a["severity"] == "CRITICAL" for a in alerts)
    has_warning = any(a["severity"] == "WARNING" for a in alerts)
    status = "CRITICAL_ALERT" if has_critical else ("WARNING" if has_warning else "HEALTHY")

    return {
        "checked_at_utc": check_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "watchtower_status": status,
        "certificates_checked": certs_checked,
        "audit_chain_intact": audit_intact,
        "audit_entries_verified": audit_entries,
        "alerts_count": len(alerts),
        "alerts": alerts,
    }