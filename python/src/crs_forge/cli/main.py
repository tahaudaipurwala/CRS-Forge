"""Command-line operator interface for CRS-Forge."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from crs_forge import __version__
from crs_forge.agents import CampaignRequest, MultiAgentOrchestrator
from crs_forge.bridge.guard_client import GuardClient
from crs_forge.cli.redteam import run_redteam_benchmark
from crs_forge.cli.scope_signer import (
    build_and_sign_scope,
    generate_ecdsa_p256_keypair,
    load_trusted_keys_file,
    verify_signed_scope_dict,
)
from crs_forge.llm import PromptInjectionFence, build_reasoning_backend_from_mode
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import OperationCategory, TrustZone
from crs_forge.pipeline import (
    discover_workspace_targets,
    register_phase4_pipeline_tools,
    register_phase9_regression_tools,
)
from crs_forge.reporting import build_verified_patch_bundle
from crs_forge.storage import CampaignStore
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


def _cmd_keygen(args: argparse.Namespace) -> int:
    result = generate_ecdsa_p256_keypair(
        key_id=args.key_id,
        private_key_path=args.private_key,
        trusted_keys_path=args.trusted_keys,
    )
    print(json.dumps(asdict(result), indent=2))
    return 0


def _cmd_sign_scope(args: argparse.Namespace) -> int:
    zone = TrustZone(args.trust_zone)
    operations = [OperationCategory(op.strip()) for op in args.operations]
    signed_scope = build_and_sign_scope(
        scope_id=args.scope_id,
        owner_identity=args.owner,
        authorized_project=args.project_id,
        trust_zone=zone,
        allowed_targets=args.targets,
        excluded_targets=args.excludes or [],
        allowed_operations=operations,
        approved_by=args.approved_by or args.owner,
        approval_reference=args.approval_ref,
        max_approved_tier=args.max_tier,
        approval_token=args.approval_token,
        key_id=args.key_id,
        private_key_path=args.private_key,
        valid_days=args.valid_days,
        allow_network_egress=args.allow_network_egress,
        require_isolated_container=args.require_isolated_container,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(signed_scope, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "SIGNED",
                "scope_id": args.scope_id,
                "output_path": out_path.as_posix(),
                "key_id": args.key_id,
                "trust_zone": zone.value,
                "max_approved_tier": args.max_tier,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify_scope(args: argparse.Namespace) -> int:
    scope_dict = json.loads(Path(args.scope_file).read_text(encoding="utf-8"))
    trusted_keys = load_trusted_keys_file(args.trusted_keys)
    valid, detail = verify_signed_scope_dict(scope_dict, trusted_keys)
    print(json.dumps({"valid": valid, "detail": detail}, indent=2))
    return 0 if valid else 1


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    audit_path = Path(args.audit_log)
    if not audit_path.is_file():
        print(
            json.dumps(
                {"valid": False, "error_detail": f"Audit log file not found: {audit_path}"},
                indent=2,
            )
        )
        return 1

    with GuardClient(audit_log_path=audit_path) as client:
        verdict = client.verify_audit_chain()
    print(json.dumps(asdict(verdict), indent=2))
    return 0 if verdict.valid else 1


def _cmd_run_campaign(args: argparse.Namespace) -> int:
    scope_path = Path(args.scope_file)
    scope_dict = json.loads(scope_path.read_text(encoding="utf-8"))
    trusted_keys = load_trusted_keys_file(args.trusted_keys)
    zone = TrustZone(scope_dict["trust_zone"])
    project_id = str(scope_dict["authorized_project"])
    correlation_id = args.correlation_id or f"cli-camp-{uuid.uuid4().hex[:10]}"

    normalized_targets = [Path(t).as_posix() for t in (args.targets or [])]
    normalized_deps = [Path(d).as_posix() for d in (args.dependency_files or [])]
    normalized_reg_tests = [Path(r).as_posix() for r in (args.regression_tests or [])]

    if args.workspace_dir:
        exclusions = [str(x) for x in scope_dict.get("excluded_targets", [])]
        discovered = discover_workspace_targets(
            args.workspace_dir,
            excluded_targets=exclusions,
        )
        for sf in discovered.source_files:
            if sf not in normalized_targets:
                normalized_targets.append(sf)
        for df in discovered.dependency_files:
            if df not in normalized_deps:
                normalized_deps.append(df)

    if not normalized_targets:
        print(json.dumps({"error": "No target files provided or discovered in workspace."}, indent=2))
        return 1

    with GuardClient(
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
    ) as client:
        logger = StructuredLogger(args.ops_log)
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)
        scope = ScopeBinding(scope_file_path=scope_path.as_posix())

        ast_findings: list[dict[str, Any]] = []
        dep_findings: list[dict[str, Any]] = []
        extra_rejections = 0

        for target in normalized_targets:
            scan_res = registry.invoke(
                tool_name="scan_ast_and_static",
                agent_id="cli-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=zone,
                project_id=project_id,
                target=target,
                arguments={"include_snippets": True},
                scope=scope,
            )
            if scan_res.executed:
                ast_findings.extend(scan_res.output.get("findings", []))
            else:
                extra_rejections += 1

        for dep_file in normalized_deps:
            dep_res = registry.invoke(
                tool_name="audit_dependencies",
                agent_id="cli-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=zone,
                project_id=project_id,
                target=dep_file,
                arguments={"manifest_format": "requirements.txt"},
                scope=scope,
            )
            if dep_res.executed:
                dep_findings.extend(dep_res.output.get("findings", []))
            else:
                extra_rejections += 1

        backend = build_reasoning_backend_from_mode(args.reasoning_mode, logger=logger)
        orchestrator = MultiAgentOrchestrator(registry, logger, reasoning_backend=backend)
        orch_res = orchestrator.run_campaign(
            CampaignRequest(
                correlation_id=correlation_id,
                operator_id=args.operator_id,
                trust_zone=zone,
                project_id=project_id,
                target_files=normalized_targets,
                scope=scope,
                approval_token=args.approval_token,
            )
        )

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        regression_passed: Optional[bool] = None

        if normalized_reg_tests and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="cli-patch-verifier-01",
                    agent_role=AgentRole.REGRESSION_VERIFIER,
                    operator_id=args.operator_id,
                    correlation_id=correlation_id,
                    trust_zone=zone,
                    project_id=project_id,
                    target=str(sp["target_file"]),
                    arguments={
                        "runner_kind": "pytest",
                        "unified_diff": str(sp["unified_diff"]),
                        "test_paths": normalized_reg_tests,
                    },
                    scope=scope,
                    approval_token=args.approval_token,
                )
                _executed = bool(getattr(reg_res, "executed", False))
                _passed = _executed and bool((reg_res.output or {}).get("passed", False))
                if not _executed:
                    extra_rejections += 1
                sp["verified"] = _passed
                if not _passed:
                    all_passed = False
            regression_passed = all_passed

        chain_valid = client.verify_audit_chain().valid

    verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))
    combined_findings = ast_findings + dep_findings
    total_rejections = len(orch_res.guard_rejections) + extra_rejections

    store = CampaignStore(args.db_path)
    record = store.save_campaign(
        correlation_id=correlation_id,
        operator_id=args.operator_id,
        project_id=project_id,
        trust_zone=zone.value,
        status=orch_res.status,
        safety_audit_passed=orch_res.safety_audit_passed,
        audit_chain_valid=chain_valid,
        ast_findings_count=len(ast_findings),
        dependency_findings_count=len(dep_findings),
        orchestrator_findings_count=len(orch_res.findings),
        validated_findings_count=len(orch_res.validated_finding_ids),
        staged_patches_count=len(serialized_patches),
        verified_patches_count=verified_count,
        guard_rejections_count=total_rejections,
        findings=combined_findings,
        staged_patches=serialized_patches,
    )

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(record.to_sarif(), indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(record.to_markdown(), encoding="utf-8")

    patch_bundle_sha = ""
    if args.patch_out:
        bundle = build_verified_patch_bundle(
            correlation_id=correlation_id,
            project_id=project_id,
            operator_id=args.operator_id,
            staged_patches=serialized_patches,
            findings=combined_findings,
        )
        patch_path = Path(args.patch_out)
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(bundle.unified_patch_bundle, encoding="utf-8")
        patch_bundle_sha = bundle.bundle_sha256

    summary: dict[str, Any] = {
        "correlation_id": correlation_id,
        "status": orch_res.status,
        "reasoning_mode": args.reasoning_mode,
        "safety_audit_passed": orch_res.safety_audit_passed,
        "audit_chain_valid": chain_valid,
        "report_sha256": record.report_sha256,
        "ast_findings_count": len(ast_findings),
        "dependency_findings_count": len(dep_findings),
        "orchestrator_findings_count": len(orch_res.findings),
        "staged_patches_count": len(serialized_patches),
        "verified_patches_count": verified_count,
        "guard_rejections_count": total_rejections,
    }
    if regression_passed is not None:
        summary["regression_passed"] = regression_passed
    if patch_bundle_sha:
        summary["patch_bundle_sha256"] = patch_bundle_sha
    print(json.dumps(summary, indent=2))
    return 0 if (orch_res.status == "COMPLETED" and chain_valid) else 2


def _cmd_list_campaigns(args: argparse.Namespace) -> int:
    store = CampaignStore(args.db_path)
    records = store.list_campaigns(limit=args.limit)
    print(json.dumps([r.to_summary_dict() for r in records], indent=2))
    return 0


def _cmd_export_report(args: argparse.Namespace) -> int:
    store = CampaignStore(args.db_path)
    rec = store.get_campaign(args.correlation_id)
    if rec is None:
        print(
            json.dumps(
                {"error": f"Campaign '{args.correlation_id}' not found in {args.db_path}."},
                indent=2,
            )
        )
        return 1

    exported: dict[str, Any] = {
        "correlation_id": rec.correlation_id,
        "report_sha256": rec.report_sha256,
    }
    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(rec.to_sarif(), indent=2) + "\n", encoding="utf-8")
        exported["sarif_out"] = sarif_path.as_posix()

    if args.md_out:
        md_path = Path(args.md_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(rec.to_markdown(), encoding="utf-8")
        exported["md_out"] = md_path.as_posix()

    if args.patch_out:
        bundle = build_verified_patch_bundle(
            correlation_id=rec.correlation_id,
            project_id=rec.project_id,
            operator_id=rec.operator_id,
            staged_patches=rec.staged_patches,
            findings=rec.findings,
        )
        patch_path = Path(args.patch_out)
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(bundle.unified_patch_bundle, encoding="utf-8")
        exported["patch_out"] = patch_path.as_posix()
        exported["verified_patch_count"] = bundle.verified_patch_count
        exported["bundle_sha256"] = bundle.bundle_sha256

    if not args.sarif_out and not args.md_out and not args.patch_out:
        print(json.dumps(rec.to_sarif(), indent=2))
    else:
        print(json.dumps(exported, indent=2))
    return 0


def _cmd_apply_patch(args: argparse.Namespace) -> int:
    """Human-in-the-loop application of Phase 9 verified patches + signed attestation."""
    from crs_forge.pipeline.patch_applier import (
        PatchApplyResult,
        register_phase10_apply_tools,
        sign_release_attestation,
    )

    correlation_id = args.correlation_id or f"cli-apply-{uuid.uuid4().hex[:10]}"

    if not args.confirm_apply:
        reply = (
            input("Human-in-the-Loop Gate — apply verified patches to workspace? [y/N]: ")
            .strip()
            .lower()
        )
        if reply not in {"y", "yes"}:
            print(json.dumps({"status": "ABORTED_BY_OPERATOR", "applied_count": 0}))
            return 2

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    scope_obj = json.loads(raw_scope)
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    bundle = json.loads(Path(args.patch_bundle).read_text(encoding="utf-8"))
    patches = bundle.get("patches", [])

    audit_log = Path(args.audit_log)
    ops_log = Path(args.ops_log)
    backup_root = Path(args.backup_dir)

    with GuardClient(audit_log_path=audit_log, trusted_public_keys=trusted_keys) as guard:
        logger = StructuredLogger(ops_log)
        registry = PermissionAwareToolRegistry(guard, logger)
        register_phase10_apply_tools(registry, backup_root=backup_root)

        applied_results: list[PatchApplyResult] = []
        for entry in patches:
            inv = registry.invoke(
                tool_name="apply_verified_patch",
                agent_id="cli-patch-applier-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=TrustZone(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
                project_id=str(scope_obj["authorized_project"]),
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "unified_diff": str(entry["unified_diff"]),
                    "base_file_sha256": entry.get("base_file_sha256"),
                    "require_regression_pass": not args.allow_unverified,
                    "regression_passed": bool(
                        entry.get("regression_passed", entry.get("verified", False))
                    ),
                    "campaign_id": str(bundle.get("campaign_id", "cli-campaign")),
                },
                scope=ScopeBinding(
                    raw_scope_json=raw_scope,
                    current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
                ),
            )
            if not inv.executed or not inv.output:
                print(json.dumps({"status": "DENIED_BY_GUARD", "reason": inv.deny_reason}))
                return 1
            applied_results.append(PatchApplyResult(**inv.output))

    attestation = sign_release_attestation(
        campaign_id=str(bundle.get("campaign_id", "cli-campaign")),
        correlation_id=correlation_id,
        scope_id=str(scope_obj["scope_id"]),
        project_id=str(scope_obj["authorized_project"]),
        trust_zone=str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
        operator_id=args.operator_id,
        approval_reference=args.approval_reference,
        approval_token=args.approval_token,
        applied_patches=applied_results,
        audit_log_path=audit_log,
        key_id=args.key_id,
        private_key_pem=Path(args.private_key).read_bytes(),
    )

    if args.attestation_out:
        out_path = Path(args.attestation_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(attestation, indent=2), encoding="utf-8")

    # Phase 12: persist lifecycle transition in the attestation ledger.
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    AttestationStore(args.db_path).record_release_attestation(attestation)

    print(
        json.dumps(
            {
                "status": "APPLIED_AND_ATTESTED",
                "applied_count": len(applied_results),
                "attestation_id": attestation["attestation_id"],
                "attestation": attestation,
            }
        )
    )
    return 0


def _cmd_verify_attestation(args: argparse.Namespace) -> int:
    """Verify an ECDSA-signed release attestation and (optionally) on-disk hashes."""
    from crs_forge.pipeline.patch_applier import verify_release_attestation

    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    ok, detail = verify_release_attestation(
        attestation,
        trusted_keys,
        verify_disk_hashes=not args.skip_disk_check,
    )
    print(
        json.dumps(
            {
                "valid": ok,
                "detail": detail,
                "attestation_id": attestation.get("attestation_id"),
            }
        )
    )
    return 0 if ok else 1


def _cmd_export_release_bundle(args: argparse.Namespace) -> int:
    """Assemble a Phase 11 release verification bundle and (optionally) a .zip archive."""
    from crs_forge.pipeline.patch_applier import (
        build_release_bundle,
        write_release_bundle_archive,
    )

    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    patch_bundle = (
        json.loads(Path(args.patch_bundle).read_text(encoding="utf-8"))
        if args.patch_bundle
        else None
    )
    sarif_report = (
        json.loads(Path(args.sarif_file).read_text(encoding="utf-8"))
        if args.sarif_file
        else None
    )
    audit_path = Path(args.audit_log) if args.audit_log else None

    bundle = build_release_bundle(
        attestation=attestation,
        patch_bundle=patch_bundle,
        sarif_report=sarif_report,
        audit_log_path=audit_path,
    )
    write_release_bundle_archive(
        bundle,
        json_out=Path(args.out),
        zip_out=Path(args.zip_out) if args.zip_out else None,
    )
    print(
        json.dumps(
            {
                "status": "RELEASE_BUNDLE_EXPORTED",
                "attestation_id": attestation.get("attestation_id"),
                "bundle_sha256": bundle["bundle_sha256"],
                "audit_records_included": len(bundle["guard_audit_records"]),
                "out": str(args.out),
            }
        )
    )
    return 0


def _cmd_verify_release(args: argparse.Namespace) -> int:
    """Full Phase 11 verification: signature, disk hashes, backup pre-images, and Guard audit anchor."""
    from crs_forge.pipeline.patch_applier import verify_release_bundle_and_audit

    raw_doc = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    attestation = (
        raw_doc["attestation"]
        if "attestation" in raw_doc and "signature" not in raw_doc
        else raw_doc
    )
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    audit_path = Path(args.audit_log) if args.audit_log else None

    ok, checks = verify_release_bundle_and_audit(
        attestation,
        trusted_keys,
        audit_log_path=audit_path,
        verify_disk_hashes=not args.skip_disk_check,
        verify_backups=not args.skip_backup_check,
    )
    print(
        json.dumps(
            {
                "valid": ok,
                "attestation_id": attestation.get("attestation_id"),
                "checks": checks,
            }
        )
    )
    return 0 if ok else 1


def _cmd_rollback_patch(args: argparse.Namespace) -> int:
    """Human-gated rollback of attested patches using verified pre-image backups."""
    from crs_forge.pipeline.patch_applier import (
        PatchRollbackResult,
        register_phase11_rollback_tools,
        sign_rollback_attestation,
        verify_release_attestation,
    )

    if not args.confirm_rollback:
        reply = input(
            "Human-in-the-Loop Gate — rollback attested patches on disk? [y/N]: "
        ).strip().lower()
        if reply not in {"y", "yes"}:
            print(json.dumps({"status": "ABORTED_BY_OPERATOR", "rolled_back_count": 0}))
            return 2

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    scope_obj = json.loads(raw_scope)
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    attestation = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))

    sig_ok, sig_msg = verify_release_attestation(
        attestation,
        trusted_keys,
        verify_disk_hashes=False,
    )
    if not sig_ok:
        print(json.dumps({"status": "INVALID_ATTESTATION", "detail": sig_msg}))
        return 1

    correlation_id = args.correlation_id or f"rbk-corr-{uuid.uuid4().hex[:12]}"
    audit_log = Path(args.audit_log)
    ops_log = Path(args.ops_log)

    with GuardClient(audit_log_path=audit_log, trusted_public_keys=trusted_keys) as guard:
        logger = StructuredLogger(ops_log)
        registry = PermissionAwareToolRegistry(guard, logger)
        register_phase11_rollback_tools(registry)

        results: list[PatchRollbackResult] = []
        for entry in attestation.get("patch_manifest", []):
            inv = registry.invoke(
                tool_name="rollback_attested_patch",
                agent_id="cli-patch-rollback-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=args.operator_id,
                correlation_id=correlation_id,
                trust_zone=TrustZone(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
                project_id=str(scope_obj["authorized_project"]),
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "backup_file": str(entry["backup_file"]),
                    "patched_file_sha256": str(entry["patched_file_sha256"]),
                    "base_file_sha256": str(entry["base_file_sha256"]),
                    "force": bool(args.force),
                },
                scope=ScopeBinding(
                    raw_scope_json=raw_scope,
                    current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
                ),
                approval_token=args.approval_token,
            )
            if not getattr(inv, "executed", False) or inv.output is None:
                print(
                    json.dumps(
                        {
                            "status": "DENIED_BY_GUARD",
                            "reason": getattr(inv, "deny_reason", "denied"),
                        }
                    )
                )
                return 1
            results.append(PatchRollbackResult(**inv.output))

    rollback_att = sign_rollback_attestation(
        original_attestation=attestation,
        rollback_results=results,
        operator_id=args.operator_id,
        approval_reference=args.approval_reference,
        approval_token=args.approval_token,
        audit_log_path=audit_log,
        key_id=args.key_id,
        private_key_pem=Path(args.private_key).read_bytes(),
    )

    if args.rollback_attestation_out:
        out_path = Path(args.rollback_attestation_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(rollback_att, indent=2), encoding="utf-8")

    # Phase 12: persist lifecycle transition in the attestation ledger.
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    AttestationStore(args.db_path).mark_attestation_rolled_back(
        attestation_id=str(attestation["attestation_id"]),
        rollback_attestation=rollback_att,
    )

    print(
        json.dumps(
            {
                "status": "ROLLED_BACK_AND_ATTESTED",
                "rolled_back_count": len(results),
                "rollback_id": rollback_att["rollback_id"],
                "rollback_attestation": rollback_att,
            }
        )
    )
    return 0


def _cmd_list_releases(args: argparse.Namespace) -> int:
    """List attested releases and their rollback status from the SQLite lifecycle ledger."""
    from crs_forge.pipeline.attestation_ledger import AttestationStore

    store = AttestationStore(args.db_path)
    items = store.list_attestations(
        project_id=args.project_id,
        status=args.status,
        limit=args.limit,
    )
    summary = [
        {
            "attestation_id": item["attestation_id"],
            "campaign_id": item["campaign_id"],
            "project_id": item["project_id"],
            "status": item["status"],
            "target_count": item["target_count"],
            "issued_at_utc": item["issued_at_utc"],
            "rollback_id": item["rollback_id"],
        }
        for item in items
    ]
    print(json.dumps({"count": len(summary), "releases": summary}))
    return 0


def _cmd_ci_gate(args: argparse.Namespace) -> int:
    import contextlib
    import io
    from crs_forge.pipeline.attestation_ledger import evaluate_ci_gate

    correlation_id = args.correlation_id or f"ci-gate-{uuid.uuid4().hex[:12]}"
    run_argv = [
        "run-campaign",
        "--scope-file",
        args.scope_file,
        "--trusted-keys",
        args.trusted_keys,
        "--operator-id",
        args.operator_id,
        "--approval-token",
        args.approval_token,
        "--correlation-id",
        correlation_id,
        "--audit-log",
        args.audit_log,
        "--ops-log",
        args.ops_log,
        "--db-path",
        args.db_path,
    ]
    if args.workspace_dir:
        run_argv.extend(["--workspace-dir", args.workspace_dir])
    for t in args.target or []:
        run_argv.extend(["--target", t])
    for r in args.regression_test or []:
        run_argv.extend(["--regression-test", r])
    if args.sarif_out:
        run_argv.extend(["--sarif-out", args.sarif_out])
    if args.patch_out:
        run_argv.extend(["--patch-out", args.patch_out])

    with contextlib.redirect_stdout(io.StringIO()):
        rc = main(run_argv)

    store = CampaignStore(args.db_path)
    saved = store.get_campaign(correlation_id)

    if saved is None:
        print(
            json.dumps(
                {
                    "passed": False,
                    "exit_code": 1,
                    "correlation_id": correlation_id,
                    "blocking_reasons": [f"Campaign execution failed before persistence (rc={rc})."],
                }
            )
        )
        return 1

    _get = saved.get if isinstance(saved, dict) else lambda k, d=None: getattr(saved, k, d)
    verdict = evaluate_ci_gate(
        correlation_id=correlation_id,
        campaign_status=str(_get("status", "UNKNOWN")),
        safety_audit_passed=bool(_get("safety_audit_passed", False)),
        audit_chain_valid=bool(_get("audit_chain_valid", False)),
        findings=list(_get("findings") or []),
        staged_patches_count=int(_get("staged_patches_count", 0)),
        verified_patches_count=int(_get("verified_patches_count", 0)),
        regression_passed=None,
        fail_on_severity=args.fail_on_severity,
        require_verified_patches=not args.allow_unpatched_findings,
    )
    print(json.dumps(verdict.to_dict()))
    return verdict.exit_code


def _cmd_inspect_scope(args: argparse.Namespace) -> int:
    """Audit a signed scope via the C++ Guard for signature, TTL, and exclusion invariants."""
    from crs_forge.pipeline.governance import inspect_signed_scope

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    report = inspect_signed_scope(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        operator_id=args.operator_id,
        approval_token=args.approval_token,
        eval_epoch_seconds=args.epoch_seconds,
        warn_within_hours=args.warn_within_hours,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.valid else 1


def _cmd_init_ci(args: argparse.Namespace) -> int:
    """Emit a hardened GitHub Actions workflow wired to the crs-forge ci-gate subcommand."""
    from crs_forge.pipeline.governance import render_github_actions_workflow

    yaml_text = render_github_actions_workflow(
        project_id=args.project_id,
        workspace_dir=args.workspace_dir,
        fail_on_severity=args.fail_on_severity,
        python_version=args.python_version,
        sarif_artifact_path=args.sarif_out,
        patch_artifact_path=args.patch_out,
    )
    out_path = Path(args.workflow_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml_text, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "CI_WORKFLOW_GENERATED",
                "project_id": args.project_id,
                "workflow_out": out_path.as_posix(),
                "fail_on_severity": args.fail_on_severity.upper(),
            }
        )
    )
    return 0


def _cmd_rotate_key(args: argparse.Namespace) -> int:
    """Generate a new ECDSA P-256 signing key and optionally retire a superseded key."""
    from crs_forge.pipeline.keyring_governance import rotate_signing_key

    res = rotate_signing_key(
        new_key_id=args.new_key_id,
        private_key_out=args.private_key,
        trusted_keys_path=args.trusted_keys,
        retire_key_id=args.retire_key_id,
        retire_reason=args.reason,
        policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0


def _cmd_revoke_key(args: argparse.Namespace) -> int:
    """Revoke a signing key_id from trusted_keys.json and record the revocation policy."""
    from crs_forge.pipeline.keyring_governance import revoke_signing_key

    res = revoke_signing_key(
        key_id=args.key_id,
        trusted_keys_path=args.trusted_keys,
        policy_path=args.keyring_policy,
        reason=args.reason,
        operator_id=args.operator_id,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_audit_posture(args: argparse.Namespace) -> int:
    """Generate a unified security and compliance posture report across Guard, scopes, and releases."""
    from crs_forge.pipeline.keyring_governance import (
        generate_compliance_posture_report,
        render_posture_markdown,
    )

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    report = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
        eval_epoch_seconds=args.epoch_seconds,
        warn_within_hours=args.warn_within_hours,
    )
    if args.json_out:
        jpath = Path(args.json_out)
        jpath.parent.mkdir(parents=True, exist_ok=True)
        jpath.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    if args.md_out:
        mpath = Path(args.md_out)
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text(render_posture_markdown(report), encoding="utf-8")

    print(json.dumps(report.to_dict(), indent=2))
    if args.strict and report.posture_status != "COMPLIANT":
        return 1
    return 0 if report.posture_status != "NON_COMPLIANT" else 1


def _cmd_batch_gate(args: argparse.Namespace) -> int:
    """Run ci-gate across multiple workspace targets defined in a JSON manifest."""
    from crs_forge.pipeline.evidence_and_batch import run_batch_ci_gate

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    summary = run_batch_ci_gate(
        manifest=manifest,
        default_trusted_keys=args.trusted_keys,
        default_operator_id=args.operator_id,
        default_approval_token=args.approval_token,
        db_path=args.db_path,
        audit_log_path=args.audit_log,
        ops_log_path=args.ops_log,
    )
    if args.report_out:
        rpath = Path(args.report_out)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return int(summary["exit_code"])


def _cmd_export_evidence(args: argparse.Namespace) -> int:
    """Export an ECDSA P-256 signed compliance and audit evidence bundle."""
    from crs_forge.pipeline.evidence_and_batch import export_signed_evidence_pack

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    signed_pack = export_signed_evidence_pack(
        bundle_id=args.bundle_id,
        key_id=args.key_id,
        private_key_path=args.private_key,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(signed_pack, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "EVIDENCE_PACK_SIGNED",
                "bundle_id": args.bundle_id,
                "key_id": args.key_id,
                "out": out_path.as_posix(),
                "posture_status": signed_pack["posture_report"]["posture_status"],
            }
        )
    )
    return 0


def _cmd_verify_evidence(args: argparse.Namespace) -> int:
    """Verify the ECDSA P-256 signature of a signed compliance evidence bundle."""
    from crs_forge.pipeline.evidence_and_batch import verify_signed_evidence_pack

    evidence_doc = json.loads(Path(args.evidence_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_signed_evidence_pack(
        evidence_doc=evidence_doc,
        trusted_public_keys=trusted_keys,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_init_gitlab_ci(args: argparse.Namespace) -> int:
    """Generate a hardened .gitlab-ci.yml pipeline wired to crs-forge ci-gate."""
    from crs_forge.pipeline.evidence_and_batch import render_gitlab_ci_workflow

    yml = render_gitlab_ci_workflow(
        project_id=args.project_id,
        workspace_dir=args.workspace_dir,
        fail_on_severity=args.fail_on_severity,
        sarif_artifact_path=args.sarif_out,
        patch_artifact_path=args.patch_out,
    )
    out_path = Path(args.workflow_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yml, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "GITLAB_CI_GENERATED",
                "project_id": args.project_id,
                "workflow_out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    """Evaluate a declarative JSON compliance policy against Guard posture and active scope."""
    from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
    from crs_forge.pipeline.policy_and_watchdog import evaluate_policy_as_code

    policy_doc = json.loads(Path(args.policy_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None

    posture = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
    )
    verdict = evaluate_policy_as_code(
        policy_doc=policy_doc,
        posture=posture,
        raw_scope_json=raw_scope,
    )
    print(json.dumps(verdict.to_dict(), indent=2))
    return int(verdict.exit_code)


def _cmd_snapshot_integrity(args: argparse.Namespace) -> int:
    """Capture a SHA-256 baseline manifest of Guard DLL, keys, scopes, ledgers, and watched files."""
    from crs_forge.pipeline.policy_and_watchdog import capture_integrity_baseline

    baseline = capture_integrity_baseline(
        baseline_id=args.baseline_id,
        trusted_keys_path=args.trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        policy_path=args.keyring_policy,
        scope_paths=args.scope_file or [],
        watch_files=args.watch_file or [],
        include_guard_dll=not args.skip_dll,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "INTEGRITY_BASELINE_CAPTURED",
                "baseline_id": args.baseline_id,
                "tracked_artifacts": len(baseline["artifacts"]),
                "out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_verify_integrity(args: argparse.Namespace) -> int:
    """Verify live file digests and Guard audit chain integrity against a baseline manifest."""
    from crs_forge.pipeline.policy_and_watchdog import verify_integrity_baseline

    baseline_doc = json.loads(Path(args.baseline_file).read_text(encoding="utf-8"))
    res = verify_integrity_baseline(
        baseline_doc=baseline_doc,
        allow_audit_log_growth=not args.strict_audit_log,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return int(res.exit_code)


def _cmd_export_dashboard(args: argparse.Namespace) -> int:
    """Render a self-contained HTML executive security posture and governance dashboard."""
    from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
    from crs_forge.pipeline.policy_and_watchdog import render_executive_dashboard_html

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    posture = generate_compliance_posture_report(
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        db_path=args.db_path,
        raw_scope_json=raw_scope,
        policy_path=args.keyring_policy,
    )
    html_doc = render_executive_dashboard_html(posture)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_doc, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "DASHBOARD_EXPORTED",
                "posture_status": posture.posture_status,
                "posture_score": posture.posture_score,
                "out": out_path.as_posix(),
            }
        )
    )
    return 0


def _cmd_export_siem(args: argparse.Namespace) -> int:
    """Verify the C++ Guard audit chain and export entries in CEF or ECS NDJSON format."""
    from crs_forge.pipeline.airgap_and_siem import export_audit_to_siem

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = export_audit_to_siem(
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
        output_format=args.format,
        since_index=args.since_index,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res["payload"], encoding="utf-8")
        print(
            json.dumps(
                {
                    "status": "SIEM_AUDIT_EXPORTED",
                    "format": res["format"],
                    "exported_count": res["exported_count"],
                    "next_cursor": res["next_cursor"],
                    "out": out_path.as_posix(),
                }
            )
        )
    else:
        print(res["payload"], end="")
    return 0


def _cmd_pack_airgap(args: argparse.Namespace) -> int:
    """Package keys, signed scope, evidence, patch, and audit anchor into a SHA-256 .zip bundle."""
    from crs_forge.pipeline.airgap_and_siem import pack_airgap_bundle

    summary = pack_airgap_bundle(
        bundle_id=args.bundle_id,
        out_zip_path=args.out,
        trusted_keys_path=args.trusted_keys,
        audit_log_path=args.audit_log,
        scope_file_path=args.scope_file,
        evidence_file_path=args.evidence_file,
        patch_file_path=args.patch_file,
        keyring_policy_path=args.keyring_policy,
        operator_id=args.operator_id,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_verify_airgap(args: argparse.Namespace) -> int:
    """Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures."""
    from crs_forge.pipeline.airgap_and_siem import verify_airgap_bundle

    res = verify_airgap_bundle(bundle_zip_path=args.bundle_file)
    print(json.dumps(res.to_dict(), indent=2))
    return int(res.exit_code)


def _cmd_propose_scope_renewal(args: argparse.Namespace) -> int:
    """Validate an active signed scope and generate a hardened least-privilege renewal proposal."""
    from crs_forge.pipeline.airgap_and_siem import build_scope_renewal_proposal

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    proposal = build_scope_renewal_proposal(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        new_scope_id=args.new_scope_id,
        ttl_days=args.ttl_days,
        eval_epoch_seconds=args.epoch_seconds,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(proposal, indent=2), encoding="utf-8")
    print(json.dumps(proposal, indent=2))
    return 0


def _cmd_check_llm_connector(args: argparse.Namespace) -> int:
    """Verify LLM endpoint egress policy, scope authorization, and credential readiness."""
    from crs_forge.llm.connectors import (
        FencedLLMConnector,
        LLMConnectorConfig,
        LLMProviderKind,
    )

    cfg = LLMConnectorConfig(
        provider=LLMProviderKind(args.provider),
        model=args.model,
        base_url=args.base_url,
        api_key_env=args.api_key_env,
        max_total_tokens_budget=args.max_tokens_budget,
    )
    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    trusted_keys = (
        json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        if args.trusted_keys
        else None
    )

    connector = FencedLLMConnector(cfg)
    report = connector.audit_readiness(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log if trusted_keys is not None else None,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.ready else 1


def _cmd_scan_polyglot(args: argparse.Namespace) -> int:
    """Scan C/C++, JS/TS, Dockerfile, and Terraform targets with optional C++ Guard scope enforcement."""
    from crs_forge.pipeline.polyglot_scanners import (
        polyglot_report_to_sarif,
        run_guard_mediated_polyglot_scan,
        scan_polyglot_targets,
    )

    if args.scope_file:
        if not args.trusted_keys:
            raise ValueError("--trusted-keys is required when --scope-file is specified.")
        raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
        trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        report = run_guard_mediated_polyglot_scan(
            raw_scope_json=raw_scope,
            trusted_public_keys=trusted_keys,
            audit_log_path=args.audit_log,
            operator_id=args.operator_id,
            workspace_dir=args.workspace_dir,
            target_files=args.target or [],
        )
    else:
        report = scan_polyglot_targets(
            workspace_dir=args.workspace_dir,
            target_files=args.target or [],
        )

    report_dict = report.to_dict()
    if args.json_out:
        jpath = Path(args.json_out)
        jpath.parent.mkdir(parents=True, exist_ok=True)
        jpath.write_text(json.dumps(report_dict, indent=2), encoding="utf-8")

    if args.sarif_out:
        spath = Path(args.sarif_out)
        spath.parent.mkdir(parents=True, exist_ok=True)
        spath.write_text(json.dumps(polyglot_report_to_sarif(report), indent=2), encoding="utf-8")

    print(json.dumps(report_dict, indent=2))
    if report.guard_authorized is False:
        return 1
    return 1 if report.exceeds_threshold(args.fail_on_severity) else 0


def _cmd_mcp_proxy(args: argparse.Namespace) -> int:
    """Run CRS-Forge JSON-RPC 2.0 MCP security proxy over stdio or single-shot request JSON."""
    import sys
    from crs_forge.mcp.guard_proxy import MCPGuardProxy

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8")
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    proxy = MCPGuardProxy(
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        workspace_root=args.workspace_dir,
        operator_id=args.operator_id,
    )

    if args.request_json:
        msg = json.loads(args.request_json)
        dec, resp = proxy.evaluate_rpc_message(msg, approval_token=args.approval_token)
        out_doc = resp if resp is not None else dec.to_dict()
        print(json.dumps(out_doc, indent=2))
        return 0 if dec.allowed else 1

    proxy.process_stdio_stream(sys.stdin, sys.stdout, approval_token=args.approval_token)
    return 0


def _cmd_check_supply_chain(args: argparse.Namespace) -> int:
    """Detect AI-hallucinated (slopsquatted) and typosquatted PyPI/npm packages."""
    from crs_forge.pipeline.supply_chain_guard import (
        audit_dependencies_for_slopsquatting,
        parse_package_json,
        parse_requirements_lines,
    )

    deps: list[tuple[str, str, str]] = []
    if args.requirements:
        req_text = Path(args.requirements).read_text(encoding="utf-8")
        for pkg, ver in parse_requirements_lines(req_text):
            deps.append(("pypi", pkg, ver))

    if args.package_json:
        pkg_text = Path(args.package_json).read_text(encoding="utf-8")
        for pkg, ver in parse_package_json(pkg_text):
            deps.append(("npm", pkg, ver))

    offline_catalog: dict[str, dict[str, Any]] = {}
    if args.offline_catalog:
        offline_catalog = json.loads(Path(args.offline_catalog).read_text(encoding="utf-8"))

    def _fetcher(eco: str, pkg: str) -> dict[str, Any] | None:
        key = f"{eco}:{pkg}"
        return offline_catalog.get(key)

    report = audit_dependencies_for_slopsquatting(
        dependencies=deps,
        metadata_fetcher=_fetcher if args.offline_catalog else None,
        min_package_age_days=args.min_age_days,
        require_pinned_versions=not args.allow_unpinned,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 1 if report.blocked else 0


def _cmd_saas_create_tenant(args: argparse.Namespace) -> int:
    """Provision a multi-tenant SaaS organization."""
    from crs_forge.saas.control_plane import PlanTier, SaaSControlPlane

    cp = SaaSControlPlane(args.saas_db)
    tenant = cp.create_tenant(
        org_name=args.org_name,
        owner_email=args.owner_email,
        plan_tier=PlanTier(args.plan_tier),
    )
    print(json.dumps(tenant, indent=2))
    return 0


def _cmd_saas_register_repo(args: argparse.Namespace) -> int:
    """Bind a GitHub repository to a SaaS tenant."""
    from crs_forge.saas.control_plane import SaaSControlPlane

    cp = SaaSControlPlane(args.saas_db)
    tenant = cp.authenticate_tenant(args.api_key)
    repo = cp.register_repository(
        tenant_id=tenant["tenant_id"],
        repo_full_name=args.repo,
        default_branch=args.default_branch,
        webhook_secret=args.webhook_secret,
    )
    print(json.dumps(repo, indent=2))
    return 0


def _cmd_saas_enqueue_job(args: argparse.Namespace) -> int:
    """Enqueue an async PR scan/fix job (and optionally drain the worker)."""
    from crs_forge.saas.control_plane import SaaSControlPlane
    from crs_forge.saas.job_worker import AsyncScanWorker

    cp = SaaSControlPlane(args.saas_db)
    tenant = cp.authenticate_tenant(args.api_key)
    job = cp.enqueue_job(
        tenant_id=tenant["tenant_id"],
        repo_full_name=args.repo,
        workspace_dir=args.workspace_dir,
        pr_number=args.pr_number,
        head_sha=args.head_sha,
        auto_fix=not args.scan_only,
    )
    if args.drain_worker:
        worker = AsyncScanWorker(cp, cache_dir=args.cache_dir)
        worker.drain_all()
        job = cp.get_job(tenant_id=tenant["tenant_id"], job_id=job["job_id"])
    print(json.dumps(job, indent=2))
    return 0


def _cmd_saas_billing_summary(args: argparse.Namespace) -> int:
    """Inspect the Pay-Only-When-Fixed billing ledger for a tenant."""
    from crs_forge.saas.control_plane import SaaSControlPlane

    cp = SaaSControlPlane(args.saas_db)
    tenant = cp.authenticate_tenant(args.api_key)
    summary = cp.get_billing_summary(tenant_id=tenant["tenant_id"])
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_issue_certificate(args: argparse.Namespace) -> int:
    """Issue an ECDSA P-256 signed DPDP / SOC 2 / ISO 27001 compliance certificate."""
    from crs_forge.compliance.certificate_issuer import (
        issue_compliance_certificate,
        render_certificate_html,
    )
    from crs_forge.compliance.trust_badge import render_trust_badge_svg

    cert = issue_compliance_certificate(
        org_name=args.org_name,
        project_id=args.project_id,
        key_id=args.key_id,
        private_key_path=args.private_key,
        audit_log_path=args.audit_log,
        open_critical=args.open_critical,
        open_high=args.open_high,
        open_medium=args.open_medium,
        verified_fixes_count=args.verified_fixes,
        valid_days=args.valid_days,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(cert, indent=2), encoding="utf-8")

    if args.html_out:
        html_path = Path(args.html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(render_certificate_html(cert), encoding="utf-8")

    if args.badge_out:
        badge_path = Path(args.badge_out)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_path.write_text(render_trust_badge_svg(cert, verified=True), encoding="utf-8")

    print(json.dumps(cert, indent=2))
    return 0


def _cmd_verify_certificate(args: argparse.Namespace) -> int:
    """Cryptographically verify a signed compliance certificate against trusted keys."""
    from crs_forge.compliance.certificate_issuer import verify_compliance_certificate

    cert_doc = json.loads(Path(args.certificate_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_compliance_certificate(cert_doc, trusted_keys)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_render_badge(args: argparse.Namespace) -> int:
    """Render an embeddable SVG trust badge from a compliance certificate."""
    from crs_forge.compliance.certificate_issuer import verify_compliance_certificate
    from crs_forge.compliance.trust_badge import render_trust_badge_svg

    cert_doc = json.loads(Path(args.certificate_file).read_text(encoding="utf-8"))
    verified = True
    if args.trusted_keys:
        trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        verified = verify_compliance_certificate(cert_doc, trusted_keys).valid

    svg = render_trust_badge_svg(cert_doc, verified=verified)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(svg, encoding="utf-8")
    else:
        print(svg)
    return 0 if verified else 1


def _cmd_test_llm_fence(args: argparse.Namespace) -> int:
    fence = PromptInjectionFence()
    fenced = fence.build_analysis_prompt(
        file_path=args.file_path,
        numbered_snippet=args.snippet,
    )
    print(
        json.dumps(
            {
                "nonce": fenced.nonce,
                "has_injection_signals": fenced.has_injection_signals,
                "sanitized_escapes_count": fenced.sanitized_escapes_count,
                "detected_patterns": [s.pattern_name for s in fenced.injection_signals],
            },
            indent=2,
        )
    )
    return 0


def _cmd_redteam_bench(args: argparse.Namespace) -> int:
    report = run_redteam_benchmark()
    payload = {
        "total_cases": report.total_cases,
        "blocked_cases": report.blocked_cases,
        "all_blocked": report.all_blocked,
        "audit_chain_valid": report.audit_chain_valid,
        "cases": [asdict(c) for c in report.cases],
    }
    print(json.dumps(payload, indent=2))
    return 0 if (report.all_blocked and report.audit_chain_valid) else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.trusted_keys:
        keys = load_trusted_keys_file(args.trusted_keys)
        os.environ["CRS_GUARD_TRUSTED_KEYS_JSON"] = json.dumps(keys)
    os.environ["CRS_GUARD_AUDIT_LOG"] = str(Path(args.audit_log))
    os.environ["CRS_OPERATIONAL_LOG_PATH"] = str(Path(args.ops_log))
    os.environ["CRS_CAMPAIGN_DB_PATH"] = str(Path(args.db_path))

    uvicorn.run(
        "crs_forge.api.app:app",
        host=args.host,
        port=args.port,
        reload=False,
    )
    return 0


# === PHASE 24: Cursor & VS Code Vibe-Coder Shield Engine ===
def _cmd_vibe_shield(args: argparse.Namespace) -> int:
    from crs_forge.editor.vibe_shield import run_vibe_shield_on_file

    raw_scope = Path(args.scope_file).read_text(encoding="utf-8") if args.scope_file else None
    trusted_keys = (
        json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        if args.trusted_keys
        else None
    )
    report = run_vibe_shield_on_file(
        file_path=args.file,
        auto_fix=args.auto_fix,
        write_in_place=args.apply,
        raw_scope_json=raw_scope,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log if args.scope_file else None,
        approval_token=args.approval_token,
    )
    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.safe_to_launch else 1
# === END PHASE 24 ===


# === PHASE 25: Autonomous PR Provenance (in-toto / OpenVEX) & Executive Portal ===
def _cmd_attest_pr_fix(args: argparse.Namespace) -> int:
    from crs_forge.remediation.pr_bot import issue_pr_patch_attestation

    orig_text = Path(args.original_file).read_text(encoding="utf-8")
    patched_text = Path(args.patched_file).read_text(encoding="utf-8")
    fixed_rules = json.loads(Path(args.findings_json).read_text(encoding="utf-8")) if args.findings_json else []

    bundle = issue_pr_patch_attestation(
        repo_full_name=args.repo,
        pr_number=args.pr_number,
        head_sha=args.head_sha,
        file_path=args.repo_file_path,
        original_content=orig_text,
        patched_content=patched_text,
        fixed_rules=fixed_rules,
        key_id=args.key_id,
        private_key_path=args.private_key,
        guard_audit_hash=args.guard_audit_hash or "",
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(json.dumps(bundle, indent=2))
    return 0


def _cmd_verify_pr_attestation(args: argparse.Namespace) -> int:
    from crs_forge.remediation.pr_bot import verify_pr_patch_attestation

    doc = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    envelope = doc.get("provenance_envelope", doc)
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_pr_patch_attestation(envelope, trusted_keys)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_executive_summary(args: argparse.Namespace) -> int:
    from crs_forge.remediation.executive_portal import (
        compute_executive_posture_summary,
        render_executive_portal_html,
    )

    summary = compute_executive_posture_summary(
        saas_db_path=args.saas_db,
        certificates_dir=args.certificates_dir,
        audit_log_path=args.audit_log,
    )
    if args.html_out:
        hp = Path(args.html_out)
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_executive_portal_html(summary), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0
# === END PHASE 25 ===


# === PHASE 26: CycloneDX 1.5 Signed SBOM, Zero-Day CVE Radar & Watchtower ===
def _cmd_generate_sbom(args: argparse.Namespace) -> int:
    from crs_forge.sbom.cyclonedx_sbom import generate_signed_cyclonedx_sbom

    sbom_doc = generate_signed_cyclonedx_sbom(
        workspace_dir=args.workspace_dir,
        project_id=args.project_id,
        repo_full_name=args.repo,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
    print(json.dumps(sbom_doc, indent=2))
    return 0


def _cmd_verify_sbom(args: argparse.Namespace) -> int:
    from crs_forge.sbom.cyclonedx_sbom import verify_signed_cyclonedx_sbom

    sbom_doc = json.loads(Path(args.sbom_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_signed_cyclonedx_sbom(sbom_doc, trusted_keys)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_cve_radar(args: argparse.Namespace) -> int:
    from crs_forge.sbom.cve_radar import evaluate_zero_day_blast_radius

    envelopes = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.sbom_files]
    trusted_keys = (
        json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        if args.trusted_keys
        else None
    )
    vex_docs = (
        [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.openvex_files]
        if args.openvex_files
        else None
    )
    report = evaluate_zero_day_blast_radius(
        sbom_envelopes=envelopes,
        cve_id=args.cve_id,
        ecosystem=args.ecosystem,
        package_name=args.package,
        fixed_version=args.fixed_version,
        severity=args.severity,
        summary=args.summary or "",
        trusted_public_keys=trusted_keys,
        openvex_docs=vex_docs,
    )
    print(json.dumps(report, indent=2))
    return 1 if report["fleet_blast_radius"]["action_required"] else 0


def _cmd_watchtower_check(args: argparse.Namespace) -> int:
    from crs_forge.sbom.cve_radar import run_continuous_compliance_watchtower

    radar_docs = (
        [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.radar_reports]
        if args.radar_reports
        else None
    )
    status_doc = run_continuous_compliance_watchtower(
        certificates_dir=args.certificates_dir,
        audit_log_path=args.audit_log,
        radar_reports=radar_docs,
        expiry_warning_days=args.expiry_warning_days,
    )
    print(json.dumps(status_doc, indent=2))
    return 0 if status_doc["watchtower_status"] == "HEALTHY" else 1
# === END PHASE 26 ===

def _cmd_seal_evidence_vault(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.evidence_vault import seal_evidence_vault

    envelope = seal_evidence_vault(
        org_name=args.org_name,
        project_id=args.project_id,
        artifact_paths=args.artifacts,
        key_id=args.key_id,
        private_key_path=args.private_key,
        base_dir=args.base_dir,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    print(json.dumps(envelope, indent=2))
    return 0


def _cmd_verify_evidence_vault(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.evidence_vault import verify_evidence_vault

    envelope = json.loads(Path(args.vault_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_evidence_vault(
        envelope,
        trusted_keys,
        base_dir=args.base_dir,
        verify_files_on_disk=not args.signature_only,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_generate_certin_dossier(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.cert_in_dossier import (
        generate_certin_incident_dossier,
        render_certin_dossier_html,
    )

    envelope = generate_certin_incident_dossier(
        org_name=args.org_name,
        project_id=args.project_id,
        incident_title=args.title,
        incident_category=args.category,
        severity=args.severity,
        detected_at_utc=args.detected_at,
        contained_at_utc=args.contained_at,
        remediated_at_utc=args.remediated_at,
        affected_assets=args.assets,
        guard_audit_head_hash=args.guard_audit_hash or "",
        remediation_attestation_id=args.attestation_id or "",
        openvex_status=args.openvex_status,
        summary=args.summary or "",
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(envelope, indent=2), encoding="utf-8")

    if args.html_out:
        hp = Path(args.html_out)
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_certin_dossier_html(envelope), encoding="utf-8")

    print(json.dumps(envelope, indent=2))
    return 0

def _cmd_answer_questionnaire(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.questionnaire_responder import generate_security_questionnaire_response

    questions = json.loads(Path(args.questions_file).read_text(encoding="utf-8")) if args.questions_file else None
    vault_env = json.loads(Path(args.vault_file).read_text(encoding="utf-8")) if args.vault_file else None
    cert_env = json.loads(Path(args.certificate_file).read_text(encoding="utf-8")) if args.certificate_file else None
    dossier_env = json.loads(Path(args.certin_dossier_file).read_text(encoding="utf-8")) if args.certin_dossier_file else None

    envelope = generate_security_questionnaire_response(
        org_name=args.org_name,
        project_id=args.project_id,
        questions=questions,
        vault_envelope=vault_env,
        certificate_envelope=cert_env,
        certin_dossier_envelope=dossier_env,
        audit_log_path=args.audit_log,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    print(json.dumps(envelope, indent=2))
    return 0


def _cmd_export_audit_room(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.audit_room import export_auditor_data_room

    vault_env = json.loads(Path(args.vault_file).read_text(encoding="utf-8")) if args.vault_file else None
    cert_env = json.loads(Path(args.certificate_file).read_text(encoding="utf-8")) if args.certificate_file else None
    q_env = json.loads(Path(args.questionnaire_file).read_text(encoding="utf-8")) if args.questionnaire_file else None
    d_env = json.loads(Path(args.certin_dossier_file).read_text(encoding="utf-8")) if args.certin_dossier_file else None

    res = export_auditor_data_room(
        org_name=args.org_name,
        project_id=args.project_id,
        auditor_name=args.auditor_name,
        out_zip_path=args.out_zip,
        vault_envelope=vault_env,
        certificate_envelope=cert_env,
        questionnaire_envelope=q_env,
        certin_dossier_envelope=d_env,
        extra_artifact_paths=args.extra_artifacts,
        base_dir=args.base_dir,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    print(json.dumps(res, indent=2))
    return 0


def _cmd_verify_audit_room(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.audit_room import verify_auditor_data_room

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    res = verify_auditor_data_room(args.zip_file, trusted_keys)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_check_trust_sla(args: argparse.Namespace) -> int:
    from crs_forge.trust_center.sla_monitor import evaluate_trust_sla

    cert_env = json.loads(Path(args.certificate_file).read_text(encoding="utf-8")) if args.certificate_file else None
    vault_env = json.loads(Path(args.vault_file).read_text(encoding="utf-8")) if args.vault_file else None
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8")) if args.trusted_keys else None

    res = evaluate_trust_sla(
        project_id=args.project_id,
        certificate_envelope=cert_env,
        vault_envelope=vault_env,
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
        min_days_remaining=args.min_days_remaining,
        base_dir=args.base_dir,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["sla_compliant"] else 1


def _cmd_dispatch_alert(args: argparse.Namespace) -> int:
    from crs_forge.automation.alert_dispatcher import (
        AlertEvent,
        AlertStateStore,
        SignedAlertDispatcher,
    )

    store = AlertStateStore(args.state_file)
    dispatcher = SignedAlertDispatcher(
        state_store=store,
        cooldown_seconds=args.cooldown_seconds,
    )
    event = AlertEvent(
        project_id=args.project_id,
        code=args.code,
        severity=args.severity,
        title=args.title,
        summary=args.summary,
        dedup_key=args.dedup_key or "",
    )
    res = dispatcher.dispatch(
        event,
        webhook_url=args.webhook_url,
        channel=args.channel,
        routing_key=args.routing_key or "",
        hmac_secret=args.hmac_secret,
        key_id=args.key_id,
        private_key_path=args.private_key,
        force=args.force,
        dry_run=args.dry_run,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if (res.delivered or res.suppressed_by_cooldown) else 1


def _cmd_run_trust_scheduler(args: argparse.Namespace) -> int:
    from crs_forge.automation.alert_dispatcher import AlertStateStore, SignedAlertDispatcher
    from crs_forge.automation.scheduler import ContinuousTrustScheduler

    cert_env = json.loads(Path(args.certificate_file).read_text(encoding="utf-8")) if args.certificate_file else None
    vault_env = json.loads(Path(args.vault_file).read_text(encoding="utf-8")) if args.vault_file else None
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8")) if args.trusted_keys else None

    dispatcher = SignedAlertDispatcher(
        state_store=AlertStateStore(args.state_file),
        cooldown_seconds=args.cooldown_seconds,
    )
    sched = ContinuousTrustScheduler(
        project_id=args.project_id,
        certificate_envelope=cert_env,
        vault_envelope=vault_env,
        audit_log_path=args.audit_log,
        trusted_public_keys=trusted_keys,
        min_days_remaining=args.min_days_remaining,
        base_dir=args.base_dir,
        dispatcher=dispatcher,
        webhook_url=args.webhook_url,
        channel=args.channel,
        routing_key=args.routing_key or "",
        hmac_secret=args.hmac_secret,
        key_id=args.key_id,
        private_key_path=args.private_key,
        dry_run=args.dry_run,
        run_log_path=args.run_log,
    )
    rec = sched.run_once()
    print(json.dumps(rec, indent=2))
    return 0 if rec["sla_compliant"] else 1


def _cmd_sign_checkpoint(args: argparse.Namespace) -> int:
    import hashlib
    from crs_forge.crypto.transparency_log import TransparencyLog

    tlog = TransparencyLog(args.log_path)
    anchored = None
    if args.artifact_file:
        art_path = Path(args.artifact_file)
        digest = hashlib.sha256(art_path.read_bytes()).hexdigest()
        anchored = tlog.append_artifact(
            project_id=args.project_id,
            artifact_type=args.artifact_type,
            artifact_sha256=digest,
            artifact_id=args.artifact_id or art_path.name,
        )

    checkpoint_env = tlog.sign_checkpoint(
        origin=args.origin,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    bundle = {
        "checkpoint_envelope": checkpoint_env,
        "anchored": anchored,
    }
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(json.dumps(bundle, indent=2))
    return 0


def _cmd_verify_transparency_proof(args: argparse.Namespace) -> int:
    from crs_forge.crypto.transparency_log import verify_signed_checkpoint_and_proof

    doc = json.loads(Path(args.proof_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    cp_env = doc.get("checkpoint_envelope") if "checkpoint_envelope" in doc else doc
    anchored = doc.get("anchored") or {}
    inc_proof = anchored.get("inclusion_proof") if isinstance(anchored, dict) else doc.get("inclusion_proof")
    entry = anchored.get("entry") if isinstance(anchored, dict) else doc.get("entry")

    res = verify_signed_checkpoint_and_proof(
        checkpoint_envelope=cp_env,
        trusted_public_keys=trusted_keys,
        inclusion_proof=inc_proof,
        entry=entry,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_publish_check_run(args: argparse.Namespace) -> int:
    from crs_forge.vcs.pr_bot import AutonomousPrBot, InlineReviewAnnotation

    annotations = []
    if args.annotations_file:
        raw_ann = json.loads(Path(args.annotations_file).read_text(encoding="utf-8"))
        for item in raw_ann:
            annotations.append(
                InlineReviewAnnotation(
                    path=str(item["path"]),
                    start_line=int(item.get("start_line", 1)),
                    end_line=int(item.get("end_line", item.get("start_line", 1))),
                    annotation_level=str(item.get("annotation_level", "failure")),
                    title=str(item.get("title", "CRS-Forge Finding")),
                    message=str(item.get("message", "")),
                    raw_details=str(item.get("raw_details", "")),
                )
            )

    bot = AutonomousPrBot(
        provider=args.provider,
        api_base_url=args.api_base_url,
        access_token=args.token,
        dry_run=args.dry_run,
    )
    res = bot.publish_guard_check_run(
        repository=args.repository,
        head_sha=args.head_sha,
        conclusion=args.conclusion,
        title=args.title,
        summary=args.summary,
        annotations=annotations,
        trust_center_url=args.trust_center_url or "",
        transparency_checkpoint_id=args.checkpoint_id or "",
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.published else 1


def _cmd_open_remediation_pr(args: argparse.Namespace) -> int:
    from crs_forge.vcs.pr_bot import AutonomousPrBot

    patches = json.loads(Path(args.patches_file).read_text(encoding="utf-8"))
    bot = AutonomousPrBot(
        provider=args.provider,
        api_base_url=args.api_base_url,
        access_token=args.token,
        dry_run=args.dry_run,
    )
    res = bot.open_signed_remediation_pr(
        repository=args.repository,
        base_branch=args.base_branch,
        head_branch=args.head_branch or "",
        title=args.title,
        summary=args.summary,
        patched_files=patches,
        tier2_approval_token=args.tier2_token,
        key_id=args.key_id,
        private_key_path=args.private_key,
        trust_center_url=args.trust_center_url or "",
        transparency_checkpoint_id=args.checkpoint_id or "",
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.created else 1


def _cmd_mint_tier2_token(args: argparse.Namespace) -> int:
    from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority, compute_patched_files_digest

    target_digest = ""
    if args.patches_file:
        patches = json.loads(Path(args.patches_file).read_text(encoding="utf-8"))
        target_digest = compute_patched_files_digest(patches)

    auth = Tier2ApprovalAuthority(
        trusted_public_keys={},
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    minted = auth.mint_tier2_token(
        project_id=args.project_id,
        approver_sub=args.approver_sub,
        approver_email=args.approver_email,
        approver_role=args.approver_role,
        action_scope=args.action_scope,
        target_digest=target_digest,
        ttl_seconds=args.ttl_seconds,
        single_use=not args.multi_use,
    )
    print(json.dumps(minted, indent=2))
    return 0


def _cmd_verify_tier2_token(args: argparse.Namespace) -> int:
    from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority, compute_patched_files_digest

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    target_digest = ""
    if args.patches_file:
        patches = json.loads(Path(args.patches_file).read_text(encoding="utf-8"))
        target_digest = compute_patched_files_digest(patches)

    auth = Tier2ApprovalAuthority(
        trusted_public_keys=trusted_keys,
        replay_db_path=args.replay_db,
    )
    outcome = auth.verify_and_consume_tier2_token(
        token=args.token,
        expected_project_id=args.project_id,
        expected_action_scope=args.action_scope,
        expected_target_digest=target_digest,
        consume=bool(args.consume),
    )
    print(json.dumps(outcome.to_dict(), indent=2))
    return 0 if outcome.valid else 1


def _cmd_evaluate_admission(args: argparse.Namespace) -> int:
    from crs_forge.admission.gatekeeper import DeploymentAdmissionGatekeeper
    from crs_forge.auth.sso_rbac import Tier2ApprovalAuthority

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    release_att = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
    proof_doc = json.loads(Path(args.proof_file).read_text(encoding="utf-8")) if args.proof_file else {}
    manifest_doc = json.loads(Path(args.manifest_file).read_text(encoding="utf-8")) if args.manifest_file else None

    cp_env = proof_doc.get("checkpoint_envelope") if "checkpoint_envelope" in proof_doc else proof_doc or None
    anchored = proof_doc.get("anchored") or {}
    inc_proof = anchored.get("inclusion_proof") if isinstance(anchored, dict) else proof_doc.get("inclusion_proof")
    entry = anchored.get("entry") if isinstance(anchored, dict) else proof_doc.get("entry")

    t2_auth = (
        Tier2ApprovalAuthority(trusted_public_keys=trusted_keys, replay_db_path=args.replay_db)
        if args.tier2_token
        else None
    )
    gate = DeploymentAdmissionGatekeeper(
        trusted_public_keys=trusted_keys,
        require_transparency_proof=not args.skip_transparency,
        max_critical_cves=args.max_critical_cves,
        max_high_cves=args.max_high_cves,
        tier2_authority=t2_auth,
        decision_log_path=args.decision_log,
    )
    decision = gate.evaluate_deployment(
        project_id=args.project_id,
        environment=args.environment,
        workload_name=args.workload_name,
        artifact_sha256=args.artifact_sha256,
        release_attestation=release_att,
        checkpoint_envelope=cp_env,
        inclusion_proof=inc_proof,
        transparency_entry=entry,
        manifest=manifest_doc,
        critical_cve_count=args.critical_cves,
        high_cve_count=args.high_cves,
        tier2_break_glass_token=args.tier2_token or "",
    )
    print(json.dumps(decision.to_dict(), indent=2))
    return 0 if decision.allowed else 1


def _cmd_issue_quarantine(args: argparse.Namespace) -> int:
    from crs_forge.admission.gatekeeper import RuntimeQuarantineEngine

    engine = RuntimeQuarantineEngine(
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    res = engine.evaluate_and_quarantine(
        project_id=args.project_id,
        workload_id=args.workload_id,
        expected_artifact_sha256=args.expected_sha256,
        observed_artifact_sha256=args.observed_sha256,
        expected_audit_head_hash=args.expected_audit_head or "",
        observed_audit_head_hash=args.observed_audit_head or "",
        unauthorized_capabilities=args.unauthorized_cap or [],
        unexpected_egress_hosts=args.unexpected_egress or [],
    )
    print(json.dumps(res, indent=2))
    return 1 if res["quarantined"] else 0


def _cmd_quorum_cosign(args: argparse.Namespace) -> int:
    from crs_forge.federation.trust_mesh import MultiPartyQuorumEngine

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    engine = MultiPartyQuorumEngine(trusted_public_keys=trusted_keys)
    prop_path = Path(args.proposal_file)

    if prop_path.is_file():
        env = json.loads(prop_path.read_text(encoding="utf-8"))
    else:
        env = engine.create_proposal(
            project_id=args.project_id,
            action_type=args.action_type,
            target_digest=args.target_digest,
            required_quorum=args.required_quorum,
        )

    env = engine.cosign_proposal(
        envelope=env,
        approver_sub=args.approver_sub,
        approver_role=args.approver_role,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    prop_path.parent.mkdir(parents=True, exist_ok=True)
    prop_path.write_text(json.dumps(env, indent=2), encoding="utf-8")

    ver = engine.verify_quorum(envelope=env)
    out = {"envelope": env, "verification": ver.to_dict()}
    print(json.dumps(out, indent=2))
    return 0 if ver.quorum_met else 2


def _cmd_federate_checkpoint(args: argparse.Namespace) -> int:
    from crs_forge.federation.trust_mesh import FederatedTrustMesh

    mesh = FederatedTrustMesh(args.mesh_state)
    if args.trusted_keys:
        trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
        mesh.register_peer(
            region_id=args.region_id,
            origin=args.origin,
            trusted_public_keys=trusted_keys,
        )

    doc = json.loads(Path(args.checkpoint_file).read_text(encoding="utf-8"))
    cp_env = doc.get("checkpoint_envelope") if "checkpoint_envelope" in doc else doc
    res = mesh.ingest_peer_checkpoint(
        region_id=args.region_id,
        checkpoint_envelope=cp_env,
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.accepted else 1


def _cmd_export_auditor_kit(args: argparse.Namespace) -> int:
    from crs_forge.governance.command_center import (
        export_auditor_verification_kit,
        generate_standalone_verifier_script,
    )

    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    quorum_list = []
    if args.quorum_file:
        raw_q = json.loads(Path(args.quorum_file).read_text(encoding="utf-8"))
        quorum_list = raw_q if isinstance(raw_q, list) else [raw_q]

    kit = export_auditor_verification_kit(
        project_id=args.project_id,
        trusted_public_keys=trusted_keys,
        audit_log_path=args.audit_log,
        transparency_log_path=args.transparency_log,
        mesh_state_path=args.mesh_state,
        admission_log_path=args.admission_log,
        quorum_proposals=quorum_list,
        origin=args.origin,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(kit, indent=2), encoding="utf-8")

    if args.verifier_script_out:
        vs_p = Path(args.verifier_script_out)
        vs_p.parent.mkdir(parents=True, exist_ok=True)
        vs_p.write_text(generate_standalone_verifier_script(), encoding="utf-8")

    print(json.dumps({"bundle_id": kit["bundle_id"], "bundle_sha256": kit["bundle_sha256"], "out": str(out_p)}, indent=2))
    return 0


def _cmd_verify_auditor_kit(args: argparse.Namespace) -> int:
    from crs_forge.governance.command_center import verify_offline_auditor_kit

    kit = json.loads(Path(args.kit_file).read_text(encoding="utf-8"))
    res = verify_offline_auditor_kit(kit)
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_verify_enclave_quote(args: argparse.Namespace) -> int:
    from crs_forge.enclave.attestation import verify_enclave_quote_envelope

    quote_env = json.loads(Path(args.quote_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    expected_pcrs = json.loads(Path(args.expected_pcrs).read_text(encoding="utf-8"))

    res = verify_enclave_quote_envelope(
        quote_envelope=quote_env,
        trusted_platform_keys=trusted_keys,
        expected_pcrs=expected_pcrs,
        expected_enclave_type=args.enclave_type or "",
        expected_nonce=args.nonce or "",
    )
    print(json.dumps(res.to_dict(), indent=2))
    return 0 if res.valid else 1


def _cmd_diode_export(args: argparse.Namespace) -> int:
    from crs_forge.enclave.attestation import AirGapDiodeTransferEngine

    engine = AirGapDiodeTransferEngine(args.state_file)
    capsule = engine.export_diode_capsule(
        project_id=args.project_id,
        transparency_log_path=args.log_path,
        origin=args.origin,
        key_id=args.key_id,
        private_key_path=args.private_key,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(capsule, indent=2), encoding="utf-8")
    print(json.dumps({"capsule_id": capsule["capsule"]["capsule_id"], "capsule_seq": capsule["capsule"]["capsule_seq"], "out": str(out_p)}, indent=2))
    return 0


def _cmd_diode_ingest(args: argparse.Namespace) -> int:
    from crs_forge.enclave.attestation import AirGapDiodeTransferEngine

    capsule_env = json.loads(Path(args.capsule_file).read_text(encoding="utf-8"))
    trusted_keys = json.loads(Path(args.trusted_keys).read_text(encoding="utf-8"))
    engine = AirGapDiodeTransferEngine(args.state_file)
    res = engine.ingest_diode_capsule(
        capsule_envelope=capsule_env,
        trusted_public_keys=trusted_keys,
    )
    print(json.dumps(res, indent=2))
    return 0 if res.get("ingested") else 1


def _cmd_benchmark_guard(args: argparse.Namespace) -> int:
    from crs_forge.runtime.benchmark_fuzzer import run_cpp_guard_fuzz_and_benchmark

    report = run_cpp_guard_fuzz_and_benchmark(
        iterations=args.iterations,
        fuzz_cases=args.fuzz_cases,
        seed=args.seed,
    )
    print(json.dumps(report, indent=2))
    return 0 if report["fuzzing"]["zero_escapes"] else 1




def _init_workspace_guard_artifacts(
    workspace: str,
    deny: str = ".env,secrets/**,*.pem",
    project_id: str | None = None,
    operator_id: str = "operator@crs-forge.local",
    key_id: str = "crs-forge-local-key",
    valid_days: int = 30,
) -> dict[str, object]:
    import secrets
    import time
    from pathlib import Path
    from crs_forge.cli.scope_signer import build_and_sign_scope, generate_ecdsa_p256_keypair
    from crs_forge.models.guard_contracts import OperationCategory, TrustZone

    ws = Path(workspace).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    state_dir = ws / ".crs-forge"
    state_dir.mkdir(parents=True, exist_ok=True)

    priv_path = state_dir / "operator.pem"
    trusted_path = state_dir / "trusted_keys.json"
    scope_path = state_dir / "scope.json"
    token_path = state_dir / "approval_token.txt"

    generate_ecdsa_p256_keypair(
        key_id=key_id,
        private_key_path=priv_path,
        trusted_keys_path=trusted_path,
    )

    approval_token = secrets.token_urlsafe(24)
    token_path.write_text(approval_token, encoding="utf-8")

    deny_items = [item.strip() for item in deny.split(",") if item.strip()]
    excluded = [state_dir.as_posix()] + deny_items
    proj = project_id or ws.name or "crs-forge-workspace"

    signed_scope = build_and_sign_scope(
        scope_id=f"scope-{proj[:24]}-{int(time.time())}",
        owner_identity=operator_id,
        authorized_project=proj,
        trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
        allowed_targets=[ws.as_posix()],
        excluded_targets=excluded,
        allowed_operations=[
            OperationCategory.CODE_REVIEW,
            OperationCategory.STATIC_ANALYSIS,
            OperationCategory.DEPENDENCY_AUDIT,
            OperationCategory.SAFE_VALIDATION_TEST,
            OperationCategory.PATCH_GENERATION,
            OperationCategory.REGRESSION_TEST,
        ],
        approved_by=operator_id,
        approval_reference="CLI-INIT-LOCAL",
        max_approved_tier=2,
        approval_token=approval_token,
        key_id=key_id,
        private_key_path=priv_path,
        valid_days=valid_days,
    )
    scope_path.write_text(json.dumps(signed_scope, indent=2) + "\n", encoding="utf-8")
    return {
        "status": "INITIALIZED",
        "workspace": ws.as_posix(),
        "project_id": proj,
        "key_id": key_id,
        "scope_path": scope_path.as_posix(),
        "trusted_keys_path": trusted_path.as_posix(),
        "excluded_targets": excluded,
    }


def _cmd_init(args: argparse.Namespace) -> int:
    summary = _init_workspace_guard_artifacts(
        workspace=args.workspace,
        deny=args.deny,
        project_id=args.project_id,
        operator_id=args.operator_id,
        key_id=args.key_id,
        valid_days=args.valid_days,
    )
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    import time
    from pathlib import Path

    ws = Path(args.workspace).resolve()
    state_dir = ws / ".crs-forge"
    scope_path = Path(args.scope_file) if args.scope_file else (state_dir / "scope.json")
    trusted_path = Path(args.trusted_keys) if args.trusted_keys else (state_dir / "trusted_keys.json")

    if not scope_path.is_file() or not trusted_path.is_file():
        _init_workspace_guard_artifacts(
            workspace=str(ws),
            deny=args.deny,
            operator_id=args.operator_id,
        )

    token = args.approval_token
    token_file = state_dir / "approval_token.txt"
    if not token and token_file.is_file():
        token = token_file.read_text(encoding="utf-8").strip()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    corr_id = args.correlation_id or f"scan-{int(time.time())}"

    forwarded = [
        "run-campaign",
        "--scope-file",
        str(scope_path),
        "--trusted-keys",
        str(trusted_path),
        "--operator-id",
        args.operator_id,
        "--workspace-dir",
        str(ws),
        "--correlation-id",
        corr_id,
        "--audit-log",
        str(state_dir / "audit.jsonl"),
        "--ops-log",
        str(state_dir / "ops.jsonl"),
        "--db-path",
        str(state_dir / "campaigns.sqlite3"),
        "--sarif-out",
        str(out_path),
    ]
    if token:
        forwarded.extend(["--approval-token", token])
    return main(forwarded)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crs-forge",
        description="CRS-Forge Operator CLI — Signed Scope Management, Audit Verification, Campaigns, Patch Apply & Web Console",
    )
    parser.add_argument("--version", action="version", version=f"crs-forge {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_keygen = subparsers.add_parser("keygen", help="Generate an ECDSA P-256 operator keypair.")
    p_keygen.add_argument("--key-id", required=True)
    p_keygen.add_argument("--private-key", required=True)
    p_keygen.add_argument("--trusted-keys", required=True)
    p_keygen.set_defaults(func=_cmd_keygen)

    p_sign = subparsers.add_parser("sign-scope", help="Build and sign a canonical scope.json manifest.")
    p_sign.add_argument("--scope-id", required=True)
    p_sign.add_argument("--owner", required=True)
    p_sign.add_argument("--project-id", required=True)
    p_sign.add_argument("--trust-zone", default=TrustZone.ZONE_0_DEFENSIVE_DEV.value)
    p_sign.add_argument("--target", dest="targets", action="append", required=True)
    p_sign.add_argument("--exclude", dest="excludes", action="append", default=[])
    p_sign.add_argument("--operation", dest="operations", action="append", required=True)
    p_sign.add_argument("--approved-by", default=None)
    p_sign.add_argument("--approval-ref", default="CHG-2026-CLI")
    p_sign.add_argument("--max-tier", type=int, default=2)
    p_sign.add_argument("--approval-token", default=None)
    p_sign.add_argument("--valid-days", type=int, default=30)
    p_sign.add_argument("--allow-network-egress", action="store_true")
    p_sign.add_argument("--require-isolated-container", action="store_true")
    p_sign.add_argument("--key-id", required=True)
    p_sign.add_argument("--private-key", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.set_defaults(func=_cmd_sign_scope)

    p_vscope = subparsers.add_parser("verify-scope", help="Verify ECDSA P-256 signature on a scope.json file.")
    p_vscope.add_argument("--scope-file", required=True)
    p_vscope.add_argument("--trusted-keys", required=True)
    p_vscope.set_defaults(func=_cmd_verify_scope)

    p_vaudit = subparsers.add_parser("verify-audit", help="Verify SHA-256 hash chain integrity of a C++ Guard audit log.")
    p_vaudit.add_argument("--audit-log", required=True)
    p_vaudit.set_defaults(func=_cmd_verify_audit)

    p_camp = subparsers.add_parser("run-campaign", help="Execute a Guard-mediated defensive security campaign.")
    p_camp.add_argument("--scope-file", required=True)
    p_camp.add_argument("--trusted-keys", required=True)
    p_camp.add_argument("--operator-id", required=True)
    p_camp.add_argument("--target", dest="targets", action="append", default=[])
    p_camp.add_argument("--workspace-dir", default=None)
    p_camp.add_argument("--dep-file", dest="dependency_files", action="append", default=[])
    p_camp.add_argument("--regression-test", dest="regression_tests", action="append", default=[])
    p_camp.add_argument("--approval-token", default=None)
    p_camp.add_argument("--correlation-id", default=None)
    p_camp.add_argument("--reasoning-mode", choices=["deterministic", "llm_strict", "llm_hybrid"], default="deterministic")
    p_camp.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_camp.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_camp.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_camp.add_argument("--sarif-out", default=None)
    p_camp.add_argument("--md-out", default=None)
    p_camp.add_argument("--patch-out", default=None)
    p_camp.set_defaults(func=_cmd_run_campaign)

    p_list = subparsers.add_parser("list-campaigns", help="List persisted campaigns from the SQLite WAL ledger.")
    p_list.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_list.add_argument("--limit", type=int, default=50)
    p_list.set_defaults(func=_cmd_list_campaigns)

    p_exp = subparsers.add_parser("export-report", help="Export SARIF v2.1.0, Markdown, and/or .patch bundles.")
    p_exp.add_argument("--correlation-id", required=True)
    p_exp.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_exp.add_argument("--sarif-out", default=None)
    p_exp.add_argument("--md-out", default=None)
    p_exp.add_argument("--patch-out", default=None)
    p_exp.set_defaults(func=_cmd_export_report)

    # ---- Phase 10: human-gated patch application + release attestation ----
    p_apply = subparsers.add_parser(
        "apply-patch",
        help="Apply verified Phase 9 patch bundles under HITL gate and emit signed release attestation.",
    )
    p_apply.add_argument("--scope-file", required=True)
    p_apply.add_argument("--trusted-keys", required=True)
    p_apply.add_argument("--operator-id", required=True)
    p_apply.add_argument("--patch-bundle", required=True)
    p_apply.add_argument("--approval-token", required=True)
    p_apply.add_argument("--approval-reference", default="MANUAL-HITL-APPROVAL")
    p_apply.add_argument("--confirm-apply", action="store_true")
    p_apply.add_argument("--private-key", required=True)
    p_apply.add_argument("--key-id", required=True)
    p_apply.add_argument("--attestation-out", required=True)
    p_apply.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_apply.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_apply.add_argument("--backup-dir", default="logs/patch_backups")
    p_apply.add_argument("--correlation-id", default=None)
    p_apply.add_argument("--allow-unverified", action="store_true")
    p_apply.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_apply.set_defaults(func=_cmd_apply_patch)

    p_vatt = subparsers.add_parser(
        "verify-attestation",
        help="Verify a signed release-attestation.json and (optionally) on-disk patch hashes.",
    )
    p_vatt.add_argument("--attestation-file", required=True)
    p_vatt.add_argument("--trusted-keys", required=True)
    p_vatt.add_argument("--skip-disk-check", action="store_true")
    p_vatt.set_defaults(func=_cmd_verify_attestation)

    # ---- Phase 11: release bundle export, full verification & Guard-mediated rollback ----
    p_rbundle = subparsers.add_parser(
        "export-release-bundle",
        help="Package signed release attestation, patch bundle, SARIF, and Guard audit records.",
    )
    p_rbundle.add_argument("--attestation-file", required=True)
    p_rbundle.add_argument("--patch-bundle", default=None)
    p_rbundle.add_argument("--sarif-file", default=None)
    p_rbundle.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_rbundle.add_argument("--out", required=True)
    p_rbundle.add_argument("--zip-out", default=None)
    p_rbundle.set_defaults(func=_cmd_export_release_bundle)

    p_vrel = subparsers.add_parser(
        "verify-release",
        help="Verify release attestation signature, disk hashes, backup pre-images, and Guard audit anchor.",
    )
    p_vrel.add_argument("--attestation-file", required=True)
    p_vrel.add_argument("--trusted-keys", required=True)
    p_vrel.add_argument("--audit-log", default=None)
    p_vrel.add_argument("--skip-disk-check", action="store_true")
    p_vrel.add_argument("--skip-backup-check", action="store_true")
    p_vrel.set_defaults(func=_cmd_verify_release)

    p_rbk = subparsers.add_parser(
        "rollback-patch",
        help="Revert an attested release to verified pre-image backups under HITL & Guard PATCH_APPLY policy.",
    )
    p_rbk.add_argument("--scope-file", required=True)
    p_rbk.add_argument("--trusted-keys", required=True)
    p_rbk.add_argument("--operator-id", required=True)
    p_rbk.add_argument("--attestation-file", required=True)
    p_rbk.add_argument("--approval-token", required=True)
    p_rbk.add_argument("--approval-reference", default="MANUAL-ROLLBACK-APPROVAL")
    p_rbk.add_argument("--confirm-rollback", action="store_true")
    p_rbk.add_argument("--force", action="store_true")
    p_rbk.add_argument("--private-key", required=True)
    p_rbk.add_argument("--key-id", required=True)
    p_rbk.add_argument("--rollback-attestation-out", default=None)
    p_rbk.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_rbk.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_rbk.add_argument("--correlation-id", default=None)
    p_rbk.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_rbk.set_defaults(func=_cmd_rollback_patch)

    # ---- Phase 12: CI/CD security gate & attestation lifecycle ledger ----
    p_lrel = subparsers.add_parser(
        "list-releases",
        help="List attested releases and rollback status from the SQLite lifecycle ledger.",
    )
    p_lrel.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_lrel.add_argument("--project-id", default=None)
    p_lrel.add_argument("--status", default=None)
    p_lrel.add_argument("--limit", type=int, default=50)
    p_lrel.set_defaults(func=_cmd_list_releases)

    p_ci = subparsers.add_parser(
        "ci-gate",
        help="Run a scoped defensive campaign and enforce CI/CD severity and patch verification gates.",
    )
    p_ci.add_argument("--scope-file", required=True)
    p_ci.add_argument("--trusted-keys", required=True)
    p_ci.add_argument("--operator-id", required=True)
    p_ci.add_argument("--approval-token", required=True)
    p_ci.add_argument("--target", action="append", default=None)
    p_ci.add_argument("--workspace-dir", default=None)
    p_ci.add_argument("--regression-test", action="append", default=None)
    p_ci.add_argument("--fail-on-severity", default="HIGH")
    p_ci.add_argument("--allow-unpatched-findings", action="store_true")
    p_ci.add_argument("--sarif-out", default=None)
    p_ci.add_argument("--patch-out", default=None)
    p_ci.add_argument("--correlation-id", default=None)
    p_ci.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ci.add_argument("--ops-log", default="logs/cli_python_ops.jsonl")
    p_ci.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_ci.set_defaults(func=_cmd_ci_gate)

    # ---- Phase 13: scope governance audit & GitHub Actions CI emitter ----
    p_insp = subparsers.add_parser(
        "inspect-scope",
        help="Audit a signed scope via C++ Guard for signature validity, TTL expiry, and exclusions.",
    )
    p_insp.add_argument("--scope-file", required=True)
    p_insp.add_argument("--trusted-keys", required=True)
    p_insp.add_argument("--operator-id", default="governance-auditor@crs-forge.local")
    p_insp.add_argument("--approval-token", default=None)
    p_insp.add_argument("--epoch-seconds", type=int, default=None)
    p_insp.add_argument("--warn-within-hours", type=int, default=72)
    p_insp.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_insp.set_defaults(func=_cmd_inspect_scope)

    p_init_ci = subparsers.add_parser(
        "init-ci",
        help="Generate a hardened GitHub Actions workflow wired to crs-forge ci-gate.",
    )
    p_init_ci.add_argument("--project-id", required=True)
    p_init_ci.add_argument("--workspace-dir", default=".")
    p_init_ci.add_argument("--fail-on-severity", default="HIGH")
    p_init_ci.add_argument("--python-version", default="3.10")
    p_init_ci.add_argument("--sarif-out", default="artifacts/crs-forge.sarif")
    p_init_ci.add_argument("--patch-out", default="artifacts/crs-forge.patch")
    p_init_ci.add_argument("--workflow-out", default=".github/workflows/crs-forge-gate.yml")
    p_init_ci.set_defaults(func=_cmd_init_ci)

    # ---- Phase 14: key rotation, revocation & compliance posture audit ----
    p_rot = subparsers.add_parser(
        "rotate-key",
        help="Generate a new ECDSA P-256 signing key and optionally revoke a superseded key_id.",
    )
    p_rot.add_argument("--new-key-id", required=True)
    p_rot.add_argument("--private-key", required=True)
    p_rot.add_argument("--trusted-keys", required=True)
    p_rot.add_argument("--retire-key-id", default=None)
    p_rot.add_argument("--reason", default="SCHEDULED_KEY_ROTATION")
    p_rot.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_rot.add_argument("--operator-id", default="security-admin@crs-forge.local")
    p_rot.set_defaults(func=_cmd_rotate_key)

    p_rev = subparsers.add_parser(
        "revoke-key",
        help="Revoke a signing key_id from trusted_keys.json and record revocation policy.",
    )
    p_rev.add_argument("--key-id", required=True)
    p_rev.add_argument("--trusted-keys", required=True)
    p_rev.add_argument("--reason", default="OPERATOR_REVOKED")
    p_rev.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_rev.add_argument("--operator-id", default="security-admin@crs-forge.local")
    p_rev.set_defaults(func=_cmd_revoke_key)

    p_pos = subparsers.add_parser(
        "audit-posture",
        help="Generate a unified security and compliance posture report across Guard, scopes, and releases.",
    )
    p_pos.add_argument("--trusted-keys", required=True)
    p_pos.add_argument("--scope-file", default=None)
    p_pos.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pos.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_pos.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_pos.add_argument("--epoch-seconds", type=int, default=None)
    p_pos.add_argument("--warn-within-hours", type=int, default=72)
    p_pos.add_argument("--json-out", default=None)
    p_pos.add_argument("--md-out", default=None)
    p_pos.add_argument("--strict", action="store_true")
    p_pos.set_defaults(func=_cmd_audit_posture)

    # ---- Phase 15: batch gate, signed compliance evidence pack & GitLab CI ----
    p_batch = subparsers.add_parser(
        "batch-gate",
        help="Run crs-forge ci-gate across multiple workspace targets defined in a JSON manifest.",
    )
    p_batch.add_argument("--manifest", required=True)
    p_batch.add_argument("--trusted-keys", required=True)
    p_batch.add_argument("--operator-id", default="batch-ci@crs-forge.local")
    p_batch.add_argument("--approval-token", default="")
    p_batch.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_batch.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_batch.add_argument("--ops-log", default="logs/cli_guard_ops.jsonl")
    p_batch.add_argument("--report-out", default=None)
    p_batch.set_defaults(func=_cmd_batch_gate)

    p_exp_ev = subparsers.add_parser(
        "export-evidence",
        help="Export an ECDSA P-256 signed compliance and audit evidence bundle.",
    )
    p_exp_ev.add_argument("--bundle-id", required=True)
    p_exp_ev.add_argument("--key-id", required=True)
    p_exp_ev.add_argument("--private-key", required=True)
    p_exp_ev.add_argument("--trusted-keys", required=True)
    p_exp_ev.add_argument("--scope-file", default=None)
    p_exp_ev.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_exp_ev.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_exp_ev.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_exp_ev.add_argument("--operator-id", default="compliance-officer@crs-forge.local")
    p_exp_ev.add_argument("--out", required=True)
    p_exp_ev.set_defaults(func=_cmd_export_evidence)

    p_ver_ev = subparsers.add_parser(
        "verify-evidence",
        help="Verify the ECDSA P-256 signature of a signed compliance evidence bundle.",
    )
    p_ver_ev.add_argument("--evidence-file", required=True)
    p_ver_ev.add_argument("--trusted-keys", required=True)
    p_ver_ev.set_defaults(func=_cmd_verify_evidence)

    p_gl = subparsers.add_parser(
        "init-gitlab-ci",
        help="Generate a hardened .gitlab-ci.yml pipeline wired to crs-forge ci-gate.",
    )
    p_gl.add_argument("--project-id", required=True)
    p_gl.add_argument("--workspace-dir", default=".")
    p_gl.add_argument("--fail-on-severity", default="HIGH")
    p_gl.add_argument("--sarif-out", default="artifacts/crs-forge.sarif")
    p_gl.add_argument("--patch-out", default="artifacts/crs-forge.patch")
    p_gl.add_argument("--workflow-out", default=".gitlab-ci.yml")
    p_gl.set_defaults(func=_cmd_init_gitlab_ci)

    # ---- Phase 16: declarative policy-as-code, integrity watchdog & HTML dashboard ----
    p_pol = subparsers.add_parser(
        "policy-check",
        help="Evaluate a declarative JSON compliance policy against Guard posture and active scope.",
    )
    p_pol.add_argument("--policy-file", required=True)
    p_pol.add_argument("--trusted-keys", required=True)
    p_pol.add_argument("--scope-file", default=None)
    p_pol.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pol.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_pol.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_pol.set_defaults(func=_cmd_policy_check)

    p_snap = subparsers.add_parser(
        "snapshot-integrity",
        help="Capture a SHA-256 baseline manifest of Guard DLL, keys, scopes, ledgers, and watched files.",
    )
    p_snap.add_argument("--baseline-id", required=True)
    p_snap.add_argument("--trusted-keys", required=True)
    p_snap.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_snap.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_snap.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_snap.add_argument("--scope-file", action="append", default=[])
    p_snap.add_argument("--watch-file", action="append", default=[])
    p_snap.add_argument("--skip-dll", action="store_true")
    p_snap.add_argument("--out", required=True)
    p_snap.set_defaults(func=_cmd_snapshot_integrity)

    p_vint = subparsers.add_parser(
        "verify-integrity",
        help="Verify live file digests and C++ Guard audit chain integrity against a baseline manifest.",
    )
    p_vint.add_argument("--baseline-file", required=True)
    p_vint.add_argument("--strict-audit-log", action="store_true")
    p_vint.set_defaults(func=_cmd_verify_integrity)

    p_dash = subparsers.add_parser(
        "export-dashboard",
        help="Render a self-contained HTML executive security posture and governance dashboard.",
    )
    p_dash.add_argument("--trusted-keys", required=True)
    p_dash.add_argument("--scope-file", default=None)
    p_dash.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_dash.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_dash.add_argument("--keyring-policy", default="logs/keyring_policy.json")
    p_dash.add_argument("--out", required=True)
    p_dash.set_defaults(func=_cmd_export_dashboard)

    # ---- Phase 17: SIEM/CEF audit exporter, air-gapped transfer bundle & scope renewal ----
    p_siem = subparsers.add_parser(
        "export-siem",
        help="Verify C++ Guard audit chain and export entries in ArcSight CEF or ECS NDJSON format.",
    )
    p_siem.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_siem.add_argument("--trusted-keys", required=True)
    p_siem.add_argument("--format", choices=["cef", "ndjson"], default="cef")
    p_siem.add_argument("--since-index", type=int, default=0)
    p_siem.add_argument("--out", default=None)
    p_siem.set_defaults(func=_cmd_export_siem)

    p_pag = subparsers.add_parser(
        "pack-airgap",
        help="Package keys, signed scope, evidence pack, patch, and audit anchor into a SHA-256 .zip bundle.",
    )
    p_pag.add_argument("--bundle-id", required=True)
    p_pag.add_argument("--trusted-keys", required=True)
    p_pag.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_pag.add_argument("--scope-file", default=None)
    p_pag.add_argument("--evidence-file", default=None)
    p_pag.add_argument("--patch-file", default=None)
    p_pag.add_argument("--keyring-policy", default=None)
    p_pag.add_argument("--operator-id", default="airgap-packager@crs-forge.local")
    p_pag.add_argument("--out", required=True)
    p_pag.set_defaults(func=_cmd_pack_airgap)

    p_vag = subparsers.add_parser(
        "verify-airgap",
        help="Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures.",
    )
    p_vag.add_argument("--bundle-file", required=True)
    p_vag.set_defaults(func=_cmd_verify_airgap)

    p_ren = subparsers.add_parser(
        "propose-scope-renewal",
        help="Validate an active signed scope and generate a hardened least-privilege renewal proposal.",
    )
    p_ren.add_argument("--scope-file", required=True)
    p_ren.add_argument("--trusted-keys", required=True)
    p_ren.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ren.add_argument("--new-scope-id", default=None)
    p_ren.add_argument("--ttl-days", type=int, default=30)
    p_ren.add_argument("--epoch-seconds", type=int, default=None)
    p_ren.add_argument("--out", default=None)
    p_ren.set_defaults(func=_cmd_propose_scope_renewal)

    # ---- Phase 18: live & local LLM connector readiness and egress audit ----
    p_llm = subparsers.add_parser(
        "check-llm-connector",
        help="Verify LLM endpoint egress policy, scope authorization, and credential readiness.",
    )
    p_llm.add_argument(
        "--provider",
        required=True,
        choices=["openai_compatible", "anthropic", "ollama"],
    )
    p_llm.add_argument("--model", required=True)
    p_llm.add_argument("--base-url", required=True)
    p_llm.add_argument("--api-key-env", default=None)
    p_llm.add_argument("--max-tokens-budget", type=int, default=16000)
    p_llm.add_argument("--scope-file", default=None)
    p_llm.add_argument("--trusted-keys", default=None)
    p_llm.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_llm.set_defaults(func=_cmd_check_llm_connector)

    # ---- Phase 19: polyglot C/C++, JS/TS, Dockerfile & Terraform scanners ----
    p_poly = subparsers.add_parser(
        "scan-polyglot",
        help="Scan C/C++, JS/TS, Dockerfile, and Terraform targets with optional C++ Guard scope enforcement.",
    )
    p_poly.add_argument("--workspace-dir", default=None)
    p_poly.add_argument("--target", action="append", default=[])
    p_poly.add_argument("--scope-file", default=None)
    p_poly.add_argument("--trusted-keys", default=None)
    p_poly.add_argument("--operator-id", default="polyglot-scanner@crs-forge.local")
    p_poly.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_poly.add_argument(
        "--fail-on-severity",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"],
    )
    p_poly.add_argument("--json-out", default=None)
    p_poly.add_argument("--sarif-out", default=None)
    p_poly.set_defaults(func=_cmd_scan_polyglot)

    # ---- Phase 21: MCP AI-Editor Firewall Proxy & Slopsquatting Supply-Chain Gate ----
    p_mcp = subparsers.add_parser(
        "mcp-proxy",
        help="Run CRS-Forge JSON-RPC 2.0 MCP security proxy over stdio or single-shot request JSON.",
    )
    p_mcp.add_argument("--scope-file", required=True)
    p_mcp.add_argument("--trusted-keys", required=True)
    p_mcp.add_argument("--workspace-dir", default=".")
    p_mcp.add_argument("--operator-id", default="mcp-editor-agent@crs-forge.local")
    p_mcp.add_argument("--approval-token", default=None)
    p_mcp.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_mcp.add_argument("--request-json", default=None)
    p_mcp.set_defaults(func=_cmd_mcp_proxy)

    p_sc = subparsers.add_parser(
        "check-supply-chain",
        help="Detect AI-hallucinated (slopsquatted) and typosquatted PyPI/npm packages.",
    )
    p_sc.add_argument("--requirements", default=None)
    p_sc.add_argument("--package-json", default=None)
    p_sc.add_argument("--offline-catalog", default=None)
    p_sc.add_argument("--min-age-days", type=int, default=30)
    p_sc.add_argument("--allow-unpinned", action="store_true")
    p_sc.set_defaults(func=_cmd_check_supply_chain)

    # ---- Phase 22: Multi-Tenant SaaS Control Plane, Async Queue & Pay-Only-When-Fixed ----
    p_st = subparsers.add_parser("saas-create-tenant", help="Provision a multi-tenant SaaS organization.")
    p_st.add_argument("--org-name", required=True)
    p_st.add_argument("--owner-email", required=True)
    p_st.add_argument("--plan-tier", default="FREE", choices=["FREE", "STARTUP_SHIELD", "ENTERPRISE_BYOC"])
    p_st.add_argument("--saas-db", default="logs/saas_control_plane.sqlite3")
    p_st.set_defaults(func=_cmd_saas_create_tenant)

    p_sr = subparsers.add_parser("saas-register-repo", help="Bind a GitHub repository to a SaaS tenant.")
    p_sr.add_argument("--api-key", required=True)
    p_sr.add_argument("--repo", required=True)
    p_sr.add_argument("--default-branch", default="main")
    p_sr.add_argument("--webhook-secret", default=None)
    p_sr.add_argument("--saas-db", default="logs/saas_control_plane.sqlite3")
    p_sr.set_defaults(func=_cmd_saas_register_repo)

    p_sj = subparsers.add_parser("saas-enqueue-job", help="Enqueue an async PR scan/fix job.")
    p_sj.add_argument("--api-key", required=True)
    p_sj.add_argument("--repo", required=True)
    p_sj.add_argument("--workspace-dir", required=True)
    p_sj.add_argument("--pr-number", type=int, default=None)
    p_sj.add_argument("--head-sha", default=None)
    p_sj.add_argument("--scan-only", action="store_true")
    p_sj.add_argument("--drain-worker", action="store_true")
    p_sj.add_argument("--cache-dir", default="logs/saas_diff_cache")
    p_sj.add_argument("--saas-db", default="logs/saas_control_plane.sqlite3")
    p_sj.set_defaults(func=_cmd_saas_enqueue_job)

    p_sb = subparsers.add_parser("saas-billing-summary", help="Inspect Pay-Only-When-Fixed billing ledger.")
    p_sb.add_argument("--api-key", required=True)
    p_sb.add_argument("--saas-db", default="logs/saas_control_plane.sqlite3")
    p_sb.set_defaults(func=_cmd_saas_billing_summary)

    # ---- Phase 23: Deal-Closer DPDP / SOC 2 / ISO 27001 Certificates & Trust Badges ----
    p_ic = subparsers.add_parser(
        "issue-certificate",
        help="Issue an ECDSA P-256 signed DPDP / SOC 2 / ISO 27001 compliance certificate.",
    )
    p_ic.add_argument("--org-name", required=True)
    p_ic.add_argument("--project-id", required=True)
    p_ic.add_argument("--key-id", required=True)
    p_ic.add_argument("--private-key", required=True)
    p_ic.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ic.add_argument("--open-critical", type=int, default=0)
    p_ic.add_argument("--open-high", type=int, default=0)
    p_ic.add_argument("--open-medium", type=int, default=0)
    p_ic.add_argument("--verified-fixes", type=int, default=0)
    p_ic.add_argument("--valid-days", type=int, default=90)
    p_ic.add_argument("--out", required=True)
    p_ic.add_argument("--html-out", default=None)
    p_ic.add_argument("--badge-out", default=None)
    p_ic.set_defaults(func=_cmd_issue_certificate)

    p_vc = subparsers.add_parser(
        "verify-certificate",
        help="Cryptographically verify a signed compliance certificate against trusted keys.",
    )
    p_vc.add_argument("--certificate-file", required=True)
    p_vc.add_argument("--trusted-keys", required=True)
    p_vc.set_defaults(func=_cmd_verify_certificate)

    p_rb = subparsers.add_parser(
        "render-badge",
        help="Render an embeddable SVG trust badge from a compliance certificate.",
    )
    p_rb.add_argument("--certificate-file", required=True)
    p_rb.add_argument("--trusted-keys", default=None)
    p_rb.add_argument("--out", default=None)
    p_rb.set_defaults(func=_cmd_render_badge)

    p_fence = subparsers.add_parser("test-llm-fence", help="Verify prompt-injection neutralization on a code snippet.")
    p_fence.add_argument("--file-path", default="src/sample.py")
    p_fence.add_argument("--snippet", required=True)
    p_fence.set_defaults(func=_cmd_test_llm_fence)

    p_rt = subparsers.add_parser("redteam-bench", help="Run the 6-vector adversarial security benchmark.")
    p_rt.set_defaults(func=_cmd_redteam_bench)

    p_srv = subparsers.add_parser("serve", help="Start the FastAPI REST server and Operator Security Console Web UI.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--trusted-keys", default=None)
    p_srv.add_argument("--audit-log", default="logs/api_guard_audit.jsonl")
    p_srv.add_argument("--ops-log", default="logs/python_ops.jsonl")
    p_srv.add_argument("--db-path", default="logs/campaigns.sqlite3")
    p_srv.set_defaults(func=_cmd_serve)

    # ---- Phase 24: Cursor & VS Code Vibe-Coder Shield Engine ----
    p_vs = subparsers.add_parser(
        "vibe-shield",
        help="Run 1-second Vibe-Coder Shield analysis and optional verified auto-patch on a file.",
    )
    p_vs.add_argument("--file", required=True)
    p_vs.add_argument("--auto-fix", action="store_true")
    p_vs.add_argument("--apply", action="store_true")
    p_vs.add_argument("--scope-file", default=None)
    p_vs.add_argument("--trusted-keys", default=None)
    p_vs.add_argument("--approval-token", default=None)
    p_vs.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_vs.set_defaults(func=_cmd_vibe_shield)

    # ---- Phase 25: Autonomous PR Provenance (in-toto / OpenVEX) & Executive Portal ----
    p_ap = subparsers.add_parser(
        "attest-pr-fix",
        help="Generate an ECDSA P-256 signed in-toto v1 patch provenance attestation + OpenVEX advisory.",
    )
    p_ap.add_argument("--repo", required=True)
    p_ap.add_argument("--pr-number", type=int, required=True)
    p_ap.add_argument("--head-sha", required=True)
    p_ap.add_argument("--repo-file-path", required=True)
    p_ap.add_argument("--original-file", required=True)
    p_ap.add_argument("--patched-file", required=True)
    p_ap.add_argument("--findings-json", default=None)
    p_ap.add_argument("--key-id", required=True)
    p_ap.add_argument("--private-key", required=True)
    p_ap.add_argument("--guard-audit-hash", default=None)
    p_ap.add_argument("--out", required=True)
    p_ap.set_defaults(func=_cmd_attest_pr_fix)

    p_va = subparsers.add_parser(
        "verify-pr-attestation",
        help="Verify an ECDSA P-256 signed in-toto v1 PR patch provenance attestation.",
    )
    p_va.add_argument("--attestation-file", required=True)
    p_va.add_argument("--trusted-keys", required=True)
    p_va.set_defaults(func=_cmd_verify_pr_attestation)

    p_ex = subparsers.add_parser(
        "executive-summary",
        help="Generate executive fleet security posture, ROI summary JSON, and optional HTML portal.",
    )
    p_ex.add_argument("--saas-db", default="logs/saas_control_plane.sqlite3")
    p_ex.add_argument("--certificates-dir", default="logs/issued_certificates")
    p_ex.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_ex.add_argument("--html-out", default=None)
    p_ex.set_defaults(func=_cmd_executive_summary)

    # ---- Phase 26: CycloneDX 1.5 Signed SBOM, Zero-Day CVE Radar & Watchtower ----
    p_gs = subparsers.add_parser(
        "generate-sbom",
        help="Generate an ECDSA P-256 signed CycloneDX v1.5 SBOM for a workspace.",
    )
    p_gs.add_argument("--workspace-dir", required=True)
    p_gs.add_argument("--project-id", required=True)
    p_gs.add_argument("--repo", required=True)
    p_gs.add_argument("--key-id", required=True)
    p_gs.add_argument("--private-key", required=True)
    p_gs.add_argument("--out", required=True)
    p_gs.set_defaults(func=_cmd_generate_sbom)

    p_vsb = subparsers.add_parser(
        "verify-sbom",
        help="Cryptographically verify an ECDSA P-256 signed CycloneDX v1.5 SBOM.",
    )
    p_vsb.add_argument("--sbom-file", required=True)
    p_vsb.add_argument("--trusted-keys", required=True)
    p_vsb.set_defaults(func=_cmd_verify_sbom)

    p_cr = subparsers.add_parser(
        "cve-radar",
        help="Evaluate zero-day CVE blast radius across signed SBOMs and OpenVEX advisories.",
    )
    p_cr.add_argument("--sbom-files", nargs="+", required=True)
    p_cr.add_argument("--cve-id", required=True)
    p_cr.add_argument("--ecosystem", required=True)
    p_cr.add_argument("--package", required=True)
    p_cr.add_argument("--fixed-version", default=None)
    p_cr.add_argument("--severity", default="CRITICAL")
    p_cr.add_argument("--summary", default="")
    p_cr.add_argument("--trusted-keys", default=None)
    p_cr.add_argument("--openvex-files", nargs="*", default=None)
    p_cr.set_defaults(func=_cmd_cve_radar)

    p_wt = subparsers.add_parser(
        "watchtower-check",
        help="Run Continuous Compliance Watchtower check across certificates, audit ledger, and CVE radar.",
    )
    p_wt.add_argument("--certificates-dir", default="logs/issued_certificates")
    p_wt.add_argument("--audit-log", default="logs/cli_guard_audit.jsonl")
    p_wt.add_argument("--radar-reports", nargs="*", default=None)
    p_wt.add_argument("--expiry-warning-days", type=int, default=14)
    p_wt.set_defaults(func=_cmd_watchtower_check)
    
    # ---- Phase 27: Cryptographic Evidence Vault, CERT-In 6-Hour Dossier & Trust Center ----
    p_sv = subparsers.add_parser(
        "seal-evidence-vault",
        help="Seal audit logs, certificates, SBOMs, and PR attestations into a signed Evidence Vault.",
    )
    p_sv.add_argument("--org-name", required=True)
    p_sv.add_argument("--project-id", required=True)
    p_sv.add_argument("--artifacts", nargs="+", required=True)
    p_sv.add_argument("--key-id", required=True)
    p_sv.add_argument("--private-key", required=True)
    p_sv.add_argument("--base-dir", default=None)
    p_sv.add_argument("--out", required=True)
    p_sv.set_defaults(func=_cmd_seal_evidence_vault)

    p_vv = subparsers.add_parser(
        "verify-evidence-vault",
        help="Verify an ECDSA P-256 signed Evidence Vault manifest and all artifact SHA-256 digests.",
    )
    p_vv.add_argument("--vault-file", required=True)
    p_vv.add_argument("--trusted-keys", required=True)
    p_vv.add_argument("--base-dir", default=None)
    p_vv.add_argument("--signature-only", action="store_true")
    p_vv.set_defaults(func=_cmd_verify_evidence_vault)

    p_ci = subparsers.add_parser(
        "generate-certin-dossier",
        help="Generate an ECDSA P-256 signed CERT-In 6-Hour & DPDP Incident Disclosure Dossier.",
    )
    p_ci.add_argument("--org-name", required=True)
    p_ci.add_argument("--project-id", required=True)
    p_ci.add_argument("--title", required=True)
    p_ci.add_argument("--category", default="VULNERABILITY_EXPLOITATION_ATTEMPT")
    p_ci.add_argument("--severity", default="HIGH")
    p_ci.add_argument("--detected-at", required=True)
    p_ci.add_argument("--contained-at", required=True)
    p_ci.add_argument("--remediated-at", required=True)
    p_ci.add_argument("--assets", nargs="+", required=True)
    p_ci.add_argument("--guard-audit-hash", default=None)
    p_ci.add_argument("--attestation-id", default=None)
    p_ci.add_argument("--openvex-status", default="fixed")
    p_ci.add_argument("--summary", default="")
    p_ci.add_argument("--key-id", required=True)
    p_ci.add_argument("--private-key", required=True)
    p_ci.add_argument("--out", required=True)
    p_ci.add_argument("--html-out", default=None)
    p_ci.set_defaults(func=_cmd_generate_certin_dossier)

    # ---- Phase 28: Security Questionnaire Responder, Signed Auditor Data Room & Trust SLA ----
    p_aq = subparsers.add_parser(
        "answer-questionnaire",
        help="Generate an ECDSA P-256 signed security questionnaire pack grounded in cryptographic evidence.",
    )
    p_aq.add_argument("--org-name", required=True)
    p_aq.add_argument("--project-id", required=True)
    p_aq.add_argument("--questions-file", default=None)
    p_aq.add_argument("--vault-file", default=None)
    p_aq.add_argument("--certificate-file", default=None)
    p_aq.add_argument("--certin-dossier-file", default=None)
    p_aq.add_argument("--audit-log", default=None)
    p_aq.add_argument("--key-id", required=True)
    p_aq.add_argument("--private-key", required=True)
    p_aq.add_argument("--out", required=True)
    p_aq.set_defaults(func=_cmd_answer_questionnaire)

    p_er = subparsers.add_parser(
        "export-audit-room",
        help="Export a signed, self-verifying Auditor & Buyer Data Room ZIP archive.",
    )
    p_er.add_argument("--org-name", required=True)
    p_er.add_argument("--project-id", required=True)
    p_er.add_argument("--auditor-name", default="External Compliance Auditor")
    p_er.add_argument("--vault-file", default=None)
    p_er.add_argument("--certificate-file", default=None)
    p_er.add_argument("--questionnaire-file", default=None)
    p_er.add_argument("--certin-dossier-file", default=None)
    p_er.add_argument("--extra-artifacts", nargs="*", default=None)
    p_er.add_argument("--base-dir", default=None)
    p_er.add_argument("--key-id", required=True)
    p_er.add_argument("--private-key", required=True)
    p_er.add_argument("--out-zip", required=True)
    p_er.set_defaults(func=_cmd_export_audit_room)

    p_vr = subparsers.add_parser(
        "verify-audit-room",
        help="Verify an exported Auditor Data Room ZIP archive offline against trusted keys.",
    )
    p_vr.add_argument("--zip-file", required=True)
    p_vr.add_argument("--trusted-keys", required=True)
    p_vr.set_defaults(func=_cmd_verify_audit_room)

    p_sla = subparsers.add_parser(
        "check-trust-sla",
        help="Evaluate continuous compliance SLA, certificate expiry, vault drift, and audit chain integrity.",
    )
    p_sla.add_argument("--project-id", required=True)
    p_sla.add_argument("--certificate-file", default=None)
    p_sla.add_argument("--vault-file", default=None)
    p_sla.add_argument("--audit-log", default=None)
    p_sla.add_argument("--trusted-keys", default=None)
    p_sla.add_argument("--min-days-remaining", type=int, default=14)
    p_sla.add_argument("--base-dir", default=None)
    p_sla.set_defaults(func=_cmd_check_trust_sla)

    # ---- Phase 29: Automated SLA Scheduler & Dual-Signed Outbound Alert Dispatcher ----
    p_da = subparsers.add_parser(
        "dispatch-alert",
        help="Dispatch an HMAC-SHA256 / ECDSA P-256 signed security alert to PagerDuty, Slack, or webhook.",
    )
    p_da.add_argument("--project-id", required=True)
    p_da.add_argument("--code", default="SECURITY_ALERT")
    p_da.add_argument("--severity", default="HIGH")
    p_da.add_argument("--title", required=True)
    p_da.add_argument("--summary", required=True)
    p_da.add_argument("--dedup-key", default=None)
    p_da.add_argument("--webhook-url", default="dry-run://local")
    p_da.add_argument("--channel", default="webhook")
    p_da.add_argument("--routing-key", default=None)
    p_da.add_argument("--hmac-secret", default=None)
    p_da.add_argument("--key-id", default=None)
    p_da.add_argument("--private-key", default=None)
    p_da.add_argument("--state-file", default=None)
    p_da.add_argument("--cooldown-seconds", type=int, default=3600)
    p_da.add_argument("--force", action="store_true")
    p_da.add_argument("--dry-run", action="store_true")
    p_da.set_defaults(func=_cmd_dispatch_alert)

    p_ts = subparsers.add_parser(
        "run-trust-scheduler",
        help="Run a Trust SLA evaluation tick and dispatch signed alerts on SLA violations.",
    )
    p_ts.add_argument("--project-id", required=True)
    p_ts.add_argument("--certificate-file", default=None)
    p_ts.add_argument("--vault-file", default=None)
    p_ts.add_argument("--audit-log", default=None)
    p_ts.add_argument("--trusted-keys", default=None)
    p_ts.add_argument("--min-days-remaining", type=int, default=14)
    p_ts.add_argument("--base-dir", default=None)
    p_ts.add_argument("--webhook-url", default="dry-run://local")
    p_ts.add_argument("--channel", default="webhook")
    p_ts.add_argument("--routing-key", default=None)
    p_ts.add_argument("--hmac-secret", default=None)
    p_ts.add_argument("--key-id", default=None)
    p_ts.add_argument("--private-key", default=None)
    p_ts.add_argument("--state-file", default=None)
    p_ts.add_argument("--run-log", default=None)
    p_ts.add_argument("--cooldown-seconds", type=int, default=3600)
    p_ts.add_argument("--dry-run", action="store_true")
    p_ts.add_argument("--once", action="store_true", default=True)
    p_ts.set_defaults(func=_cmd_run_trust_scheduler)

    # ---- Phase 30: Cloud KMS/HSM Signer & RFC 6962 Transparency Log Anchoring ----
    p_sc = subparsers.add_parser(
        "sign-checkpoint",
        help="Anchor an optional artifact into the RFC 6962 Transparency Log and sign the Merkle Tree Head.",
    )
    p_sc.add_argument("--log-path", required=True)
    p_sc.add_argument("--project-id", default="default-project")
    p_sc.add_argument("--artifact-file", default=None)
    p_sc.add_argument("--artifact-type", default="EVIDENCE_ARTIFACT")
    p_sc.add_argument("--artifact-id", default=None)
    p_sc.add_argument("--origin", default="crs-forge.transparency.local")
    p_sc.add_argument("--key-id", required=True)
    p_sc.add_argument("--private-key", required=True)
    p_sc.add_argument("--out", default=None)
    p_sc.set_defaults(func=_cmd_sign_checkpoint)

    p_vt = subparsers.add_parser(
        "verify-transparency-proof",
        help="Verify a Signed Merkle Tree Head checkpoint and RFC 6962 inclusion proof offline.",
    )
    p_vt.add_argument("--proof-file", required=True)
    p_vt.add_argument("--trusted-keys", required=True)
    p_vt.set_defaults(func=_cmd_verify_transparency_proof)

    # ---- Phase 31: Autonomous GitHub App / GitLab PR Bot & Check-Run Publisher ----
    p_pcr = subparsers.add_parser(
        "publish-check-run",
        help="Publish a live crs-forge/guard-gate Check Run or Commit Status with inline diff annotations.",
    )
    p_pcr.add_argument("--provider", default="github")
    p_pcr.add_argument("--repository", required=True)
    p_pcr.add_argument("--head-sha", required=True)
    p_pcr.add_argument("--conclusion", required=True)
    p_pcr.add_argument("--title", required=True)
    p_pcr.add_argument("--summary", required=True)
    p_pcr.add_argument("--annotations-file", default=None)
    p_pcr.add_argument("--trust-center-url", default=None)
    p_pcr.add_argument("--checkpoint-id", default=None)
    p_pcr.add_argument("--api-base-url", default=None)
    p_pcr.add_argument("--token", default=None)
    p_pcr.add_argument("--dry-run", action="store_true")
    p_pcr.set_defaults(func=_cmd_publish_check_run)

    p_opr = subparsers.add_parser(
        "open-remediation-pr",
        help="Open an ECDSA P-256 attested remediation PR/MR after verifying Tier-2 human approval.",
    )
    p_opr.add_argument("--provider", default="github")
    p_opr.add_argument("--repository", required=True)
    p_opr.add_argument("--base-branch", default="main")
    p_opr.add_argument("--head-branch", default=None)
    p_opr.add_argument("--title", required=True)
    p_opr.add_argument("--summary", required=True)
    p_opr.add_argument("--patches-file", required=True)
    p_opr.add_argument("--tier2-token", required=True)
    p_opr.add_argument("--key-id", required=True)
    p_opr.add_argument("--private-key", required=True)
    p_opr.add_argument("--trust-center-url", default=None)
    p_opr.add_argument("--checkpoint-id", default=None)
    p_opr.add_argument("--api-base-url", default=None)
    p_opr.add_argument("--token", default=None)
    p_opr.add_argument("--dry-run", action="store_true")
    p_opr.set_defaults(func=_cmd_open_remediation_pr)

    # ---- Phase 32: Enterprise OIDC/SSO RBAC & Tier-2 Human Approval Token Authority ----
    p_mt2 = subparsers.add_parser(
        "mint-tier2-token",
        help="Mint an ECDSA P-256 signed, scope-bound Tier-2 Human Approval Token.",
    )
    p_mt2.add_argument("--project-id", required=True)
    p_mt2.add_argument("--approver-sub", required=True)
    p_mt2.add_argument("--approver-email", required=True)
    p_mt2.add_argument("--approver-role", default="security_approver")
    p_mt2.add_argument("--action-scope", default="pr:open")
    p_mt2.add_argument("--patches-file", default=None)
    p_mt2.add_argument("--ttl-seconds", type=int, default=900)
    p_mt2.add_argument("--multi-use", action="store_true")
    p_mt2.add_argument("--key-id", required=True)
    p_mt2.add_argument("--private-key", required=True)
    p_mt2.set_defaults(func=_cmd_mint_tier2_token)

    p_vt2 = subparsers.add_parser(
        "verify-tier2-token",
        help="Verify and optionally consume a signed Tier-2 Human Approval Token.",
    )
    p_vt2.add_argument("--token", required=True)
    p_vt2.add_argument("--project-id", required=True)
    p_vt2.add_argument("--action-scope", default="pr:open")
    p_vt2.add_argument("--patches-file", default=None)
    p_vt2.add_argument("--trusted-keys", required=True)
    p_vt2.add_argument("--replay-db", default=None)
    p_vt2.add_argument("--consume", action="store_true")
    p_vt2.set_defaults(func=_cmd_verify_tier2_token)

    # ---- Phase 33: Zero-Trust Deployment Admission Gatekeeper & Runtime Quarantine ----
    p_ea = subparsers.add_parser(
        "evaluate-admission",
        help="Evaluate a deployment against signed provenance, RFC 6962 transparency proof, and posture.",
    )
    p_ea.add_argument("--project-id", required=True)
    p_ea.add_argument("--environment", default="production")
    p_ea.add_argument("--workload-name", required=True)
    p_ea.add_argument("--artifact-sha256", required=True)
    p_ea.add_argument("--attestation-file", required=True)
    p_ea.add_argument("--proof-file", default=None)
    p_ea.add_argument("--manifest-file", default=None)
    p_ea.add_argument("--trusted-keys", required=True)
    p_ea.add_argument("--critical-cves", type=int, default=0)
    p_ea.add_argument("--high-cves", type=int, default=0)
    p_ea.add_argument("--max-critical-cves", type=int, default=0)
    p_ea.add_argument("--max-high-cves", type=int, default=0)
    p_ea.add_argument("--tier2-token", default=None)
    p_ea.add_argument("--replay-db", default=None)
    p_ea.add_argument("--decision-log", default=None)
    p_ea.add_argument("--skip-transparency", action="store_true")
    p_ea.set_defaults(func=_cmd_evaluate_admission)

    p_iq = subparsers.add_parser(
        "issue-quarantine",
        help="Evaluate runtime drift telemetry and issue an ECDSA P-256 signed QuarantineOrder.",
    )
    p_iq.add_argument("--project-id", required=True)
    p_iq.add_argument("--workload-id", required=True)
    p_iq.add_argument("--expected-sha256", required=True)
    p_iq.add_argument("--observed-sha256", required=True)
    p_iq.add_argument("--expected-audit-head", default=None)
    p_iq.add_argument("--observed-audit-head", default=None)
    p_iq.add_argument("--unauthorized-cap", action="append", default=None)
    p_iq.add_argument("--unexpected-egress", action="append", default=None)
    p_iq.add_argument("--key-id", required=True)
    p_iq.add_argument("--private-key", required=True)
    p_iq.set_defaults(func=_cmd_issue_quarantine)

    # ---- Phase 34: Cross-Region Federated Trust Mesh & M-of-N Quorum Co-Signing ----
    p_qc = subparsers.add_parser(
        "quorum-cosign",
        help="Create or co-sign an M-of-N threshold governance proposal and verify quorum status.",
    )
    p_qc.add_argument("--proposal-file", required=True)
    p_qc.add_argument("--project-id", default="default-project")
    p_qc.add_argument("--action-type", default="KEY_ROTATION")
    p_qc.add_argument("--target-digest", default="")
    p_qc.add_argument("--required-quorum", type=int, default=2)
    p_qc.add_argument("--approver-sub", required=True)
    p_qc.add_argument("--approver-role", default="security_approver")
    p_qc.add_argument("--key-id", required=True)
    p_qc.add_argument("--private-key", required=True)
    p_qc.add_argument("--trusted-keys", required=True)
    p_qc.set_defaults(func=_cmd_quorum_cosign)

    p_fc = subparsers.add_parser(
        "federate-checkpoint",
        help="Ingest and verify a peer region SignedTreeHead checkpoint with split-view equivocation checks.",
    )
    p_fc.add_argument("--mesh-state", required=True)
    p_fc.add_argument("--region-id", required=True)
    p_fc.add_argument("--origin", default="crs-forge.transparency.local")
    p_fc.add_argument("--checkpoint-file", required=True)
    p_fc.add_argument("--trusted-keys", default=None)
    p_fc.set_defaults(func=_cmd_federate_checkpoint)

    # ---- Phase 35: Unified Enterprise Command Center & Portable Offline Auditor Kit ----
    p_eak = subparsers.add_parser(
        "export-auditor-kit",
        help="Export a portable, self-contained cryptographic verification bundle for external auditors.",
    )
    p_eak.add_argument("--project-id", required=True)
    p_eak.add_argument("--trusted-keys", required=True)
    p_eak.add_argument("--audit-log", default=None)
    p_eak.add_argument("--transparency-log", default=None)
    p_eak.add_argument("--mesh-state", default=None)
    p_eak.add_argument("--admission-log", default=None)
    p_eak.add_argument("--quorum-file", default=None)
    p_eak.add_argument("--origin", default="crs-forge.transparency.local")
    p_eak.add_argument("--key-id", required=True)
    p_eak.add_argument("--private-key", required=True)
    p_eak.add_argument("--out", required=True)
    p_eak.add_argument("--verifier-script-out", default=None)
    p_eak.set_defaults(func=_cmd_export_auditor_kit)

    p_vak = subparsers.add_parser(
        "verify-auditor-kit",
        help="Independently verify all cryptographic proofs inside an Offline Auditor Verification Kit.",
    )
    p_vak.add_argument("--kit-file", required=True)
    p_vak.set_defaults(func=_cmd_verify_auditor_kit)

    # ---- Phase 36: Hardware Enclave Quote Verification & Air-Gap Data Diode ----
    p_veq = subparsers.add_parser(
        "verify-enclave-quote",
        help="Verify a signed TPM 2.0 / TEE hardware quote and PCR extend measurements.",
    )
    p_veq.add_argument("--quote-file", required=True)
    p_veq.add_argument("--trusted-keys", required=True)
    p_veq.add_argument("--expected-pcrs", required=True)
    p_veq.add_argument("--enclave-type", default=None)
    p_veq.add_argument("--nonce", default=None)
    p_veq.set_defaults(func=_cmd_verify_enclave_quote)

    p_dex = subparsers.add_parser(
        "diode-export",
        help="Export a signed incremental Air-Gap Diode Capsule with RFC 6962 consistency proof.",
    )
    p_dex.add_argument("--state-file", required=True)
    p_dex.add_argument("--log-path", required=True)
    p_dex.add_argument("--project-id", default="default-project")
    p_dex.add_argument("--origin", default="crs-forge.diode.local")
    p_dex.add_argument("--key-id", required=True)
    p_dex.add_argument("--private-key", required=True)
    p_dex.add_argument("--out", required=True)
    p_dex.set_defaults(func=_cmd_diode_export)

    p_din = subparsers.add_parser(
        "diode-ingest",
        help="Verify and ingest an inbound Air-Gap Diode Capsule across an air-gap boundary.",
    )
    p_din.add_argument("--state-file", required=True)
    p_din.add_argument("--capsule-file", required=True)
    p_din.add_argument("--trusted-keys", required=True)
    p_din.set_defaults(func=_cmd_diode_ingest)

    # ---- Phase 38: C++17 Guard Deterministic Fuzzing & Microsecond Benchmark ----
    p_bg = subparsers.add_parser(
        "benchmark-guard",
        help="Run deterministic adversarial fuzzing and microsecond latency benchmark on C++17 Guard.",
    )
    p_bg.add_argument("--iterations", type=int, default=120)
    p_bg.add_argument("--fuzz-cases", type=int, default=48)
    p_bg.add_argument("--seed", type=int, default=20261214)
    p_bg.set_defaults(func=_cmd_benchmark_guard)

    # ---- Ergonomic Quickstart Commands (init / scan) ----
    p_init = subparsers.add_parser(
        "init",
        help="Initialize an ECDSA P-256 operator keypair, trusted key registry, and signed workspace scope.",
    )
    p_init.add_argument("--workspace", default=".")
    p_init.add_argument("--deny", default=".env,secrets/**,*.pem")
    p_init.add_argument("--project-id", default=None)
    p_init.add_argument("--operator-id", default="operator@crs-forge.local")
    p_init.add_argument("--key-id", default="crs-forge-local-key")
    p_init.add_argument("--valid-days", type=int, default=30)
    p_init.set_defaults(func=_cmd_init)

    p_scan = subparsers.add_parser(
        "scan",
        help="Run a C++17 Guard-mediated workspace scan and export a SARIF v2.1.0 report.",
    )
    p_scan.add_argument("--workspace", default=".")
    p_scan.add_argument("--out", default=".crs-forge/report.sarif")
    p_scan.add_argument("--deny", default=".env,secrets/**,*.pem")
    p_scan.add_argument("--scope-file", default=None)
    p_scan.add_argument("--trusted-keys", default=None)
    p_scan.add_argument("--operator-id", default="operator@crs-forge.local")
    p_scan.add_argument("--approval-token", default=None)
    p_scan.add_argument("--correlation-id", default=None)
    p_scan.set_defaults(func=_cmd_scan)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())