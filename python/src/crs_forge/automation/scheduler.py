from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.automation.alert_dispatcher import AlertEvent, SignedAlertDispatcher
from crs_forge.trust_center.sla_monitor import evaluate_trust_sla


class ContinuousTrustScheduler:
    """Evaluates Trust SLA health on demand or in a background loop and dispatches signed alerts on drift."""

    def __init__(
        self,
        *,
        project_id: str,
        certificate_envelope: dict[str, Any] | None = None,
        vault_envelope: dict[str, Any] | None = None,
        audit_log_path: str | Path | None = None,
        certin_dossiers: list[dict[str, Any]] | None = None,
        trusted_public_keys: dict[str, str] | None = None,
        min_days_remaining: int = 14,
        base_dir: str | Path | None = None,
        dispatcher: SignedAlertDispatcher | None = None,
        webhook_url: str = "dry-run://local",
        channel: str = "webhook",
        routing_key: str = "",
        hmac_secret: str | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        dry_run: bool = False,
        run_log_path: str | Path | None = None,
    ) -> None:
        self.project_id = project_id
        self.certificate_envelope = certificate_envelope
        self.vault_envelope = vault_envelope
        self.audit_log_path = audit_log_path
        self.certin_dossiers = certin_dossiers
        self.trusted_public_keys = trusted_public_keys
        self.min_days_remaining = min_days_remaining
        self.base_dir = base_dir
        self.dispatcher = dispatcher or SignedAlertDispatcher()
        self.webhook_url = webhook_url
        self.channel = channel
        self.routing_key = routing_key
        self.hmac_secret = hmac_secret
        self.key_id = key_id
        self.private_key_path = private_key_path
        self.dry_run = dry_run
        self.run_log_path = Path(run_log_path) if run_log_path is not None else None

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._runs_completed = 0

    @property
    def runs_completed(self) -> int:
        return self._runs_completed

    def _append_run_record(self, record: dict[str, Any]) -> None:
        if self.run_log_path is None:
            return
        self.run_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.run_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")

    def run_once(self, *, now_utc: datetime | None = None) -> dict[str, Any]:
        eval_dt = now_utc or datetime.now(timezone.utc)
        run_id = f"sched_{uuid.uuid4().hex[:16]}"

        sla_report = evaluate_trust_sla(
            project_id=self.project_id,
            certificate_envelope=self.certificate_envelope,
            vault_envelope=self.vault_envelope,
            audit_log_path=self.audit_log_path,
            certin_dossiers=self.certin_dossiers,
            trusted_public_keys=self.trusted_public_keys,
            min_days_remaining=self.min_days_remaining,
            base_dir=self.base_dir,
            now_utc=eval_dt,
        )

        dispatched_alerts: list[dict[str, Any]] = []
        for violation in sla_report.get("violations") or []:
            code = str(violation.get("code", "SLA_VIOLATION"))
            severity = str(violation.get("severity", "HIGH"))
            message = str(violation.get("message", "Trust SLA violation detected."))
            event = AlertEvent(
                project_id=self.project_id,
                code=code,
                severity=severity,
                title=f"Trust SLA Violation: {code}",
                summary=message,
                dedup_key=f"crs-forge-sla-{self.project_id}-{code.lower()}",
                details={
                    "run_id": run_id,
                    "sla_status": sla_report.get("status"),
                    "checks_passed": sla_report.get("checks_passed"),
                    "checks_total": sla_report.get("checks_total"),
                },
                occurred_at_utc=eval_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            res = self.dispatcher.dispatch(
                event,
                webhook_url=self.webhook_url,
                channel=self.channel,
                routing_key=self.routing_key,
                hmac_secret=self.hmac_secret,
                key_id=self.key_id,
                private_key_path=self.private_key_path,
                dry_run=self.dry_run,
            )
            dispatched_alerts.append(res.to_dict())

        record = {
            "run_id": run_id,
            "project_id": self.project_id,
            "executed_at_utc": eval_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sla_compliant": sla_report["sla_compliant"],
            "status": sla_report["status"],
            "checks_passed": sla_report["checks_passed"],
            "checks_total": sla_report["checks_total"],
            "violations_count": len(sla_report.get("violations") or []),
            "alerts_dispatched": sum(1 for a in dispatched_alerts if a["delivered"]),
            "alerts_suppressed": sum(1 for a in dispatched_alerts if a["suppressed_by_cooldown"]),
            "sla_report": sla_report,
            "alert_results": dispatched_alerts,
        }
        self._runs_completed += 1
        self._append_run_record(record)
        return record

    def start(self, *, interval_seconds: float = 60.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.run_once()
                if self._stop_event.wait(timeout=max(0.01, float(interval_seconds))):
                    break

        self._thread = threading.Thread(
            target=_loop,
            name=f"crs-forge-trust-scheduler-{self.project_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self, *, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None


def read_scheduler_history(
    run_log_path: str | Path | None,
    *,
    limit: int = 25,
) -> list[dict[str, Any]]:
    if run_log_path is None:
        return []
    p = Path(run_log_path)
    if not p.is_file():
        return []
    lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    out: list[dict[str, Any]] = []
    for raw in reversed(lines[-max(1, int(limit)):]):
        try:
            rec = json.loads(raw)
            if isinstance(rec, dict):
                out.append(rec)
        except Exception:
            continue
    return out