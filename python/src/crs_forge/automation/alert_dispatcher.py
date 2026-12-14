from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

TransportFn = Callable[[str, bytes, dict[str, str], float], tuple[int, str]]


@dataclass(frozen=True)
class AlertEvent:
    project_id: str
    code: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str
    summary: str
    dedup_key: str = ""
    source: str = "crs-forge-trust-monitor"
    details: dict[str, Any] = field(default_factory=dict)
    occurred_at_utc: str = ""

    def resolved_dedup_key(self) -> str:
        if self.dedup_key.strip():
            return self.dedup_key.strip()[:255]
        raw = f"{self.project_id}:{self.code}".encode("utf-8")
        return f"crs-forge-{hashlib.sha256(raw).hexdigest()[:24]}"

    def resolved_timestamp(self) -> str:
        if self.occurred_at_utc.strip():
            return self.occurred_at_utc.strip()
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class AlertDeliveryResult:
    delivered: bool
    suppressed_by_cooldown: bool
    channel: str
    dedup_key: str
    attempts: int
    http_status: int
    response_body: str
    headers: dict[str, str]
    payload: dict[str, Any]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_ecdsa_public_key(key_material: str) -> ec.EllipticCurvePublicKey:
    raw = key_material.strip()
    if raw.startswith("-----BEGIN "):
        pub = serialization.load_pem_public_key(raw.encode("utf-8"))
    else:
        pub = serialization.load_der_public_key(base64.b64decode(raw))
    if not isinstance(pub, ec.EllipticCurvePublicKey):
        raise ValueError("Trusted key is not an ECDSA elliptic curve public key.")
    return pub


def _map_pagerduty_severity(severity: str) -> str:
    sev = severity.strip().upper()
    if sev == "CRITICAL":
        return "critical"
    if sev == "HIGH":
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "info"


def format_alert_payload(
    event: AlertEvent,
    *,
    channel: str = "webhook",
    routing_key: str = "",
) -> dict[str, Any]:
    """Formats an AlertEvent for PagerDuty Events API v2, Slack Block Kit, or generic JSON webhook."""
    ch = channel.strip().lower()
    ts = event.resolved_timestamp()
    dedup = event.resolved_dedup_key()

    if ch == "pagerduty":
        return {
            "routing_key": routing_key,
            "event_action": "trigger",
            "dedup_key": dedup,
            "client": "CRS-Forge Security Guard",
            "payload": {
                "summary": f"[{event.project_id}] {event.title}: {event.summary}"[:1024],
                "source": event.source,
                "severity": _map_pagerduty_severity(event.severity),
                "timestamp": ts,
                "component": "crs-forge-trust-monitor",
                "class": event.code,
                "custom_details": {
                    "project_id": event.project_id,
                    "code": event.code,
                    "crs_severity": event.severity.upper(),
                    **event.details,
                },
            },
        }

    if ch == "slack":
        return {
            "text": f"[{event.severity.upper()}] {event.project_id} - {event.title}: {event.summary}",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"CRS-Forge Alert [{event.severity.upper()}]: {event.title}"[:150],
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Project:*\n`{event.project_id}`"},
                        {"type": "mrkdwn", "text": f"*Rule Code:*\n`{event.code}`"},
                        {"type": "mrkdwn", "text": f"*Dedup Key:*\n`{dedup}`"},
                        {"type": "mrkdwn", "text": f"*Timestamp (UTC):*\n`{ts}`"},
                    ],
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": event.summary},
                },
            ],
        }

    return {
        "schema_version": "1.0",
        "alert_id": f"alt_{uuid.uuid4().hex[:16]}",
        "project_id": event.project_id,
        "code": event.code,
        "severity": event.severity.upper(),
        "title": event.title,
        "summary": event.summary,
        "dedup_key": dedup,
        "source": event.source,
        "occurred_at_utc": ts,
        "details": event.details,
    }


def sign_webhook_payload(
    raw_body: bytes,
    *,
    timestamp_epoch: int | None = None,
    hmac_secret: str | None = None,
    key_id: str | None = None,
    private_key_path: str | Path | None = None,
) -> dict[str, str]:
    """Produces replay-resistant HMAC-SHA256 and/or ECDSA P-256 signature headers for outbound alerts."""
    ts = int(timestamp_epoch if timestamp_epoch is not None else time.time())
    headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "CRS-Forge-AlertDispatcher/1.0",
        "X-CRS-Forge-Timestamp": str(ts),
    }

    if hmac_secret:
        base_bytes = f"v1:{ts}:".encode("utf-8") + raw_body
        digest = hmac.new(hmac_secret.encode("utf-8"), base_bytes, hashlib.sha256).hexdigest()
        headers["X-CRS-Forge-Signature-256"] = f"v1={digest}"

    if private_key_path:
        pem_bytes = Path(private_key_path).read_bytes()
        priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(priv_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Private key must be an ECDSA P-256 PEM key.")
        signed_material = f"v1:{ts}:".encode("utf-8") + raw_body
        sig_der = priv_key.sign(signed_material, ec.ECDSA(hashes.SHA256()))
        headers["X-CRS-Forge-ECDSA-Key-Id"] = (key_id or "default").strip()
        headers["X-CRS-Forge-ECDSA-Signature"] = base64.b64encode(sig_der).decode("ascii")

    return headers


def verify_webhook_alert_signatures(
    raw_body: bytes,
    headers: dict[str, str],
    *,
    hmac_secret: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    now_epoch: int | None = None,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    """Verifies replay window, HMAC-SHA256 header, and/or ECDSA P-256 header on a signed alert."""
    norm = {k.lower(): v for k, v in headers.items()}
    ts_raw = norm.get("x-crs-forge-timestamp", "")
    if not ts_raw:
        return False, "Missing X-CRS-Forge-Timestamp header."
    try:
        ts = int(ts_raw)
    except ValueError:
        return False, "Invalid X-CRS-Forge-Timestamp header."

    cur = int(now_epoch if now_epoch is not None else time.time())
    if abs(cur - ts) > max_skew_seconds:
        return False, f"Alert timestamp outside +/-{max_skew_seconds}s replay tolerance."

    signed_material = f"v1:{ts}:".encode("utf-8") + raw_body
    verified_any = False

    if hmac_secret is not None:
        sig_hdr = norm.get("x-crs-forge-signature-256", "")
        if not sig_hdr.startswith("v1="):
            return False, "Missing or malformed X-CRS-Forge-Signature-256 header."
        expected = "v1=" + hmac.new(hmac_secret.encode("utf-8"), signed_material, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig_hdr):
            return False, "HMAC-SHA256 signature mismatch."
        verified_any = True

    if trusted_public_keys is not None:
        kid = norm.get("x-crs-forge-ecdsa-key-id", "")
        ecdsa_b64 = norm.get("x-crs-forge-ecdsa-signature", "")
        if not kid or not ecdsa_b64:
            return False, "Missing X-CRS-Forge-ECDSA-Key-Id or X-CRS-Forge-ECDSA-Signature header."
        if kid not in trusted_public_keys:
            return False, f"Untrusted alert signing key_id: {kid!r}."
        try:
            pub = _load_ecdsa_public_key(trusted_public_keys[kid])
            pub.verify(base64.b64decode(ecdsa_b64), signed_material, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError, Exception) as exc:
            return False, f"ECDSA P-256 alert signature verification failed: {exc}"
        verified_any = True

    if not verified_any:
        return False, "No verification material (hmac_secret or trusted_public_keys) provided."

    return True, "Alert cryptographic signature(s) and timestamp verified."


class AlertStateStore:
    """Atomic JSON state store for alert deduplication and cooldown suppression."""

    def __init__(self, state_path: str | Path | None = None) -> None:
        self.state_path = Path(state_path) if state_path is not None else None
        self._memory_state: dict[str, dict[str, Any]] = {}

    def _load(self) -> dict[str, dict[str, Any]]:
        if self.state_path is None:
            return dict(self._memory_state)
        if not self.state_path.is_file():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, state: dict[str, dict[str, Any]]) -> None:
        if self.state_path is None:
            self._memory_state = dict(state)
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
        tmp_path.replace(self.state_path)

    def is_suppressed(self, dedup_key: str, *, cooldown_seconds: int, now_epoch: float) -> bool:
        if cooldown_seconds <= 0:
            return False
        state = self._load()
        entry = state.get(dedup_key)
        if not isinstance(entry, dict):
            return False
        last_sent = float(entry.get("last_sent_epoch", 0.0))
        return (now_epoch - last_sent) < float(cooldown_seconds)

    def record_delivery(self, dedup_key: str, *, channel: str, status: int, now_epoch: float) -> None:
        state = self._load()
        prev = state.get(dedup_key) if isinstance(state.get(dedup_key), dict) else {}
        state[dedup_key] = {
            "last_sent_epoch": now_epoch,
            "delivery_count": int(prev.get("delivery_count", 0)) + 1,
            "last_channel": channel,
            "last_http_status": status,
        }
        self._save(state)


def _default_urllib_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, str]:
    req = urllib.request.Request(url=url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            resp_text = resp.read().decode("utf-8", errors="replace")
            return status, resp_text
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return int(exc.code), err_text


class SignedAlertDispatcher:
    """Dispatches deduplicated, HMAC/ECDSA-signed alerts with exponential backoff retries."""

    def __init__(
        self,
        *,
        state_store: AlertStateStore | None = None,
        transport: TransportFn | None = None,
        cooldown_seconds: int = 3600,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.05,
        timeout_seconds: float = 10.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        self.state_store = state_store or AlertStateStore()
        self.transport = transport or _default_urllib_transport
        self.cooldown_seconds = cooldown_seconds
        self.max_retries = max(1, int(max_retries))
        self.backoff_base_seconds = max(0.0, float(backoff_base_seconds))
        self.timeout_seconds = float(timeout_seconds)
        self.sleep_fn = sleep_fn
        self.clock_fn = clock_fn

    def dispatch(
        self,
        event: AlertEvent,
        *,
        webhook_url: str = "dry-run://local",
        channel: str = "webhook",
        routing_key: str = "",
        hmac_secret: str | None = None,
        key_id: str | None = None,
        private_key_path: str | Path | None = None,
        force: bool = False,
        dry_run: bool = False,
    ) -> AlertDeliveryResult:
        now_ep = float(self.clock_fn())
        dedup = event.resolved_dedup_key()
        payload = format_alert_payload(event, channel=channel, routing_key=routing_key)
        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = sign_webhook_payload(
            raw_body,
            timestamp_epoch=int(now_ep),
            hmac_secret=hmac_secret,
            key_id=key_id,
            private_key_path=private_key_path,
        )

        if not force and self.state_store.is_suppressed(
            dedup, cooldown_seconds=self.cooldown_seconds, now_epoch=now_ep
        ):
            return AlertDeliveryResult(
                delivered=False,
                suppressed_by_cooldown=True,
                channel=channel,
                dedup_key=dedup,
                attempts=0,
                http_status=204,
                response_body="",
                headers=headers,
                payload=payload,
                reason=f"Alert suppressed by deduplication cooldown ({self.cooldown_seconds}s) for dedup_key={dedup!r}.",
            )

        if dry_run or webhook_url.startswith("dry-run://"):
            self.state_store.record_delivery(dedup, channel=channel, status=200, now_epoch=now_ep)
            return AlertDeliveryResult(
                delivered=True,
                suppressed_by_cooldown=False,
                channel=channel,
                dedup_key=dedup,
                attempts=1,
                http_status=200,
                response_body='{"status":"dry_run_accepted"}',
                headers=headers,
                payload=payload,
                reason="Alert signed and recorded in dry-run mode.",
            )

        last_status = 0
        last_body = ""
        for attempt in range(1, self.max_retries + 1):
            try:
                status, resp_body = self.transport(webhook_url, raw_body, headers, self.timeout_seconds)
                last_status = int(status)
                last_body = str(resp_body)
                if 200 <= last_status < 300:
                    self.state_store.record_delivery(dedup, channel=channel, status=last_status, now_epoch=now_ep)
                    return AlertDeliveryResult(
                        delivered=True,
                        suppressed_by_cooldown=False,
                        channel=channel,
                        dedup_key=dedup,
                        attempts=attempt,
                        http_status=last_status,
                        response_body=last_body,
                        headers=headers,
                        payload=payload,
                        reason=f"Alert delivered on attempt {attempt} (HTTP {last_status}).",
                    )
                # Retry only on 429 or 5xx transient server responses
                if last_status != 429 and not (500 <= last_status <= 599):
                    return AlertDeliveryResult(
                        delivered=False,
                        suppressed_by_cooldown=False,
                        channel=channel,
                        dedup_key=dedup,
                        attempts=attempt,
                        http_status=last_status,
                        response_body=last_body,
                        headers=headers,
                        payload=payload,
                        reason=f"Non-retryable HTTP {last_status} from webhook endpoint.",
                    )
            except Exception as exc:
                last_status = 0
                last_body = str(exc)

            if attempt < self.max_retries and self.backoff_base_seconds > 0:
                self.sleep_fn(self.backoff_base_seconds * (2 ** (attempt - 1)))

        return AlertDeliveryResult(
            delivered=False,
            suppressed_by_cooldown=False,
            channel=channel,
            dedup_key=dedup,
            attempts=self.max_retries,
            http_status=last_status,
            response_body=last_body,
            headers=headers,
            payload=payload,
            reason=f"Alert delivery failed after {self.max_retries} attempt(s) (last HTTP {last_status}).",
        )