"""Institutional-grade zero-dependency HTTP gateway for Ouroboros Sentinel."""

from __future__ import annotations

from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
from typing import Any, Dict, Optional, Tuple
import uuid

from ..auditor.engine import OuroborosAuditor
from ..config import Settings
from ..governor.base_rpc import OuroborosGovernor
from ..observability import MetricsRegistry, log_json
from ..oracle.eip712 import OuroborosEIP712Oracle
from ..storage.ledger import AttestationLedger
from .dashboard import render_dashboard_html
from .security import (
    TokenBucketRateLimiter,
    verify_api_key,
    verify_github_webhook_signature,
)


class GatewayState:
    """Thread-safe shared state injected into HTTP request handlers."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        governor: Optional[OuroborosGovernor] = None,
        ledger: Optional[AttestationLedger] = None,
        metrics: Optional[MetricsRegistry] = None,
    ) -> None:
        self.settings = settings or Settings.from_env()
        self.governor = governor or OuroborosGovernor(
            rpc_url=self.settings.rpc_url,
            owner_address=self.settings.owner_treasury,
            usdc_contract=self.settings.usdc_contract,
            chain_id=self.settings.chain_id,
            interval_sec=self.settings.governor_interval_sec,
        )
        self.ledger = ledger or AttestationLedger(self.settings.ledger_db_path)
        self.metrics = metrics or MetricsRegistry()
        self.rate_limiter = TokenBucketRateLimiter(self.settings.rate_limit_rpm)
        self._lock = threading.Lock()
        self._webhook_events_processed = 0
        self.metrics.set_gauge("ouroboros_oracle_nonce", self.ledger.current_nonce())

    @property
    def webhook_events_processed(self) -> int:
        with self._lock:
            return self._webhook_events_processed

    def increment_webhooks(self) -> int:
        with self._lock:
            self._webhook_events_processed += 1
            return self._webhook_events_processed

    def close(self) -> None:
        self.governor.stop_daemon_loop()
        self.ledger.close()


class SentinelHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying an explicit GatewayState instance."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        state: GatewayState,
    ) -> None:
        self.state = state
        super().__init__(server_address, handler_cls)


class SentinelGatewayHandler(BaseHTTPRequestHandler):
    """Handles health, metrics, audit, EIP-712 attestation, and webhooks."""

    server: SentinelHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        log_json(
            "INFO",
            "http_access",
            client=self.address_string(),
            message=format % args,
        )

    def _client_ip(self) -> str:
        forwarded = self.headers.get("CF-Connecting-IP") or self.headers.get(
            "X-Forwarded-For", ""
        )
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def _send_security_headers(self, request_id: str) -> None:
        cors_origin = self.server.state.settings.cors_allowed_origin
        if cors_origin:
            self.send_header("Access-Control-Allow-Origin", cors_origin)
            self.send_header(
                "Access-Control-Allow-Headers",
                "Content-Type, X-Hub-Signature-256, X-API-Key, Authorization",
            )
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("X-Request-Id", request_id)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
        )

    def _send_json(
        self,
        status_code: int,
        data: Dict[str, Any],
        request_id: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        raw = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self._send_security_headers(request_id)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_text(
        self,
        status_code: int,
        text: str,
        content_type: str,
        request_id: str,
    ) -> None:
        raw = text.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self._send_security_headers(request_id)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _check_rate_limit(self, request_id: str) -> bool:
        state = self.server.state
        state.metrics.inc("ouroboros_http_requests_total")
        allowed, retry_after = state.rate_limiter.allow(self._client_ip())
        if not allowed:
            state.metrics.inc("ouroboros_rate_limited_total")
            self._send_json(
                429,
                {"error": "Rate limit exceeded", "retry_after_sec": retry_after},
                request_id,
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    def _require_api_key(self, state: GatewayState, request_id: str) -> bool:
        expected = os.environ.get("OUROBOROS_API_KEY") or state.settings.api_key
        provided = self.headers.get("X-API-Key") or self.headers.get(
            "Authorization", ""
        )
        if not verify_api_key(provided, expected):
            state.metrics.inc("ouroboros_auth_rejected_total")
            self._send_json(
                401,
                {"error": "Unauthorized: invalid or missing API key"},
                request_id,
            )
            return False
        return True

    def _read_raw_body(
        self, state: GatewayState, request_id: str
    ) -> Optional[bytes]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(
                400, {"error": "Invalid Content-Length header"}, request_id
            )
            return None
        if length > state.settings.max_body_bytes:
            self._send_json(
                413,
                {
                    "error": "Payload Too Large",
                    "max_bytes": state.settings.max_body_bytes,
                },
                request_id,
            )
            return None
        return self.rfile.read(max(0, length))

    def _read_json_body(
        self, state: GatewayState, request_id: str
    ) -> Optional[Dict[str, Any]]:
        raw = self._read_raw_body(state, request_id)
        if raw is None:
            return None
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400, {"error": f"Malformed JSON payload: {exc}"}, request_id
            )
            return None
        if not isinstance(payload, dict):
            self._send_json(
                400, {"error": "JSON payload must be an object"}, request_id
            )
            return None
        return payload

    def do_OPTIONS(self) -> None:
        req_id = self.headers.get("X-Request-Id") or uuid.uuid4().hex
        self._send_json(200, {"ok": True}, req_id)

    def do_GET(self) -> None:
        req_id = self.headers.get("X-Request-Id") or uuid.uuid4().hex
        state = self.server.state
        if not self._check_rate_limit(req_id):
            return

        if self.path in ("/", "/dashboard"):
            self._send_text(
                200,
                render_dashboard_html(),
                "text/html; charset=utf-8",
                req_id,
            )
            return

        if self.path == "/livez":
            self._send_json(200, {"status": "alive", "ts": time.time()}, req_id)
            return

        if self.path == "/metrics":
            if not self._require_api_key(state, req_id):
                return
            self._send_text(
                200,
                state.metrics.render_prometheus(),
                "text/plain; version=0.0.4; charset=utf-8",
                req_id,
            )
            return

        if self.path == "/attestations":
            if not self._require_api_key(state, req_id):
                return
            self._send_json(
                200,
                {"attestations": state.ledger.recent_attestations(limit=20)},
                req_id,
            )
            return

        if self.path == "/clients":
            if not self._require_api_key(state, req_id):
                return
            self._send_json(
                200,
                {
                    "summary": state.ledger.revenue_summary(),
                    "clients": state.ledger.list_clients(limit=100),
                },
                req_id,
            )
            return

        if self.path == "/income":
            if not self._require_api_key(state, req_id):
                return
            self._send_json(
                200,
                {
                    "summary": state.ledger.revenue_summary(),
                    "income": state.ledger.list_income(limit=100),
                },
                req_id,
            )
            return

        if self.path in ("/health", "/status", "/ready", "/readyz"):
            telemetry = state.governor.probe_base_mainnet_settlement()
            telemetry["oracle_nonce"] = state.ledger.current_nonce()
            telemetry["webhook_events_processed"] = state.webhook_events_processed
            telemetry["environment"] = state.settings.environment
            state.metrics.set_gauge(
                "ouroboros_rpc_connected",
                1.0 if telemetry.get("rpc_connected") else 0.0,
            )
            if "gas_shield_eth" in telemetry:
                state.metrics.set_gauge(
                    "ouroboros_gas_shield_eth", telemetry["gas_shield_eth"]
                )
            if "settled_usdc" in telemetry:
                state.metrics.set_gauge(
                    "ouroboros_settled_usdc", telemetry["settled_usdc"]
                )
            self._send_json(200, telemetry, req_id)
            return

        self._send_json(404, {"error": "Endpoint not found"}, req_id)

    def do_POST(self) -> None:
        req_id = self.headers.get("X-Request-Id") or uuid.uuid4().hex
        state = self.server.state
        if not self._check_rate_limit(req_id):
            return

        if self.path == "/webhook/github":
            self._handle_github_webhook(state, req_id)
            return
        if self.path == "/oracle/attest":
            if not self._require_api_key(state, req_id):
                return
            self._handle_oracle_attest(state, req_id)
            return
        if self.path == "/audit":
            if not self._require_api_key(state, req_id):
                return
            self._handle_audit(state, req_id)
            return
        if self.path == "/clients":
            if not self._require_api_key(state, req_id):
                return
            self._handle_upsert_client(state, req_id)
            return
        if self.path == "/income":
            if not self._require_api_key(state, req_id):
                return
            self._handle_record_income(state, req_id)
            return

        self._send_json(404, {"error": "Endpoint not found"}, req_id)

    def _record_audit_metrics(self, state: GatewayState, report: Any) -> None:
        if report.passed:
            state.metrics.inc("ouroboros_audits_passed_total")
        else:
            state.metrics.inc("ouroboros_audits_failed_total")
        if report.cwe_violation_count:
            state.metrics.inc(
                "ouroboros_cwe_findings_total", report.cwe_violation_count
            )

    def _issue_attestation(
        self,
        state: GatewayState,
        repo_name: str,
        report: Any,
        settled_usdc: float,
    ) -> Dict[str, Any]:
        nonce = state.ledger.allocate_nonce()
        state.metrics.set_gauge("ouroboros_oracle_nonce", state.ledger.current_nonce())
        attestation = OuroborosEIP712Oracle.build_eip712_attestation(
            repo_name=repo_name,
            commit_or_patch_sha256=report.patch_sha256,
            audit_passed=report.passed,
            cwe_violations=report.cwe_violation_count,
            settled_usdc=settled_usdc,
            nonce=nonce,
            verifying_contract=state.settings.owner_treasury,
            chain_id=state.settings.chain_id,
            oracle_secret=state.settings.oracle_secret,
        )
        state.ledger.record_attestation(
            nonce=nonce,
            repository=repo_name,
            patch_sha256=report.patch_sha256,
            audit_passed=report.passed,
            cwe_violations=report.cwe_violation_count,
            attestation=attestation,
        )
        return attestation

    def _handle_github_webhook(self, state: GatewayState, req_id: str) -> None:
        raw = self._read_raw_body(state, req_id)
        if raw is None:
            return
        secret = (
            os.environ.get("GITHUB_WEBHOOK_SECRET")
            or state.settings.github_webhook_secret
        )
        sig = self.headers.get("X-Hub-Signature-256", "")
        if not verify_github_webhook_signature(raw, sig, secret):
            state.metrics.inc("ouroboros_webhooks_rejected_total")
            self._send_json(
                401,
                {
                    "verified": False,
                    "error": (
                        "Rejected: Invalid or missing X-Hub-Signature-256 HMAC"
                    ),
                },
                req_id,
            )
            return

        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400, {"error": f"Malformed JSON payload: {exc}"}, req_id
            )
            return

        state.metrics.inc("ouroboros_webhooks_verified_total")
        state.increment_webhooks()
        diff_text = payload.get("patch_diff", "")
        repo_name = payload.get("repository", {}).get(
            "full_name", state.settings.default_repo_name
        )
        if not diff_text:
            self._send_json(
                200,
                {
                    "webhook_verified": True,
                    "posture": "LIVE_GATEWAY_LISTENER",
                    "event_action": payload.get("action", "received"),
                },
                req_id,
            )
            return

        report = OuroborosAuditor.audit_code_or_patch(
            diff_text, max_line_length=state.settings.pep8_max_line_length
        )
        self._record_audit_metrics(state, report)
        attestation = self._issue_attestation(
            state, repo_name, report, float(payload.get("settled_usdc", 0.0))
        )
        self._send_json(
            200,
            {
                "webhook_verified": True,
                "posture": "LIVE_GATEWAY_LISTENER",
                "audit": asdict(report),
                "eip712_oracle_attestation": attestation,
            },
            req_id,
        )

    def _handle_oracle_attest(self, state: GatewayState, req_id: str) -> None:
        payload = self._read_json_body(state, req_id)
        if payload is None:
            return
        code = payload.get("code", "")
        report = OuroborosAuditor.audit_code_or_patch(
            code, max_line_length=state.settings.pep8_max_line_length
        )
        self._record_audit_metrics(state, report)
        attestation = self._issue_attestation(
            state,
            payload.get("repository", state.settings.default_repo_name),
            report,
            float(payload.get("settled_usdc", 650.0)),
        )
        self._send_json(
            200,
            {
                "audit": asdict(report),
                "eip712_oracle_attestation": attestation,
            },
            req_id,
        )

    def _handle_audit(self, state: GatewayState, req_id: str) -> None:
        payload = self._read_json_body(state, req_id)
        if payload is None:
            return
        report = OuroborosAuditor.audit_code_or_patch(
            payload.get("code", ""),
            max_line_length=state.settings.pep8_max_line_length,
        )
        self._record_audit_metrics(state, report)
        self._send_json(200, asdict(report), req_id)

    def _handle_upsert_client(self, state: GatewayState, req_id: str) -> None:
        payload = self._read_json_body(state, req_id)
        if payload is None:
            return
        name = str(payload.get("name", "")).strip()
        repo = str(payload.get("repository", "")).strip()
        if not name or not repo:
            self._send_json(
                400,
                {"error": "Both 'name' and 'repository' are required"},
                req_id,
            )
            return
        client = state.ledger.upsert_client(
            name=name,
            repository=repo,
            contact_email=str(payload.get("contact_email", "")),
            plan_tier=str(payload.get("plan_tier", "standard")),
            status=str(payload.get("status", "lead")),
            monthly_retainer_usdc=float(
                payload.get("monthly_retainer_usdc", 0.0)
            ),
        )
        self._send_json(201, {"client": client}, req_id)

    def _handle_record_income(self, state: GatewayState, req_id: str) -> None:
        payload = self._read_json_body(state, req_id)
        if payload is None:
            return
        try:
            amount = float(payload.get("amount_usdc", 0.0))
        except (TypeError, ValueError):
            self._send_json(400, {"error": "Invalid amount_usdc"}, req_id)
            return
        if amount <= 0:
            self._send_json(
                400, {"error": "amount_usdc must be greater than 0"}, req_id
            )
            return
        record = state.ledger.record_income(
            amount_usdc=amount,
            repository=str(payload.get("repository", "")),
            client_id=payload.get("client_id"),
            tx_hash=str(payload.get("tx_hash", "")),
            chain_id=int(payload.get("chain_id", state.settings.chain_id)),
            status=str(payload.get("status", "settled")),
            notes=str(payload.get("notes", "")),
        )
        self._send_json(
            201,
            {"income": record, "summary": state.ledger.revenue_summary()},
            req_id,
        )


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    settings: Optional[Settings] = None,
    governor: Optional[OuroborosGovernor] = None,
    ledger: Optional[AttestationLedger] = None,
) -> SentinelHTTPServer:
    """Create a configured SentinelHTTPServer instance."""
    state = GatewayState(settings=settings, governor=governor, ledger=ledger)
    return SentinelHTTPServer((host, port), SentinelGatewayHandler, state)
