"""Structured JSON logging and Prometheus-format metrics registry."""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import Any, Dict


def log_json(level: str, event: str, **fields: Any) -> None:
    """Emit a single-line JSON log record to stderr for SIEM/log ingestion."""
    record = {
        "ts": round(time.time(), 3),
        "level": level.upper(),
        "service": "ouroboros-sentinel",
        "event": event,
        **fields,
    }
    sys.stderr.write(json.dumps(record, separators=(",", ":")) + "\n")


class MetricsRegistry:
    """Thread-safe zero-dependency Prometheus text-format metrics store."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: Dict[str, int] = {
            "ouroboros_http_requests_total": 0,
            "ouroboros_rate_limited_total": 0,
            "ouroboros_auth_rejected_total": 0,
            "ouroboros_webhooks_verified_total": 0,
            "ouroboros_webhooks_rejected_total": 0,
            "ouroboros_audits_passed_total": 0,
            "ouroboros_audits_failed_total": 0,
            "ouroboros_cwe_findings_total": 0,
        }
        self._gauges: Dict[str, float] = {
            "ouroboros_oracle_nonce": 1.0,
            "ouroboros_rpc_connected": 0.0,
            "ouroboros_gas_shield_eth": 0.0,
            "ouroboros_settled_usdc": 0.0,
        }

    def inc(self, name: str, value: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + value

    def set_gauge(self, name: str, value: float) -> None:
        with self._lock:
            self._gauges[name] = float(value)

    def render_prometheus(self) -> str:
        lines = []
        with self._lock:
            for k, v in sorted(self._counters.items()):
                lines.append(f"# TYPE {k} counter")
                lines.append(f"{k} {v}")
            for k, v in sorted(self._gauges.items()):
                lines.append(f"# TYPE {k} gauge")
                lines.append(f"{k} {v}")
        return "\n".join(lines) + "\n"
