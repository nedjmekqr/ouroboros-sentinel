"""Autonomous threshold watchdog for Ouroboros Sentinel governance."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
import time
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

from ..observability import log_json


@dataclass(frozen=True)
class GovernanceThresholds:
    """Operational thresholds that trigger Chief Project Lead alerts."""

    min_gas_shield_eth: float = 0.005
    max_consecutive_rpc_failures: int = 3
    max_cwe_violations_per_check: int = 1

    @classmethod
    def from_env(cls) -> "GovernanceThresholds":
        return cls(
            min_gas_shield_eth=float(
                os.environ.get("OUROBOROS_MIN_GAS_ETH", "0.005")
            ),
            max_consecutive_rpc_failures=int(
                os.environ.get("OUROBOROS_MAX_RPC_FAILS", "3")
            ),
            max_cwe_violations_per_check=int(
                os.environ.get("OUROBOROS_MAX_CWE_ALERT", "1")
            ),
        )


@dataclass
class ThresholdAlert:
    """Structured alert emitted when a governance threshold is breached."""

    code: str
    severity: str
    message: str
    observed: Any
    threshold: Any
    ts: float


class GovernanceWatchdog:
    """Evaluates telemetry against institutional thresholds and dispatches alerts."""

    def __init__(
        self,
        thresholds: Optional[GovernanceThresholds] = None,
        alert_webhook_url: str = "",
    ) -> None:
        self.thresholds = thresholds or GovernanceThresholds.from_env()
        self.alert_webhook_url = alert_webhook_url or os.environ.get(
            "OUROBOROS_ALERT_WEBHOOK_URL", ""
        )
        self.consecutive_rpc_failures = 0

    def evaluate_telemetry(
        self, telemetry: Dict[str, Any], recent_cwe_count: int = 0
    ) -> List[ThresholdAlert]:
        """Inspect telemetry and return any triggered threshold alerts."""
        now = time.time()
        alerts: List[ThresholdAlert] = []

        if not telemetry.get("rpc_connected", False):
            self.consecutive_rpc_failures += 1
            if (
                self.consecutive_rpc_failures
                >= self.thresholds.max_consecutive_rpc_failures
            ):
                alerts.append(
                    ThresholdAlert(
                        code="ALERT_RPC_DOWN",
                        severity="CRITICAL",
                        message=(
                            "Base Mainnet RPC unreachable for "
                            f"{self.consecutive_rpc_failures} consecutive probes."
                        ),
                        observed=self.consecutive_rpc_failures,
                        threshold=self.thresholds.max_consecutive_rpc_failures,
                        ts=now,
                    )
                )
        else:
            self.consecutive_rpc_failures = 0
            gas_eth = float(telemetry.get("gas_shield_eth", 0.0))
            if gas_eth < self.thresholds.min_gas_shield_eth:
                alerts.append(
                    ThresholdAlert(
                        code="ALERT_ETH_GAS_LOW",
                        severity="HIGH",
                        message=(
                            f"ETH Gas Shield ({gas_eth} ETH) fell below "
                            f"{self.thresholds.min_gas_shield_eth} ETH."
                        ),
                        observed=gas_eth,
                        threshold=self.thresholds.min_gas_shield_eth,
                        ts=now,
                    )
                )

        if recent_cwe_count >= self.thresholds.max_cwe_violations_per_check:
            alerts.append(
                ThresholdAlert(
                    code="ALERT_CWE_DETECTED",
                    severity="HIGH",
                    message=(
                        f"Detected {recent_cwe_count} CWE security violation(s) "
                        "in recent audited patches."
                    ),
                    observed=recent_cwe_count,
                    threshold=self.thresholds.max_cwe_violations_per_check,
                    ts=now,
                )
            )

        for alert in alerts:
            log_json("WARN", "threshold_breached", **asdict(alert))
            if self.alert_webhook_url:
                self._dispatch_webhook(alert)

        return alerts

    def _dispatch_webhook(self, alert: ThresholdAlert) -> bool:
        body = json.dumps(
            {
                "service": "ouroboros-sentinel",
                "alert": asdict(alert),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.alert_webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0):
                return True
        except (urllib.error.URLError, TimeoutError, OSError):
            return False
