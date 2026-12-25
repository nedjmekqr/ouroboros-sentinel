"""Tests for GovernanceWatchdog threshold alerting."""

import unittest

from ouroboros_sentinel.governor.watchdog import (
    GovernanceThresholds,
    GovernanceWatchdog,
)


class TestGovernanceWatchdog(unittest.TestCase):
    def test_triggers_rpc_down_after_threshold(self) -> None:
        wd = GovernanceWatchdog(
            thresholds=GovernanceThresholds(max_consecutive_rpc_failures=2)
        )
        self.assertEqual(wd.evaluate_telemetry({"rpc_connected": False}), [])
        alerts = wd.evaluate_telemetry({"rpc_connected": False})
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].code, "ALERT_RPC_DOWN")

    def test_triggers_low_gas_shield_alert(self) -> None:
        wd = GovernanceWatchdog(
            thresholds=GovernanceThresholds(min_gas_shield_eth=0.01)
        )
        alerts = wd.evaluate_telemetry(
            {"rpc_connected": True, "gas_shield_eth": 0.002}
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].code, "ALERT_ETH_GAS_LOW")

    def test_triggers_cwe_alert(self) -> None:
        wd = GovernanceWatchdog()
        alerts = wd.evaluate_telemetry(
            {"rpc_connected": True, "gas_shield_eth": 0.5},
            recent_cwe_count=2,
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].code, "ALERT_CWE_DETECTED")


if __name__ == "__main__":
    unittest.main()
