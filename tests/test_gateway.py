"""End-to-end HTTP gateway security, metrics, and webhook integration tests."""

import hashlib
import hmac
import http.client
import json
import threading
import unittest

from ouroboros_sentinel.config import Settings
from ouroboros_sentinel.gateway.server import create_server


class TestSentinelGateway(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "unit_test_webhook_secret_32chars_ok"
        self.api_key = "unit_test_api_key_24chars_ok"
        settings = Settings(
            rpc_url="http://127.0.0.1:1",
            github_webhook_secret=self.secret,
            oracle_secret=self.secret,
            api_key=self.api_key,
            max_body_bytes=4096,
            rate_limit_rpm=50,
        )
        self.server = create_server(host="127.0.0.1", port=0, settings=settings)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.state.close()
        self.server.server_close()

    def _request_raw(self, method: str, path: str, body: bytes = b"", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(
                method,
                path,
                body=body if method == "POST" else None,
                headers=headers or {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, dict(resp.getheaders()), raw
        finally:
            conn.close()

    def _request(self, method: str, path: str, body: bytes = b"", headers=None):
        status, hdrs, raw = self._request_raw(method, path, body, headers)
        return status, hdrs, json.loads(raw)

    def test_dashboard_ui_served(self) -> None:
        status, hdrs, raw = self._request_raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertIn("OUROBOROS SENTINEL", raw)

    def test_livez_and_security_headers(self) -> None:
        status, hdrs, data = self._request("GET", "/livez")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "alive")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertIn("X-Request-Id", hdrs)

    def test_health_endpoint(self) -> None:
        status, _, data = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["posture"], "LIVE_GATEWAY_LISTENER")
        self.assertEqual(data["webhook_events_processed"], 0)

    def test_api_key_enforced_on_audit_and_metrics(self) -> None:
        status, _, _ = self._request("POST", "/audit", b'{"code":"x=1"}')
        self.assertEqual(status, 401)

        status_ok, _, body_ok = self._request(
            "POST",
            "/audit",
            b'{"code":"x = 1\\n"}',
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
            },
        )
        self.assertEqual(status_ok, 200)
        self.assertTrue(body_ok["passed"])

        m_status, _, m_text = self._request_raw(
            "GET", "/metrics", headers={"Authorization": f"Bearer {self.api_key}"}
        )
        self.assertEqual(m_status, 200)
        self.assertIn("ouroboros_audits_passed_total 1", m_text)

    def test_payload_too_large_rejected(self) -> None:
        big_payload = b'{"code":"' + (b"a" * 5000) + b'"}'
        status, _, data = self._request(
            "POST",
            "/audit",
            big_payload,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
            },
        )
        self.assertEqual(status, 413)
        self.assertEqual(data["error"], "Payload Too Large")

    def test_webhook_rejects_bad_hmac(self) -> None:
        status, _, data = self._request(
            "POST", "/webhook/github", b'{"action":"opened"}'
        )
        self.assertEqual(status, 401)
        self.assertFalse(data["verified"])

    def test_webhook_accepts_valid_hmac_and_records_ledger(self) -> None:
        payload = json.dumps(
            {
                "repository": {"full_name": "nedjmekqr/ouroboros-sentinel"},
                "patch_diff": (
                    "@require_auth\ndef update_ok(current_user):\n    return 1\n"
                ),
                "settled_usdc": 100.0,
            }
        ).encode("utf-8")
        sig = (
            "sha256="
            + hmac.new(
                self.secret.encode("utf-8"), payload, hashlib.sha256
            ).hexdigest()
        )
        status, _, data = self._request(
            "POST",
            "/webhook/github",
            payload,
            headers={
                "Content-Type": "application/json",
                "X-Hub-Signature-256": sig,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["webhook_verified"])
        self.assertTrue(data["audit"]["passed"])
        self.assertEqual(
            data["eip712_oracle_attestation"]["typed_data_v4"]["message"]["nonce"],
            1,
        )

        a_status, _, a_data = self._request(
            "GET",
            "/attestations",
            headers={"X-API-Key": self.api_key},
        )
        self.assertEqual(a_status, 200)
        self.assertEqual(len(a_data["attestations"]), 1)

    def test_clients_and_income_endpoints(self) -> None:
        hdrs = {
            "Content-Type": "application/json",
            "X-API-Key": self.api_key,
        }
        c_status, _, c_data = self._request(
            "POST",
            "/clients",
            json.dumps(
                {
                    "name": "Acme Base DeFi",
                    "repository": "acme/vault-contracts",
                    "contact_email": "sec@acme.xyz",
                    "plan_tier": "institutional",
                    "status": "active",
                    "monthly_retainer_usdc": 650.0,
                }
            ).encode("utf-8"),
            headers=hdrs,
        )
        self.assertEqual(c_status, 201)
        self.assertEqual(c_data["client"]["status"], "active")

        i_status, _, i_data = self._request(
            "POST",
            "/income",
            json.dumps(
                {
                    "repository": "acme/vault-contracts",
                    "amount_usdc": 650.0,
                    "tx_hash": "0x" + ("a" * 64),
                    "status": "settled",
                    "notes": "Month 1 institutional retainer",
                }
            ).encode("utf-8"),
            headers=hdrs,
        )
        self.assertEqual(i_status, 201)
        self.assertEqual(i_data["summary"]["settled_usdc_total"], 650.0)
        self.assertEqual(i_data["summary"]["active_clients"], 1)

        g_status, _, g_data = self._request("GET", "/income", headers=hdrs)
        self.assertEqual(g_status, 200)
        self.assertEqual(len(g_data["income"]), 1)

    def test_audit_handles_malformed_json(self) -> None:
        status, _, data = self._request(
            "POST",
            "/audit",
            b"{not-json",
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("Malformed JSON", data["error"])


if __name__ == "__main__":
    unittest.main()
