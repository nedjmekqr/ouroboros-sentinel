"""Tests for production config fail-closed validation, rate limiter, and SQLite ledger."""

from pathlib import Path
import tempfile
import unittest

from ouroboros_sentinel.config import Settings
from ouroboros_sentinel.gateway.security import TokenBucketRateLimiter
from ouroboros_sentinel.storage.ledger import AttestationLedger


class TestInstitutionalSecurityAndLedger(unittest.TestCase):
    def test_production_readiness_fails_closed_on_missing_secrets(self) -> None:
        insecure = Settings(environment="production")
        errors = insecure.validate_production_readiness()
        self.assertEqual(len(errors), 4)

    def test_production_readiness_passes_with_strong_secrets(self) -> None:
        secure = Settings(
            environment="production",
            github_webhook_secret="w" * 40,
            oracle_secret="o" * 40,
            api_key="a" * 32,
            ledger_db_path="/var/lib/ouroboros-sentinel/ledger.db",
        )
        self.assertEqual(secure.validate_production_readiness(), [])

    def test_rate_limiter_enforces_burst_limit(self) -> None:
        limiter = TokenBucketRateLimiter(requests_per_minute=2)
        self.assertTrue(limiter.allow("203.0.113.10")[0])
        self.assertTrue(limiter.allow("203.0.113.10")[0])
        allowed, retry_after = limiter.allow("203.0.113.10")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_sqlite_ledger_persists_nonce_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "ledger.db")
            ledger1 = AttestationLedger(db_path)
            self.assertEqual(ledger1.allocate_nonce(), 1)
            self.assertEqual(ledger1.allocate_nonce(), 2)
            ledger1.record_attestation(
                nonce=2,
                repository="nedjmekqr/ouroboros-sentinel",
                patch_sha256="abc",
                audit_passed=True,
                cwe_violations=0,
                attestation={"eip712_digest": "0x" + ("1" * 64)},
            )
            ledger1.close()

            ledger2 = AttestationLedger(db_path)
            self.assertEqual(ledger2.current_nonce(), 3)
            self.assertEqual(ledger2.allocate_nonce(), 3)
            rows = ledger2.recent_attestations(limit=5)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["nonce"], 2)
            ledger2.close()


if __name__ == "__main__":
    unittest.main()
