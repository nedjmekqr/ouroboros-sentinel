"""Tests for OuroborosEIP712Oracle."""

import hashlib
import unittest

from ouroboros_sentinel.oracle.eip712 import OuroborosEIP712Oracle


class TestOuroborosOracle(unittest.TestCase):
    def test_eip712_attestation_shape_and_determinism(self) -> None:
        sha = hashlib.sha256(b"clean_patch").hexdigest()
        att = OuroborosEIP712Oracle.build_eip712_attestation(
            repo_name="nedjmekqr/ouroboros-sentinel",
            commit_or_patch_sha256=sha,
            audit_passed=True,
            cwe_violations=0,
            settled_usdc=650.0,
            nonce=42,
            oracle_secret="test_secret",
        )
        self.assertEqual(att["chain_id"], 8453)
        self.assertTrue(att["eip712_digest"].startswith("0x"))
        self.assertEqual(len(att["eip712_digest"]), 66)
        self.assertTrue(att["oracle_hmac_proof"].startswith("0x"))
        msg = att["typed_data_v4"]["message"]
        self.assertEqual(msg["settledUsdcUnits"], 650_000_000)
        self.assertEqual(msg["nonce"], 42)
        self.assertTrue(msg["auditPassed"])


if __name__ == "__main__":
    unittest.main()
