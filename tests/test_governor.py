"""Tests for OuroborosGovernor (Base Mainnet RPC & USDC receipts)."""

import unittest

from ouroboros_sentinel.config import (
    BASE_NATIVE_USDC_CONTRACT,
    DEFAULT_OWNER_TREASURY,
    ERC20_TRANSFER_TOPIC,
)
from ouroboros_sentinel.governor.base_rpc import OuroborosGovernor


class TestOuroborosGovernor(unittest.TestCase):
    def test_encode_balance_of_call(self) -> None:
        encoded = OuroborosGovernor.encode_balance_of_call(DEFAULT_OWNER_TREASURY)
        self.assertTrue(encoded.startswith("0x70a08231"))
        self.assertEqual(len(encoded), 74)

    def test_verify_usdc_transfer_receipt_success(self) -> None:
        recipient_topic = (
            "0x"
            + DEFAULT_OWNER_TREASURY.lower().removeprefix("0x").rjust(64, "0")
        )
        receipt = {
            "status": "0x1",
            "transactionHash": "0xabc123",
            "logs": [
                {
                    "address": BASE_NATIVE_USDC_CONTRACT,
                    "topics": [
                        ERC20_TRANSFER_TOPIC,
                        "0x" + ("1" * 64),
                        recipient_topic,
                    ],
                    "data": hex(650_000_000),
                }
            ],
        }
        result = OuroborosGovernor.verify_usdc_transfer_receipt(
            receipt, min_usdc_amount=100.0
        )
        self.assertTrue(result["verified"])
        self.assertEqual(result["settled_usdc"], 650.0)

    def test_next_nonce_increments(self) -> None:
        gov = OuroborosGovernor()
        self.assertEqual(gov.next_nonce(), 1)
        self.assertEqual(gov.next_nonce(), 2)
        self.assertEqual(gov.oracle_nonce, 3)


if __name__ == "__main__":
    unittest.main()
