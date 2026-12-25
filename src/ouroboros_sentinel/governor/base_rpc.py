"""Base Mainnet (Chain ID 8453) JSON-RPC health & USDC settlement governor."""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List
import urllib.error
import urllib.request

from ..config import (
    BASE_CHAIN_ID,
    BASE_NATIVE_USDC_CONTRACT,
    DEFAULT_BASE_MAINNET_RPC,
    DEFAULT_GOVERNOR_INTERVAL_SEC,
    DEFAULT_OWNER_TREASURY,
    ERC20_TRANSFER_TOPIC,
)


class OuroborosGovernor:
    """Monitors Base Mainnet health, ETH gas reserves, and USDC settlements."""

    def __init__(
        self,
        rpc_url: str = DEFAULT_BASE_MAINNET_RPC,
        owner_address: str = DEFAULT_OWNER_TREASURY,
        usdc_contract: str = BASE_NATIVE_USDC_CONTRACT,
        chain_id: int = BASE_CHAIN_ID,
        interval_sec: int = DEFAULT_GOVERNOR_INTERVAL_SEC,
    ) -> None:
        self.rpc_url = rpc_url
        self.owner_address = owner_address
        self.usdc_contract = usdc_contract
        self.expected_chain_id = chain_id
        self.interval_sec = interval_sec
        self.last_telemetry: Dict[str, Any] = {}
        self.aborted_targets_pruned: int = 0
        self._oracle_nonce: int = 1
        self._lock = threading.Lock()
        self._stop_event = threading.Event()

    @property
    def oracle_nonce(self) -> int:
        with self._lock:
            return self._oracle_nonce

    def next_nonce(self) -> int:
        """Atomically allocate and return the next oracle attestation nonce."""
        with self._lock:
            current = self._oracle_nonce
            self._oracle_nonce += 1
            return current

    def _rpc_call(self, method: str, params: List[Any]) -> Any:
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        ).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Ouroboros-Oracle-Governor/2.1",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if "error" in body:
            raise RuntimeError(f"Base RPC error: {body['error']}")
        return body.get("result")

    @staticmethod
    def encode_balance_of_call(address: str) -> str:
        clean = address.lower().removeprefix("0x").rjust(64, "0")
        return "0x70a08231" + clean

    def probe_base_mainnet_settlement(self) -> Dict[str, Any]:
        now = time.time()
        try:
            chain_hex = self._rpc_call("eth_chainId", [])
            chain_id = int(chain_hex, 16)
            block_hex = self._rpc_call("eth_blockNumber", [])
            eth_bal_hex = self._rpc_call(
                "eth_getBalance", [self.owner_address, "latest"]
            )
            usdc_bal_hex = self._rpc_call(
                "eth_call",
                [
                    {
                        "to": self.usdc_contract,
                        "data": self.encode_balance_of_call(self.owner_address),
                    },
                    "latest",
                ],
            )
            eth_wei = int(eth_bal_hex, 16)
            usdc_units = (
                int(usdc_bal_hex, 16)
                if usdc_bal_hex and usdc_bal_hex != "0x"
                else 0
            )
            state: Dict[str, Any] = {
                "posture": "LIVE_GATEWAY_LISTENER",
                "zero_simulation_enforced": True,
                "rpc_endpoint": self.rpc_url,
                "rpc_connected": (chain_id == self.expected_chain_id),
                "chain_id": chain_id,
                "latest_block": int(block_hex, 16),
                "owner_treasury": self.owner_address,
                "usdc_contract": self.usdc_contract,
                "gas_shield_eth": round(eth_wei / 1e18, 6),
                "settled_usdc": round(usdc_units / 1e6, 2),
                "governor_interval_sec": self.interval_sec,
                "oracle_nonce": self.oracle_nonce,
                "checked_at": now,
            }
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            RuntimeError,
            ValueError,
        ) as exc:
            state = {
                "posture": "LIVE_GATEWAY_LISTENER",
                "zero_simulation_enforced": True,
                "rpc_endpoint": self.rpc_url,
                "rpc_connected": False,
                "chain_id": self.expected_chain_id,
                "owner_treasury": self.owner_address,
                "usdc_contract": self.usdc_contract,
                "governor_interval_sec": self.interval_sec,
                "oracle_nonce": self.oracle_nonce,
                "rpc_error": str(exc),
                "checked_at": now,
            }
        with self._lock:
            self.last_telemetry = state
        return state

    @staticmethod
    def verify_usdc_transfer_receipt(
        receipt: Dict[str, Any],
        expected_recipient: str = DEFAULT_OWNER_TREASURY,
        usdc_contract: str = BASE_NATIVE_USDC_CONTRACT,
        min_usdc_amount: float = 0.0,
    ) -> Dict[str, Any]:
        status_ok = receipt.get("status") == "0x1"
        recipient_topic = (
            "0x" + expected_recipient.lower().removeprefix("0x").rjust(64, "0")
        )
        usdc_addr_lower = usdc_contract.lower()

        settled_units = 0
        for log in receipt.get("logs", []):
            if log.get("address", "").lower() != usdc_addr_lower:
                continue
            topics = [t.lower() for t in log.get("topics", [])]
            if (
                len(topics) >= 3
                and topics[0] == ERC20_TRANSFER_TOPIC
                and topics[2] == recipient_topic
            ):
                data_hex = log.get("data", "0x0")
                settled_units += int(data_hex, 16)

        settled_usdc = settled_units / 1e6
        verified = (
            status_ok and settled_usdc >= min_usdc_amount and settled_units > 0
        )
        return {
            "verified": verified,
            "tx_hash": receipt.get("transactionHash"),
            "recipient": expected_recipient,
            "usdc_contract": usdc_contract,
            "settled_usdc": round(settled_usdc, 2),
        }

    def start_daemon_loop(self) -> threading.Thread:
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.probe_base_mainnet_settlement()
                self._stop_event.wait(self.interval_sec)

        thread = threading.Thread(
            target=_loop, name="Ouroboros-Governor", daemon=True
        )
        thread.start()
        return thread

    def stop_daemon_loop(self) -> None:
        self._stop_event.set()
