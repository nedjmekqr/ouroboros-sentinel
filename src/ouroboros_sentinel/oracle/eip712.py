"""EIP-712 typed structured data & HMAC attestation builder for Base Mainnet."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional

from ..config import BASE_CHAIN_ID, DEFAULT_OWNER_TREASURY


class OuroborosEIP712Oracle:
    """Builds EIP-712 `AuditAttestation` payloads and deterministic HMAC proofs."""

    DOMAIN_NAME = "OuroborosSentinelOracle"
    DOMAIN_VERSION = "1"

    @classmethod
    def build_eip712_attestation(
        cls,
        repo_name: str,
        commit_or_patch_sha256: str,
        audit_passed: bool,
        cwe_violations: int,
        settled_usdc: float,
        nonce: int,
        verifying_contract: str = DEFAULT_OWNER_TREASURY,
        chain_id: int = BASE_CHAIN_ID,
        oracle_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        issued_at = int(time.time())
        usdc_units = int(round(settled_usdc * 1_000_000))
        padded_sha = (
            "0x" + commit_or_patch_sha256.removeprefix("0x").ljust(64, "0")[:64]
        )

        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "AuditAttestation": [
                    {"name": "repository", "type": "string"},
                    {"name": "patchSha256", "type": "bytes32"},
                    {"name": "auditPassed", "type": "bool"},
                    {"name": "cweViolations", "type": "uint256"},
                    {"name": "settledUsdcUnits", "type": "uint256"},
                    {"name": "issuedAt", "type": "uint256"},
                    {"name": "nonce", "type": "uint256"},
                ],
            },
            "primaryType": "AuditAttestation",
            "domain": {
                "name": cls.DOMAIN_NAME,
                "version": cls.DOMAIN_VERSION,
                "chainId": chain_id,
                "verifyingContract": verifying_contract,
            },
            "message": {
                "repository": repo_name,
                "patchSha256": padded_sha,
                "auditPassed": bool(audit_passed),
                "cweViolations": int(cwe_violations),
                "settledUsdcUnits": usdc_units,
                "issuedAt": issued_at,
                "nonce": int(nonce),
            },
        }

        domain_bytes = json.dumps(
            typed_data["domain"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        struct_bytes = json.dumps(
            typed_data["message"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

        domain_separator = hashlib.sha3_256(domain_bytes).digest()
        struct_hash = hashlib.sha3_256(struct_bytes).digest()
        eip712_preimage = b"\x19\x01" + domain_separator + struct_hash
        eip712_digest = "0x" + hashlib.sha3_256(eip712_preimage).hexdigest()

        secret_key = (
            oracle_secret
            or os.environ.get("OUROBOROS_ORACLE_SECRET")
            or os.environ.get("GITHUB_WEBHOOK_SECRET")
            or "ouroboros_oracle_node_key"
        ).encode("utf-8")
        oracle_hmac_proof = (
            "0x" + hmac.new(secret_key, eip712_preimage, hashlib.sha256).hexdigest()
        )

        return {
            "chain_id": chain_id,
            "verifying_contract": verifying_contract,
            "domain_separator": "0x" + domain_separator.hex(),
            "struct_hash": "0x" + struct_hash.hex(),
            "eip712_digest": eip712_digest,
            "oracle_hmac_proof": oracle_hmac_proof,
            "typed_data_v4": typed_data,
        }
