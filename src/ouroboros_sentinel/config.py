"""Centralized runtime configuration for Ouroboros Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import List

BASE_CHAIN_ID = 8453
DEFAULT_BASE_MAINNET_RPC = "https://mainnet.base.org"
DEFAULT_OWNER_TREASURY = "0x525f743991Ec6de052e3A4706Dc2C138795c513f"
BASE_NATIVE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ERC20_TRANSFER_TOPIC = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)
DEFAULT_GOVERNOR_INTERVAL_SEC = 180
PEP8_MAX_LINE_LENGTH = 88
DEFAULT_REPO_NAME = "nedjmekqr/ouroboros-sentinel"
DEFAULT_ORACLE_SECRET = "ouroboros_oracle_node_key"


@dataclass(frozen=True)
class Settings:
    """Immutable environment-backed settings for the Sentinel node."""

    environment: str = "development"
    rpc_url: str = DEFAULT_BASE_MAINNET_RPC
    chain_id: int = BASE_CHAIN_ID
    owner_treasury: str = DEFAULT_OWNER_TREASURY
    usdc_contract: str = BASE_NATIVE_USDC_CONTRACT
    governor_interval_sec: int = DEFAULT_GOVERNOR_INTERVAL_SEC
    pep8_max_line_length: int = PEP8_MAX_LINE_LENGTH
    github_webhook_secret: str = ""
    oracle_secret: str = DEFAULT_ORACLE_SECRET
    api_key: str = ""
    default_repo_name: str = DEFAULT_REPO_NAME
    host: str = "127.0.0.1"
    port: int = 8000
    max_body_bytes: int = 1_048_576
    rate_limit_rpm: int = 120
    cors_allowed_origin: str = ""
    ledger_db_path: str = ":memory:"

    def validate_production_readiness(self) -> List[str]:
        """Return list of configuration errors blocking production startup."""
        errors: List[str] = []
        if self.environment.lower() != "production":
            return errors
        if not self.github_webhook_secret or len(self.github_webhook_secret) < 32:
            errors.append(
                "GITHUB_WEBHOOK_SECRET must be set (>= 32 chars) in production."
            )
        if (
            not self.oracle_secret
            or self.oracle_secret == DEFAULT_ORACLE_SECRET
            or len(self.oracle_secret) < 32
        ):
            errors.append(
                "OUROBOROS_ORACLE_SECRET must be a unique secret (>= 32 chars)."
            )
        if not self.api_key or len(self.api_key) < 24:
            errors.append(
                "OUROBOROS_API_KEY must be set (>= 24 chars) in production."
            )
        if self.ledger_db_path == ":memory:":
            errors.append(
                "OUROBOROS_LEDGER_DB must point to persistent storage in production."
            )
        return errors

    @classmethod
    def from_env(cls) -> "Settings":
        webhook_secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
        oracle_secret = (
            os.environ.get("OUROBOROS_ORACLE_SECRET")
            or webhook_secret
            or DEFAULT_ORACLE_SECRET
        )
        env_name = os.environ.get("OUROBOROS_ENV", "development").strip().lower()
        default_cors = "" if env_name == "production" else "*"
        return cls(
            environment=env_name,
            rpc_url=os.environ.get("BASE_MAINNET_RPC", DEFAULT_BASE_MAINNET_RPC),
            chain_id=int(os.environ.get("BASE_CHAIN_ID", str(BASE_CHAIN_ID))),
            owner_treasury=os.environ.get(
                "OWNER_TREASURY_ADDRESS", DEFAULT_OWNER_TREASURY
            ),
            usdc_contract=os.environ.get(
                "BASE_NATIVE_USDC_CONTRACT", BASE_NATIVE_USDC_CONTRACT
            ),
            governor_interval_sec=int(
                os.environ.get(
                    "GOVERNOR_INTERVAL_SEC", str(DEFAULT_GOVERNOR_INTERVAL_SEC)
                )
            ),
            pep8_max_line_length=int(
                os.environ.get("PEP8_MAX_LINE_LENGTH", str(PEP8_MAX_LINE_LENGTH))
            ),
            github_webhook_secret=webhook_secret,
            oracle_secret=oracle_secret,
            api_key=os.environ.get("OUROBOROS_API_KEY", ""),
            default_repo_name=os.environ.get(
                "OUROBOROS_DEFAULT_REPO", DEFAULT_REPO_NAME
            ),
            host=os.environ.get("OUROBOROS_HOST", "127.0.0.1"),
            port=int(os.environ.get("OUROBOROS_PORT", "8000")),
            max_body_bytes=int(
                os.environ.get("OUROBOROS_MAX_BODY_BYTES", "1048576")
            ),
            rate_limit_rpm=int(os.environ.get("OUROBOROS_RATE_LIMIT_RPM", "120")),
            cors_allowed_origin=os.environ.get(
                "OUROBOROS_CORS_ORIGIN", default_cors
            ),
            ledger_db_path=os.environ.get("OUROBOROS_LEDGER_DB", ":memory:"),
        )
