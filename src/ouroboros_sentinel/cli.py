"""Command-line interface for Ouroboros Sentinel."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import signal
import sys
import threading
from typing import List, Optional

from .auditor.engine import OuroborosAuditor
from .config import Settings
from .gateway.server import create_server
from .observability import log_json
from .oracle.eip712 import OuroborosEIP712Oracle


def run_selftest(settings: Settings) -> int:
    att = OuroborosEIP712Oracle.build_eip712_attestation(
        repo_name=settings.default_repo_name,
        commit_or_patch_sha256=hashlib.sha256(b"test_patch").hexdigest(),
        audit_passed=True,
        cwe_violations=0,
        settled_usdc=650.0,
        nonce=1,
        verifying_contract=settings.owner_treasury,
        chain_id=settings.chain_id,
        oracle_secret=settings.oracle_secret,
    )
    assert att["chain_id"] == settings.chain_id
    assert att["eip712_digest"].startswith("0x") and len(att["eip712_digest"]) == 66
    print(json.dumps({"oracle_selftest": "PASSED", "eip712": att}, indent=2))
    return 0


def run_audit_file(file_path: str, settings: Settings) -> int:
    src = Path(file_path).read_text(encoding="utf-8")
    report = OuroborosAuditor.audit_code_or_patch(
        src, max_line_length=settings.pep8_max_line_length
    )
    print(json.dumps(asdict(report), indent=2))
    return 0 if report.passed else 1


def main(argv: Optional[List[str]] = None) -> int:
    settings = Settings.from_env()
    parser = argparse.ArgumentParser(
        prog="ouroboros-sentinel",
        description="Ouroboros Oracle & Sentinel Server (Base Mainnet 8453)",
    )
    parser.add_argument(
        "--selftest", action="store_true", help="Run EIP-712 self-test"
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate production readiness configuration",
    )
    parser.add_argument(
        "--audit", metavar="FILE", help="Audit a Python file or unified diff"
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Run LIVE_GATEWAY_LISTENER HTTP daemon",
    )
    parser.add_argument(
        "--host",
        default=settings.host,
        help=f"Bind address (default {settings.host})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=settings.port,
        help=f"Listen port (default {settings.port})",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest(settings)

    if args.check_config:
        errors = settings.validate_production_readiness()
        print(
            json.dumps(
                {
                    "environment": settings.environment,
                    "ready": not errors,
                    "errors": errors,
                },
                indent=2,
            )
        )
        return 0 if not errors else 1

    if args.audit:
        return run_audit_file(args.audit, settings)

    if args.serve:
        errors = settings.validate_production_readiness()
        if errors:
            for err in errors:
                log_json("ERROR", "config_validation_failed", detail=err)
            return 2

        server = create_server(host=args.host, port=args.port, settings=settings)
        server.state.governor.start_daemon_loop()

        def _handle_signal(signum: int, _frame: object) -> None:
            log_json("INFO", "shutdown_signal_received", signal=signum)
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)

        log_json(
            "INFO",
            "gateway_started",
            host=args.host,
            port=args.port,
            environment=settings.environment,
            ledger_db=settings.ledger_db_path,
        )
        try:
            server.serve_forever()
        finally:
            server.state.close()
            server.server_close()
            log_json("INFO", "gateway_stopped")
        return 0

    parser.print_help()
    return 0
