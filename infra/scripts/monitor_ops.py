#!/usr/bin/env python3
"""Ouroboros Sentinel v2.2 — 1-Command CEO Daily Ops Briefing CLI.

Zero-dependency Python 3.10+ operational monitor for the live Cloudflare
Workers + Base Mainnet (Chain ID 8453) deployment.

Usage:
    python infra/scripts/monitor_ops.py
    python infra/scripts/monitor_ops.py --json
    OUROBOROS_API_KEY=... python infra/scripts/monitor_ops.py
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

DEFAULT_BASE_URL = "https://sentinel.ouroboros-sentinel.workers.dev"
DEFAULT_TREASURY = "0x525f743991Ec6de052e3A4706Dc2C138795c513f"
DEFAULT_TIMEOUT_SEC = 15
USER_AGENT = "Ouroboros-Sentinel-Ops-Monitor/2.2"

SHOWCASE_REPOS: tuple[str, ...] = (
    "Polymarket/agents",
    "HammerGPT/Hyper-Alpha-Arena",
    "nedjmekqr/ouroboros-sentinel",
)


def _fetch_json(
    url: str,
    api_key: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SEC,
) -> tuple[int, dict[str, Any] | None, str | None]:
    """Perform a GET request and return (http_status, json_body, error_msg)."""
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if api_key:
        headers["X-API-Key"] = api_key

    req = Request(url, headers=headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                return status, None, f"Invalid JSON response: {exc}"
            if not isinstance(data, dict):
                return status, {"data": data}, None
            return status, data, None
    except HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            pass
        return int(exc.code), None, f"HTTP {exc.code}: {body or exc.reason}"
    except URLError as exc:
        return 0, None, f"Network error: {exc.reason}"
    except Exception as exc:
        return 0, None, f"Request failed: {exc}"


def check_health(base_url: str, timeout: int) -> dict[str, Any]:
    """Check /health for Base Mainnet block, ETH gas shield, and USDC."""
    url = f"{base_url.rstrip('/')}/health"
    status, data, err = _fetch_json(url, timeout=timeout)
    if err or data is None:
        return {
            "ok": False,
            "http_status": status,
            "url": url,
            "error": err or "Empty response",
        }

    rpc_connected = bool(data.get("rpc_connected", False))
    return {
        "ok": status == 200 and rpc_connected,
        "http_status": status,
        "url": url,
        "posture": data.get("posture", "UNKNOWN"),
        "environment": data.get("environment", "unknown"),
        "chain_id": data.get("chain_id"),
        "rpc_connected": rpc_connected,
        "rpc_endpoint": data.get("rpc_endpoint"),
        "latest_block": data.get("latest_block"),
        "owner_treasury": data.get("owner_treasury", DEFAULT_TREASURY),
        "gas_shield_eth": data.get("gas_shield_eth"),
        "settled_usdc_onchain": data.get("settled_usdc"),
        "oracle_nonce": data.get("oracle_nonce"),
        "webhook_events_processed": data.get("webhook_events_processed"),
        "rpc_error": data.get("rpc_error"),
    }


def check_revenue_and_clients(
    base_url: str,
    api_key: str,
    timeout: int,
) -> dict[str, Any]:
    """Check authenticated /clients and /income endpoints."""
    if not api_key:
        return {
            "ok": False,
            "skipped": True,
            "reason": (
                "OUROBOROS_API_KEY not set; skipping /clients and /income."
            ),
        }

    root = base_url.rstrip("/")
    c_status, c_data, c_err = _fetch_json(
        f"{root}/clients", api_key=api_key, timeout=timeout
    )
    i_status, i_data, i_err = _fetch_json(
        f"{root}/income", api_key=api_key, timeout=timeout
    )

    if c_err or c_data is None or i_err or i_data is None:
        return {
            "ok": False,
            "skipped": False,
            "clients_http_status": c_status,
            "income_http_status": i_status,
            "error": "; ".join(e for e in (c_err, i_err) if e),
        }

    clients = c_data.get("clients") or []
    income_rows = i_data.get("income") or []
    summary = i_data.get("summary") or c_data.get("summary") or {}

    lead_count = 0
    active_mrr = 0.0
    lead_mrr = 0.0
    for client in clients:
        if not isinstance(client, dict):
            continue
        c_state = str(client.get("status", "")).strip().lower()
        retainer = float(client.get("monthly_retainer_usdc") or 0.0)
        if c_state == "lead":
            lead_count += 1
            lead_mrr += retainer
        elif c_state == "active":
            active_mrr += retainer

    active_clients = int(summary.get("active_clients", 0))
    total_clients = int(summary.get("total_clients", len(clients)))
    settled_usdc = round(float(summary.get("settled_usdc_total", 0.0)), 2)
    pending_usdc = round(float(summary.get("pending_usdc_total", 0.0)), 2)
    pipeline_mrr = round(lead_mrr + active_mrr, 2)

    return {
        "ok": True,
        "skipped": False,
        "lead_count": lead_count,
        "active_clients": active_clients,
        "total_clients": total_clients,
        "active_mrr_usdc": round(active_mrr, 2),
        "lead_pipeline_mrr_usdc": round(lead_mrr, 2),
        "pipeline_mrr_usdc": pipeline_mrr,
        "settled_usdc_ledger": settled_usdc,
        "pending_usdc_ledger": pending_usdc,
        "income_record_count": len(income_rows),
    }


def check_reputation(
    base_url: str,
    repos: list[str],
    timeout: int,
) -> list[dict[str, Any]]:
    """Check /api/v1/reputation/<org>/<repo> for showcase repositories."""
    root = base_url.rstrip("/")
    results: list[dict[str, Any]] = []
    for repo in repos:
        clean_repo = repo.strip().strip("/")
        encoded = "/".join(quote(part, safe="") for part in clean_repo.split("/"))
        url = f"{root}/api/v1/reputation/{encoded}"
        status, data, err = _fetch_json(url, timeout=timeout)
        if err or data is None:
            results.append(
                {
                    "repository": clean_repo,
                    "ok": False,
                    "http_status": status,
                    "error": err or "Empty response",
                }
            )
            continue
        results.append(
            {
                "repository": data.get("repository", clean_repo),
                "ok": status == 200,
                "http_status": status,
                "status": data.get("status", "UNKNOWN"),
                "cwe_violations": data.get("cwe_violations"),
                "latest_nonce": data.get("latest_nonce"),
                "attestation_count": data.get("attestation_count", 0),
                "continuously_monitored": bool(
                    data.get("continuously_monitored", False)
                ),
                "trust_page_url": data.get("trust_page_url"),
                "badge_url": data.get("badge_url"),
            }
        )
    return results


def _fmt_num(val: Any, prefix: str = "", suffix: str = "") -> str:
    if val is None:
        return "N/A"
    if isinstance(val, int):
        return f"{prefix}{val:,}{suffix}"
    if isinstance(val, float):
        return f"{prefix}{val:,.2f}{suffix}"
    return f"{prefix}{val}{suffix}"


def render_briefing(report: dict[str, Any]) -> str:
    """Format a concise terminal CEO daily briefing."""
    health = report["health"]
    crm = report["revenue_crm"]
    reps = report["showcase_reputation"]

    lines: list[str] = [
        "=" * 72,
        "OUROBOROS SENTINEL v2.2 — CEO DAILY OPS BRIEFING",
        f"Timestamp : {report['checked_at_utc']}",
        f"Endpoint  : {report['base_url']}",
        "=" * 72,
        "",
        "[1] BASE MAINNET (CHAIN 8453) & TREASURY HEALTH",
    ]

    if health.get("ok"):
        eth_val = health.get("gas_shield_eth")
        eth_str = f"{eth_val:.6f} ETH" if isinstance(eth_val, (int, float)) else "N/A"
        lines.extend(
            [
                f"  Status          : OK ({health.get('posture')})",
                f"  Base Block      : {_fmt_num(health.get('latest_block'))} "
                f"(Chain ID {health.get('chain_id')})",
                f"  ETH Gas Shield  : {eth_str}",
                f"  On-Chain USDC   : "
                f"{_fmt_num(health.get('settled_usdc_onchain'), prefix='$')}",
                f"  Treasury        : {health.get('owner_treasury')}",
                f"  Oracle Nonce    : {_fmt_num(health.get('oracle_nonce'))} | "
                f"Webhooks: {_fmt_num(health.get('webhook_events_processed'))}",
            ]
        )
    else:
        lines.append(
            f"  Status          : DEGRADED ({health.get('error') or health.get('rpc_error')})"
        )

    lines.extend(["", "[2] CLIENTS, PIPELINE & USDC LEDGER (/clients, /income)"])
    if crm.get("skipped"):
        lines.append(f"  Skipped         : {crm.get('reason')}")
    elif not crm.get("ok"):
        lines.append(f"  Error           : {crm.get('error')}")
    else:
        lines.extend(
            [
                f"  Leads           : {crm['lead_count']} "
                f"(Total CRM records: {crm['total_clients']})",
                f"  Active Clients  : {crm['active_clients']}",
                f"  Pipeline MRR    : "
                f"{_fmt_num(crm['pipeline_mrr_usdc'], prefix='$', suffix='/mo')} "
                f"(Active: ${_fmt_num(crm['active_mrr_usdc'])} | "
                f"Leads: ${_fmt_num(crm['lead_pipeline_mrr_usdc'])})",
                f"  Settled USDC    : "
                f"{_fmt_num(crm['settled_usdc_ledger'], prefix='$')} "
                f"(Pending: {_fmt_num(crm['pending_usdc_ledger'], prefix='$')}, "
                f"Txns: {crm['income_record_count']})",
            ]
        )

    lines.extend(["", "[3] SHOWCASE REPUTATION ORACLE (/api/v1/reputation)"])
    for item in reps:
        repo = item["repository"]
        if not item.get("ok"):
            lines.append(f"  - {repo:<32} ERROR ({item.get('error')})")
            continue
        status = item.get("status", "UNKNOWN")
        cwe = item.get("cwe_violations")
        cwe_str = "N/A" if cwe is None else str(cwe)
        nonce = item.get("latest_nonce")
        nonce_str = f"#{nonce}" if nonce is not None else "-"
        mon = "monitored" if item.get("continuously_monitored") else "public"
        lines.append(
            f"  - {repo:<32} {status:<9} CWEs={cwe_str:<3} "
            f"Nonce={nonce_str:<5} ({mon})"
        )
        if item.get("trust_page_url"):
            lines.append(f"    Trust Page: {item['trust_page_url']}")

    lines.append("")
    lines.append("=" * 72)
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Ouroboros Sentinel v2.2 — CEO Daily Ops Briefing CLI"
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("OUROBOROS_BASE_URL", DEFAULT_BASE_URL),
        help=f"Sentinel base URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("OUROBOROS_API_KEY", ""),
        help="Admin API key (defaults to OUROBOROS_API_KEY env var)",
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        default=list(SHOWCASE_REPOS),
        help="Showcase repositories to query via /api/v1/reputation",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT_SEC})",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output for cron/automation",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    base_url = args.base_url.rstrip("/")
    api_key = (args.api_key or "").strip()

    health = check_health(base_url, timeout=args.timeout)
    revenue_crm = check_revenue_and_clients(
        base_url, api_key=api_key, timeout=args.timeout
    )
    reputation = check_reputation(
        base_url, repos=args.repos, timeout=args.timeout
    )

    overall_ok = bool(health.get("ok")) and all(
        bool(r.get("ok")) for r in reputation
    )
    report: dict[str, Any] = {
        "service": "ouroboros-sentinel",
        "version": "2.2",
        "checked_at_utc": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "base_url": base_url,
        "overall_ok": overall_ok,
        "health": health,
        "revenue_crm": revenue_crm,
        "showcase_reputation": reputation,
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(render_briefing(report))

    return 0 if health.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
