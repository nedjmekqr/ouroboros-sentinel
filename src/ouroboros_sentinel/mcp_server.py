"""Zero-dependency MCP (Model Context Protocol) stdio server for Ouroboros Sentinel.

Implements JSON-RPC 2.0 over stdin/stdout using only the Python 3.10+ standard
library so Cursor, Claude Code, Antigravity, and autonomous AI agents can audit
Python code, scan GitHub PRs, query repository Trust/Reputation scores, and call
the x402 Base Mainnet USDC oracle directly.

Run with:
    python -m ouroboros_sentinel.mcp_server
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import socketserver
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple
import urllib.error
import urllib.parse
import urllib.request

SERVER_NAME = "ouroboros-sentinel"
SERVER_VERSION = "3.12.7"
DEFAULT_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
DEFAULT_EDGE_URL = "https://api.ouroboros-sentinel.dev"
DEFAULT_TIMEOUT_SEC = 30
USER_AGENT = f"Ouroboros-Sentinel-MCP/{SERVER_VERSION}"

HttpClient = Callable[
    [str, str, Optional[Dict[str, Any]], Optional[Dict[str, str]]],
    Tuple[int, Any],
]

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "audit_python_code",
        "description": (
            "Audit Python or TypeScript/JavaScript source code or a unified diff "
            "for AST validity, PEP 8 (<=88 chars), and 10 security checks "
            "(CWE-798, CWE-94, CWE-78, CWE-89, CWE-502, CWE-862 with FastAPI "
            "router-auth awareness, CWE-639, CWE-22, CWE-918, MCP-POISON) via "
            "the Ouroboros Sentinel Edge Oracle. Returns findings, security "
            "score/grade, and an EIP-712 certificate."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Python source code or unified git diff to audit.",
                },
                "repository": {
                    "type": "string",
                    "description": (
                        "Optional repository slug in '<org>/<repo>' format "
                        "(e.g. 'acme/payments-api')."
                    ),
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "scan_github_pr",
        "description": (
            "Fetch and audit a public GitHub Pull Request or Python/TypeScript/JS "
            "file URL using the Ouroboros Sentinel Edge Oracle. Returns AST/CWE "
            "findings, certificate URL, and embeddable SVG badge URL."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "github_url": {
                    "type": "string",
                    "description": (
                        "Public GitHub PR URL "
                        "(https://github.com/org/repo/pull/123) or Python "
                        "file URL (https://github.com/org/repo/blob/main/a.py)."
                    ),
                }
            },
            "required": ["github_url"],
        },
    },
    {
        "name": "check_repo_reputation",
        "description": (
            "Query the Ouroboros Sentinel Reputation Oracle for a repository's "
            "latest audit status, CWE violation count, continuous monitoring "
            "state, EIP-712 digest, Trust Page URL, and SVG badge URL."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {
                    "type": "string",
                    "description": "Repository slug in '<org>/<repo>' format.",
                }
            },
            "required": ["repository"],
        },
    },
    {
        "name": "x402_paid_audit",
        "description": (
            "Call the machine-payable x402 Base Mainnet (8453) USDC Security "
            "Oracle ($1.00 USDC/audit). Without payment_tx_hash, returns HTTP "
            "402 x402 payment instructions (treasury, USDC contract, amount). "
            "With payment_tx_hash, verifies on-chain USDC settlement and "
            "returns a paid EIP-712 institutional audit attestation."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "code_or_github_url": {
                    "type": "string",
                    "description": (
                        "Python source code, unified diff, or a public GitHub "
                        "PR/file URL."
                    ),
                },
                "payment_tx_hash": {
                    "type": "string",
                    "description": (
                        "Optional Base Mainnet (8453) USDC transfer tx hash "
                        "(0x followed by 64 hex characters) sent via "
                        "X-Payment-Tx."
                    ),
                },
            },
            "required": ["code_or_github_url"],
        },
    },
    {
        "name": "verify_before_install",
        "description": (
            "Verify-Before-Install MCP pre-flight security gate. Queries "
            "GET /api/v1/reputation/<org>/<repo> on the Cloudflare Edge Oracle "
            "and optionally runs POST /public/scan on github_url. Returns a "
            "structured ALLOW, WARN, or BLOCK verdict with Trust Page and SVG "
            "badge URLs."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository": {
                    "type": "string",
                    "description": (
                        "Repository slug in '<org>/<repo>' format "
                        "(e.g. 'acme/mcp-server')."
                    ),
                },
                "github_url": {
                    "type": "string",
                    "description": (
                        "Optional public GitHub PR or Python/TS/JS file URL to scan "
                        "live via POST /public/scan (recommended when "
                        "repository reputation is UNAUDITED)."
                    ),
                },
            },
            "required": ["repository"],
        },
    },
    {
        "name": "pin_mcp_manifest",
        "description": (
            "Cryptographic MCP Rug-Pull Firewall. Pins or verifies the SHA-256 "
            "hash of an MCP server's tool definitions/docstrings on Cloudflare D1 "
            "(POST /mcp/pin) to detect silent post-approval tool-poisoning drift."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "server_id": {
                    "type": "string",
                    "description": (
                        "Unique MCP server identifier (e.g. 'org/mcp-server')."
                    ),
                },
                "tools": {
                    "type": "array",
                    "description": (
                        "List of MCP tool definitions "
                        "(name, description, inputSchema)."
                    ),
                    "items": {"type": "object"},
                },
            },
            "required": ["server_id", "tools"],
        },
    },
    {
        "name": "get_audit_history",
        "description": (
            "Retrieve chronological multi-audit attestation history, CWE deltas, "
            "revocation flags, and IMPROVED/REGRESSED/STABLE trend for a "
            "repository."
        ),
        "annotations": {
            "title": "Get Audit History",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "repository": {
                    "type": "string",
                    "description": "Repository slug in '<org>/<repo>' format.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum number of history records (default 10).",
                },
            },
            "required": ["repository"],
        },
    },
    {
        "name": "verify_certificate",
        "description": (
            "Verify an attestation certificate nonce against the Ouroboros "
            "Sentinel Edge Oracle (ES256 signature verification, hash chain, "
            "30-day freshness window, and revocation status)."
        ),
        "annotations": {
            "title": "Verify Certificate",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "nonce": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Attestation nonce number to verify.",
                },
            },
            "required": ["nonce"],
        },
    },
    {
        "name": "check_revocation_status",
        "description": (
            "Check whether an attestation nonce or repository has revoked or "
            "superseded certificates in /.well-known/revocations.json."
        ),
        "annotations": {
            "title": "Check Revocation Status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "nonce": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional attestation nonce to check.",
                },
                "repository": {
                    "type": "string",
                    "description": "Optional repository slug '<org>/<repo>'.",
                },
            },
        },
    },
    {
        "name": "submit_dispute_or_reaudit",
        "description": (
            "Submit a public false-positive challenge or post-fix re-audit "
            "request for a repository attestation (logged at /trust-center)."
        ),
        "annotations": {
            "title": "Submit Dispute or Re-Audit",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "repository": {
                    "type": "string",
                    "description": "Repository slug in '<org>/<repo>' format.",
                },
                "nonce": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Attestation nonce being disputed.",
                },
                "dispute_type": {
                    "type": "string",
                    "enum": ["false_positive", "commit_updated", "scope_expansion"],
                    "description": "Type of dispute or re-audit request.",
                },
                "rationale": {
                    "type": "string",
                    "minLength": 12,
                    "description": "Technical rationale or fix commit reference.",
                },
            },
            "required": ["repository", "nonce", "dispute_type", "rationale"],
        },
    },
]


def get_edge_url() -> str:
    """Resolve the Ouroboros Sentinel Edge Oracle base URL."""
    raw = os.environ.get("OUROBOROS_EDGE_URL", DEFAULT_EDGE_URL).strip()
    return (raw or DEFAULT_EDGE_URL).rstrip("/")


def get_http_timeout() -> float:
    """Resolve HTTP request timeout in seconds."""
    raw = os.environ.get("OUROBOROS_HTTP_TIMEOUT", "").strip()
    if not raw:
        return float(DEFAULT_TIMEOUT_SEC)
    try:
        val = float(raw)
        return val if val > 0 else float(DEFAULT_TIMEOUT_SEC)
    except ValueError:
        return float(DEFAULT_TIMEOUT_SEC)


def _parse_response_body(raw_bytes: bytes) -> Any:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    try:
        from . import verifier
        return verifier.loads_strict(text)
    except (json.JSONDecodeError, ValueError):
        return {"raw_response": text}


def default_http_request(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    """Execute an HTTP JSON request using only urllib.request."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return 0, {"error": f"Blocked invalid URL scheme or host: {url}"}

    req_headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    data: Optional[bytes] = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(
        url=url,
        data=data,
        headers=req_headers,
        method=method.upper(),
    )
    timeout = get_http_timeout()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), _parse_response_body(resp.read())
    except urllib.error.HTTPError as exc:
        body = _parse_response_body(exc.read())
        return int(exc.code), body
    except urllib.error.URLError as exc:
        return 0, {"error": f"Network error contacting {url}: {exc.reason}"}


def _is_github_url(value: str) -> bool:
    stripped = value.strip()
    return stripped.startswith(
        ("https://github.com/", "https://raw.githubusercontent.com/")
    )


def _normalize_repo_slug(repository: str) -> Tuple[str, str]:
    cleaned = repository.strip().strip("/")
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) != 2:
        raise ValueError(
            "repository must be in '<org>/<repo>' format (e.g. 'org/repo')."
        )
    return parts[0], parts[1]


def _tool_text_result(data: Any, is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(data, indent=2, sort_keys=False),
            }
        ],
        "isError": is_error,
    }


def _evaluate_install_verdict(
    reputation: Dict[str, Any],
    scan_result: Optional[Dict[str, Any]],
    scan_error: Optional[str] = None,
) -> Tuple[str, List[str]]:
    """Compute ALLOW / WARN / BLOCK verdict for verify_before_install."""
    reasons: List[str] = []
    rep_status = str(reputation.get("status", "UNAUDITED")).upper()
    monitored = bool(reputation.get("continuously_monitored", False))
    rep_cwe_count = reputation.get("cwe_violations")

    audit = (
        scan_result.get("audit")
        if isinstance(scan_result, dict)
        and isinstance(scan_result.get("audit"), dict)
        else None
    )
    findings = (
        audit.get("findings", [])
        if isinstance(audit, dict)
        and isinstance(audit.get("findings"), list)
        else []
    )

    blocking_reasons: List[str] = []
    if rep_status == "FAIL":
        blocking_reasons.append(
            "Reputation Oracle status is FAIL for this repository."
        )
    if isinstance(rep_cwe_count, int) and rep_cwe_count > 0:
        blocking_reasons.append(
            f"Reputation Oracle reports {rep_cwe_count} CWE violation(s)."
        )

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        cwe_id = str(finding.get("cwe_id", "")).upper()
        severity = str(finding.get("severity", "")).upper()
        if "MCP-POISON" in cwe_id:
            blocking_reasons.append(
                f"Detected {cwe_id} ({severity or 'CRITICAL'}) "
                "tool-poisoning indicator."
            )
        elif cwe_id.startswith("CWE") and severity in ("CRITICAL", "HIGH"):
            blocking_reasons.append(
                f"Detected {severity} vulnerability {cwe_id}."
            )

    if isinstance(audit, dict) and audit.get("ast_valid") is False:
        blocking_reasons.append("Live scan failed Python AST validation.")

    if blocking_reasons:
        return "BLOCK", blocking_reasons

    if scan_error:
        reasons.append(f"Live pre-flight scan error: {scan_error}")
        return "WARN", reasons

    if isinstance(audit, dict):
        if len(findings) == 0 and audit.get("passed", True):
            reasons.append("Live pre-flight scan passed with 0 findings.")
            if rep_status == "PASS" and monitored:
                reasons.append(
                    "Repository is PASS and continuously monitored."
                )
            return "ALLOW", reasons
        reasons.append(
            f"Live pre-flight scan returned {len(findings)} non-blocking "
            "style/warning finding(s)."
        )
        return "WARN", reasons

    if rep_status == "PASS":
        if monitored:
            reasons.append(
                "Reputation status is PASS with continuous monitoring active."
            )
            return "ALLOW", reasons
        if rep_cwe_count in (0, None):
            reasons.append(
                "Reputation status is PASS with 0 recorded CWE findings."
            )
            return "ALLOW", reasons

    if rep_status == "UNAUDITED":
        reasons.append(
            "Repository is UNAUDITED. Supply 'github_url' for a live "
            "pre-flight scan before installing."
        )
        return "WARN", reasons

    reasons.append(
        f"Repository reputation status '{rep_status}' requires manual review."
    )
    return "WARN", reasons


class OuroborosMCPServer:
    """JSON-RPC 2.0 Model Context Protocol stdio server."""

    def __init__(
        self,
        edge_url: Optional[str] = None,
        http_client: Optional[HttpClient] = None,
    ) -> None:
        self.edge_url = (edge_url or get_edge_url()).rstrip("/")
        self.http_client = http_client or default_http_request

    def _call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if name == "audit_python_code":
            code = arguments.get("code")
            if not isinstance(code, str) or not code.strip():
                return _tool_text_result(
                    {"error": "'code' must be a non-empty Python string."},
                    is_error=True,
                )
            body: Dict[str, Any] = {"code": code}
            repo = arguments.get("repository")
            if isinstance(repo, str) and repo.strip():
                body["repository"] = repo.strip()
            status, resp = self.http_client(
                "POST", f"{self.edge_url}/public/scan", body, None
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "scan_github_pr":
            gh_url = arguments.get("github_url")
            if not isinstance(gh_url, str) or not gh_url.strip():
                return _tool_text_result(
                    {"error": "'github_url' must be a non-empty URL string."},
                    is_error=True,
                )
            status, resp = self.http_client(
                "POST",
                f"{self.edge_url}/public/scan",
                {"github_url": gh_url.strip()},
                None,
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "check_repo_reputation":
            repo_raw = arguments.get("repository")
            if not isinstance(repo_raw, str) or not repo_raw.strip():
                return _tool_text_result(
                    {"error": "'repository' must be '<org>/<repo>'."},
                    is_error=True,
                )
            try:
                org, repo = _normalize_repo_slug(repo_raw)
            except ValueError as exc:
                return _tool_text_result({"error": str(exc)}, is_error=True)
            org_q = urllib.parse.quote(org, safe="")
            repo_q = urllib.parse.quote(repo, safe="")
            url = f"{self.edge_url}/api/v1/reputation/{org_q}/{repo_q}"
            status, resp = self.http_client("GET", url, None, None)
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "pin_mcp_manifest":
            server_id = arguments.get("server_id")
            tools = arguments.get("tools")
            if not isinstance(server_id, str) or not server_id.strip():
                return _tool_text_result(
                    {"error": "'server_id' must be a non-empty string."},
                    is_error=True,
                )
            if not isinstance(tools, list):
                return _tool_text_result(
                    {"error": "'tools' must be a list of tool definition objects."},
                    is_error=True,
                )
            status, resp = self.http_client(
                "POST",
                f"{self.edge_url}/mcp/pin",
                {"server_id": server_id.strip(), "tools": tools},
                None,
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "x402_paid_audit":
            target = arguments.get("code_or_github_url")
            if not isinstance(target, str) or not target.strip():
                return _tool_text_result(
                    {
                        "error": (
                            "'code_or_github_url' must be non-empty code or URL."
                        )
                    },
                    is_error=True,
                )
            if _is_github_url(target):
                body = {"github_url": target.strip()}
            else:
                body = {"code": target}

            headers: Dict[str, str] = {}
            tx_hash = arguments.get("payment_tx_hash")
            if isinstance(tx_hash, str) and tx_hash.strip():
                headers["X-Payment-Tx"] = tx_hash.strip()

            status, resp = self.http_client(
                "POST",
                f"{self.edge_url}/x402/audit",
                body,
                headers or None,
            )
            # HTTP 402 is an expected x402 handshake returning payment instructions.
            is_err = status not in (200, 402)
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=is_err,
            )

        if name == "verify_before_install":
            return self._verify_before_install(arguments)

        if name == "get_audit_history":
            repo_raw = arguments.get("repository")
            if not isinstance(repo_raw, str) or not repo_raw.strip():
                return _tool_text_result(
                    {"error": "'repository' must be '<org>/<repo>'."},
                    is_error=True,
                )
            try:
                org, repo = _normalize_repo_slug(repo_raw)
            except ValueError as exc:
                return _tool_text_result({"error": str(exc)}, is_error=True)
            org_q = urllib.parse.quote(org, safe="")
            repo_q = urllib.parse.quote(repo, safe="")
            status, resp = self.http_client(
                "GET", f"{self.edge_url}/api/v1/history/{org_q}/{repo_q}", None, None
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "verify_certificate":
            nonce_v = arguments.get("nonce")
            if not isinstance(nonce_v, int) or nonce_v < 1:
                return _tool_text_result(
                    {"error": "'nonce' must be a positive integer."},
                    is_error=True,
                )
            status, resp = self.http_client(
                "GET", f"{self.edge_url}/api/v1/verify/{nonce_v}", None, None
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        if name == "check_revocation_status":
            status, resp = self.http_client(
                "GET", f"{self.edge_url}/.well-known/revocations.json", None, None
            )
            if status < 200 or status >= 300 or not isinstance(resp, dict):
                return _tool_text_result(
                    {"http_status": status, "result": resp},
                    is_error=True,
                )
            raw_entries = resp.get("entries")
            entries = raw_entries if isinstance(raw_entries, list) else []
            nonce_v = arguments.get("nonce")
            repo_raw = arguments.get("repository")
            if isinstance(nonce_v, int):
                hit = next(
                    (e for e in entries if int(e.get("nonce") or 0) == nonce_v),
                    None,
                )
                return _tool_text_result(
                    {"nonce": nonce_v, "revoked": bool(hit), "revocation": hit}
                )
            if isinstance(repo_raw, str) and repo_raw.strip():
                low = repo_raw.strip().lower()
                hits = [
                    e for e in entries if str(e.get("repository", "")).lower() == low
                ]
                return _tool_text_result(
                    {
                        "repository": repo_raw.strip(),
                        "revoked_count": len(hits),
                        "entries": hits,
                    }
                )
            return _tool_text_result(resp)

        if name == "submit_dispute_or_reaudit":
            status, resp = self.http_client(
                "POST", f"{self.edge_url}/api/v1/disputes", arguments, None
            )
            return _tool_text_result(
                {"http_status": status, "result": resp},
                is_error=(status < 200 or status >= 300),
            )

        raise KeyError(f"Unknown tool: {name}")

    def _verify_before_install(
        self, arguments: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Run Verify-Before-Install pre-flight gate via Edge Oracle."""
        repo_raw = arguments.get("repository")
        if not isinstance(repo_raw, str) or not repo_raw.strip():
            return _tool_text_result(
                {"error": "'repository' must be '<org>/<repo>'."},
                is_error=True,
            )
        try:
            org, repo = _normalize_repo_slug(repo_raw)
        except ValueError as exc:
            return _tool_text_result({"error": str(exc)}, is_error=True)

        gh_url_raw = arguments.get("github_url")
        if gh_url_raw is not None and not isinstance(gh_url_raw, str):
            return _tool_text_result(
                {"error": "'github_url' must be a URL string when provided."},
                is_error=True,
            )
        gh_url = gh_url_raw.strip() if isinstance(gh_url_raw, str) else ""

        org_q = urllib.parse.quote(org, safe="")
        repo_q = urllib.parse.quote(repo, safe="")
        rep_url = f"{self.edge_url}/api/v1/reputation/{org_q}/{repo_q}"
        rep_status, rep_resp = self.http_client("GET", rep_url, None, None)
        if rep_status < 200 or rep_status >= 300:
            return _tool_text_result(
                {
                    "http_status": rep_status,
                    "error": "Failed to query Reputation Oracle.",
                    "reputation": rep_resp,
                },
                is_error=True,
            )

        rep_dict: Dict[str, Any] = (
            rep_resp if isinstance(rep_resp, dict) else {}
        )
        rep_state = str(rep_dict.get("status", "UNAUDITED")).upper()
        monitored = bool(rep_dict.get("continuously_monitored", False))
        trust_page_url = (
            rep_dict.get("trust_page_url")
            or f"{self.edge_url}/trust/{org_q}/{repo_q}"
        )
        badge_url = (
            rep_dict.get("badge_url")
            or f"{self.edge_url}/badge/{org_q}/{repo_q}.svg"
        )

        scan_resp: Optional[Dict[str, Any]] = None
        scan_status: Optional[int] = None
        scan_error: Optional[str] = None
        if gh_url:
            scan_status, raw_scan = self.http_client(
                "POST",
                f"{self.edge_url}/public/scan",
                {"github_url": gh_url},
                None,
            )
            if 200 <= scan_status < 300 and isinstance(raw_scan, dict):
                scan_resp = raw_scan
            else:
                err_msg = (
                    raw_scan.get("error")
                    if isinstance(raw_scan, dict)
                    else str(raw_scan)
                )
                scan_error = (
                    f"HTTP {scan_status}: {err_msg or 'scan request failed'}"
                )

        verdict, reasons = _evaluate_install_verdict(
            rep_dict, scan_resp, scan_error=scan_error
        )
        payload: Dict[str, Any] = {
            "verdict": verdict,
            "repository": f"{org}/{repo}",
            "reasons": reasons,
            "reputation_status": rep_state,
            "continuously_monitored": monitored,
            "trust_page_url": trust_page_url,
            "badge_url": badge_url,
            "reputation": rep_dict,
            "live_scan": scan_resp,
        }
        if scan_status is not None:
            payload["scan_http_status"] = scan_status
        if isinstance(scan_resp, dict) and scan_resp.get("certificate_url"):
            payload["certificate_url"] = scan_resp["certificate_url"]
        return _tool_text_result(payload, is_error=False)

    def handle_message(self, message: Any) -> Optional[Dict[str, Any]]:
        """Process a single decoded JSON-RPC 2.0 request or notification."""
        if not isinstance(message, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params")

        if not isinstance(method, str) or not method:
            if req_id is None:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        # Notifications do not receive a JSON-RPC response.
        if method == "notifications/initialized" or (
            method.startswith("notifications/") and req_id is None
        ):
            return None

        if req_id is None:
            return None

        if method == "initialize":
            client_proto = ""
            if isinstance(params, dict):
                client_proto = str(params.get("protocolVersion", "")).strip()
            proto = (
                client_proto
                if client_proto in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_DEFINITIONS},
            }

        if method == "tools/call":
            if not isinstance(params, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: expected object",
                    },
                }
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: 'name' and 'arguments' required",
                    },
                }
            try:
                result = self._call_tool(tool_name, arguments)
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": str(exc)},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(
        self,
        stdin: Optional[TextIO] = None,
        stdout: Optional[TextIO] = None,
    ) -> None:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                from . import verifier
                request = verifier.loads_strict(line)
            except (json.JSONDecodeError, ValueError) as exc:
                msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32700,
                        "message": f"Parse error: {msg}",
                    },
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            response = self.handle_message(request)
            if response is not None:
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()

    def _build_http_handler(self) -> type:
        server_ref = self

        class _MCPHTTPServerHandler(BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Any) -> None:
                raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if code >= 400:
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.split("?", 1)[0] == "/health":
                    self._send_json(
                        200,
                        {"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION},
                    )
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.headers.get("Origin"):
                    self._send_json(403, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Cross-origin Origin header rejected"}})
                    return
                if self.headers.get("Transfer-Encoding"):
                    self._send_json(411, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Transfer-Encoding chunked unsupported"}})
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    if length < 0 or length > 10 * 1024 * 1024:
                        self._send_json(413, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request body exceeds 10 MB limit"}})
                        return
                    raw_body = self.rfile.read(length) if length > 0 else b"{}"
                    from . import verifier
                    req = verifier.loads_strict(raw_body.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
                    return

                if isinstance(req, list):
                    responses = []
                    for item in req:
                        r = server_ref.handle_message(item)
                        if r is not None:
                            responses.append(r)
                    if not responses:
                        self.send_response(202)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self._send_json(200, responses)
                    return

                resp = server_ref.handle_message(req)
                if resp is None:
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(200, resp)

        return _MCPHTTPServerHandler

    def create_http_or_uds_server(self, listen: str) -> Any:
        """Create a Streamable HTTP / AF_UNIX UDS server for this MCP server."""
        handler = self._build_http_handler()
        if listen.startswith("unix://"):
            unix_srv_cls = getattr(socketserver, "UnixStreamServer", None)
            if not hasattr(socket, "AF_UNIX") or unix_srv_cls is None:
                raise RuntimeError("unix:// sockets are only supported on POSIX")
            sock_path = Path(listen[len("unix://"):])
            try:
                sock_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
            sock_path.unlink(missing_ok=True)

            class _UnixMCPServer(socketserver.ThreadingMixIn, unix_srv_cls):  # type: ignore[valid-type, misc]
                daemon_threads = True

            srv: Any = _UnixMCPServer(str(sock_path), handler)
            os.chmod(sock_path, 0o660)
            return srv

        host_part, _, port_part = listen.rpartition(":")
        if not host_part or not port_part:
            raise ValueError(f"Expected HOST:PORT or unix:///path, got {listen!r}")
        host = host_part.strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback MCP bind host {host!r}; use unix:// or 127.0.0.1")

        class _LoopbackMCPServer(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        return _LoopbackMCPServer((host, int(port_part)), handler)

    def serve_http_or_uds(self, listen: str) -> int:
        """Run Streamable HTTP / AF_UNIX UDS MCP server until interrupted."""
        srv = self.create_http_or_uds_server(listen)
        sys.stderr.write(f"[OUROBOROS MCP SERVER] listening={listen} version={SERVER_VERSION}\n")
        sys.stderr.flush()
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            if listen.startswith("unix://"):
                Path(listen[len("unix://"):]).unlink(missing_ok=True)
        return 0


def check_uds_health(sock_path: str, timeout: float = 3.0) -> int:
    """Probe a local AF_UNIX MCP server socket GET /health and return 0 if healthy."""
    af_unix = getattr(socket, "AF_UNIX", None)
    if af_unix is None:
        sys.stderr.write("AF_UNIX not supported on this platform\n")
        return 1
    clean_path = sock_path[len("unix://"):] if sock_path.startswith("unix://") else sock_path
    s = socket.socket(af_unix, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(clean_path)
        s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        chunks: List[bytes] = []
        while True:
            buf = s.recv(4096)
            if not buf:
                break
            chunks.append(buf)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        head, _, body = raw.partition("\r\n\r\n")
        status_line = head.splitlines()[0] if head.splitlines() else ""
        if " 200 " not in status_line:
            sys.stderr.write(f"Unhealthy status: {status_line}\n")
            return 1
        data = json.loads(body)
        if data.get("status") != "ok":
            sys.stderr.write(f"Unexpected health payload: {data}\n")
            return 1
        print("OK")
        return 0
    except Exception as exc:
        sys.stderr.write(f"UDS healthcheck failed for {clean_path}: {exc}\n")
        return 1
    finally:
        s.close()


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for `python -m ouroboros_sentinel.mcp_server`."""
    p = argparse.ArgumentParser(prog="ouroboros-sentinel-mcp")
    p.add_argument("--listen", default=None, help="Listen on HOST:PORT or unix:///path instead of stdio")
    p.add_argument("--healthcheck-uds", default=None, help="Probe AF_UNIX MCP socket /health and exit")
    args = p.parse_args(argv)
    if args.healthcheck_uds:
        return check_uds_health(args.healthcheck_uds)
    server = OuroborosMCPServer()
    if args.listen:
        return server.serve_http_or_uds(args.listen)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
