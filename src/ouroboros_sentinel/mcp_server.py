"""Zero-dependency MCP (Model Context Protocol) stdio server for Ouroboros Sentinel.

Implements JSON-RPC 2.0 over stdin/stdout using only the Python 3.10+ standard
library so Cursor, Claude Code, Antigravity, and autonomous AI agents can audit
Python code, scan GitHub PRs, query repository Trust/Reputation scores, and call
the x402 Base Mainnet USDC oracle directly.

Run with:
    python -m ouroboros_sentinel.mcp_server
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple
import urllib.error
import urllib.parse
import urllib.request

SERVER_NAME = "ouroboros-sentinel"
SERVER_VERSION = "2.2.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26")
DEFAULT_EDGE_URL = "https://sentinel.ouroboros-sentinel.workers.dev"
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
            "Audit Python source code or a unified diff for AST validity, "
            "PEP 8 (<=88 chars), and 5 CWE classes (CWE-94, CWE-78, CWE-502, "
            "CWE-862, CWE-639) via the Ouroboros Sentinel Edge Oracle. "
            "Returns findings, security score/grade, and an EIP-712 certificate."
        ),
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
            "Fetch and audit a public GitHub Pull Request or Python file URL "
            "using the Ouroboros Sentinel Edge Oracle. Returns AST/PEP8/CWE "
            "findings, certificate URL, and embeddable SVG badge URL."
        ),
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
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw_response": text}


def default_http_request(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    """Execute an HTTP JSON request using only urllib.request."""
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

        raise KeyError(f"Unknown tool: {name}")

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
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32700,
                        "message": f"Parse error: {exc.msg}",
                    },
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            response = self.handle_message(request)
            if response is not None:
                out_stream.write(json.dumps(response) + "\n")
                out_stream.flush()


def main() -> None:
    """CLI entrypoint for `python -m ouroboros_sentinel.mcp_server`."""
    server = OuroborosMCPServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()
